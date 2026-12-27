package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"

	"github.com/godbus/dbus/v5"
)

const laptopAction = "org.openhorizon.creds.grant"

func laptopUnlocked(ctx context.Context) bool {
	return checkLaptop(ctx, nil) == nil
}

func authenticateLaptop(ctx context.Context, scope grantScope) error {
	details, err := laptopDetails(scope)
	if err != nil {
		return err
	}
	return checkLaptop(ctx, details)
}

// The desktop agent can collapse the whole message to one line and elide
// the middle. Keep the decision up front and a fingerprint of the *entire*
// reviewed scope at the other end. The full review is in omp, not the agent.
func laptopDetails(s grantScope) (map[string]string, error) {
	if len(s.Labels) == 0 || len(s.Labels) != len(s.Refs) || len(s.Fields) != len(s.Refs) ||
		!sessionUUID.MatchString(s.Agent.Session) || (s.Worker != "" && !workerName.MatchString(s.Worker)) {
		return nil, errLaptopDenied
	}
	data, err := json.Marshal(s)
	if err != nil {
		return nil, errLaptopDenied
	}
	digest := sha256.Sum256(data)
	worker := s.Worker
	if worker == "" {
		worker = "local"
	} else if len(worker) > 16 {
		worker = worker[:15] + "…"
	}
	items := "1 item"
	if len(s.Labels) > 1 {
		items = fmt.Sprintf("%d items", len(s.Labels))
	}
	// resolveScope labels start with a quoted vault/title, then the item ID.
	label := s.Labels[0]
	if quoted, err := strconv.QuotedPrefix(label); err == nil {
		label, _ = strconv.Unquote(quoted)
	}
	// No markup, bidi controls, or Polkit $(property) expansion in previews.
	preview := strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' || strings.ContainsRune(`$<>&`, r) {
			return '?'
		}
		return r
	}, label)
	if len(preview) > 24 {
		preview = preview[:23] + "…"
	}
	message := fmt.Sprintf("Creds: read all fields · %s · %d min · %s/%.12s · %q · #%x",
		items, s.Minutes, worker, s.Agent.Session, preview, digest[:8])
	return map[string]string{
		"polkit.message": message,
		"creds.access":   "read all fields",
		"creds.scope":    string(data),
	}, nil
}

type laptopSubject struct {
	session string
	login   uint64
	uid     uint32
	pid     uint32
	start   uint64
}

type laptopDecision struct {
	Authorized bool
	Challenge  bool
	Details    map[string]string
}

// Polkit sets polkit.result on the challenge path, not on implicit success.
// Require that evidence on BOTH replies: policy can change between calls.
func (d laptopDecision) freshSelf() bool {
	return d.Details["polkit.result"] == "auth_self" && d.Details["polkit.temporary_authorization_id"] == "" &&
		d.Details["polkit.retains_authorization_after_challenge"] == "" && d.Details["polkit.dismissed"] == ""
}

type laptopAuthority struct {
	current func() (laptopSubject, bool)
	check   func(laptopSubject, map[string]string, uint32) (laptopDecision, error)
}

func (a laptopAuthority) authorize(ctx context.Context, details map[string]string) error {
	subject, ok := a.current()
	if ctx.Err() != nil {
		return errLaptopTimeout
	}
	if !ok {
		return errLaptopOffline
	}
	pre, err := a.check(subject, details, 0)
	if ctx.Err() != nil {
		return errLaptopTimeout
	}
	if err != nil || pre.Authorized || !pre.Challenge || !pre.freshSelf() {
		return errLaptopOffline
	}
	if details == nil { // Readiness only. Never permit interaction for a probe.
		return nil
	}
	// Don't open a prompt if the seat changed while waiting for polkitd.
	sameSeat := func() error {
		now, ok := a.current()
		if ctx.Err() != nil {
			return errLaptopTimeout
		}
		if !ok || now != subject {
			return errLaptopOffline
		}
		return nil
	}
	if err := sameSeat(); err != nil {
		return err
	}
	const allowUserInteraction = 1
	decision, err := a.check(subject, details, allowUserInteraction)
	if ctx.Err() != nil {
		return errLaptopTimeout
	}
	if err != nil || decision.Challenge { // No authentication agent available.
		return errLaptopOffline
	}
	if !decision.Authorized || !decision.freshSelf() {
		return errLaptopDenied
	}
	return sameSeat()
}

func checkLaptop(ctx context.Context, details map[string]string) error {
	// A private connection per request: cancellation disconnects the caller
	// from polkitd and metadata never passes through a process command line.
	bus, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		if ctx.Err() != nil {
			return errLaptopTimeout
		}
		return errLaptopOffline
	}
	defer bus.Close()
	const service = "org.freedesktop.PolicyKit1"
	polkit := bus.Object(service, "/org/freedesktop/PolicyKit1/Authority")
	a := laptopAuthority{
		current: func() (laptopSubject, bool) { return currentLaptop(ctx, bus) },
		check: func(s laptopSubject, details map[string]string, flags uint32) (laptopDecision, error) {
			subject := struct {
				Kind string
				Data map[string]dbus.Variant
			}{"unix-process", map[string]dbus.Variant{
				"pid":        dbus.MakeVariant(s.pid),
				"start-time": dbus.MakeVariant(s.start),
				"uid":        dbus.MakeVariant(int32(s.uid)),
			}}
			var decision laptopDecision
			err := polkit.CallWithContext(ctx, service+".Authority.CheckAuthorization", 0,
				subject, laptopAction, details, flags, "").Store(&decision)
			return decision, err
		},
	}
	return a.authorize(ctx, details)
}

func currentLaptop(ctx context.Context, bus *dbus.Conn) (laptopSubject, bool) {
	const login = "org.freedesktop.login1"
	const properties = "org.freedesktop.DBus.Properties."
	var active, closed dbus.Variant
	var seat struct {
		ID   string
		Path dbus.ObjectPath
	}
	var p map[string]dbus.Variant
	local := bus.Object(login, "/org/freedesktop/login1/seat/seat0")
	if local.CallWithContext(ctx, properties+"Get", 0, login+".Seat", "ActiveSession").Store(&active) != nil ||
		active.Store(&seat) != nil || seat.ID == "" {
		return laptopSubject{}, false
	}
	manager := bus.Object(login, "/org/freedesktop/login1")
	if manager.CallWithContext(ctx, properties+"Get", 0, login+".Manager", "LidClosed").Store(&closed) != nil ||
		bus.Object(login, seat.Path).CallWithContext(ctx, properties+"GetAll", 0, login+".Session").Store(&p) != nil {
		return laptopSubject{}, false
	}
	return laptopSession(os.DirFS("/"), seat.ID, closed.Value(), p)
}

func laptopSession(files fs.FS, id string, lidClosed any, p map[string]dbus.Variant) (laptopSubject, bool) {
	if lidClosed != false || id == "" || strings.ContainsAny(id, "/.") || p["Id"].Value() != id {
		return laptopSubject{}, false
	}
	var user struct {
		UID  uint32
		Path dbus.ObjectPath
	}
	name, err := fs.ReadFile(files, "etc/creds-laptop/user")
	configured := strings.TrimSpace(string(name))
	login, _ := p["TimestampMonotonic"].Value().(uint64)
	typ := p["Type"].Value()
	if err != nil || configured == "" || p["Name"].Value() != configured || p["User"].Value() == nil ||
		p["User"].Store(&user) != nil || user.UID == 0 || user.UID > 1<<31-1 || login == 0 ||
		p["Scope"].Value() != "session-"+id+".scope" ||
		p["Remote"].Value() != false || p["LockedHint"].Value() != false || p["Active"].Value() != true ||
		p["State"].Value() != "active" || p["Class"].Value() != "user" || (typ != "wayland" && typ != "x11") ||
		!laptopLidOpen(files) {
		return laptopSubject{}, false
	}
	// The session leader may be the root display manager. Only a process
	// with this user's real/effective/saved/fs UID in the seat scope qualifies.
	group := fmt.Sprintf("/user.slice/user-%d.slice/session-%s.scope", user.UID, id)
	procs, err := fs.ReadFile(files, "sys/fs/cgroup"+group+"/cgroup.procs")
	if err != nil {
		return laptopSubject{}, false
	}
	wantUID := fmt.Sprintf("\nUid:\t%[1]d\t%[1]d\t%[1]d\t%[1]d\n", user.UID)
	var subject laptopSubject
	for _, pid := range strings.Fields(string(procs)) {
		n, err := strconv.ParseUint(pid, 10, 32)
		if err != nil || n < 2 || (subject.pid != 0 && n >= uint64(subject.pid)) {
			continue
		}
		dir := "proc/" + pid + "/"
		stat, err := fs.ReadFile(files, dir+"stat")
		if err != nil {
			continue
		}
		_, _, start, err := parseProcessStat(string(stat))
		if err != nil {
			continue
		}
		status, err := fs.ReadFile(files, dir+"status")
		if err != nil || !strings.Contains(string(status), wantUID) {
			continue
		}
		cg, err := fs.ReadFile(files, dir+"cgroup")
		if err == nil && string(cg) == "0::"+group+"\n" {
			subject = laptopSubject{id, login, user.UID, uint32(n), start}
		}
	}
	return subject, subject.pid != 0
}

// logind reports LidClosed=false even when there is no lid switch. Require
// positive hardware evidence too: ACPI state, or a kernel SW_LID device.
func laptopLidOpen(files fs.FS) bool {
	states, _ := fs.Glob(files, "proc/acpi/button/lid/*/state")
	if len(states) != 0 {
		for _, path := range states {
			state, err := fs.ReadFile(files, path)
			if err != nil || strings.Join(strings.Fields(string(state)), " ") != "state: open" {
				return false
			}
		}
		return true
	}
	switches, _ := fs.Glob(files, "sys/class/input/*/capabilities/sw")
	for _, path := range switches {
		b, err := fs.ReadFile(files, path)
		words := strings.Fields(string(b))
		if err == nil && len(words) > 0 {
			bits, err := strconv.ParseUint(words[len(words)-1], 16, 64)
			if err == nil && bits&1 != 0 {
				return true
			}
		}
	}
	return false
}

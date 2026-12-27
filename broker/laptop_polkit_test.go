package main

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/godbus/dbus/v5"
)

func TestLaptopSession(t *testing.T) {
	const group = "/user.slice/user-1000.slice/session-7.scope"
	const lid = "sys/class/input/input2/capabilities/sw"
	const acpi = "proc/acpi/button/lid/LID/state"
	const config = "etc/creds-laptop/user"
	stat := " (seat worker) S 1 " + strings.Repeat("0 ", 17) + "123 456\n"
	files := fstest.MapFS{
		config: {Data: []byte("operator\n")},
		lid:    {Data: []byte("0 1\n")},
		"sys/fs/cgroup" + group + "/cgroup.procs": {Data: []byte("20\n21\n")},
		"proc/20/stat":   {Data: []byte("20" + stat)},
		"proc/20/status": {Data: []byte("Name:\tgreetd\nUid:\t0\t0\t0\t0\n")},
		"proc/20/cgroup": {Data: []byte("0::" + group + "\n")},
		"proc/21/stat":   {Data: []byte("21" + stat)},
		"proc/21/status": {Data: []byte("Name:\tworker\nUid:\t1000\t1000\t1000\t1000\n")},
		"proc/21/cgroup": {Data: []byte("0::" + group + "\n")},
	}
	p := map[string]dbus.Variant{
		"Id":                 dbus.MakeVariant("7"),
		"TimestampMonotonic": dbus.MakeVariant(uint64(50)),
		"User":               dbus.MakeVariant([]any{uint32(1000), dbus.ObjectPath("/user")}),
		"Name":               dbus.MakeVariant("operator"),
		"Type":               dbus.MakeVariant("wayland"),
		"Class":              dbus.MakeVariant("user"),
		"Scope":              dbus.MakeVariant("session-7.scope"),
		"State":              dbus.MakeVariant("active"),
		"Active":             dbus.MakeVariant(true),
		"LockedHint":         dbus.MakeVariant(false),
		"Remote":             dbus.MakeVariant(false),
	}
	for _, closed := range []any{true, nil, "false"} {
		if _, ok := laptopSession(files, "7", closed, p); ok {
			t.Errorf("accepted unconfirmed lid state: %v", closed)
		}
	}
	if s, ok := laptopSession(files, "7", false, p); !ok || s != (laptopSubject{"7", 50, 1000, 21, 123}) {
		t.Fatalf("expected the logged-in user, not the root session leader: %+v", s)
	}
	for key, bad := range map[string]any{
		"Id": "8", "Name": "someone-else", "Type": "tty", "Class": "greeter", "State": "closing",
		"Scope": "session-9.scope", "Active": false, "LockedHint": true, "Remote": true,
		"TimestampMonotonic": uint64(0), "User": []any{uint32(0), dbus.ObjectPath("/root")},
	} {
		good := p[key]
		p[key] = dbus.MakeVariant(bad)
		if _, ok := laptopSession(files, "7", false, p); ok {
			t.Errorf("accepted invalid %s", key)
		}
		delete(p, key)
		if _, ok := laptopSession(files, "7", false, p); ok {
			t.Errorf("accepted missing %s", key)
		}
		p[key] = good
	}
	for key, bad := range map[string]string{
		config: "operator\nother\n", lid: "1 2\n", acpi: "state: closed\n",
		"proc/21/status": "Name:\tworker\nUid:\t1000\t0\t1000\t1000\n",
		"proc/21/cgroup": "0::" + group + "-other\n", "proc/21/stat": "21 (worker) S 1",
	} {
		good := files[key]
		files[key] = &fstest.MapFile{Data: []byte(bad)}
		if _, ok := laptopSession(files, "7", false, p); ok {
			t.Errorf("accepted invalid %s", key)
		}
		if good == nil {
			delete(files, key)
		} else {
			files[key] = good
		}
	}
	delete(files, lid)
	if laptopLidOpen(files) {
		t.Fatal("absence of lid information treated as open")
	}
	files[acpi] = &fstest.MapFile{Data: []byte("state:      open\n")}
	if !laptopLidOpen(files) {
		t.Fatal("ACPI-only lid rejected")
	}
}

func TestLaptopAuthority(t *testing.T) {
	self := map[string]string{"polkit.result": "auth_self"}
	challenge := laptopDecision{Challenge: true, Details: self}
	fresh := laptopDecision{Authorized: true, Details: self}
	implicit := laptopDecision{Authorized: true}
	cached := laptopDecision{Authorized: true, Details: map[string]string{"polkit.result": "auth_self", "polkit.temporary_authorization_id": "cached"}}
	keep := laptopDecision{Challenge: true, Details: map[string]string{"polkit.result": "auth_self", "polkit.retains_authorization_after_challenge": "1"}}
	admin := laptopDecision{Challenge: true, Details: map[string]string{"polkit.result": "auth_admin"}}
	for _, tc := range []struct {
		name        string
		pre, answer laptopDecision
		prompt      bool
		want        error
	}{
		{"probe", challenge, laptopDecision{}, false, nil},
		{"implicit", implicit, fresh, false, errLaptopOffline},
		{"cached", cached, fresh, false, errLaptopOffline},
		{"keep", keep, fresh, false, errLaptopOffline},
		{"admin", admin, fresh, false, errLaptopOffline},
		{"unavailable", laptopDecision{}, fresh, false, errLaptopOffline},
		{"policy changed", challenge, implicit, true, errLaptopDenied},
		{"cached during prompt", challenge, cached, true, errLaptopDenied},
		{"no agent", challenge, challenge, true, errLaptopOffline},
		{"cancelled", challenge, laptopDecision{}, true, errLaptopDenied},
		{"expired", challenge, fresh, true, errLaptopTimeout},
		{"locked before prompt", challenge, fresh, false, errLaptopOffline},
		{"locked", challenge, fresh, true, errLaptopOffline},
		{"relogin", challenge, fresh, true, errLaptopOffline},
		{"pid reused", challenge, fresh, true, errLaptopOffline},
		{"fresh", challenge, fresh, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			seat := laptopSubject{"7", 50, 1000, 21, 123}
			open, prompted := true, false
			a := laptopAuthority{
				current: func() (laptopSubject, bool) { return seat, open },
				check: func(s laptopSubject, details map[string]string, flags uint32) (laptopDecision, error) {
					if flags == 0 {
						if tc.name == "locked before prompt" {
							open = false
						}
						return tc.pre, nil
					}
					if !tc.prompt || prompted || flags != 1 || s != seat || details == nil {
						t.Fatal("unexpected interactive check")
					}
					prompted = true
					switch tc.name {
					case "expired":
						cancel()
					case "locked":
						open = false
					case "relogin":
						seat.login++
					case "pid reused":
						seat.start++
					}
					return tc.answer, nil
				},
			}
			details := map[string]string{"polkit.message": "Creds: read all fields"}
			if tc.name == "probe" {
				details = nil
			}
			if got := a.authorize(ctx, details); got != tc.want || prompted != tc.prompt {
				t.Fatalf("got %v, prompted=%v", got, prompted)
			}
		})
	}
}

func TestLaptopScopePreview(t *testing.T) {
	s := grantScope{
		Agent:  agentIdentity{UID: 1000, PID: 42, Start: 123, Name: "omp", Session: "12345678-1234-1234-1234-123456789abc"},
		Worker: "worker-a", Minutes: 15, Reason: `$(polkit.message) <b>not a prompt</b>`,
		Refs:   []string{"backup://Team/id:x", "backup://Team/id:y"},
		Labels: []string{`"Team/$(creds.scope)<b>" (id:x)`, `"Team/second" (id:y)`},
		Fields: [][]string{{"user", "password"}, {"token"}},
	}
	details, err := laptopDetails(s)
	if err != nil {
		t.Fatal(err)
	}
	message := details["polkit.message"]
	if !strings.HasPrefix(message, "Creds: read all fields") || !strings.Contains(message, "2 items") ||
		!strings.Contains(message, "15 min") || !strings.Contains(message, "worker-a/12345678-123") ||
		strings.ContainsAny(message, "\n\r<>$&") || strings.Contains(message, "not a prompt") {
		t.Fatal("unsafe or incomplete authentication summary")
	}
	var reviewed grantScope
	if json.Unmarshal([]byte(details["creds.scope"]), &reviewed) != nil || !reflect.DeepEqual(reviewed, s) {
		t.Fatal("review details omitted part of the request")
	}
	for _, change := range []func(){
		func() { s.Reason += " more" },
		func() { s.Agent.Session = "12345678-1234-1234-1234-123456789abd" },
		func() { s.Fields[1][0] = "other" },
		func() { s.Refs[1] = "backup://Team/id:z" },
	} {
		change()
		next, err := laptopDetails(s)
		if err != nil || next["polkit.message"] == message {
			t.Fatal("hidden scope change did not change the visible summary")
		}
		message = next["polkit.message"]
	}
}

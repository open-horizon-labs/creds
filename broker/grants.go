package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

type agentIdentity struct {
	UID, PID int
	Start    uint64
	Name     string
	Session  string
}

func (a agentIdentity) String() string { return fmt.Sprintf("%s#%d@%.12s", a.Name, a.PID, a.Session) }

// A client cannot choose its agent by claiming a name or a session variable.
// A copied name in another process still has a different PID and start time.
func agentForPeer(pid, uid int, entering bool) (agentIdentity, uint64, error) {
	var peerStart uint64
	var child int
	for depth := 0; depth < 64 && pid > 1; depth++ {
		path := "/proc/" + strconv.Itoa(pid)
		st, err := os.Stat(path)
		if err != nil || st.Sys().(*syscall.Stat_t).Uid != uint32(uid) {
			break
		}
		b, err := os.ReadFile(path + "/stat")
		if err != nil {
			break
		}
		name, parent, start, err := parseProcessStat(string(b))
		if err != nil {
			break
		}
		if depth == 0 {
			peerStart = start
		}
		switch name {
		case "omp", "codex", "pi":
			agent := agentIdentity{UID: uid, PID: pid, Start: start, Name: name}
			agent.Session, err = sessionForChild(agent, child, entering)
			return agent, peerStart, err
		}
		child, pid = pid, parent
	}
	return agentIdentity{}, 0, errors.New("no live agent ancestor for credential request")
}

func parseProcessStat(line string) (string, int, uint64, error) {
	// comm can contain spaces, newlines and closing parentheses.
	i, j := strings.IndexByte(line, '('), strings.LastIndexByte(line, ')')
	if i >= 0 && j > i {
		fields := strings.Fields(line[j+1:])
		if len(fields) >= 20 {
			parent, pe := strconv.Atoi(fields[1])
			start, se := strconv.ParseUint(fields[19], 10, 64)
			if pe == nil && se == nil && start != 0 {
				return line[i+1 : j], parent, start, nil
			}
		}
	}
	return "", 0, 0, errors.New("invalid process record")
}

// CLOCK_BOOTTIME includes suspended time. /run is cleared at reboot.
func bootSeconds() (int64, error) {
	var ts unix.Timespec
	err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts)
	return ts.Sec, err
}

type catalogItem struct {
	Ref       string   `json:"ref"`
	Title     string   `json:"title"`
	Fields    []string `json:"fields"`
	Automatic []string `json:"automatic,omitempty"`
}

type grantScope struct {
	Agent        agentIdentity
	Worker       string `json:",omitempty"`
	Boot         string `json:",omitempty"`
	Refs, Labels []string
	Fields       [][]string
	Reason       string
	Minutes      int
}

func validText(s string, max int) bool {
	return len(s) <= max && strings.TrimSpace(s) != "" && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

func resolveScope(agent agentIdentity, req credentialRequest, data []byte) (grantScope, error) {
	scope := grantScope{Agent: agent, Minutes: req.Minutes, Reason: req.Reason}
	var catalog []catalogItem
	if json.Unmarshal(data, &catalog) != nil {
		return scope, errors.New("invalid catalog")
	}
	seen := make(map[string]bool)
	for _, wanted := range req.Items {
		var found, label string
		var fields []string
		for _, item := range catalog {
			vault, id, ok := strings.Cut(strings.TrimPrefix(item.Ref, "backup://"), "/")
			if !ok || !strings.HasPrefix(id, "id:") || !strings.HasPrefix(item.Ref, "backup://") {
				continue
			}
			byTitle := "backup://" + vault + "/" + item.Title
			if wanted != item.Ref && (wanted != byTitle || strings.HasPrefix(item.Title, "id:")) {
				continue
			}
			if found != "" || !validText(item.Ref, 200) || !validText(item.Title, 512) {
				return scope, errPrep
			}
			found = item.Ref
			fields = item.Fields
			label = fmt.Sprintf("%q (%s)", vault+"/"+item.Title, id)
		}
		if found == "" || seen[found] {
			return scope, errPrep
		}
		seen[found] = true
		scope.Refs = append(scope.Refs, found)
		scope.Labels = append(scope.Labels, label)
		scope.Fields = append(scope.Fields, fields)
	}
	return scope, nil
}

var errPhoneSize = errors.New("signed details exceed 256 bytes")

// The review and the digest use the original reason. Only the phone's
// display copy may be shortened. Count the quotes and escaped characters
// in the signed representation, never split a UTF-8 character.
func phonePurpose(reason string, budget int) (string, error) {
	quoted := strconv.Quote(reason)
	if len(quoted) <= budget {
		return quoted, nil
	}
	budget -= len(`"…"`)
	for i, r := range reason {
		// validText allows only printable runes; only these two need escaping.
		if r == '"' || r == '\\' {
			budget--
		}
		if i+utf8.RuneLen(r) > budget {
			if i == 0 || strings.TrimSpace(reason[:i]) == "" {
				return "", errPhoneSize
			}
			return strconv.Quote(reason[:i] + "…"), nil
		}
	}
	return "", errPhoneSize
}

func (s grantScope) phoneMessage() (string, string, error) {
	// Stock Flux puts Service in “Approve ... for user ...?” and shows
	// RHost separately under “From:”. Both are part of the signed message.
	b, err := json.Marshal(s)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(b)
	count := fmt.Sprintf("%d backup items", len(s.Labels))
	if len(s.Labels) == 1 {
		count = "1 backup item"
	}
	// Each signed field has its own budget. Put the requester beside the
	// duration, leaving the details field for the full purpose and item IDs.
	requester := fmt.Sprintf("%s session %.12s", s.Agent.Name, s.Agent.Session)
	if s.Worker != "" {
		requester = s.Worker + " / " + requester
	}
	headline := fmt.Sprintf("%d min of read access to all fields in %s (%s)", s.Minutes, count, requester)
	// These separators are trusted formatting. User-supplied text must be
	// printable and can't introduce another line or hide an item.
	const line = "\u2028"
	const prefix = "Purpose: "
	const fieldBytes = 256
	suffix := fmt.Sprintf("%sItems:%s%s%sRequest: %x", line, line, strings.Join(s.Labels, line), line, sum[:12])
	purpose, err := phonePurpose(s.Reason, fieldBytes-len(prefix)-len(suffix))
	if err != nil || len(headline) > fieldBytes {
		return "", "", errPhoneSize
	}
	return headline, prefix + purpose + suffix, nil
}

type grantSession struct {
	dir     string
	owner   agentIdentity
	policy  vaultPolicy
	alive   func() bool
	now     func() (int64, error)
	read    func(context.Context, readerQuery) ([]byte, error)
	consent func(context.Context, grantScope) error
}

type lease struct {
	Label string
	Until int64
}

type leases map[string]lease

func (s grantSession) path() string {
	a := s.owner
	return filepath.Join(s.dir, fmt.Sprintf("%d-%s-%d-%d-%s.json", a.UID, a.Name, a.PID, a.Start, a.Session))
}

func (s grantSession) load(now int64) (leases, error) {
	m := leases{}
	b, err := os.ReadFile(s.path())
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil || json.Unmarshal(b, &m) != nil || m == nil {
		return nil, errors.New("invalid grant state")
	}
	for key, l := range m {
		if l.Until <= now {
			delete(m, key)
		}
	}
	return m, nil
}

func (s grantSession) store(m leases) error {
	// The local socket and remote broker each serialize their own requests.
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	tmp := s.path() + ".new"
	defer os.Remove(tmp)
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path())
}

// A review holds a socket while omp loads the catalog on another connection.
// Serialize actual reader, grant and phone operations, never the open question.
func (s grantSession) handleLocked(ctx context.Context, dir string, r credentialRequest, loadPolicy func() (vaultPolicy, error)) ([]byte, error) {
	lock, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		return nil, err
	}
	if ctx.Err() != nil || !s.alive() {
		return nil, errSession
	}
	if r.Op != "revoke" {
		s.policy, err = loadPolicy()
		if err != nil {
			return nil, err
		}
	}
	return s.handle(ctx, r)
}

func (s grantSession) handle(ctx context.Context, r credentialRequest) ([]byte, error) {
	denied := errors.New("credential request not authorized")
	if r.Op == "catalog" {
		data, err := s.read(ctx, readerQuery{Op: "catalog"})
		if err != nil {
			return nil, err
		}
		return s.policy.catalog(data)
	}
	if ctx.Err() != nil || s.owner.Session == "" || !s.alive() {
		return nil, denied
	}
	if r.Op == "observe" {
		return s.observe(ctx, r)
	}
	if r.Op == "revoke" {
		if err := os.Remove(s.path()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		return []byte("Revoked all grants for " + s.owner.String()), nil
	}
	var vault string
	switch r.Op {
	case "read":
		vault = readVault(r.Ref)
		id := s.policy.Automatic[vault]
		if s.policy.AutomaticFields[r.Ref] {
			id = s.policy.Services[vault]
		}
		if id != "" {
			return s.readSecret(ctx, readerQuery{Op: "read", Ref: r.Ref, Automatic: id}, nil)
		}
		if !s.policy.protected(vault) || !strings.HasPrefix(r.Ref, "backup://") {
			return nil, denied
		}
	case "grant":
		if len(r.Items) == 0 || len(r.Items) > 32 || !validText(r.Reason, 512) || r.Minutes < 1 || r.Minutes > 240 || !r.validMethod() {
			return nil, errPrep
		}
		for _, item := range r.Items {
			name := backupVault(item)
			if s.policy.Automatic[name] != "" {
				return nil, errAutomatic
			}
			if !s.policy.protected(name) {
				return nil, errPrep
			}
		}
	}
	now, err := s.now()
	if err != nil {
		return nil, err
	}
	m, err := s.load(now)
	if err != nil {
		return nil, err
	}
	for ref := range m {
		name := backupVault(ref)
		// An observation lease must never reach the credential reader.
		if strings.HasPrefix(ref, observationPrefix) {
			if r.Op == "read" {
				delete(m, ref)
			}
			continue
		}
		if !s.policy.protected(name) || (r.Op == "read" && name != vault) {
			delete(m, ref)
		}
	}
	switch r.Op {
	case "status":
		lines := make([]string, 0, len(m))
		for _, l := range m {
			lines = append(lines, fmt.Sprintf("%s: %ds left", l.Label, l.Until-now))
		}
		sort.Strings(lines)
		return []byte(fmt.Sprintf("%s: %d active grants\n%s", s.owner, len(m), strings.Join(lines, "\n"))), nil
	case "grant":
		data, err := s.read(ctx, readerQuery{Op: "catalog"})
		if err != nil || len(data) > maxCatalog {
			return nil, denied
		}
		scope, err := resolveScope(s.owner, r, data)
		if err != nil {
			return nil, errPrep
		}
		if err := s.consent(ctx, scope); err != nil {
			return nil, fmt.Errorf("credential consent: %w", err)
		}
		if ctx.Err() != nil || !s.alive() {
			return nil, denied
		}
		start, err := s.now()
		if err != nil {
			return nil, err
		}
		for i, id := range scope.Refs {
			m[id] = lease{scope.Labels[i], start + int64(scope.Minutes)*60}
		}
		if len(m) > 256 {
			return nil, errors.New("too many active grants")
		}
		if err := s.store(m); err != nil {
			return nil, err
		}
		return []byte(fmt.Sprintf("Granted %d items to %s for %d minutes", len(scope.Refs), s.owner, scope.Minutes)), nil
	case "read":
		if len(m) == 0 {
			return nil, errNeed
		}
		// A lease for a different item in the same vault does not cover
		// this read. Titles can contain slashes; only split canonical IDs.
		prefix := "backup://" + vault + "/"
		if path := strings.TrimPrefix(r.Ref, prefix); strings.HasPrefix(path, "id:") {
			id, _, _ := strings.Cut(path, "/")
			if _, ok := m[prefix+id]; !ok {
				return nil, errNeed
			}
		}
		q := readerQuery{Op: "read", Ref: r.Ref, Allowed: make([]string, 0, len(m))}
		for id := range m {
			q.Allowed = append(q.Allowed, id)
		}
		return s.readSecret(ctx, q, m)
	}
	return nil, denied
}

func (s grantSession) readSecret(ctx context.Context, q readerQuery, grants leases) ([]byte, error) {
	denied := errors.New("credential request not authorized")
	data, err := s.read(ctx, q)
	if ctx.Err() != nil || !s.alive() {
		clear(data)
		return nil, denied
	}
	if err != nil || len(data) == 0 || len(data) > maxSecret {
		clear(data)
		// Only the reader knows whether the item was authorized and the
		// exact field failed. A different item in this vault may be granted.
		exit, ok := err.(*exec.ExitError)
		if !ok || exit.ExitCode() != 73 || len(data) != 0 {
			return nil, denied
		}
		err = errFields
	}
	if len(grants) != 0 {
		end, err := s.now()
		if err != nil {
			clear(data)
			return nil, err
		}
		// The reader does not disclose which alias matched. Fail closed if any
		// authorization in that lookup expired while unlocking the snapshot.
		for _, l := range grants {
			if l.Until <= end {
				clear(data)
				return nil, denied
			}
		}
	}
	return data, err
}

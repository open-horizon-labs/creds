package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/syslog"
	"os"
	"os/exec"
	"os/user"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const observationPrefix = "observe:"
const observeDir = "/etc/fleet-observe"
const adapterDir = "/usr/local/libexec/creds-observe/"

var actionName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,47}$`)
var errObserve = errors.New("observation not authorized")

func (r credentialRequest) validObservation() bool {
	if r.Op != "observe" || !actionName.MatchString(r.Ref) || r.Method != "" || r.Items != nil || r.Minutes != 0 {
		return false
	}
	if isTranscript(r.Ref) {
		_, err := transcriptInput(r)
		return err == nil
	}
	return r.Reason == ""
}

// Neither the action description nor the permitted objective comes from the
// requester. Never feed the model agent prose, adapter output or vault data.
type observation struct {
	Action      string `json:"action"`
	Description string `json:"description"`
	Intent      string `json:"intent"`
	mode        string
	tokenRef    string // Root policy only; never included in the review or response.
}

func loadObservation(action string) (observation, error) {
	d, err := os.OpenFile(observeDir, unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return observation{}, errObserve
	}
	defer d.Close()
	if !trustedPolicyPath(d, os.ModeDir) {
		return observation{}, errObserve
	}
	fd, err := unix.Openat(int(d.Fd()), action+".policy", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return observation{}, errObserve
	}
	f := os.NewFile(uintptr(fd), action)
	defer f.Close()
	if !trustedPolicyPath(f, 0) {
		return observation{}, errObserve
	}
	b, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return observation{}, errObserve
	}
	return parseObservation(action, string(b))
}

func parseObservation(action, data string) (observation, error) {
	lines := strings.Split(strings.TrimSuffix(data, "\n"), "\n")
	var ref string
	if isTranscript(action) {
		if len(lines) != 4 || lines[0] != "delegated" || !canonicalFieldRef.MatchString(lines[3]) || readVault(lines[3]) == "" {
			return observation{}, errObserve
		}
		ref, lines = lines[3], lines[:3]
	}
	if len(lines) != 3 || !validText(lines[1], 1024) || !validText(lines[2], 1024) {
		return observation{}, errObserve
	}
	switch lines[0] {
	case "any", "shadow", "delegated":
		return observation{action, lines[1], lines[2], lines[0], ref}, nil
	}
	return observation{}, errObserve
}

// Helpers have separate UIDs, no inherited environment, reader handles,
// supplementary groups or user-supplied argv. Only the dedicated transcript
// adapter receives its pinned service token, on a private stdin pipe.
func runObserver(ctx context.Context, account, program, action string, input []byte, limit int64) ([]byte, error) {
	u, err := user.Lookup(account)
	if err != nil {
		return nil, errObserve
	}
	uid, e1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, e2 := strconv.ParseUint(u.Gid, 10, 32)
	if e1 != nil || e2 != nil || uid == 0 || gid == 0 {
		return nil, errObserve
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", program)
	if action != "" {
		cmd.Args = append(cmd.Args, action)
	}
	cmd.Dir = "/"
	cmd.Env = []string{"LANG=C"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return nil, errObserve
	}
	data, err := io.ReadAll(io.LimitReader(out, limit+1))
	if err != nil || int64(len(data)) > limit {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, errObserve
	}
	if cmd.Wait() != nil || ctx.Err() != nil {
		return nil, errObserve
	}
	return data, nil
}

func reviewObservation(ctx context.Context, p observation) string {
	input, _ := json.Marshal(p)
	data, err := runObserver(ctx, "fleet-review", "/usr/local/libexec/creds-review", "", input, 1024)
	if err == nil {
		switch v := strings.TrimSuffix(string(data), "\n"); v {
		case "allow", "deny", "uncertain":
			return v
		}
	}
	return "unavailable"
}

// Re-encode a bounded summary. A stray exception, an upstream error body or
// an adapter accidentally returning an entire API response cannot pass through.
func summary(data []byte) ([]byte, error) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil || len(fields) == 0 {
		return nil, errObserve
	}
	for k, v := range fields {
		switch k {
		case "healthy", "total", "open_issues_and_prs":
			if _, err := strconv.ParseUint(string(v), 10, 31); err != nil {
				return nil, errObserve
			}
		case "status":
			switch string(v) {
			case `"active"`, `"archived"`, `"disabled"`, `"reachable"`, `"unavailable"`:
			default:
				return nil, errObserve
			}
		default:
			return nil, errObserve
		}
	}
	return json.Marshal(fields)
}

func (s grantSession) observe(ctx context.Context, r credentialRequest) ([]byte, error) {
	if !r.validObservation() {
		return nil, errObserve
	}
	p, err := loadObservation(r.Ref)
	if err != nil {
		return nil, errObserve
	}
	log, err := syslog.New(syslog.LOG_AUTHPRIV|syslog.LOG_INFO, "creds-observe")
	if err != nil {
		return nil, errObserve
	}
	defer log.Close()
	decision, until, err := s.authorizeObservation(ctx, p, reviewObservation)
	if log.Info(fmt.Sprintf("agent=%s action=%s mode=%s review=%s permitted=%t", s.owner, p.Action, p.mode, decision, err == nil)) != nil || err != nil || !s.alive() {
		return nil, errObserve
	}
	var data []byte
	if isTranscript(p.Action) {
		data, err = s.transcript(ctx, r, p, until)
	} else {
		data, err = runObserver(ctx, "fleet-observe", adapterDir+p.Action, p.Action, nil, 1024)
		if err == nil {
			data, err = summary(data)
		}
	}
	if err != nil || ctx.Err() != nil || !s.alive() {
		return nil, errObserve
	}
	if until != 0 {
		if now, err := s.now(); err != nil || now >= until {
			return nil, errObserve
		}
	}
	return data, nil
}

// Shadow is only for operations already safe for Any. A shadow decision never
// issues a lease. Delegated decisions are bound to the session and exact rule.
func (s grantSession) authorizeObservation(ctx context.Context, p observation, review func(context.Context, observation) string) (string, int64, error) {
	switch p.mode {
	case "any":
		return "fixed", 0, nil
	case "shadow":
		return review(ctx, p), 0, nil
	case "delegated":
	default:
		return "invalid", 0, errObserve
	}
	now, err := s.now()
	if err != nil {
		return "clock", 0, errObserve
	}
	m, err := s.load(now)
	if err != nil {
		return "state", 0, errObserve
	}
	payload, _ := json.Marshal(p)
	key := fmt.Sprintf("%s%x", observationPrefix, sha256.Sum256(payload))
	if l, ok := m[key]; ok {
		return "cached", l.Until, nil
	}
	verdict := review(ctx, p)
	if verdict != "allow" || ctx.Err() != nil || !s.alive() || len(m) >= 256 {
		return verdict, 0, errObserve
	}
	until := now + 300
	m[key] = lease{observationPrefix + p.Action, until}
	if err := s.store(m); err != nil {
		return "state", 0, errObserve
	}
	return verdict, until, nil
}

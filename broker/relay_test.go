package main

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestRelayEnvelopeAuthorization(t *testing.T) {
	e := relayEnvelope{
		Boot:    "fca105f8-b22b-48b8-9ad5-ff3745c04e76",
		Owner:   agentIdentity{1000, 123, 456, "omp", "12345678-1234-1234-1234-123456789abc"},
		Request: requestGrant(),
	}
	if !e.valid() {
		t.Fatal("phone grant rejected")
	}
	e.Request.Method = "laptop"
	if !e.valid() {
		t.Fatal("laptop grant rejected")
	}
	for name, change := range map[string]func(*relayEnvelope){
		"boot":       func(e *relayEnvelope) { e.Boot = strings.ToUpper(e.Boot) },
		"uid":        func(e *relayEnvelope) { e.Owner.UID = 0 },
		"pid":        func(e *relayEnvelope) { e.Owner.PID = 1 },
		"start":      func(e *relayEnvelope) { e.Owner.Start = 0 },
		"agent":      func(e *relayEnvelope) { e.Owner.Name = "../omp" },
		"session":    func(e *relayEnvelope) { e.Owner.Session = "" },
		"desktop":    func(e *relayEnvelope) { e.Request.Method = "desktop" },
		"no consent": func(e *relayEnvelope) { e.Request.Method = "" },
		"duration":   func(e *relayEnvelope) { e.Request.Minutes = 241 },
		"reason":     func(e *relayEnvelope) { e.Request.Reason = "line\nbreak" },
		"read":       func(e *relayEnvelope) { e.Request = credentialRequest{Op: "read", Ref: "file:///etc"} },
		"unknown":    func(e *relayEnvelope) { e.Request.Op = "issue" },
	} {
		bad := e
		change(&bad)
		if bad.valid() {
			t.Error("accepted invalid", name)
		}
	}
	e.Owner = agentIdentity{}
	for _, op := range []string{"catalog", "targets", "grant", "read", "revoke", "status"} {
		e.Request = credentialRequest{Op: op}
		if op == "grant" {
			e.Request = requestGrant()
		}
		if op == "read" {
			e.Request.Ref = "backup://Team/First/field"
		}
		if e.valid() != (op == "catalog" || op == "targets") {
			t.Error("unexpected anonymous access decision for", op)
		}
	}
}

func TestRelayRejectsSSHOptionInjection(t *testing.T) {
	for _, host := range []string{"", "-Jjump", "x\nProxyCommand false", "host other", "host%h", "${HOME}", "root@host", "fe80::1%eth0"} {
		if validRelayHost(host) {
			t.Fatal("accepted nonliteral SSH host")
		}
	}
	for _, host := range []string{"node-1.example.org", "192.0.2.1", "2001:db8::1"} {
		if !validRelayHost(host) {
			t.Fatal("rejected literal SSH host")
		}
	}
}

const relayTestFrame = "+\x00\x00\x00\x02OK"

func TestRelaySizeRefusalRequiresExactFrame(t *testing.T) {
	for _, frame := range []string{"-SIZE", "-SIZ", "-SIZE+", "-SIZE" + relayTestFrame, "-FAIL"} {
		data, err := readRelayFrame(strings.NewReader(frame), 2)
		if len(data) != 0 || err == nil || (err == errPhoneSize) != (frame == "-SIZE") {
			t.Fatal("incorrect refusal or credential released", frame, err)
		}
	}
}

func TestRelayRefusalScopeAndEOF(t *testing.T) {
	for frame, op := range map[string]string{
		"-FLDS": "read", "-NEED": "read", "-PREP": "grant",
		"-WAKE": "grant", "-DENY": "grant", "-TIME": "grant",
		"-OFFL": "grant", "-NOPE": "grant", "-LATE": "grant",
	} {
		for _, input := range []string{frame, frame[:4], frame + "\n", frame + relayTestFrame} {
			data, err := readRelayFrame(strings.NewReader(input), 2)
			if len(data) != 0 || err == nil || (input != frame && err != errRelay) {
				t.Fatalf("bad refusal parsing: %q", input)
			}
			for _, request := range []string{"grant", "read", "catalog"} {
				want := ""
				if request == op && input == frame {
					want = frame
				}
				if refusalFrame(request, err) != want {
					t.Fatalf("unexpected %s refusal for %q: %v", request, input, err)
				}
			}
		}
	}
}

func TestRelayRejectsPartialOrExtraOutput(t *testing.T) {
	for _, frame := range []string{"", "+\x00", "-\x00\x00\x00\x02OK", "+\x00\x00\x00\x00", "+\x00\x00\x00\x03ABC", relayTestFrame[:6], relayTestFrame + "\n", relayTestFrame + relayTestFrame} {
		if data, err := readRelayFrame(strings.NewReader(frame), 2); err == nil || len(data) != 0 {
			t.Error("released malformed response")
		}
	}
}

func TestRelayWaitsForSuccessAndCancelsDisconnectedCaller(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[0])
	defer unix.Close(pair[1])
	pidfd, err := unix.GetsockoptInt(pair[0], unix.SOL_SOCKET, unix.SO_PEERPIDFD)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pidfd)
	p := credentialPeer{socket: pair[0], pidfd: pidfd}
	if err := unix.Shutdown(pair[1], unix.SHUT_WR); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "/usr/bin/cat")
	cmd.Stdin = strings.NewReader(relayTestFrame)
	if data, err := exchangeRelay(cmd, p, 2); err != nil || string(data) != "OK" {
		t.Fatal("lost valid reply after request EOF")
	}
	// cat emits a valid frame, then exits unsuccessfully on ENOTDIR.
	cmd = exec.CommandContext(t.Context(), "/usr/bin/cat", "-", "/dev/null/missing")
	cmd.Stdin = strings.NewReader(relayTestFrame)
	if data, err := exchangeRelay(cmd, p, 2); err == nil || len(data) != 0 {
		t.Fatal("released output before successful exit")
	}
	cmd = exec.CommandContext(t.Context(), "/usr/bin/cat", "-", "/dev/null/missing")
	cmd.Stdin = strings.NewReader("-DENY")
	if data, err := exchangeRelay(cmd, p, 2); err != errDeny || len(data) != 0 {
		t.Fatal("lost exact refusal on unsuccessful exit")
	}
	// An inherited socket can outlive the original process without HUP.
	var exited int
	cmd = exec.CommandContext(t.Context(), "/usr/bin/true")
	cmd.SysProcAttr = &syscall.SysProcAttr{PidFD: &exited}
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(exited)
	gone := p
	gone.pidfd = exited
	cmd = exec.CommandContext(t.Context(), "/usr/bin/cat")
	cmd.Stdin = strings.NewReader(relayTestFrame)
	if data, err := exchangeRelay(cmd, gone, 2); err == nil || len(data) != 0 {
		t.Fatal("released response to inherited socket after caller exit")
	}
	// A blocked transport must be killed even without a response or EOF.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	cmd = exec.CommandContext(ctx, "/usr/bin/cat")
	cmd.Stdin = r
	if err := unix.Shutdown(pair[1], unix.SHUT_RD); err != nil {
		t.Fatal(err)
	}
	if data, err := exchangeRelay(cmd, p, 2); err == nil || len(data) != 0 || ctx.Err() != nil || cmd.ProcessState == nil {
		t.Fatal("transport survived caller disconnect")
	}
}

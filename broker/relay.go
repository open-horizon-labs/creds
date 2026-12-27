package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

type relayEnvelope struct {
	Owner   agentIdentity     `json:"owner"`
	Boot    string            `json:"boot"`
	Request credentialRequest `json:"request"`
}

func (e relayEnvelope) valid() bool {
	const zeroUUID = "00000000-0000-0000-0000-000000000000"
	r, a := e.Request, e.Owner
	if !sessionUUID.MatchString(e.Boot) || e.Boot == zeroUUID || (r.Method != "" && r.Method != "phone") {
		return false
	}
	if r.Op == "catalog" {
		return a == (agentIdentity{})
	}
	if a.UID <= 0 || a.PID <= 1 || a.Start == 0 || !sessionUUID.MatchString(a.Session) || a.Session == zeroUUID ||
		(a.Name != "omp" && a.Name != "pi" && a.Name != "codex") {
		return false
	}
	switch r.Op {
	case "remind":
		return chatID.MatchString(r.Ref)
	case "read":
		return readVault(r.Ref) != ""
	case "observe":
		return r.validObservation()
	case "grant":
		if r.Method != "phone" || !validText(r.Reason, 512) || r.Minutes < 1 || r.Minutes > 240 || len(r.Items) == 0 || len(r.Items) > 32 {
			return false
		}
		for _, item := range r.Items {
			if !strings.HasPrefix(item, "backup://") || !validText(item, maxRequest) {
				return false
			}
		}
		return true
	case "status", "revoke":
		return true
	}
	return false
}

var errRelay = errors.New("credential relay failed")
var relayHostName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]*$`)

func credentialRelay() error {
	return serveCredential(forwardCredential)
}

func forwardCredential(ctx context.Context, p credentialPeer, req credentialRequest) ([]byte, error) {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return nil, errRelay
	}
	e := relayEnvelope{Owner: p.owner, Boot: strings.TrimSuffix(string(boot), "\n"), Request: req}
	if !e.valid() {
		return nil, errRelay
	}
	input, err := json.Marshal(e)
	if err != nil {
		return nil, errRelay
	}
	b, err := os.ReadFile("/etc/fleet-relay/host")
	if err != nil {
		return nil, errRelay
	}
	host := strings.TrimSuffix(string(b), "\n")
	if !validRelayHost(host) || !p.alive() {
		return nil, errRelay
	}
	// No shell, inherited environment, remote command or caller-supplied
	// options. Only the forced command for this worker's key reads stdin.
	cmd := exec.CommandContext(ctx, "/usr/bin/ssh", "-F", "/dev/null", "-T",
		"-oBatchMode=yes", "-oIdentitiesOnly=yes", "-oIdentityAgent=none",
		"-oStrictHostKeyChecking=yes", "-oGlobalKnownHostsFile=/dev/null",
		"-oUserKnownHostsFile=/etc/fleet-relay/known_hosts", "-oUpdateHostKeys=no",
		"-oHostKeyAlias=fleet-approvals", "-oHostName="+host,
		"-i", "/etc/fleet-relay/id_ed25519", "root@fleet-approvals")
	cmd.Env = []string{"LANG=C"}
	cmd.Dir = "/"
	cmd.Stdin = bytes.NewReader(input)
	limit := maxCatalog
	if req.Op == "read" {
		limit = maxSecret
	}
	data, err := exchangeRelay(cmd, p, limit)
	if !p.alive() || ctx.Err() != nil {
		clear(data)
		return nil, errRelay
	}
	return data, err
}

func validRelayHost(host string) bool {
	if len(host) > 253 {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == ""
	}
	return relayHostName.MatchString(host)
}

func exchangeRelay(cmd *exec.Cmd, p credentialPeer, limit int) ([]byte, error) {
	var child int
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, PidFD: &child}
	out, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return nil, errRelay
	}
	if child < 0 {
		cmd.Process.Kill()
		cmd.Wait()
		return nil, errRelay
	}
	defer unix.Close(child)
	// Abort a pending phone prompt on disconnect, including when a different
	// process inherited the caller's socket. Don't wait for a response first.
	connected := make(chan bool, 1)
	go func() {
		ok := p.connectedUntil(child)
		if !ok {
			cmd.Process.Kill()
		}
		connected <- ok
	}()
	data, err := readRelayFrame(out, limit)
	if err == errRelay {
		cmd.Process.Kill()
	}
	waitErr := cmd.Wait()
	// An exact refusal releases nothing. Only a positive reply requires
	// the transport to have exited successfully.
	if !<-connected || (err == nil && waitErr != nil) {
		clear(data)
		return nil, errRelay
	}
	return data, err
}

// Require exactly one complete frame and EOF. sendCredential checks the
// payload before writing even the first header byte to the local socket.
func readRelayFrame(r io.Reader, limit int) ([]byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, errRelay
	}
	if header[0] != '+' {
		for _, refusal := range refusals {
			if string(header[:]) == refusal.frame {
				if _, err := io.ReadFull(r, header[:1]); err == io.EOF {
					return nil, refusal.err
				}
				break
			}
		}
		return nil, errRelay
	}
	n := binary.BigEndian.Uint32(header[1:])
	if n == 0 || n > uint32(limit) {
		return nil, errRelay
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(r, data); err != nil {
		clear(data)
		return nil, errRelay
	}
	if _, err := io.ReadFull(r, header[:1]); err != io.EOF {
		clear(data)
		return nil, errRelay
	}
	return data, nil
}

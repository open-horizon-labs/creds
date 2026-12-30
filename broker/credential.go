package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const (
	credentialSocket = "/run/fleet-approvals.sock"
	grantDir         = "/run/fleet-approvals-grants"
	maxRequest       = 16 << 10
	maxCatalog       = 16 << 20
	maxSecret        = 1 << 20
)

// Never pass arbitrary upstream errors to the client or journal: they
// can contain private item metadata.
func finish(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "creds: request refused")
		os.Exit(1)
	}
}

type credentialRequest struct {
	Op      string   `json:"op"`
	Ref     string   `json:"ref"`
	Items   []string `json:"items"`
	Reason  string   `json:"reason"`
	Minutes int      `json:"minutes"`
	Method  string   `json:"method"`
}

func (r credentialRequest) validMethod() bool {
	if r.Op == "grant" {
		return r.Method == "phone" || r.Method == "laptop"
	}
	return r.Method == ""
}

func (r credentialRequest) discovery() bool {
	return r.Op == "catalog" || r.Op == "targets"
}

// Presence is advisory. Discovery never opens an authentication prompt or
// holds the grant lock, and cannot authorize a subsequent request.
func approvalTargets(ctx context.Context) []byte {
	if laptopReady(ctx) {
		return []byte("phone\nlaptop")
	}
	return []byte("phone")
}

// Only the broker constructs Allowed or Automatic. Never forward client JSON.
type readerQuery struct {
	Op        string   `json:"op"`
	Ref       string   `json:"ref,omitempty"`
	Allowed   []string `json:"allowed,omitempty"`
	Automatic string   `json:"automatic,omitempty"`
}

type credentialPeer struct {
	username  string
	uid       int
	pid       int
	peerStart uint64
	owner     agentIdentity
	socket    int
	pidfd     int
}

// EOF on the request is normal (shutdown(SHUT_WR)). POLLHUP means the
// requester also closed its read side. The pidfd pins the original process
// even if it passes the socket on or its numeric PID is reused.
// Pass a child pidfd to wait for its exit or -1 to check immediately.
func (p credentialPeer) connectedUntil(child int) bool {
	fds := []unix.PollFd{
		{Fd: int32(p.socket)},
		{Fd: int32(p.pidfd), Events: unix.POLLIN},
		{Fd: int32(child), Events: unix.POLLIN},
	}
	timeout := 0
	if child >= 0 {
		timeout = -1
	}
	for {
		_, err := unix.Poll(fds, timeout)
		if err != unix.EINTR {
			return err == nil && fds[0].Revents == 0 && fds[1].Revents == 0
		}
	}
}

func (p credentialPeer) alive() bool {
	if p.owner == (agentIdentity{}) { // catalog and target discovery only
		return p.connectedUntil(-1)
	}
	// The foreground wait can end during approval. Recheck the original
	// process and exact session, not the UI's pending tool state.
	current, start, err := agentForPeer(p.pid, p.uid, false)
	return err == nil && current == p.owner && start == p.peerStart && p.connectedUntil(-1)
}

func serveCredential(handle func(context.Context, credentialPeer, credentialRequest) ([]byte, error)) error {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return errors.New("the credential verifier must run as root")
	}
	conn, err := net.FileConn(os.Stdin)
	if err != nil {
		return err
	}
	defer conn.Close()
	c, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("expected a Unix socket")
	}
	socket := int(os.Stdin.Fd())
	peer, sockErr := unix.GetsockoptUcred(socket, unix.SOL_SOCKET, unix.SO_PEERCRED)
	st, err := os.Lstat(credentialSocket)
	if sockErr != nil || err != nil || st.Mode()&os.ModeSocket == 0 || peer.Uid == 0 || peer.Pid <= 1 || st.Sys().(*syscall.Stat_t).Uid != peer.Uid {
		return errors.New("unauthorized credential peer")
	}
	pidfd, err := unix.GetsockoptInt(socket, unix.SOL_SOCKET, unix.SO_PEERPIDFD)
	if err != nil {
		return errors.New("cannot pin credential peer")
	}
	defer unix.Close(pidfd)
	u, err := user.LookupId(strconv.Itoa(int(peer.Uid)))
	if err != nil {
		return err
	}
	if u.Username == "" || u.Uid != strconv.Itoa(int(peer.Uid)) {
		return errors.New("credential requester is not a local account")
	}
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	p := credentialPeer{username: u.Username, uid: int(peer.Uid), pid: int(peer.Pid), socket: socket, pidfd: pidfd}
	input := bufio.NewReader(c)
	first, err := input.Peek(1)
	if err != nil {
		return err
	}
	// Bind the still-pending eval before its UI opens. The same peer must
	// remain connected throughout review. This acknowledgment is not a grant.
	review := first[0] == '?'
	if review {
		input.Discard(1)
		p.owner, p.peerStart, err = agentForPeer(p.pid, p.uid, true)
		if err != nil {
			return err
		}
		if _, err := c.Write([]byte{'?'}); err != nil {
			return err
		}
		if err := c.SetReadDeadline(time.Now().Add(3 * time.Minute)); err != nil {
			return err
		}
	}
	req, err := parseCredentialRequest(input)
	if err != nil {
		return err
	}
	if review {
		if req.Op != "grant" || !p.alive() {
			return errSession
		}
	} else if !req.discovery() {
		proof, err := p.prepareRequest(&req, grantDir, agentForPeer)
		if err != nil {
			return err
		}
		if proof != nil {
			defer clear(proof)
			return sendCredential(c, proof)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 155*time.Second)
	defer cancel()
	if err := c.SetWriteDeadline(time.Now().Add(160 * time.Second)); err != nil {
		return err
	}
	data, err := handle(ctx, p, req)
	defer clear(data)
	if frame := refusalFrame(req.Op, err); frame != "" {
		_, err = io.WriteString(c, frame)
		return err
	}
	if err == nil {
		err = sendCredential(c, data)
	}
	fmt.Fprintf(os.Stderr, "Fleet approvals: uid=%d agent=%s op=%q success=%t\n", p.uid, p.owner, req.Op, err == nil)
	return err
}

func localCredential(ctx context.Context, p credentialPeer, req credentialRequest) ([]byte, error) {
	if req.Op == "targets" {
		return approvalTargets(ctx), nil
	}
	if req.Op == "remind" {
		if !chatID.MatchString(req.Ref) || !p.alive() {
			return nil, errSession
		}
		if err := reviewAlert(ctx, p.username, req.Ref); err != nil {
			return nil, err
		}
		return []byte("notified"), nil
	}
	session := grantSession{dir: grantDir, owner: p.owner, read: queryReader, now: bootSeconds,
		alive: p.alive,
		consent: func(ctx context.Context, scope grantScope) error {
			if req.Method == "laptop" {
				return approveLaptop(ctx, scope)
			}
			return approveGrant(ctx, p.username, scope)
		},
	}
	return session.handleLocked(ctx, grantDir, req, loadVaultPolicy)
}

func parseCredentialRequest(r io.Reader) (credentialRequest, error) {
	var req credentialRequest
	b, err := io.ReadAll(io.LimitReader(r, maxRequest+1))
	if err != nil || len(b) > maxRequest || !utf8.Valid(b) {
		return req, errors.New("invalid credential request")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF {
		return req, errors.New("invalid credential request")
	}
	if !req.validMethod() {
		return req, errors.New("invalid approval method")
	}
	switch req.Op {
	case "read", "grant", "catalog", "targets", "status", "revoke", "remind", "observe":
		return req, nil
	case "controls", "control-status", "control-revoke":
		if validControlRequest(b, req) {
			return req, nil
		}
		return req, errSession
	}
	return req, errors.New("unsupported credential operation")
}

var (
	errFields        = errors.New("exact field lookup failed")
	errNeed          = errors.New("no active grant for item")
	errPrep          = errors.New("grant scope rejected before dispatch")
	errWake          = errors.New("phone not connected")
	errDeny          = errors.New("approval denied")
	errTime          = errors.New("approval timed out")
	errLaptopOffline = errors.New("laptop unavailable")
	errLaptopDenied  = errors.New("laptop approval denied")
	errLaptopTimeout = errors.New("laptop approval timed out")
)

// Negative replies contain only a fixed five-byte frame followed by EOF.
// Never relay an error string or interpret an unknown failure as retryable.
var refusals = [...]struct {
	op, frame string
	err       error
}{
	{"read", "-FLDS", errFields},
	{"read", "-NEED", errNeed},
	{"grant", "-SIZE", errPhoneSize},
	{"grant", "-AUTO", errAutomatic},
	{"grant", "-PREP", errPrep},
	{"grant", "-WAKE", errWake},
	{"grant", "-DENY", errDeny},
	{"grant", "-TIME", errTime},
	{"grant", "-OFFL", errLaptopOffline},
	{"grant", "-NOPE", errLaptopDenied},
	{"grant", "-LATE", errLaptopTimeout},
}

func refusalFrame(op string, err error) string {
	if err != nil {
		for _, r := range refusals {
			if op == r.op && errors.Is(err, r.err) {
				return r.frame
			}
		}
	}
	return ""
}

func sendCredential(w io.Writer, data []byte) error {
	if len(data) == 0 || len(data) > maxCatalog || bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		return errors.New("invalid credential response")
	}
	var header [5]byte
	header[0] = '+'
	binary.BigEndian.PutUint32(header[1:], uint32(len(data)))
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	_, err := w.Write(data)
	return err
}

// The account running the reader cannot authorize requests or write grants.
func queryReader(ctx context.Context, q readerQuery) ([]byte, error) {
	reader, err := user.Lookup("fleet-approvals")
	if err != nil {
		return nil, err
	}
	uid, uidErr := strconv.ParseUint(reader.Uid, 10, 32)
	gid, gidErr := strconv.ParseUint(reader.Gid, 10, 32)
	if uidErr != nil || gidErr != nil || uid == 0 || gid == 0 {
		return nil, errors.New("invalid reader identity")
	}
	input, err := json.Marshal(q)
	if err != nil {
		return nil, err
	}
	const dir = "/opt/fleet-approvals/"
	cmd := exec.CommandContext(ctx, dir+"venv/bin/python", "-I", dir+"fleet_reader.py")
	cmd.Env = []string{"CREDENTIALS_DIRECTORY=/etc/fleet-approvals", "LANG=C.UTF-8"}
	cmd.Dir = "/"
	cmd.Stdin = bytes.NewReader(input)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)},
		Pdeathsig:  syscall.SIGKILL,
	}
	cmd.Stderr = io.Discard
	return cmd.Output()
}

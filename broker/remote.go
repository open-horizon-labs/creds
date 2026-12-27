package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

var workerName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
var chatID = regexp.MustCompile(`^[a-f0-9]{12}$`)
var errRemote = errors.New("remote entitlement refused")

// The worker name is set by the forced command on that worker's SSH key.
// It is never taken from the relay's input, environment, or IP address.
func remoteRequest(worker string, r io.Reader) (relayEnvelope, error) {
	var e relayEnvelope
	// The relay re-encodes the local JSON, which can expand HTML escapes.
	const limit = 6*maxRequest + 1024
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || len(b) > limit || !utf8.Valid(b) || !workerName.MatchString(worker) {
		return e, errRemote
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&e) != nil || d.Decode(new(any)) != io.EOF || !e.valid() {
		return e, errRemote
	}
	return e, nil
}

func remoteGrant(dir, worker string, e relayEnvelope, alive func() bool) grantSession {
	return grantSession{
		dir: filepath.Join(dir, worker, e.Boot), owner: e.Owner,
		read: queryReader, now: bootSeconds, alive: alive,
		consent: func(ctx context.Context, scope grantScope) error {
			if !alive() {
				return errRemote
			}
			scope.Worker, scope.Boot = worker, e.Boot
			if e.Request.Method == "laptop" {
				return approveLaptop(ctx, scope)
			}
			local, err := remoteApprover()
			if err != nil {
				return errRemote
			}
			return approveGrant(ctx, local, scope)
		},
	}
}

func remoteBroker(worker string) error {
	if os.Geteuid() != 0 || os.Getuid() != 0 || os.Getenv("SSH_ORIGINAL_COMMAND") != "" {
		return errRemote
	}
	e, err := remoteRequest(worker, os.Stdin)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 145*time.Second)
	defer cancel()
	alive := func() bool {
		// stdin EOF is normal: the relay half-closes after sending its JSON.
		// A lost SSH channel closes the reader of the response pipe instead.
		fds := []unix.PollFd{{Fd: int32(os.Stdout.Fd())}}
		n, err := unix.Poll(fds, 0)
		return err == nil && n == 0 && ctx.Err() == nil
	}
	if e.Request.Op == "targets" {
		return sendCredential(os.Stdout, approvalTargets(ctx))
	}
	if e.Request.Op == "remind" {
		// A reminder is never evidence of a grant.
		local, err := remoteApprover()
		if err != nil || reviewAlert(ctx, local, e.Request.Ref) != nil {
			return errRemote
		}
		return sendCredential(os.Stdout, []byte("notified"))
	}
	const dir = "/run/fleet-remote-grants"
	s := remoteGrant(dir, worker, e, alive)
	if err := os.MkdirAll(s.dir, 0700); err != nil {
		return errRemote
	}
	data, err := s.handleLocked(ctx, dir, e.Request, loadVaultPolicy)
	defer clear(data)
	if !alive() {
		return errRemote
	}
	if frame := refusalFrame(e.Request.Op, err); frame != "" {
		_, err = io.WriteString(os.Stdout, frame)
		return err
	}
	if err != nil {
		return errRemote
	}
	return sendCredential(os.Stdout, data)
}

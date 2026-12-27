//go:build !relay

package main

import (
	"context"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// A service key is not a worker key. The forced command supplies the only
// identity; the caller supplies no reference, agent metadata or operation.
var serviceRef = regexp.MustCompile(`^backup://[^/]+/id:[a-zA-Z0-9_-]+/.+$`)

func serviceQuery(policy vaultPolicy, ref string) (readerQuery, error) {
	vault := readVault(ref)
	id := policy.Automatic[vault]
	if policy.Protected[vault] {
		id = policy.Services[vault]
	}
	if id == "" || !serviceRef.MatchString(ref) {
		return readerQuery{}, errVaultPolicy
	}
	return readerQuery{Op: "read", Ref: ref, Automatic: id}, nil
}

func serviceCredential(name string) error {
	if os.Getuid() != 0 || os.Geteuid() != 0 || os.Getenv("SSH_ORIGINAL_COMMAND") != "" || !workerName.MatchString(name) {
		return errRemote
	}
	policy, err := loadVaultPolicy()
	if err != nil {
		return err
	}
	dir, err := os.OpenFile("/etc/fleet-approvals/services", os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer dir.Close()
	if !trustedPolicyPath(dir, os.ModeDir) {
		return errVaultPolicy
	}
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	if !trustedPolicyPath(file, 0) {
		return errVaultPolicy
	}
	b, err := io.ReadAll(io.LimitReader(file, 202))
	if err != nil {
		return err
	}
	q, err := serviceQuery(policy, strings.TrimSuffix(string(b), "\n"))
	if err != nil {
		return err
	}
	// Serialize expensive database unlocks even across distinct service keys.
	if err := unix.Flock(int(dir.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	data, err := queryReader(ctx, q)
	defer clear(data)
	if err != nil || len(data) > maxSecret || ctx.Err() != nil {
		return errRemote
	}
	return sendCredential(os.Stdout, data)
}

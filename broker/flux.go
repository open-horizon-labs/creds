package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

// Only a forced-command host needs a designated approver. For local requests
// the broker uses the account identified by the kernel on the Unix socket.
func remoteApprover() (string, error) {
	b, err := os.ReadFile("/etc/fleet-approvals/approver")
	if err != nil {
		return "", errRemote
	}
	name := strings.TrimSuffix(string(b), "\n")
	if !validText(name, 255) || strings.TrimSpace(name) != name {
		return "", errRemote
	}
	return name, nil
}

// The verifier checks the enrolled device and signature. Never invoke a
// shell, expose the scope on argv, or accept a decision from the client.
func flux(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "/usr/bin/flux-ios-approve", args...)
	cmd.Dir = "/"
	cmd.Env = []string{"LANG=C.UTF-8"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	return cmd
}

func approveGrant(ctx context.Context, name string, scope grantScope) error {
	service, source, err := scope.phoneMessage()
	if err != nil {
		return err
	}
	payload, err := json.Marshal(struct {
		Service string `json:"service"`
		Source  string `json:"source"`
	}{service, source})
	if err != nil {
		return err
	}
	cmd := flux(ctx, "request", name)
	cmd.Stdin = bytes.NewReader(payload)
	return approvalResult(cmd.Run())
}

func approvalResult(err error) error {
	if exit, ok := err.(*exec.ExitError); ok {
		switch exit.ExitCode() {
		case 70:
			return errWake
		case 71:
			return errDeny
		case 72:
			return errTime
		}
	}
	return err
}

func reviewAlert(ctx context.Context, name, id string) error {
	return flux(ctx, "review-alert", name, id).Run()
}

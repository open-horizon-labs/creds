package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestControlWireScope(t *testing.T) {
	proof := strings.Repeat("ab", 32)
	for _, body := range []string{
		`{"op":"controls","ref":""}`, `{"op":"controls","reason":null}`,
		`{"op":"controls","items":[]}`, `{"op":"controls","minutes":0}`,
		`{"op":"control-status"}`, `{"op":"control-status","ref":null}`,
		`{"op":"control-revoke","ref":"` + strings.ToUpper(proof) + `"}`,
		`{"op":"control-revoke","ref":"` + proof[1:] + `"}`,
		`{"op":"control-revoke","ref":"` + proof + `","method":""}`,
		`{"op":"control-status","ref":"` + proof + `","session":"a"}`,
		`{"op":"control-status","ref":"","ref":"` + proof + `"}`,
		`{"op":"grant","op":"controls"}`, `{"OP":"controls"}`,
		`{"op":"control-read","ref":"` + proof + `"}`, `{"op":"control-grant","ref":"` + proof + `"}`,
	} {
		if _, err := parseCredentialRequest(strings.NewReader(body)); err == nil {
			t.Error("accepted unexpected control operation or arguments")
		}
	}
}

func controlTestDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "runtime")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestControlRequiresPendingEnrollmentAndLiveJournal(t *testing.T) {
	dir := controlTestDir(t)
	owner := agentIdentity{1000, 123, 456, "omp", "12345678-1234-1234-1234-123456789abc"}
	journal := filepath.Join(t.TempDir(), "agent.jsonl")
	fds := t.TempDir()
	fd := filepath.Join(fds, "17")
	if err := os.Symlink(journal, fd); err != nil {
		t.Fatal(err)
	}
	entry := `{"type":"session","id":"` + owner.Session + `"}` + "\n" +
		`{"type":"message","message":{"role":"assistant","content":[{"type":"toolCall","id":"enroll"}]}}` + "\n"
	if err := os.WriteFile(journal, []byte(entry), 0600); err != nil {
		t.Fatal(err)
	}
	env := []byte("PI_SESSION_ID=" + owner.Session + "\x00PI_SESSION_FILE=" + journal + "\x00PI_TOOL_CALL_ID=enroll\x00")
	identify := func(pid, uid int, entering bool) (agentIdentity, uint64, error) {
		a := owner
		var err error
		a.Session, err = activeSession(a.Name, fds, env, entering)
		return a, 789, err
	}
	p := credentialPeer{socket: -1, pidfd: -1}
	issue, err := parseCredentialRequest(strings.NewReader(`{"op":"controls"}`))
	if err != nil {
		t.Fatal(err)
	}
	proof, err := p.prepareRequest(&issue, dir, identify)
	if err != nil || len(proof) != 64 || !bytes.Equal(proof, bytes.ToLower(proof)) {
		t.Fatal("no canonical proof for pending omp tool")
	}
	if _, err := hex.DecodeString(string(proof)); err != nil {
		t.Fatal("non-hex proof")
	}
	entry += `{"type":"message","message":{"role":"toolResult","toolCallId":"enroll"}}` + "\n"
	if err := os.WriteFile(journal, []byte(entry), 0600); err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"controls", "read", "grant", "status", "revoke", "remind", "observe"} {
		r := credentialRequest{Op: op, Ref: string(proof)}
		if op == "controls" {
			r = issue
		}
		if data, err := p.prepareRequest(&r, dir, identify); err == nil || data != nil {
			t.Error("completed tool authorized", op)
		}
	}
	for _, op := range []string{"status", "revoke"} {
		req, err := parseCredentialRequest(strings.NewReader(`{"ref":"` + string(proof) + `","op":"control-` + op + `"}`))
		if err != nil {
			t.Fatal(err)
		}
		envelope := relayEnvelope{Owner: owner, Boot: "fca105f8-b22b-48b8-9ad5-ff3745c04e76", Request: req}
		if envelope.valid() {
			t.Fatal("raw control request accepted by remote protocol")
		}
		if data, err := p.prepareRequest(&req, dir, identify); err != nil || data != nil || !reflect.DeepEqual(req, credentialRequest{Op: op}) {
			t.Fatal("control was not reduced to a bare ordinary operation")
		}
		envelope.Request = req
		if !envelope.valid() || p.owner != owner || p.peerStart != 789 {
			t.Fatal("lost verified session or relay compatibility")
		}
	}
	if err := os.Remove(fd); err != nil {
		t.Fatal(err)
	}
	req := credentialRequest{Op: "control-revoke", Ref: string(proof)}
	if _, err := p.prepareRequest(&req, dir, identify); err == nil {
		t.Fatal("proof survived a closed journal")
	}
}

func TestControlIdentityAndRotation(t *testing.T) {
	dir := controlTestDir(t)
	original := agentIdentity{1000, 123, 456, "omp", "12345678-1234-1234-1234-123456789abc"}
	owner := original
	identify := func(int, int, bool) (agentIdentity, uint64, error) { return owner, 789, nil }
	p := credentialPeer{socket: -1, pidfd: -1}
	issue := credentialRequest{Op: "controls"}
	proof, err := p.prepareRequest(&issue, dir, identify)
	if err != nil {
		t.Fatal(err)
	}
	deny := func(ref string) {
		t.Helper()
		for _, op := range []string{"control-status", "control-revoke"} {
			r := credentialRequest{Op: op, Ref: ref}
			if data, err := p.prepareRequest(&r, dir, identify); err == nil || data != nil {
				t.Fatal("accepted unbound proof")
			}
		}
	}
	for _, change := range []func(){
		func() { owner.UID++ }, func() { owner.PID++ }, func() { owner.Start++ },
		func() { owner.Session = "12345678-1234-1234-1234-123456789abd" },
		func() { owner.Name = "pi" }, func() { owner.Name = "codex" },
	} {
		owner = original
		change()
		deny(string(proof))
		if owner.Name != "omp" {
			if _, err := p.prepareRequest(&issue, dir, identify); err == nil {
				t.Fatal("issued proof to non-omp peer")
			}
		}
	}
	owner = original
	deny(strings.Repeat("a", 64))
	next, err := p.prepareRequest(&issue, dir, identify)
	if err != nil || bytes.Equal(proof, next) {
		t.Fatal("proof not refreshed")
	}
	deny(string(proof))
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	deny(string(next))
	if _, err := p.prepareRequest(&issue, dir, identify); err == nil {
		t.Fatal("issued proof in shared runtime directory")
	}
}

func TestControlConcurrentIssuersAndBound(t *testing.T) {
	dir := controlTestDir(t)
	seed := make([]controlBinding, maxControls)
	for i := range seed {
		seed[i].Owner = agentIdentity{1000, 2000 + i, 456, "omp", "12345678-1234-1234-1234-123456789abc"}
	}
	data, err := json.Marshal(seed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "controls.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	const n = 8
	type result struct {
		owner agentIdentity
		proof string
	}
	proofs := make(chan result, n)
	for i := range n {
		go func() {
			a := seed[i].Owner
			a.PID += 5000
			proof, err := a.issueControl(dir)
			if err != nil {
				t.Error("concurrent enrollment failed")
			}
			proofs <- result{a, string(proof)}
		}()
	}
	for range n {
		got := <-proofs
		r := credentialRequest{Op: "control-status", Ref: got.proof}
		p := credentialPeer{socket: -1, pidfd: -1}
		if _, err := p.prepareRequest(&r, dir, func(int, int, bool) (agentIdentity, uint64, error) { return got.owner, 1, nil }); err != nil {
			t.Error("lost a concurrent enrollment")
		}
	}
	bindings, err := loadControls(dir)
	if err != nil || len(bindings) != maxControls || bindings[0].Owner != seed[n].Owner {
		t.Fatal("wrong control eviction boundary")
	}
}

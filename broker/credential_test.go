package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

const testCatalog = `[{"ref":"backup://Team/id:abc","title":"First"},{"ref":"backup://Team/id:def","title":"Second"},{"ref":"backup://Team/id:ghi","title":"Duplicate"},{"ref":"backup://Team/id:jkl","title":"Duplicate"}]`

func requestGrant() credentialRequest {
	return credentialRequest{Op: "grant", Method: "phone", Minutes: 15, Reason: "reconcile invoices", Items: []string{"backup://Team/First", "backup://Team/id:def"}}
}

func TestReadRefusalsRequireLiveScope(t *testing.T) {
	now, alive := int64(100), true
	readerErr := exec.CommandContext(t.Context(), "/bin/sh", "-c", "exit 73").Run()
	s := grantSession{
		dir: t.TempDir(), owner: agentIdentity{Session: "session"},
		policy: vaultPolicy{Automatic: map[string]string{"Auto": "source"}, Protected: map[string]bool{"Team": true}},
		alive:  func() bool { return alive },
		now:    func() (int64, error) { return now, nil },
		read:   func(context.Context, readerQuery) ([]byte, error) { return nil, readerErr },
	}
	check := func(vault, want string) {
		t.Helper()
		data, err := s.handle(t.Context(), credentialRequest{Op: "read", Ref: "backup://" + vault + "/First/key"})
		if err == nil || len(data) != 0 || refusalFrame("read", err) != want {
			t.Fatalf("%s: got %v, want %q", vault, err, want)
		}
	}
	check("Auto", "-FLDS")
	check("Team", "-NEED")
	check("Hidden", "")
	alive = false
	check("Team", "")
	alive = true
	if err := s.store(leases{"backup://Team/id:abc": {Until: 120}}); err != nil {
		t.Fatal(err)
	}
	check("Team", "-FLDS")
	if _, err := s.handle(t.Context(), credentialRequest{Op: "read", Ref: "backup://Team/id:def/key"}); err != errNeed {
		t.Fatalf("unrelated lease obscured missing grant: %v", err)
	}
	s.read = func(context.Context, readerQuery) ([]byte, error) { now = 120; return nil, readerErr }
	check("Team", "")
	check("Team", "-NEED")
	now = 100
	readerErr = exec.CommandContext(t.Context(), "/bin/false").Run()
	check("Team", "")
	check("Auto", "")
}

func TestBadSelectionNeverReachesPhone(t *testing.T) {
	s := grantSession{
		dir: t.TempDir(), owner: agentIdentity{Session: "session"},
		alive: func() bool { return true }, now: func() (int64, error) { return 100, nil },
		read: func(context.Context, readerQuery) ([]byte, error) { return []byte(testCatalog), nil },
		consent: func(context.Context, grantScope) error {
			t.Fatal("invalid selection reached the phone")
			return nil
		},
	}
	for _, item := range []string{"backup://Team/id:missing", "backup://Team/Duplicate", "backup://Team/id:abc"} {
		req := requestGrant()
		req.Items[1] = item
		if _, err := s.handle(t.Context(), req); refusalFrame("grant", err) != "-PREP" {
			t.Fatalf("preflight refusal not distinguished: %v", err)
		}
	}
}

func TestApprovalRefusals(t *testing.T) {
	for code, want := range map[string]string{"70": "-WAKE", "71": "-DENY", "72": "-TIME", "73": "", "1": ""} {
		exit := exec.CommandContext(t.Context(), "/bin/sh", "-c", "exit "+code).Run()
		s := grantSession{
			dir: t.TempDir(), owner: agentIdentity{Session: "session"},
			alive:   func() bool { return true },
			now:     func() (int64, error) { return 1, nil },
			read:    func(context.Context, readerQuery) ([]byte, error) { return []byte(testCatalog), nil },
			consent: func(context.Context, grantScope) error { return approvalResult(exit) },
		}
		if data, err := s.handle(t.Context(), requestGrant()); err == nil || len(data) != 0 || refusalFrame("grant", err) != want {
			t.Fatalf("exit %s: got %v, want %q", code, err, want)
		}
	}
}

func TestAgentBoundEntitlements(t *testing.T) {
	now := int64(400)
	alive := true
	prompts, reads := 0, 0
	s := grantSession{dir: t.TempDir(), owner: agentIdentity{1000, 123, 456, "omp", "12345678-1234-1234-1234-123456789abc"}, alive: func() bool { return alive }, now: func() (int64, error) { return now, nil },
		consent: func(_ context.Context, g grantScope) error {
			prompts++
			if len(g.Refs) != 2 || g.Refs[0] != "backup://Team/id:abc" || g.Refs[1] != "backup://Team/id:def" {
				t.Fatal(g)
			}
			return nil
		},
		read: func(_ context.Context, q readerQuery) ([]byte, error) {
			if q.Op == "catalog" {
				return []byte(testCatalog), nil
			}
			reads++
			if len(q.Allowed) != 2 {
				t.Fatal(q)
			}
			return []byte("value"), nil
		}}
	ctx := t.Context()
	read := credentialRequest{Op: "read", Ref: "backup://Team/First/password"}
	fail := func(session grantSession) {
		t.Helper()
		if b, e := session.handle(ctx, read); e == nil || len(b) != 0 {
			t.Fatal("access without a live grant")
		}
	}
	fail(s)
	if _, err := s.handle(ctx, requestGrant()); err != nil {
		t.Fatal(err)
	}
	other := s
	other.owner.Session = "12345678-1234-1234-1234-123456789abd"
	fail(other)
	other = s
	other.owner.PID++
	fail(other)
	other = s
	other.owner.Start++
	fail(other)
	other = s
	other.owner.UID++
	fail(other)
	alive = false
	fail(s)
	alive = true
	for _, n := range []int64{410, 1000, 1299} {
		now = n
		b, e := s.handle(ctx, read)
		if e != nil || string(b) != "value" {
			t.Fatal(n, e)
		}
	}
	now = 1300
	fail(s)
	if prompts != 1 || reads != 3 {
		t.Fatal("sliding grant, extra prompts or unauthorized lookup", prompts, reads)
	}
	req := requestGrant()
	req.Method = "desktop"
	noPolicy := func() (vaultPolicy, error) { return vaultPolicy{}, nil }
	if _, e := s.handleLocked(ctx, s.dir, req, noPolicy); e == nil || prompts != 1 {
		t.Fatal("desktop request reached approval")
	}
	fail(s)
	req.Method = "phone"
	req.Minutes = 2
	if _, e := s.handleLocked(ctx, s.dir, req, noPolicy); e != nil {
		t.Fatal(e)
	}
	now += 120
	fail(s)
	if _, e := s.handle(ctx, req); e != nil {
		t.Fatal(e)
	}
	if _, e := s.handle(ctx, credentialRequest{Op: "revoke"}); e != nil {
		t.Fatal(e)
	}
	fail(s)
}

func TestGrantRejectsIncompleteOrUnapprovedScope(t *testing.T) {
	prompts := 0
	s := grantSession{dir: t.TempDir(), owner: agentIdentity{1000, 1, 3, "omp", "12345678-1234-1234-1234-123456789abc"}, alive: func() bool { return true }, now: func() (int64, error) { return 100, nil }, read: func(_ context.Context, q readerQuery) ([]byte, error) {
		if q.Op != "catalog" {
			t.Fatal(q)
		}
		return []byte(testCatalog), nil
	}, consent: func(context.Context, grantScope) error { prompts++; return errors.New("denied") }}
	for _, change := range []func(*credentialRequest){
		func(r *credentialRequest) { r.Reason = " " }, func(r *credentialRequest) { r.Reason = "ok\nGrant all" }, func(r *credentialRequest) { r.Minutes = 241 }, func(r *credentialRequest) { r.Minutes = 0 }, func(r *credentialRequest) { r.Method = "chat" }, func(r *credentialRequest) { r.Items = nil }, func(r *credentialRequest) { r.Items[1] = "backup://Team/Duplicate" }, func(r *credentialRequest) { r.Items[1] = "backup://Team/id:abc" }, func(r *credentialRequest) { r.Items[1] = "backup://Team/Missing" }, func(r *credentialRequest) {},
	} {
		r := requestGrant()
		change(&r)
		want := "-PREP"
		if prompts != 0 {
			t.Fatal("unexpected earlier dispatch")
		}
		b, e := s.handle(t.Context(), r)
		if prompts != 0 {
			want = ""
		}
		if e == nil || len(b) > 0 || refusalFrame("grant", e) != want {
			t.Fatal("unexpected grant result", e)
		}
	}
	if prompts != 1 {
		t.Fatal(prompts)
	}
	if m, e := s.load(100); len(m) != 0 || e != nil {
		t.Fatal("denial created state", e)
	}
	for _, input := range []string{`{"op":"read","allowed":["backup://Team/id:def"]}`, `{"op":"revoke"}{"op":"grant"}`, `{"op":"read","pid":123}`, strings.Repeat(" ", maxRequest) + `{"op":"catalog"}`} {
		if _, err := parseCredentialRequest(strings.NewReader(input)); err == nil {
			t.Fatal("invalid protocol accepted")
		}
	}
}

func TestLaptopDecisionRequiresLiveOriginalSession(t *testing.T) {
	req, err := parseCredentialRequest(strings.NewReader(`{"op":"grant","method":"laptop","items":["backup://Team/id:def"],"minutes":1,"reason":"Check service"}`))
	if err != nil {
		t.Fatal(err)
	}
	now, alive := int64(1), true
	s := grantSession{
		dir: t.TempDir(), owner: agentIdentity{1000, 123, 456, "omp", "12345678-1234-1234-1234-123456789abc"},
		alive: func() bool { return alive }, now: func() (int64, error) { return now, nil },
		read: func(context.Context, readerQuery) ([]byte, error) { return []byte(testCatalog), nil },
	}
	for _, refusal := range []error{errLaptopOffline, errLaptopDenied, errLaptopTimeout, nil} {
		alive = true
		s.consent = func(context.Context, grantScope) error {
			if refusal == nil {
				alive = false // lost the requester while authenticating
			}
			return refusal
		}
		if data, err := s.handle(t.Context(), req); err == nil || len(data) != 0 ||
			(refusal != nil && !errors.Is(err, refusal)) {
			t.Fatal("unexpected laptop outcome", refusal, err)
		}
		if m, err := s.load(now); err != nil || len(m) != 0 {
			t.Fatal("failed laptop approval left a lease", err)
		}
	}
	alive = true
	s.consent = func(context.Context, grantScope) error { return nil }
	if _, err := s.handle(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	if m, err := s.load(now); err != nil || len(m) != 1 || m[req.Items[0]].Until != 61 {
		t.Fatal("wrong scope or duration", m, err)
	}
	s.owner.Session = "12345678-1234-1234-1234-123456789abd"
	if m, err := s.load(now); err != nil || len(m) != 0 {
		t.Fatal("unrelated session received a grant", err)
	}
}

func TestPhoneRequestBindsGrant(t *testing.T) {
	s, err := resolveScope(agentIdentity{1000, 123, 456, "omp", "12345678-1234-1234-1234-123456789abc"}, requestGrant(), []byte(testCatalog))
	if err != nil {
		t.Fatal(err)
	}
	service, source, err := s.phoneMessage()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(service, "15 min") || !strings.Contains(service, "all fields in 2 backup items") || !strings.Contains(source, "Purpose: \"reconcile invoices\"") || !strings.Contains(source, `"Team/First" (id:abc)`) || !strings.Contains(source, `"Team/Second" (id:def)`) {
		t.Fatal("missing purpose or scope", service, source)
	}
	for _, change := range []func(*grantScope){
		func(g *grantScope) { g.Minutes++ },
		func(g *grantScope) { g.Reason = "other" },
		func(g *grantScope) { g.Agent.Start++ },
		func(g *grantScope) { g.Refs = g.Refs[1:] },
		func(g *grantScope) { g.Fields = [][]string{{"changed"}} },
	} {
		other := s
		change(&other)
		title, details, err := other.phoneMessage()
		if err != nil || (title == service && details == source) {
			t.Fatal("changed scope did not change the signed fields", err)
		}
	}
	s.Labels = append(s.Labels, strings.Repeat("x", 256))
	if _, _, err := s.phoneMessage(); !errors.Is(err, errPhoneSize) {
		t.Fatal("overlong item list must not be hidden")
	}
}

func TestPhoneDetailsByteBudget(t *testing.T) {
	// This shape used to take 269 bytes when session and purpose shared
	// the same field. Keep both the full reason and the exact item label.
	s := grantScope{
		Agent:  agentIdentity{Name: "omp", Session: "12345678-1234-1234-1234-123456789abc"},
		Worker: "worker-a", Minutes: 15,
		Reason: strings.Repeat("é", 61), Labels: []string{strings.Repeat("x", 61)},
	}
	title, body, err := s.phoneMessage()
	if err != nil || !strings.Contains(title, "worker-a / omp session 12345678-123") ||
		!strings.Contains(body, s.Reason) || !strings.Contains(body, s.Labels[0]) {
		t.Fatal("lost scope on a valid request", err)
	}
	s.Reason += strings.Repeat("a", 256-len(body))
	if _, details, err := s.phoneMessage(); err != nil || len(details) != 256 {
		t.Fatal("exactly 256 bytes must fit", err)
	}
	s.Reason += "a"
	original := s.Reason
	_, shortened, err := s.phoneMessage()
	if err != nil || len(shortened) > 256 || !strings.Contains(shortened, `…"`) ||
		!strings.Contains(shortened, s.Labels[0]) || s.Reason != original {
		t.Fatal("257-byte details should shorten only the displayed purpose", err)
	}
	s.Reason = original[:len(original)-1] + "b"
	_, changed, err := s.phoneMessage()
	before, hash, _ := strings.Cut(shortened, "Request: ")
	after, otherHash, _ := strings.Cut(changed, "Request: ")
	if err != nil || before != after || hash == otherHash {
		t.Fatal("a hidden suffix change must change the signed digest", err)
	}
}

func TestPhonePurposeQuotesAndUTF8(t *testing.T) {
	for _, reason := range []string{`an "escaped" path \ followed by a long explanation`, strings.Repeat("界é", 30)} {
		for size := 10; size <= 40; size++ {
			got, err := phonePurpose(reason, size)
			if err != nil || len(got) > size || !utf8.ValidString(got) || !strings.HasSuffix(got, `…"`) {
				t.Fatalf("invalid shortened purpose at %d bytes: %q (%v)", size, got, err)
			}
		}
	}
}

func TestSessionProofRequiresLiveMatchingJournal(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "fd")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	const id = "12345678-1234-1234-1234-123456789abc"
	path := filepath.Join(root, "worker.jsonl")
	header := "{\"type\":\"title\"}\n{\"type\":\"session\",\"id\":\"" + id + "\"}\n"
	record := header + `{"type":"message","message":{"role":"assistant","content":[{"type":"toolCall","id":"test-call"}]}}` + "\n"
	if err := os.WriteFile(path, []byte(record), 0600); err != nil {
		t.Fatal(err)
	}
	env := []byte("PI_SESSION_ID=" + id + "\x00PI_SESSION_FILE=" + path + "\x00PI_TOOL_CALL_ID=test-call\x00")
	if _, err := activeSession("omp", dir, env, true); err == nil {
		t.Fatal("environment alone granted access")
	}
	if err := os.Symlink(path, filepath.Join(dir, "21")); err != nil {
		t.Fatal(err)
	}
	got, err := activeSession("omp", dir, env, true)
	if err != nil || got != id {
		t.Fatal("no match for active child session", err)
	}
	if _, err := activeSession("omp", dir, bytes.Replace(env, []byte(id), []byte("12345678-1234-1234-1234-123456789abd"), 1), true); err == nil {
		t.Fatal("mismatched session was accepted")
	}
	if _, err := activeSession("omp", dir, nil, true); err == nil {
		t.Fatal("missing session fell back to process")
	}
	if _, err := activeSession("omp", dir, bytes.Replace(env, []byte("test-call"), []byte("sibling-call"), 1), true); err == nil {
		t.Fatal("unrelated call authorized")
	}
	if err := os.WriteFile(path, []byte(record+`{"type":"message","message":{"role":"toolResult","toolCallId":"test-call"}}`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := activeSession("omp", dir, env, true); err == nil {
		t.Fatal("completed call reused")
	}
	if got, err := activeSession("omp", dir, env, false); err != nil || got != id {
		t.Fatal("lost verified peer while the review was open")
	}
	if err := os.Remove(filepath.Join(dir, "21")); err != nil {
		t.Fatal(err)
	}
	if _, err := activeSession("omp", dir, env, false); err == nil {
		t.Fatal("session switch left old journal authorized")
	}
}

func TestProcessAndReaderBoundaries(t *testing.T) {
	name, parent, start, err := parseProcessStat("123 (wo) rk) S 234 " + strings.Repeat("0 ", 17) + "456 789")
	if err != nil || parent != 234 || start != 456 || name != "wo) rk" {
		t.Fatal(name, parent, start, err)
	}
	var buf bytes.Buffer
	if err := sendCredential(&buf, []byte(" secret\n")); err != nil || buf.String() != "+\x00\x00\x00\x08 secret\n" {
		t.Fatal(err)
	}
	now := int64(1)
	s := grantSession{dir: t.TempDir(), owner: agentIdentity{1000, 123, 456, "omp", "12345678-1234-1234-1234-123456789abc"}, alive: func() bool { return true }, now: func() (int64, error) { return now, nil }}
	if err := s.store(leases{"backup://Team/id:abc": {Label: "First", Until: 2}}); err != nil {
		t.Fatal(err)
	}
	for _, readErr := range []error{errors.New("private error"), nil} {
		now = 1
		s.read = func(context.Context, readerQuery) ([]byte, error) { now++; return []byte("unapproved"), readErr }
		b, e := s.handle(t.Context(), credentialRequest{Op: "read", Ref: "backup://Team/First/password"})
		if e == nil || len(b) != 0 || strings.Contains(e.Error(), "private") {
			t.Fatal("partial or expired release")
		}
	}
}

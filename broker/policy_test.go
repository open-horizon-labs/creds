package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testPolicy = `{"automatic":{"Automation":"source-a"},"protected":["Team","Other"]}`

func TestVaultPolicyParsing(t *testing.T) {
	for _, bad := range []string{
		`null`, `{}`, testPolicy + `{}`, `{"automatic":null,"protected":[]}`,
		`{"automatic":{},"protected":null}`, `{"Automatic":{},"protected":[]}`,
		`{"automatic":{},"protected":[],"fallback":true}`,
		`{"automatic":{},"protected":[],"protected":["Team"]}`,
		`{"automatic":{"A":"a","\u0041":"b"},"protected":[]}`,
		`{"automatic":{"A":"a","B":"a"},"protected":[]}`,
		`{"automatic":{"A":"a"},"protected":["A"]}`,
		`{"automatic":{},"protected":["A","A"]}`,
		`{"automatic":{"A":""},"protected":[]}`,
		`{"automatic":{"A":"a/b"},"protected":[]}`,
		`{"automatic":{"A/B":"a"},"protected":[]}`,
		`{"automatic":{"A ":"a"},"protected":[]}`,
		`{"automatic":{},"protected":["\ud800"]}`,
		`{"services":{"A":"a"},"protected":["A"]}`,
		`{"automatic":{},"services":{}}`,
		`{"automatic":{},"protected":[],"Services":{}}`,
		`{"automatic":{},"protected":[],"services":null}`,
		`{"automatic":{},"protected":[],"services":[]}`,
		`{"automatic":{},"protected":[],"services":{},"services":{}}`,
		`{"automatic":{},"protected":["A"],"services":{"A":"a","\u0041":"b"}}`,
		`{"automatic":{},"protected":["A","B"],"services":{"A":"a","B":"a"}}`,
		`{"automatic":{"A":"a"},"protected":["B"],"services":{"B":"a"}}`,
		`{"services":{"B":"a"},"automatic":{"A":"a"},"protected":["B"]}`,
		`{"automatic":{"A":"a"},"protected":[],"services":{"A":"b"}}`,
		`{"automatic":{},"protected":["A"],"services":{"a":"a"}}`,
		`{"automatic":{},"protected":["A"],"services":{"A":null}}`,
		`{"automatic":{},"protected":["A"],"services":{"A":""}}`,
		`{"automatic":{},"protected":["A"],"services":{"A":"a/b"}}`,
	} {
		if _, err := parseVaultPolicy([]byte(bad)); err == nil {
			t.Errorf("accepted unsafe policy %s", bad)
		}
	}
	p, err := parseVaultPolicy([]byte(`{"protected":[],"automatic":{}}`))
	if err != nil || p.protected("Team") {
		t.Fatal("explicit empty policy must deny", err)
	}
	dir := t.TempDir()
	p, err = readVaultPolicy(filepath.Join(dir, "absent"))
	if err != nil || !p.protected("Team") || len(p.Automatic) != 0 {
		t.Fatal("missing policy should require approval", err)
	}
	path := filepath.Join(dir, "vault-policy.json")
	if err := os.Symlink("missing", path); err != nil {
		t.Fatal(err)
	}
	if _, err := readVaultPolicy(dir); err == nil {
		t.Fatal("untrusted directory or dangling policy link treated as absent")
	}
}

func TestAutomaticFieldPolicy(t *testing.T) {
	const prefix = `{"automatic":{"Auto":"source-a"},"protected":["Team","Admin"],"services":{"Team":"source-t"},"automaticFields":`
	for _, bad := range []string{
		`null`, `[]`, `{}`, `[""]`, `[null]`, `[1]`,
		`["backup://Team/id:x/key"],"automaticFields":["backup://Team/id:x/token"]`,
		`["backup://Team/id:x/key","backup://Team/id:x/\u006bey"]`,
		`["backup://Admin/id:x/key"]`, `["backup://Unknown/id:x/key"]`,
		`["backup://Auto/id:x/key"]`, `["backup://team/id:x/key"]`,
		`["op://Team/id:x/key"]`, `["backup://Team/Title/key"]`,
		`["backup://Team/id:/key"]`, `["backup://Team/id:x y/key"]`,
		`["backup://Team/id:*/key"]`, `["backup://Team/id:x/*"]`,
		`["backup://Team/id:x/key?"]`, `["backup://Team/id:x/[ab]"]`,
		`["backup://Team/id:x"]`, `["backup://Team/id:x/"]`,
		`["backup://Team/id:x/   "]`, `["backup://Team/id:x//key"]`,
		`["backup://Team/id:x/attachment-base64:file"]`, `["backup://Team/id:x/attachment-part:0:file"]`,
		`["backup://Team/id:x/\ud800"]`, `["backup://Team/id:x/key\n"]`,
		`["backup://Team/id:x/` + strings.Repeat("é", 100) + `"]`,
	} {
		if _, err := parseVaultPolicy([]byte(prefix + bad + `}`)); err != errVaultPolicy {
			t.Errorf("unsafe automatic field policy: %s", bad)
		}
	}
}

func TestAutomaticFieldSession(t *testing.T) {
	const ref = "backup://Team/id:abc/3 API / Token"
	p, err := parseVaultPolicy([]byte(`{"automaticFields":["` + ref + `","backup://Team/id:def/password"],"services":{"Team":"source-t"},"protected":["Team","Admin"],"automatic":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	alive := true
	var last readerQuery
	calls := 0
	s := grantSession{
		dir: t.TempDir(), owner: agentIdentity{Session: "session"}, policy: p,
		alive: func() bool { return alive }, now: func() (int64, error) { return 100, nil },
		read: func(_ context.Context, q readerQuery) ([]byte, error) {
			calls++
			last = q
			if q.Op == "catalog" {
				return []byte(testCatalog), nil
			}
			return []byte("value"), nil
		},
	}
	read := func(field string) ([]byte, error) {
		return s.handle(t.Context(), credentialRequest{Op: "read", Ref: field})
	}
	for _, field := range []string{ref, "backup://Team/id:def/password"} {
		if b, err := read(field); err != nil || string(b) != "value" || last.Op != "read" || last.Ref != field || last.Automatic != "source-t" || last.Allowed != nil {
			t.Fatal("field read not pinned", last, err)
		}
	}
	if _, err := os.Stat(s.path()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("field read wrote a lease")
	}
	const sibling = "backup://Team/id:abc/password"
	for _, field := range []string{sibling, "backup://Team/id:abc/3 API / token", "backup://Team/First/3 API / Token", "backup://Team/id:def/3 API / Token", "backup://Admin/id:abc/3 API / Token"} {
		if b, err := read(field); err != errNeed || len(b) != 0 || calls != 2 {
			t.Fatal("unapproved field did not require grant", field, err)
		}
	}
	denied := func(field string) {
		t.Helper()
		if b, err := read(field); err == nil || err == errNeed || len(b) != 0 || calls != 2 {
			t.Fatal("expected direct refusal", field, err)
		}
	}
	denied("op://Team/First/API/Token")
	alive = false
	denied(ref)
	alive = true
	s.owner.Session = ""
	denied(ref)
	s.owner.Session = "session"

	grant := requestGrant()
	grant.Items = []string{"backup://Team/id:abc"}
	s.consent = func(context.Context, grantScope) error { return nil }
	if _, err := s.handle(t.Context(), grant); err != nil {
		t.Fatal(err)
	}
	if _, err := read(sibling); err != nil || last.Automatic != "" || len(last.Allowed) != 1 || last.Allowed[0] != grant.Items[0] {
		t.Fatal("item grant did not authorize sibling", last, err)
	}
	// A failed source check must not fall back to the active item grant.
	before := calls
	s.read = func(_ context.Context, q readerQuery) ([]byte, error) {
		calls++
		if q.Automatic == "source-t" {
			return nil, errors.New("source mismatch")
		}
		return []byte("value"), nil
	}
	if b, err := read(ref); err == nil || err == errNeed || len(b) != 0 || calls != before+1 {
		t.Fatal("source refusal did not stop read", err)
	}
}

func TestBrokerVaultPolicy(t *testing.T) {
	t.Run("legacy", func(t *testing.T) { testBrokerVaultPolicy(t, testPolicy) })
	t.Run("service pins", func(t *testing.T) {
		testBrokerVaultPolicy(t, `{"services":{"Team":"source-t","Other":"source-o"},"automatic":{"Automation":"source-a"},"protected":["Team","Other"]}`)
	})
}

func testBrokerVaultPolicy(t *testing.T, policy string) {
	p, err := parseVaultPolicy([]byte(policy))
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	alive := true
	e := relayEnvelope{
		Owner: agentIdentity{1000, 123, 456, "omp", "12345678-1234-1234-1234-123456789abc"},
		Boot:  "abcdefab-1234-1234-1234-123456789abc",
	}
	s := remoteGrant(t.TempDir(), "worker-a", e, func() bool { return alive })
	if err := os.MkdirAll(s.dir, 0700); err != nil {
		t.Fatal(err)
	}
	load := func() (vaultPolicy, error) { return p, nil }
	s.now = func() (int64, error) { return 1, nil }
	prompts, calls := 0, 0
	s.consent = func(context.Context, grantScope) error { prompts++; return nil }
	var last readerQuery
	s.read = func(_ context.Context, q readerQuery) ([]byte, error) {
		calls++
		last = q
		if q.Op == "catalog" {
			return []byte(`[{"ref":"backup://Team/id:x","title":"Shared","fields":["password"]},{"ref":"backup://Automation/id:x","title":"Shared","fields":["password"]},{"ref":"backup://Hidden/id:x","title":"Unknown","fields":["password"]}]`), nil
		}
		return []byte("value"), nil
	}
	run := func(r credentialRequest) ([]byte, error) { return s.handleLocked(ctx, s.dir, r, load) }
	catalog, err := run(credentialRequest{Op: "catalog"})
	if err != nil || bytes.Contains(catalog, []byte("Unknown")) || !bytes.Contains(catalog, []byte("Team/")) || !bytes.Contains(catalog, []byte("Automation/")) {
		t.Fatal("wrong visible catalog", string(catalog), err)
	}
	grant := requestGrant()
	for _, items := range [][]string{{"backup://Automation/Shared"}, {"backup://Team/Shared", "backup://Automation/id:x"}, {"backup://Team/Shared", "backup://Hidden/id:x"}} {
		grant.Items = items
		if _, err := run(grant); err == nil || prompts != 0 || calls != 1 || (strings.Contains(items[len(items)-1], "Automation") && refusalFrame("grant", err) != "-AUTO") {
			t.Fatal("unsafe grant dispatch or refusal", items, err)
		}
	}
	for _, ref := range []string{"op://Automation/Shared/key", "op://Automation/Shared/Section/key", "backup://Automation/id:x/key"} {
		e.Request = credentialRequest{Op: "read", Ref: ref}
		wire, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := remoteRequest("worker-a", bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		data, err := run(decoded.Request)
		if err != nil || string(data) != "value" || last.Automatic != "source-a" || last.Ref != ref || last.Allowed != nil || prompts != 0 {
			t.Fatal("automatic lookup not pinned", last, err)
		}
	}
	if _, err := os.Stat(s.path()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("automatic access wrote a lease")
	}
	for _, ref := range []string{"backup://Team/id:x/key", "op://Team/Shared/key"} {
		before := calls
		if b, err := run(credentialRequest{Op: "read", Ref: ref}); err == nil || len(b) != 0 || calls != before || prompts != 0 {
			t.Fatal("unapproved agent reached protected field", ref)
		}
	}
	grant.Items = []string{"backup://Team/Shared"}
	if _, err := run(grant); err != nil || prompts != 1 {
		t.Fatal("protected grant", err)
	}
	before := calls
	for _, ref := range []string{"op://Team/Shared/key", "op://automation/Shared/key", "op://Automation%2fTeam/Shared/key", "op://Automation /Shared/key", "backup://Automation2/id:x/key", "backup://Hidden/id:x/key", "backup://Other/id:x/key", "op://Automation//key", "op://Automation/a/b/c/d"} {
		if b, err := run(credentialRequest{Op: "read", Ref: ref}); err == nil || len(b) != 0 || calls != before {
			t.Fatal("reader reached for unauthorized read", ref)
		}
	}
	if _, err := run(credentialRequest{Op: "read", Ref: "backup://Team/id:x/key"}); err != nil || last.Automatic != "" || len(last.Allowed) != 1 || last.Allowed[0] != "backup://Team/id:x" {
		t.Fatal("protected scope crossed vaults", last, err)
	}
	delete(p.Protected, "Team")
	if _, err := run(credentialRequest{Op: "read", Ref: "backup://Team/id:x/key"}); err == nil {
		t.Fatal("stale lease overrode policy")
	}
	secret := []byte("discard")
	s.read = func(context.Context, readerQuery) ([]byte, error) { alive = false; return secret, nil }
	if b, err := run(e.Request); err == nil || len(b) != 0 || !bytes.Equal(secret, make([]byte, len(secret))) {
		t.Fatal("automatic read survived session exit")
	}
}

func TestAutomaticAuthorityInjection(t *testing.T) {
	for _, key := range []string{"automatic", "Automatic", "allowed", "services", "automaticFields"} {
		request := `{"op":"read","ref":"op://Team/Shared/key","` + key + `":"source-a"}`
		if _, err := parseCredentialRequest(strings.NewReader(request)); err == nil {
			t.Fatal("client injected authority", key)
		}
		envelope := `{"owner":{"UID":1000,"PID":123,"Start":456,"Name":"omp","Session":"12345678-1234-1234-1234-123456789abc"},"boot":"abcdefab-1234-1234-1234-123456789abc","request":` + request + `}`
		if _, err := remoteRequest("worker-a", strings.NewReader(envelope)); err == nil {
			t.Fatal("relay injected authority", key)
		}
	}
	for _, frame := range []string{"-AUTO", "-AUT", "-AUTO+", "-AUTO" + relayTestFrame} {
		if data, err := readRelayFrame(strings.NewReader(frame), 2); len(data) != 0 || err == nil || (err == errAutomatic) != (frame == "-AUTO") {
			t.Fatal("incorrect automatic refusal", frame, err)
		}
	}
}

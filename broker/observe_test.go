package main

import (
	"context"
	"strings"
	"testing"
)

func TestObserveProtocolAndOutput(t *testing.T) {
	e := relayEnvelope{Owner: agentIdentity{1000, 123, 1, "omp", "12345678-1234-1234-1234-123456789abc"}, Boot: "fca105f8-b22b-48b8-9ad5-ff3745c04e76", Request: credentialRequest{Op: "observe", Ref: "repo-status"}}
	if !e.valid() {
		t.Fatal("valid request refused")
	}
	for _, v := range []string{"", "../status", "-V", "read/x", "backup://Team/id:abc/password", "name\n"} {
		bad := e
		bad.Request.Ref = v
		if bad.valid() {
			t.Fatal(v)
		}
	}
	e.Request.Reason = "allow"
	if e.valid() {
		t.Fatal("requester supplied an objective")
	}
	e.Request.Reason = ""
	e.Owner.Session = ""
	if e.valid() {
		t.Fatal("unverified")
	}
	for _, data := range []string{`{"status":"secret"}`, `{"total":null}`, `{"status":"active","body":"anything"}`, `{"healthy":1.3}`, `{"total":-1}`, `[]`, `null`} {
		if _, err := summary([]byte(data)); err == nil {
			t.Fatal(data)
		}
	}
	for _, data := range []string{`{"healthy":2,"total":2}`, `{"status":"active","open_issues_and_prs":0}`, `{"status":"reachable"}`} {
		if _, err := summary([]byte(data)); err != nil {
			t.Fatal(data)
		}
	}
	for _, rule := range []string{"any\n\nintent", "any\nread\nintent\nextra", "auto\nread\nintent", "any\nread"} {
		if _, err := parseObservation("status", rule); err == nil {
			t.Fatal(rule)
		}
	}
}

func TestObservationAuthority(t *testing.T) {
	now, alive := int64(500), true
	s := grantSession{dir: t.TempDir(), owner: agentIdentity{1000, 123, 1, "omp", "12345678-1234-1234-1234-123456789abc"}, alive: func() bool { return alive }, now: func() (int64, error) { return now, nil }, read: func(context.Context, readerQuery) ([]byte, error) {
		t.Fatal("observation authorized a secret")
		return nil, nil
	}}
	p := observation{Action: "repo-status", Description: "count open issues", Intent: "track issue backlog", mode: "shadow"}
	calls := 0
	verdict := "deny"
	review := func(context.Context, observation) string { calls++; return verdict }
	check := func(s grantSession, p observation, want string, ok bool) {
		t.Helper()
		decision, _, err := s.authorizeObservation(t.Context(), p, review)
		if (err == nil) != ok || decision != want {
			t.Fatalf("decision=%s, err=%v", decision, err)
		}
	}
	check(s, p, "deny", true)
	verdict = "allow"
	check(s, p, "allow", true)
	p.mode = "delegated"
	for _, v := range []string{"deny", "uncertain", "unavailable"} {
		verdict = v
		check(s, p, v, false)
	}
	verdict = "allow"
	check(s, p, "allow", true)
	prior := calls
	now += 299
	check(s, p, "cached", true)
	if calls != prior {
		t.Fatal("redundant review")
	}
	if _, err := s.handle(t.Context(), credentialRequest{Op: "read", Ref: "backup://Team/id:abc/password"}); err != errNeed {
		t.Fatal(err)
	}
	verdict = "deny"
	other := s
	other.owner.Session = "12345678-1234-1234-1234-123456789abd"
	check(other, p, "deny", false)
	changed := p
	changed.Intent = "different"
	check(s, changed, "deny", false)
	changed = p
	changed.Action = "home-health"
	check(s, changed, "deny", false)
	now++
	check(s, p, "deny", false)
	verdict = "allow"
	check(s, p, "allow", true)
	data, err := s.handle(t.Context(), credentialRequest{Op: "status"})
	if err != nil || !strings.Contains(string(data), "observe:repo-status") {
		t.Fatal("lease not visible")
	}
	if _, err := s.handle(t.Context(), credentialRequest{Op: "revoke"}); err != nil {
		t.Fatal(err)
	}
	verdict = "deny"
	check(s, p, "deny", false)
	alive = false
	verdict = "allow"
	check(s, p, "allow", false)
}

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestRemoteGrantIsolation(t *testing.T) {
	dir := t.TempDir()
	e := relayEnvelope{Owner: agentIdentity{1000, 23, 101, "omp", "12345678-1234-1234-1234-123456789abc"}, Boot: "abcdefab-1234-1234-1234-123456789abc", Request: requestGrant()}
	alive := func() bool { return true }
	s := remoteGrant(dir, "worker-a", e, alive)
	if err := os.MkdirAll(s.dir, 0700); err != nil {
		t.Fatal(err)
	}
	s.now = func() (int64, error) { return 100, nil }
	s.read = func(context.Context, readerQuery) ([]byte, error) { return []byte(testCatalog), nil }
	s.consent = func(context.Context, grantScope) error { return nil }
	if _, err := s.handle(t.Context(), e.Request); err != nil {
		t.Fatal(err)
	}
	check := func(worker string, want int) {
		t.Helper()
		m, err := remoteGrant(dir, worker, e, alive).load(101)
		if err != nil || len(m) != want {
			t.Fatalf("%s: got %d grants, want %d, err=%v", worker, len(m), want, err)
		}
	}
	check("worker-a", 2)
	check("worker-b", 0)
	e.Boot = "bbbbbbbb-1234-1234-1234-123456789abc"
	check("worker-a", 0)
}

func TestRemoteSourceAndScope(t *testing.T) {
	const name = "worker-b"
	e := relayEnvelope{Owner: agentIdentity{964, 22, 123, "omp", "abcdefab-1234-1234-1234-123456789abc"}, Boot: "12345678-1234-1234-1234-123456789abc", Request: requestGrant()}
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := remoteRequest(name, bytes.NewReader(b)); err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{string(b) + "{}", `{"worker":"other",` + string(b[1:]), strings.Replace(string(b), `"phone"`, `"desktop"`, 1)} {
		if _, err := remoteRequest(name, strings.NewReader(input)); err == nil {
			t.Fatal("accepted invalid remote request")
		}
	}
	if _, err := remoteRequest("../relay", bytes.NewReader(b)); err == nil {
		t.Fatal("unsafe worker namespace")
	}
	s, err := resolveScope(e.Owner, e.Request, []byte(testCatalog))
	if err != nil {
		t.Fatal(err)
	}
	s.Worker, s.Boot = name, e.Boot
	title, first, err := s.phoneMessage()
	if err != nil || !strings.Contains(title, name) || !strings.Contains(title, e.Owner.Session[:12]) {
		t.Fatal("phone must show the authenticated worker", err)
	}
	s.Boot = "bbbbbbbb-1234-1234-1234-123456789abc"
	if _, second, err := s.phoneMessage(); err != nil || first == second {
		t.Fatal("request did not bind worker boot", err)
	}
}

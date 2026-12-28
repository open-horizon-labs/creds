package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestTranscriptBoundary(t *testing.T) {
	const ref = "backup://Team/id:one/4 api_token"
	const policy = "delegated\nRead a page\nRead meeting transcripts\n" + ref
	p, err := parseObservation("speakr-read", policy)
	if err != nil || p.tokenRef != ref {
		t.Fatal(err)
	}
	wire, _ := json.Marshal(p)
	if strings.Contains(string(wire), "api_token") {
		t.Fatal("binding leaked to reviewer")
	}
	for _, rule := range []string{strings.Replace(policy, "delegated", "any", 1), strings.Replace(policy, "delegated", "shadow", 1), strings.TrimSuffix(policy, "\n"+ref), policy + "\nextra"} {
		if _, err := parseObservation("speakr-read", rule); err == nil {
			t.Fatal(rule)
		}
	}
	for _, input := range []string{"12", "0:0", "1:-1", "1:4194305", "2147483648:0", "1:2/notes", "1:0\n"} {
		if (credentialRequest{Op: "observe", Ref: "speakr-read", Reason: input}).validObservation() {
			t.Fatal(input)
		}
	}
	r := credentialRequest{Op: "observe", Ref: "speakr-read", Reason: "12:11"}
	if !r.validObservation() || !(credentialRequest{Op: "observe", Ref: "speakr-search", Reason: "call memory"}).validObservation() {
		t.Fatal("valid scoped request refused")
	}
	req, err := transcriptInput(r)
	if err != nil || req.Recording != "12" || req.Offset != 11 {
		t.Fatal(req, err)
	}
	for _, v := range []string{`{"results":"x"}`, `{"text":"ok","token":"secret"}`, `{"text":null}`, `{"text":"x","next":11}`, `{"text":"x","next":4194305}`} {
		if _, err := transcriptResult([]byte(v), req); err == nil {
			t.Fatal(v)
		}
	}
	for _, v := range []string{`{"text":"ok","next":13}`, `{"text":"last"}`} {
		if _, err := transcriptResult([]byte(v), req); err != nil {
			t.Fatal(v, err)
		}
	}
	if _, err := transcriptResult([]byte(`{"results":"12: example"}`), transcriptRequest{Query: "example"}); err != nil {
		t.Fatal(err)
	}
	s := grantSession{policy: vaultPolicy{Protected: map[string]bool{"Team": true}}, alive: func() bool { return true }, now: func() (int64, error) { return 100, nil }}
	if _, err := s.transcript(t.Context(), r, p, 200); err == nil {
		t.Fatal("unpinned authority")
	}
	s.policy.Services = map[string]string{"Team": "trusted"}
	s.read = func(_ context.Context, q readerQuery) ([]byte, error) {
		if q.Ref != ref || q.Automatic != "trusted" || q.Op != "read" {
			t.Fatal(q)
		}
		return []byte("token"), nil
	}
	if _, err := s.transcript(t.Context(), r, p, 100); err == nil {
		t.Fatal("expired review")
	}
}

func TestAttachmentCatalogRequiresReview(t *testing.T) {
	p := vaultPolicy{Automatic: map[string]string{"Tools": "source"}, Protected: map[string]bool{"Personal": true}}
	result, err := p.catalog([]byte(`[
		{"ref":"backup://Tools/id:a","fields":["attachment-base64:doc","token"]},
		{"ref":"backup://Tools/id:b","fields":["attachment-base64:key"]},
		{"ref":"backup://Personal/id:c","fields":["attachment-base64:key"]}
	]`))
	var items []catalogItem
	if err != nil || json.Unmarshal(result, &items) != nil || len(items) != 2 ||
		strings.Join(items[0].Automatic, ",") != "token" || strings.Join(items[0].Fields, ",") != "token" ||
		len(items[1].Automatic) != 0 || strings.Join(items[1].Fields, ",") != "attachment-base64:key" {
		t.Fatal(string(result), err)
	}
}

func TestAutomaticCatalogDisclosure(t *testing.T) {
	p := vaultPolicy{Protected: map[string]bool{"Team": true}, Services: map[string]string{"Team": "source"}, AutomaticFields: map[string]bool{"backup://Team/id:abc/token": true}}
	result, err := p.catalog([]byte(`[{"ref":"backup://Team/id:abc","title":"Mixed","fields":["password","token"],"automatic":["password"]}]`))
	var items []catalogItem
	if err != nil || json.Unmarshal(result, &items) != nil || len(items) != 1 || strings.Join(items[0].Automatic, ",") != "token" {
		t.Fatal(string(result), err)
	}
}

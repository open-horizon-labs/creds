package main

import (
	"bytes"
	"context"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const transcriptLimit = 12 << 10

func isTranscript(name string) bool {
	return name == "speakr-search" || name == "speakr-read"
}

// Reuse the relay's string payload as data, never as an approval objective,
// executable name, URL or credential reference. The reviewer sees only policy.
type transcriptRequest struct {
	Query     string `json:"query,omitempty"`
	Recording string `json:"recording,omitempty"`
	Offset    int    `json:"offset,omitempty"`
}

var recordingPage = regexp.MustCompile(`^([1-9][0-9]{0,9}):(0|[1-9][0-9]{0,6})$`)

func transcriptInput(r credentialRequest) (transcriptRequest, error) {
	switch r.Ref {
	case "speakr-search":
		q := strings.TrimSpace(r.Reason)
		if n := utf8.RuneCountInString(q); n >= 2 && n <= 500 && q == r.Reason && validText(q, 2000) {
			return transcriptRequest{Query: q}, nil
		}
	case "speakr-read":
		if m := recordingPage.FindStringSubmatch(r.Reason); m != nil {
			_, err := strconv.ParseUint(m[1], 10, 31)
			offset, _ := strconv.Atoi(m[2])
			if err == nil && offset <= 4<<20 {
				return transcriptRequest{Recording: m[1], Offset: offset}, nil
			}
		}
	}
	return transcriptRequest{}, errObserve
}

func (s grantSession) transcript(ctx context.Context, r credentialRequest, p observation, until int64) ([]byte, error) {
	req, err := transcriptInput(r)
	vault := readVault(p.tokenRef)
	pin := s.policy.Services[vault]
	if err != nil || p.mode != "delegated" || pin == "" || !s.policy.Protected[vault] || until == 0 {
		return nil, errObserve
	}
	key, err := s.readSecret(ctx, readerQuery{Op: "read", Ref: p.tokenRef, Automatic: pin}, nil)
	if err != nil {
		return nil, errObserve
	}
	defer clear(key)
	now, err := s.now()
	if err != nil || now >= until || len(key) > 4096 || !utf8.Valid(key) {
		return nil, errObserve
	}
	input, err := json.Marshal(struct {
		Request transcriptRequest `json:"request"`
		Token   string            `json:"token"`
	}{req, string(key)})
	if err != nil {
		return nil, errObserve
	}
	defer clear(input)
	out, err := runObserver(ctx, "fleet-transcript", "/usr/local/libexec/speakr-read", p.Action, input, transcriptLimit)
	if err != nil || bytes.Contains(out, key) {
		return nil, errObserve
	}
	return transcriptResult(out, req)
}

func transcriptResult(out []byte, req transcriptRequest) ([]byte, error) {
	var result map[string]json.RawMessage
	if len(out) > transcriptLimit || !utf8.Valid(out) || json.Unmarshal(out, &result) != nil {
		return nil, errObserve
	}
	expected := 1
	field := "results"
	if req.Recording != "" {
		field = "text"
		if n, ok := result["next"]; ok {
			next, err := strconv.ParseUint(string(n), 10, 32)
			if err != nil || next <= uint64(req.Offset) || next > 4<<20 {
				return nil, errObserve
			}
			expected++
		}
	}
	if raw := result[field]; len(result) != expected || len(raw) == 0 || raw[0] != '"' {
		return nil, errObserve
	}
	return json.Marshal(result)
}

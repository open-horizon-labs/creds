package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"syscall"

	"golang.org/x/sys/unix"
)

var controlProof = regexp.MustCompile(`^[0-9a-f]{64}$`)

// The ordinary decoder accepts case variants, repeated keys and explicit
// zero values. Controls have an exact wire schema, even for empty arguments.
func validControlRequest(data []byte, req credentialRequest) bool {
	d := json.NewDecoder(bytes.NewReader(data))
	d.Token() // parseCredentialRequest already decoded one complete object
	var op, ref bool
	for d.More() {
		key, _ := d.Token()
		value, err := d.Token()
		if _, ok := value.(string); err != nil || !ok {
			return false
		}
		switch {
		case key == "op" && !op:
			op = true
		case key == "ref" && !ref:
			ref = true
		default:
			return false
		}
	}
	if req.Op == "controls" {
		return op && !ref
	}
	return op && ref && controlProof.MatchString(req.Ref)
}

// Only the two proof-bearing operations can enter without a pending call.
// Consume them here, before either the local handler or SSH sees the request.
func (p *credentialPeer) prepareRequest(req *credentialRequest, dir string, identify func(int, int, bool) (agentIdentity, uint64, error)) ([]byte, error) {
	use := req.Op == "control-status" || req.Op == "control-revoke"
	var err error
	p.owner, p.peerStart, err = identify(p.pid, p.uid, !use)
	if err != nil {
		return nil, err
	}
	if !use && req.Op != "controls" {
		return nil, nil
	}
	if p.owner.Name != "omp" || !p.connectedUntil(-1) {
		return nil, errSession
	}
	// /run is trusted; never use a symlink or a shared runtime directory.
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errSession
	}
	if !use {
		return p.owner.issueControl(dir)
	}
	bindings, err := loadControls(dir)
	if err != nil {
		return nil, errSession
	}
	digest := sha256.Sum256([]byte(req.Ref))
	for _, b := range bindings {
		if b.Owner == p.owner && subtle.ConstantTimeCompare(b.Digest, digest[:]) == 1 {
			op := "status"
			if req.Op == "control-revoke" {
				op = "revoke"
			}
			*req = credentialRequest{Op: op}
			return nil, nil
		}
	}
	return nil, errSession
}

const maxControls = 1024

type controlBinding struct {
	Owner  agentIdentity
	Digest []byte
}

func loadControls(dir string) ([]controlBinding, error) {
	data, err := os.ReadFile(filepath.Join(dir, "controls.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var bindings []controlBinding
	if err != nil || json.Unmarshal(data, &bindings) != nil || len(bindings) > maxControls {
		return nil, errSession
	}
	return bindings, nil
}

// Both socket roles have the same root-only, boot-scoped runtime directory.
// Serialize issuers separately from grants (which can wait on a phone).
// Readers see only complete snapshots. No proof or signing key is stored.
func (a agentIdentity) issueControl(dir string) ([]byte, error) {
	lock, err := os.OpenFile(filepath.Join(dir, "controls.lock"), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, errSession
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		return nil, errSession
	}
	bindings, err := loadControls(dir)
	if err != nil {
		return nil, errSession
	}
	bindings = slices.DeleteFunc(bindings, func(b controlBinding) bool { return b.Owner == a })
	if len(bindings) == maxControls {
		bindings = bindings[1:]
	}
	var raw [32]byte
	rand.Read(raw[:])
	proof := hex.AppendEncode(nil, raw[:])
	clear(raw[:])
	digest := sha256.Sum256(proof)
	bindings = append(bindings, controlBinding{Owner: a, Digest: digest[:]})
	data, err := json.Marshal(bindings)
	if err != nil {
		return nil, errSession
	}
	path := filepath.Join(dir, "controls.json")
	tmp := path + ".new"
	defer os.Remove(tmp)
	if os.WriteFile(tmp, data, 0600) != nil || os.Rename(tmp, path) != nil {
		clear(proof)
		return nil, errSession
	}
	return proof, nil
}

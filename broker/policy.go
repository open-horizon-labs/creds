package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// Only an absent policy (the zero value) retains approval-only access to
// every vault. An explicit empty policy denies everything.
type vaultPolicy struct {
	Automatic       map[string]string
	Protected       map[string]bool
	Services        map[string]string // Protected vault pins, not access rules.
	AutomaticFields map[string]bool   // Exact canonical references for verified sessions.
}

var errVaultPolicy = errors.New("invalid credential vault policy")
var errAutomatic = errors.New("read automatic items directly; request grants only for protected items")
var sourceID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,200}$`)
var canonicalFieldRef = regexp.MustCompile(`^backup://[^/]+/id:[a-zA-Z0-9_-]+/.+$`)

func loadVaultPolicy() (vaultPolicy, error) {
	return readVaultPolicy("/etc/fleet-approvals")
}

func readVaultPolicy(dir string) (vaultPolicy, error) {
	// Pin the directory as well as the file. A writable directory could
	// otherwise be used to remove the policy or swap in another file.
	d, err := os.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return vaultPolicy{}, nil
	}
	if err != nil {
		return vaultPolicy{}, errVaultPolicy
	}
	defer d.Close()
	if !trustedPolicyPath(d, os.ModeDir) {
		return vaultPolicy{}, errVaultPolicy
	}
	fd, err := unix.Openat(int(d.Fd()), "vault-policy.json", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, os.ErrNotExist) {
		return vaultPolicy{}, nil
	}
	if err != nil {
		return vaultPolicy{}, errVaultPolicy
	}
	f := os.NewFile(uintptr(fd), "vault-policy.json")
	defer f.Close()
	if !trustedPolicyPath(f, 0) {
		return vaultPolicy{}, errVaultPolicy
	}
	const limit = 64 << 10
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(b) > limit {
		return vaultPolicy{}, errVaultPolicy
	}
	return parseVaultPolicy(b)
}

func trustedPolicyPath(f *os.File, kind os.FileMode) bool {
	st, err := f.Stat()
	return err == nil && st.Mode().Type() == kind && st.Mode().Perm()&0022 == 0 && st.Sys().(*syscall.Stat_t).Uid == 0
}

// Walk object keys explicitly: encoding/json otherwise silently merges
// duplicate keys and matches struct fields case-insensitively.
func parseVaultPolicy(b []byte) (vaultPolicy, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	take := func(want byte) bool {
		t, err := d.Token()
		return err == nil && t == json.Delim(want)
	}
	var p vaultPolicy
	var fields []string
	if !utf8.Valid(b) || !take('{') {
		return vaultPolicy{}, errVaultPolicy
	}
	ids := make(map[string]bool)
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return vaultPolicy{}, errVaultPolicy
		}
		switch key {
		case "automatic", "services":
			if !take('{') || (key == "automatic" && p.Automatic != nil) || (key == "services" && p.Services != nil) {
				return vaultPolicy{}, errVaultPolicy
			}
			pins := make(map[string]string)
			for d.More() {
				k, err := d.Token()
				name, ok := k.(string)
				var id string
				if err != nil || !ok || !validVault(name) || pins[name] != "" || d.Decode(&id) != nil || !sourceID.MatchString(id) || ids[id] {
					return vaultPolicy{}, errVaultPolicy
				}
				pins[name], ids[id] = id, true
			}
			if !take('}') {
				return vaultPolicy{}, errVaultPolicy
			}
			if key == "automatic" {
				p.Automatic = pins
			} else {
				p.Services = pins
			}
		case "automaticFields":
			if fields != nil || d.Decode(&fields) != nil || len(fields) == 0 {
				return vaultPolicy{}, errVaultPolicy
			}
		case "protected":
			var names []string
			if p.Protected != nil || d.Decode(&names) != nil || names == nil {
				return vaultPolicy{}, errVaultPolicy
			}
			p.Protected = make(map[string]bool, len(names))
			for _, name := range names {
				if !validVault(name) || p.Protected[name] {
					return vaultPolicy{}, errVaultPolicy
				}
				p.Protected[name] = true
			}
		default:
			return vaultPolicy{}, errVaultPolicy
		}
	}
	if !take('}') || d.Decode(new(any)) != io.EOF || p.Automatic == nil || p.Protected == nil {
		return vaultPolicy{}, errVaultPolicy
	}
	for name := range p.Automatic {
		if p.Protected[name] {
			return vaultPolicy{}, errVaultPolicy
		}
	}
	for name := range p.Services {
		if !p.Protected[name] {
			return vaultPolicy{}, errVaultPolicy
		}
	}
	if fields != nil {
		p.AutomaticFields = make(map[string]bool, len(fields))
		for _, ref := range fields {
			parts := strings.SplitN(ref, "/", 5)
			if len(parts) == 5 && (attachmentField(parts[4]) || strings.HasPrefix(parts[4], "attachment-part:")) {
				return vaultPolicy{}, errVaultPolicy
			}
			if p.Services[readVault(ref)] == "" || !canonicalFieldRef.MatchString(ref) || strings.ContainsAny(ref, "*?[]") || p.AutomaticFields[ref] {
				return vaultPolicy{}, errVaultPolicy
			}
			// A catalog field may include literal section separators.
			for part := range strings.SplitSeq(strings.TrimPrefix(ref, "backup://"), "/") {
				if strings.TrimSpace(part) == "" {
					return vaultPolicy{}, errVaultPolicy
				}
			}
			p.AutomaticFields[ref] = true
		}
	}
	return p, nil
}

func validVault(name string) bool {
	return validText(name, 200) && strings.TrimSpace(name) == name && !strings.ContainsAny(name, "/\"\\\ufffd")
}

func backupVault(ref string) string {
	path, backup := strings.CutPrefix(ref, "backup://")
	vault, item, ok := strings.Cut(path, "/")
	if !backup || !ok || item == "" || !validVault(vault) {
		return ""
	}
	return vault
}

// Both schemes use literal names: never unescape, clean, fold or trim them.
func readVault(ref string) string {
	if !validText(ref, 200) || strings.ContainsAny(ref, "\"\\\ufffd") {
		return ""
	}
	if path, op := strings.CutPrefix(ref, "op://"); op {
		parts := strings.Split(path, "/")
		if len(parts) < 3 || len(parts) > 4 || !validVault(parts[0]) {
			return ""
		}
		for _, part := range parts[1:] {
			if strings.TrimSpace(part) == "" {
				return ""
			}
		}
		return parts[0]
	}
	vault := backupVault(ref)
	if vault == "" {
		return ""
	}
	path := ref[len("backup://")+len(vault)+1:]
	i := strings.LastIndexByte(path, '/')
	if i < 0 || strings.TrimSpace(path[:i]) == "" || strings.TrimSpace(path[i+1:]) == "" {
		return ""
	}
	return vault
}

func (p vaultPolicy) protected(vault string) bool {
	return vault != "" && (p.Automatic == nil && p.Protected == nil || p.Protected[vault])
}

func attachmentField(field string) bool {
	return strings.HasPrefix(field, "attachment-base64:")
}

func (p vaultPolicy) catalog(data []byte) ([]byte, error) {
	if p.Automatic == nil && p.Protected == nil {
		return data, nil
	}
	var items []catalogItem
	if len(data) > maxCatalog || json.Unmarshal(data, &items) != nil || items == nil {
		return nil, errors.New("invalid catalog")
	}
	visible := items[:0]
	for _, item := range items {
		vault := backupVault(item.Ref)
		if p.Protected[vault] || p.Automatic[vault] != "" {
			item.Automatic = nil // Only the broker can advertise a policy.
			if p.Automatic[vault] != "" {
				// File reads require a protected item grant, which a wholly
				// automatic vault cannot issue.
				item.Fields = slices.DeleteFunc(item.Fields, attachmentField)
				if len(item.Fields) == 0 {
					continue
				}
				item.Automatic = item.Fields
			} else if len(p.AutomaticFields) != 0 && p.Services[vault] != "" {
				for _, field := range item.Fields {
					if p.AutomaticFields[item.Ref+"/"+field] {
						item.Automatic = append(item.Automatic, field)
					}
				}
			}
			visible = append(visible, item)
		}
	}
	return json.Marshal(visible)
}

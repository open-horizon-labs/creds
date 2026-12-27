//go:build !relay

package main

import "testing"

func TestServiceProtectedPin(t *testing.T) {
	p, err := parseVaultPolicy([]byte(`{"automatic":{"Jobs":"source-j"},"protected":["Team","Human"],"services":{"Team":"source-t"}}`))
	if err != nil {
		t.Fatal(err)
	}
	for vault, pin := range map[string]string{"Team": "source-t", "Jobs": "source-j"} {
		ref := "backup://" + vault + "/id:stable/2 API / token"
		q, err := serviceQuery(p, ref)
		if err != nil || q.Op != "read" || q.Ref != ref || q.Automatic != pin || len(q.Allowed) != 0 {
			t.Fatal("wrong service field or source", q, err)
		}
	}
	for _, ref := range []string{
		"backup://Human/id:stable/token", "backup://team/id:stable/token",
		"backup://Team/Title/token", "op://Team/id:stable/token",
		"backup://Team/id:stable", "backup://Team/id:stable/ ",
		"backup://Team/id:stable/token\nbackup://Jobs/id:other/token",
	} {
		if _, err := serviceQuery(p, ref); err == nil {
			t.Fatal("unsafe protected service reference accepted", ref)
		}
	}
}

func TestServiceReadsOneAutomaticField(t *testing.T) {
	policy := vaultPolicy{Automatic: map[string]string{"Automation": "pinned"}, Protected: map[string]bool{"Human": true}}
	ref := "backup://Automation/id:stable/2 API token"
	q, err := serviceQuery(policy, ref)
	if err != nil || q.Op != "read" || q.Automatic != "pinned" || q.Ref != ref || len(q.Allowed) != 0 {
		t.Fatal("service read lost its pin or changed field")
	}
	for _, bad := range []string{"backup://Automation/Title/password", "op://Automation/Title/password", "backup://Automation/id:stable/", "backup://Human/id:stable/password", "backup://Unknown/id:stable/token", ref + "\n" + ref} {
		if _, err := serviceQuery(policy, bad); err == nil {
			t.Fatal("unsafe service reference accepted", bad)
		}
	}
	if _, err := serviceQuery(vaultPolicy{}, ref); err == nil {
		t.Fatal("no service access without explicit policy")
	}
}

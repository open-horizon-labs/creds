//go:build !relay

package main

import "testing"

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

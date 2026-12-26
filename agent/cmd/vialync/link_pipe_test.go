//go:build windows

package main

import (
	"strings"
	"testing"
)

// TestLinkPipeDACLAllowsLocalUsers pins the named-pipe DACL: SYSTEM/Administrators keep full control, and
// Authenticated Users get read/write so a non-elevated local user can run reads and connections (status/devices/
// ssh/...). Reachability is not authorization — the operation matrix still restricts machine-wide writes to
// administrators, and `vialync ssh` runs as an SSH ProxyCommand where a UAC prompt is impossible.
func TestLinkPipeDACLAllowsLocalUsers(t *testing.T) {
	if !strings.Contains(linkPipeSDDL, ";;;AU)") {
		t.Fatalf("link pipe DACL must admit Authenticated Users (non-elevated local users), got: %s", linkPipeSDDL)
	}
	if !strings.Contains(linkPipeSDDL, ";;;BA)") {
		t.Fatalf("link pipe DACL must grant the Administrators group: %s", linkPipeSDDL)
	}
	if !strings.Contains(linkPipeSDDL, ";;;SY)") {
		t.Fatalf("link pipe DACL must grant SYSTEM: %s", linkPipeSDDL)
	}
	if !strings.Contains(linkPipeSDDL, "ML;;NW;;;ME") {
		t.Fatalf("link pipe must keep the Medium no-write-up integrity label: %s", linkPipeSDDL)
	}
}

// TestLinkPrivilegedPolicy pins the machine-write authorization decision: ONLY an Administrator may drive
// machine-wide operations. A local Authenticated User is no longer sufficient (P3).
func TestLinkPrivilegedPolicy(t *testing.T) {
	cases := []struct {
		name           string
		admin          bool
		wantPrivileged bool
	}{
		{name: "administrator allowed", admin: true, wantPrivileged: true},
		{name: "standard user rejected", admin: false, wantPrivileged: false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := linkPrivileged(c.admin); got != c.wantPrivileged {
				t.Fatalf("linkPrivileged(%v) = %v, want %v", c.admin, got, c.wantPrivileged)
			}
		})
	}
}

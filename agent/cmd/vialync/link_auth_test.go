package main

import "testing"

// TestLinkOpClassOf pins the IPC operation matrix (P1-03): account-bearing/data operations are no longer
// served to "any local user", and an operation that was never classified fails closed as admin-only.
func TestLinkOpClassOf(t *testing.T) {
	cases := []struct {
		op   string
		want linkOpClass
	}{
		{"reload", linkOpHealth},
		{"open", linkOpData},
		{"read", linkOpData},
		{"reverse", linkOpData},
		{"revfetch", linkOpData},
		{"revclose", linkOpData},
		{"secpwconnect", linkOpData},
		{"secpwsession", linkOpData},
		{"secpwstream", linkOpData},
		{"secpwkeepalive", linkOpData},
		{"bindinfo", linkOpData},
		{"bindonline", linkOpData},
		{"bindcommit", linkOpAdmin},
		{"bindkey", linkOpAdmin},
		{"setkey", linkOpAdmin},
		{"stop", linkOpAdmin},
		{"svcstart", linkOpAdmin},
		{"svcstop", linkOpAdmin},
		{"svcstoplink", linkOpAdmin},
		{"applyupdate", linkOpAdmin},
		{"fwupdate", linkOpAdmin},
		{"filesupdate", linkOpAdmin},
		{"powerupdate", linkOpAdmin},
		{"an-op-added-later", linkOpAdmin},
	}
	for _, c := range cases {
		if got := linkOpClassOf(c.op); got != c.want {
			t.Errorf("linkOpClassOf(%q) = %v, want %v", c.op, got, c.want)
		}
	}
}

// TestLinkCallerAuthorization pins who may run data-plane vs machine-wide operations: an unresolved caller
// gets nothing, a standard local user (identified but neither admin nor the daemon's own account) gets
// nothing, the daemon's own account may use data operations but not machine-wide ones, and only an
// administrator (or a per-user daemon's own token) may do both.
func TestLinkCallerAuthorization(t *testing.T) {
	cases := []struct {
		name      string
		caller    linkCaller
		wantData  bool
		wantAdmin bool
	}{
		{"unidentified caller", linkCaller{}, false, false},
		{"identified standard user", linkCaller{identified: true}, true, false},
		{"administrator", linkCaller{identified: true, admin: true}, true, true},
		{"daemon's own account", linkCaller{identified: true, self: true}, true, false},
		{"per-user token owner", linkCaller{identified: true, tokenOwner: true}, true, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := c.caller.canUseData(); got != c.wantData {
				t.Errorf("canUseData() = %v, want %v", got, c.wantData)
			}
			if got := c.caller.canAdmin(); got != c.wantAdmin {
				t.Errorf("canAdmin() = %v, want %v", got, c.wantAdmin)
			}
		})
	}
}

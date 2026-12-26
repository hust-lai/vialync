package main

import (
	"strings"
	"testing"
)

func TestMaskAccountEmail(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"alice@example.com", "a***@example.com"},
		{"a@b.com", "a***@b.com"},
		{"no-at-sign", "n***"},
		{"", ""},
		{"  bob@example.org ", "b***@example.org"},
	}
	for _, tc := range cases {
		if got := maskAccountEmail(tc.in); got != tc.want {
			t.Fatalf("maskAccountEmail(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestFormatAccountStatusLinesAuthorized(t *testing.T) {
	info := accountStatusInfo{
		LoginKnown:        true,
		LoggedIn:          false,
		AuthzKnown:        true,
		AuthorizedAccount: "alice@example.com",
		AuthorizedAt:      1700000000,
		AuthzSyncedAt:     1700003600,
	}
	lines := strings.Join(formatAccountStatusLines(info), "\n")
	for _, want := range []string{
		"登录账号",
		"未登录",
		"授权账号",
		"alice@example.com",
		"已授权（固定密码管理）",
		"授权于",
		"最近确认",
	} {
		if !strings.Contains(lines, want) {
			t.Fatalf("authorized lines missing %q:\n%s", want, lines)
		}
	}

	masked := formatAccountStatusLines(maskedAccountStatusInfo(info))
	if strings.Contains(strings.Join(masked, "\n"), "alice@example.com") {
		t.Fatalf("masked info leaked full email: %v", masked)
	}
	if !strings.Contains(strings.Join(masked, "\n"), "a***@example.com") {
		t.Fatalf("masked info missing masked email: %v", masked)
	}
}

func TestFormatAccountStatusLinesOwnAndUnsynced(t *testing.T) {
	// Own (logged in) + confirmed no authorization: login and authorization are mutually exclusive.
	own := formatAccountStatusLines(accountStatusInfo{
		LoginKnown:    true,
		LoggedIn:      true,
		Email:         "alice@example.com",
		AuthzKnown:    true,
		AuthzSyncedAt: 1700003600,
	})
	joined := strings.Join(own, "\n")
	if !strings.Contains(joined, "alice@example.com") || !strings.Contains(joined, "登录与授权互斥") {
		t.Fatalf("own lines = %v", own)
	}

	// Cache never synced: must say so rather than claiming "unauthorized".
	unsynced := strings.Join(formatAccountStatusLines(accountStatusInfo{
		LoginKnown: true,
		LoggedIn:   false,
		AuthzKnown: false,
	}), "\n")
	if !strings.Contains(unsynced, "未登录") || !strings.Contains(unsynced, "尚未与 CP 同步") {
		t.Fatalf("unsynced lines = %q", unsynced)
	}
}

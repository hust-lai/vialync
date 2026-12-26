package agent

import (
	"os/user"
	"testing"
)

// TestIsPrivilegedAccount guards the P1-4 boundary: root / Administrator / SYSTEM (and the Windows RID-500
// account) must be treated as privileged, while ordinary accounts must not.
func TestIsPrivilegedAccount(t *testing.T) {
	cases := []struct {
		u    *user.User
		want bool
	}{
		{&user.User{Username: "root", Uid: "0"}, true},
		{&user.User{Username: "alice", Uid: "1000"}, false},
		{&user.User{Username: `CORP\Administrator`, Uid: "S-1-5-21-1-500"}, true},
		{&user.User{Username: "SYSTEM", Uid: "S-1-5-18"}, true},
		{&user.User{Username: "svc-vialync", Uid: "S-1-5-21-1-1001"}, false},
	}
	for _, c := range cases {
		if got := isPrivilegedAccount(c.u); got != c.want {
			t.Fatalf("isPrivilegedAccount(%q, %q) = %v, want %v", c.u.Username, c.u.Uid, got, c.want)
		}
	}
}

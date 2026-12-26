//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestRestrictSocketPermissionAllowsLocalUsers pins the socket mode: every local user must be able to connect
// (0666), because reads and connections run without sudo. Authorization is the per-connection peer UID check,
// not the file mode; machine-wide writes still require root/admin.
func TestRestrictSocketPermissionAllowsLocalUsers(t *testing.T) {
	p := filepath.Join(t.TempDir(), "link.sock")
	if err := os.WriteFile(p, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0600); err != nil {
		t.Fatal(err)
	}
	if err := restrictSocketPermission(p); err != nil {
		t.Fatalf("restrictSocketPermission: %v", err)
	}
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if mode := st.Mode().Perm(); mode != 0666 {
		t.Fatalf("socket mode = %04o, want 0666 so non-root users can run read/connect commands", mode)
	}
}

// TestUnixUIDAllowedPolicy pins the Unix machine-write authorization decision: root is always allowed; an
// unknown/unprivileged UID is rejected. Group-based admin membership is exercised by the OS lookup and is not
// mocked here (a fabricated uid would depend on the host's group database).
func TestUnixUIDAllowedPolicy(t *testing.T) {
	if !unixUIDAllowed(0) {
		t.Fatal("uid 0 (root) must be allowed")
	}
	if unixUIDAllowed(1 << 31) {
		t.Fatal("an arbitrary high UID must not be treated as an administrator")
	}
}

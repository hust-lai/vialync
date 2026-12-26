//go:build !windows

// acl_other.go: on Unix an explicit mode (0700 dirs / 0600 files) already enforces owner-only access, so the
// Windows ACL helpers degrade to no-ops.
package transport

func ensureMachineDataACL(string) {}

func ensurePrivateDirACL(string) {}

// ProtectPrivateFile is a no-op off Windows (the file was created 0600).
func ProtectPrivateFile(string) {}

// ProtectPrivateFileChecked is a no-op off Windows; the caller's 0600 mode is the protection.
func ProtectPrivateFileChecked(string) error { return nil }

// ProtectPrivateDir is a no-op off Windows (the directory was created 0700).
func ProtectPrivateDir(string) {}

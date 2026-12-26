//go:build !windows && !darwin

// file_roots_nondarwin.go Linux/other Unix has no extra platform-specific deny paths beyond the shared list.

package agent

// platformDenyExtras returns no extra locations on this platform.
func platformDenyExtras(string) []string { return nil }

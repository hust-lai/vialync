//go:build !windows

package transport

// windowsMachineID is a no-op on non-Windows platforms (it is never reached on them).
func windowsMachineID() string { return "" }

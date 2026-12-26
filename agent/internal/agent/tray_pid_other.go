//go:build !windows

// tray_pid_other.go Non-Windows: the tray PID lock is a Windows-only mechanism (no double-click entry).
package agent

// writeTrayPid is a no-op outside Windows.
func writeTrayPid() {}

// trayAlreadyRunning is a no-op outside Windows (no double-click entry to guard).
func trayAlreadyRunning() bool { return false }

// removeTrayPid is a no-op outside Windows.
func removeTrayPid() {}

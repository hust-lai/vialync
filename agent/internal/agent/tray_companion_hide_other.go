//go:build !windows

package agent

// hideTrayConsole is a no-op on non-Windows platforms: link/tray are started by systemd/LaunchAgent
// with no console to hide.
func hideTrayConsole() {}

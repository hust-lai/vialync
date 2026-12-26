//go:build !windows

package main

// hideConsoleWindow is a no-op on non-Windows platforms: link/tray are started by systemd/LaunchAgent
// with no console to hide.
func hideConsoleWindow() {}

// vialyncdRunning is a no-op off-Windows: there is no vialyncd system service (systemd/launchd are
// handled by systemdServiceActive elsewhere).
func vialyncdRunning() bool { return false }

// StopService is a no-op off-Windows: the equivalent is `systemctl stop vialyncd`, handled directly in
// runAgentStop's Linux branch (not via StopService).
func StopService() error { return nil }

// waitForServiceStopped is a no-op off-Windows: the Linux branch of runAgentStop stops via systemctl and
// returns directly; this helper is only meaningful for the Windows service self-stop path.
func waitForServiceStopped() bool { return true }

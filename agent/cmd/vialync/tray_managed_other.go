//go:build !linux && !windows

// tray_managed_other.go stub implementation of the agent-managed tray for macOS (and any other non-Windows
// platform).
//
// On Linux the tray is fully managed by the agent (`systemctl stop/start vialyncd` starts/stops it
// as a whole); Windows has its own real implementation (tray_managed_windows.go: up/down/uninstall
// start/stop the tray + link together with the agent); macOS keeps the original architecture unchanged
// (the core agent and the tray each have their own user-level LaunchAgent autostart).
// This file therefore only needs to provide cross-platform compilation stubs for macOS.

package main

import "os/user"

// currentUserName returns the username of the current process (best effort), shared with the Linux
// implementation in tray_managed_linux.go; this non-Linux copy exists so gui_default_other.go
// (build-tagged !windows, which includes macOS) compiles.
func currentUserName() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return ""
}

// spawnManagedTray is a no-op on non-Linux platforms (no agent-managed tray).
func spawnManagedTray() {}

// ensureTrayAfterUpdate is a no-op here: macOS keeps the tray on its own user LaunchAgent, so an update does
// not need the CLI to bring it back.
func ensureTrayAfterUpdate() {}

// stopManagedTray is a no-op on non-Linux platforms (no agent-managed tray).
func stopManagedTray() {}

// stopManagedLink is a no-op on non-Linux platforms (no agent-managed link).
func stopManagedLink() {}

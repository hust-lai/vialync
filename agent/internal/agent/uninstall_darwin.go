//go:build darwin

// uninstall_darwin.go macOS uninstall: clean up the LaunchAgent login autostart (the inverse of
// ensureAutostart).
package agent

import (
	"os"
	"os/exec"
	"path/filepath"
)

// extraHomes macOS has no multi-user directory scan.
func extraHomes() []string { return nil }

// uninstallAutostart deletes ~/Library/LaunchAgents/com.vialync.tray.plist and unregisters it from
// launchctl.
func uninstallAutostart() []string {
	var removed []string
	home, err := os.UserHomeDir()
	if err != nil {
		return removed
	}
	plist := filepath.Join(home, "Library", "LaunchAgents", launchAgentName)
	if _, err := os.Stat(plist); err != nil {
		return removed
	}
	_ = exec.Command("launchctl", "remove", "com.vialync.tray").Run()
	if err := os.Remove(plist); err == nil {
		removed = append(removed, plist)
	}
	return removed
}

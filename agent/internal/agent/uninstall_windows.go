//go:build windows

// uninstall_windows.go Windows uninstall: clean up the HKCU Run login autostart (the inverse of
// ensureAutostart).
package agent

import (
	"os"

	"golang.org/x/sys/windows/registry"
)

// extraHomes Windows has no multi-user directory scan.
func extraHomes() []string { return nil }

// uninstallAutostart deletes the vialync-tray autostart value under
// HKCU\Software\Microsoft\Windows\CurrentVersion\Run (written when running `vialync tray`), and removes the
// hidden-launcher .vbs that ensureAutostart wrote into the machine config dir.
//
// (P3-97) Recorded tradeoff: only the current user's HKCU Run value is removed. On a multi-user machine each
// logged-in user who launched the tray has their own HKCU entry, and enumerating every user profile (mounting
// each NTUSER.DAT hive to delete a one-line autostart value) is disproportionate for uninstall. The uninstalled
// exe no longer exists, so any residual per-user Run value fails silently at next login; installs are typically
// single-user. Kept as-is.
func uninstallAutostart() []string {
	var removed []string
	k, err := registry.OpenKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Run`,
		registry.QUERY_VALUE|registry.SET_VALUE)
	if err == nil {
		if err := k.DeleteValue(autostartValueName); err == nil {
			removed = append(removed, "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\"+autostartValueName)
		}
		k.Close()
	}
	if p := trayHiddenLauncherVbs(); p != "" {
		if err := os.Remove(p); err == nil {
			removed = append(removed, p)
		}
	}
	return removed
}

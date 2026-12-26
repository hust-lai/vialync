//go:build !linux && !windows && !darwin

// uninstall_other.go Uninstall stub for non-desktop platforms: no tray autostart to clean up.
package agent

// extraHomes no extra candidate homes.
func extraHomes() []string { return nil }

// uninstallAutostart non-desktop platforms have no tray autostart.
func uninstallAutostart() []string { return nil }

//go:build linux

// uninstall_linux.go Linux uninstall: clean up the tray autostart (the XDG autostart and user-level
// systemd unit written by install.sh).
package agent

import (
	"os"
	"os/exec"
	"path/filepath"
)

// extraHomes when uninstalling as root, additionally scan /root and /home/* (install.sh may have
// installed for a sudo user).
func extraHomes() []string {
	if os.Geteuid() != 0 {
		return nil
	}
	var homes []string
	if _, err := os.Stat("/root"); err == nil {
		homes = append(homes, "/root")
	}
	entries, err := os.ReadDir("/home")
	if err != nil {
		return homes
	}
	for _, e := range entries {
		if e.IsDir() {
			homes = append(homes, filepath.Join("/home", e.Name()))
		}
	}
	return homes
}

// uninstallAutostart removes the XDG autostart entry and the user-level systemd tray unit, then
// reloads the user instance.
func uninstallAutostart() []string {
	var removed []string
	for _, h := range CandidateHomes() {
		desktop := filepath.Join(h, ".config", "autostart", "vialync-tray.desktop")
		if err := os.Remove(desktop); err == nil {
			removed = append(removed, desktop)
		}
		unit := filepath.Join(h, ".config", "systemd", "user", "vialync-tray.service")
		if err := os.Remove(unit); err == nil {
			removed = append(removed, unit)
		}
	}
	_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
	return removed
}

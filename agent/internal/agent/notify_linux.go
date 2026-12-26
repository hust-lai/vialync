//go:build linux

// notify_linux.go Graphical-session detection and command notification for Linux (phase D).
//
// hasGUI: determines whether the process is in a graphical session via DISPLAY/WAYLAND_DISPLAY
// (when a systemd service is headless, neither variable is set).
// notifyViaCommand: when there is no tray, use notify-send to send a desktop notification, staying
// silent on failure.

package agent

import (
	"os"
	"os/exec"
)

// hasGUI detects whether the process runs in a graphical session.
func hasGUI() bool {
	return os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""
}

// notifyViaCommand sends a desktop notification via notify-send (fallback when there is no tray).
// Fails silently when there is no DISPLAY or notify-send is unavailable.
func notifyViaCommand(title, body string) {
	if !hasGUI() {
		return
	}
	if _, err := exec.LookPath("notify-send"); err != nil {
		return
	}
	_ = exec.Command("notify-send", "-a", "vialync", title, body).Run()
}

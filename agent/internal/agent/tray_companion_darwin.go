//go:build darwin

// tray_companion_darwin.go Platform-specific parts of the macOS tray companion process (phase F0).
//
// It reuses the same menu/polling logic as Linux (see tray_companion.go); it only provides:
//   - hasGUI: the companion process in a macOS user session always has a desktop, so always true
//     (see notify_gui.go)
//   - ensureAutostart: writes ~/Library/LaunchAgents/com.vialync.tray.plist and runs
//     launchctl load for login autostart (idempotent)
//
// Desktop notifications always go through the tray ShowNotification; without a tray, notifyViaCommand
// stays silent (see notify_gui.go).

package agent

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/log"
)

// launchAgentName name of the macOS login-autostart LaunchAgent file.
const launchAgentName = "com.vialync.tray.plist"

// ensureAutostart registers login autostart: writes the LaunchAgent plist and runs launchctl load.
// Idempotent: re-running overwrites the plist and reloads it; if the user deletes it, the next run
// restores it.
func ensureAutostart() {
	home, err := os.UserHomeDir()
	if err != nil {
		log.Warn("autostart: get home dir failed", zap.Error(err))
		return
	}
	launchAgentsDir := filepath.Join(home, "Library", "LaunchAgents")
	if err := os.MkdirAll(launchAgentsDir, 0700); err != nil {
		log.Warn("autostart: create LaunchAgents dir failed", zap.Error(err))
		return
	}

	exe, err := os.Executable()
	if err != nil {
		log.Warn("autostart: get executable path failed", zap.Error(err))
		return
	}

	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.vialync.tray</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>tray</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <false/>
  <key>ProcessType</key>
  <string>Interactive</string>
</dict>
</plist>
`, exe)

	plistPath := filepath.Join(launchAgentsDir, launchAgentName)
	if err := os.WriteFile(plistPath, []byte(plist), 0600); err != nil {
		log.Warn("autostart: write plist failed", zap.Error(err))
		return
	}

	// launchctl load -w: registers to the current user session (compatible with older versions;
	// bootstrap is the modern replacement).
	if err := exec.Command("launchctl", "load", "-w", plistPath).Run(); err != nil {
		log.Warn("autostart: launchctl load failed", zap.Error(err))
	}
}

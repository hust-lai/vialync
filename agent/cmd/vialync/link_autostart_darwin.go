//go:build darwin

// link_autostart_darwin.go implements `vialync link install/uninstall/autostart` on macOS.
//
// macOS uses a LaunchAgent (~/Library/LaunchAgents/com.vialync.link.plist) for login autostart:
// RunAtLoad=start at login + KeepAlive=auto-restart on crash, scoped to the user session.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// linkPlistPath returns the LaunchAgent plist path.
func linkPlistPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "LaunchAgents", "com.vialync.link.plist")
}

// installLinkAutostart installs the LaunchAgent and loads it immediately.
func installLinkAutostart() string {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Sprintf("failed to locate the executable (%v)", err)
	}
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.vialync.link</string>
  <key>ProgramArguments</key><array><string>%s</string><string>link</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
`, exe)
	path := linkPlistPath()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Sprintf("failed to create directory (%v)", err)
	}
	if err := os.WriteFile(path, []byte(plist), 0600); err != nil {
		return fmt.Sprintf("failed to write the plist (%v)", err)
	}
	if err := exec.Command("launchctl", "load", "-w", path).Run(); err != nil {
		return fmt.Sprintf("written to %s, but load failed (%v); you can run `launchctl load -w %s` manually", path, err, path)
	}
	return fmt.Sprintf("login autostart installed and started (%s).", path)
}

// removeLinkAutostart removes this LaunchAgent.
func removeLinkAutostart() string {
	exec.Command("launchctl", "unload", "-w", linkPlistPath()).Run()
	if err := os.Remove(linkPlistPath()); err != nil {
		return "Stopped and attempted to remove the link login autostart."
	}
	return "Removed the link login autostart."
}

// linkAutostartStatus reports whether the LaunchAgent exists.
func linkAutostartStatus() string {
	if _, err := os.Stat(linkPlistPath()); err == nil {
		return "installed (start at login)"
	}
	return "not installed"
}

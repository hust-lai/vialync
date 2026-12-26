//go:build linux

// link_autostart_linux.go implements `vialync link install/uninstall/autostart` on Linux.
//
// It uses a systemd --user (user-level) service to run link when the user session starts (independent of
// a desktop/display manager, so it also works on a headless SSH server; combined with
// `loginctl enable-linger <user>` it can also persist when nobody is logged in).
// This is the "user-session-level autostart": link needs the user account's login state/config, so it
// belongs to the user domain, not the system domain.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
)

const linkUnitName = "vialync-link.service"

// systemdExecArg makes an executable path safe to embed as the leading word of a systemd `ExecStart=`
// value (P3-74): it escapes every `%` (systemd would otherwise treat it as a specifier) and double-quotes the
// path so a directory entry containing spaces is still parsed as one token.
func systemdExecArg(p string) string {
	p = strings.ReplaceAll(p, "%", "%%")
	p = strings.ReplaceAll(p, "\"", "\\\"")
	return "\"" + p + "\""
}

// linkUnitPath returns the user-level systemd unit path (~/.config/systemd/user/vialync-link.service).
func linkUnitPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "systemd", "user", linkUnitName)
}

// installLinkAutostart installs user-level autostart and starts it immediately.
func installLinkAutostart() string {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Sprintf("failed to locate the executable (%v)", err)
	}
	unit := fmt.Sprintf(`[Unit]
Description=vialync link (connection reuse daemon)
After=network.target

[Service]
Type=simple
ExecStart=%s link
Restart=on-failure
RestartSec=5
TimeoutStopSec=10

[Install]
WantedBy=default.target
`, systemdExecArg(exe))
	path := linkUnitPath()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Sprintf("failed to create directory (%v)", err)
	}
	if err := os.WriteFile(path, []byte(unit), 0600); err != nil {
		return fmt.Sprintf("failed to write the service unit (%v)", err)
	}
	_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
	if err := exec.Command("systemctl", "--user", "enable", "--now", linkUnitName).Run(); err != nil {
		return fmt.Sprintf("written to %s, but enable failed (%v); please make sure systemd --user is available", path, err)
	}
	u := "the current user"
	if cu, _ := user.Current(); cu != nil && cu.Username != "" {
		u = cu.Username
	}
	return fmt.Sprintf("User-level autostart installed and started (%s).\nTo keep it running at boot on a headless/pure-SSH server: sudo loginctl enable-linger %s", path, u)
}

// removeLinkAutostart stops and removes the user-level autostart.
func removeLinkAutostart() string {
	_ = exec.Command("systemctl", "--user", "disable", "--now", linkUnitName).Run()
	_ = os.Remove(linkUnitPath())
	_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
	return "Stopped and removed the link user-level autostart."
}

// linkAutostartStatus reports the user-level autostart status.
func linkAutostartStatus() string {
	active := exec.Command("systemctl", "--user", "is-active", "--quiet", linkUnitName).Run() == nil
	enabled := exec.Command("systemctl", "--user", "is-enabled", "--quiet", linkUnitName).Run() == nil
	switch {
	case enabled && active:
		return "installed and running"
	case enabled:
		return "installed (not running)"
	default:
		return "not installed"
	}
}

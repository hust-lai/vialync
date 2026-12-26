//go:build windows

// link_autostart_windows.go implements `vialync link install/uninstall/autostart` on Windows.
//
// Windows uses the HKCU\Software\Microsoft\Windows\CurrentVersion\Run registry key for login autostart:
// on login the user session starts `vialync link` as a background process. Consistent with the tray
// autostart mechanism and scoped to the user session.
package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows/registry"
)

// linkAutostartValue is the name of the login autostart registry value (under the HKCU Run key).
const linkAutostartValue = "vialync-link"

// installLinkAutostart registers login autostart (writes to the Run registry key).
func installLinkAutostart() string {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Sprintf("failed to locate the executable (%v)", err)
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Run`, registry.SET_VALUE)
	if err != nil {
		return fmt.Sprintf("failed to open the Run registry key (%v)", err)
	}
	defer k.Close()
	if err := k.SetStringValue(linkAutostartValue, `"`+exe+`" link`); err != nil {
		return fmt.Sprintf("failed to write the registry (%v)", err)
	}
	return "Login autostart registered (vialync link will start at the next login)."
}

// removeLinkAutostart removes the login autostart registry entry.
func removeLinkAutostart() string {
	k, err := registry.OpenKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Run`, registry.SET_VALUE)
	if err != nil {
		return "No login autostart setting found."
	}
	defer k.Close()
	if err := k.DeleteValue(linkAutostartValue); err != nil {
		return "No login autostart setting found."
	}
	return "Removed the link login autostart."
}

// linkAutostartStatus reports whether login autostart is registered.
func linkAutostartStatus() string {
	k, err := registry.OpenKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Run`, registry.QUERY_VALUE)
	if err != nil {
		return "not installed"
	}
	defer k.Close()
	if _, _, err := k.GetStringValue(linkAutostartValue); err != nil {
		return "not installed"
	}
	return "installed (start at next login)"
}

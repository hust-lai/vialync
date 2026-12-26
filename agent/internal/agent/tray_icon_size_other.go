//go:build linux || darwin

package agent

// trayIconSize returns the target pixel size of the system tray small icon.
// Linux (Wayland/GTK status area) and macOS (NSStatusBar) tray small icons commonly use 16px,
// and our ICO includes a 16px hard-edge size, so it matches directly.
func trayIconSize() int { return 16 }

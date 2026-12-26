//go:build linux

// tray_companion_linux.go Platform-specific parts of the Linux tray companion process (phase D).
//
// It reuses the same menu/polling logic as Windows/macOS (see tray_companion.go); it only provides:
//   - hasGUI: Linux checks DISPLAY/WAYLAND_DISPLAY (see notify_linux.go)
//   - notifyViaCommand: use notify-send when there is no tray (see notify_linux.go)
//   - ensureAutostart: Linux login autostart is configured by install.sh
//     (XDG autostart / systemctl --user), nothing to handle here
package agent

// ensureAutostart Linux login autostart is handled by install.sh; the tray process does not need
// to register itself.
func ensureAutostart() {}

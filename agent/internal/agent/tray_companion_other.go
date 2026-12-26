//go:build !linux && !windows && !darwin

// tray_companion_other.go Stub implementation of the companion tray for non-desktop platforms.
// The companion tray in the two-process architecture is only provided on Linux/Windows/macOS;
// other platforms are a no-op.

package agent

import "github.com/hust-lai/vialync/core/log"

// RunTrayCompanion non-desktop platforms do not provide a companion tray.
func RunTrayCompanion() {
	log.Info("tray companion not supported on this platform")
}

// ensureAutostart non-desktop platforms need no login autostart.
func ensureAutostart() {}

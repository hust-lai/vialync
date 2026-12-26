//go:build !linux

// notify_gui.go Graphical-session detection and command notification for Windows/macOS (and other
// non-Linux platforms) (phase F0).
//
// hasGUI: on Windows/macOS the companion tray is started by login autostart, so the process is
// always in a user graphical session; always returns true. Other non-desktop platforms do not run
// the tray, and the return value does not affect the build.
// notifyViaCommand: desktop notifications on Windows/macOS always go through the tray
// ShowNotification; without a tray there is no generic command-line notification, so stay silent
// (the log is already recorded by logAndNotify).

package agent

// hasGUI non-Linux platforms are always considered to be in a graphical session.
func hasGUI() bool { return true }

// notifyViaCommand non-Linux platforms have no generic command-line notification, stay silent.
func notifyViaCommand(title, body string) {}

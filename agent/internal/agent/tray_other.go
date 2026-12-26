//go:build !linux && !windows && !darwin

// tray_other.go placeholder tray implementation for non-desktop platforms.
//
// Phase D/F0 target platforms are Linux/Windows/macOS; other platforms provide no tray,
// kept as no-op so existing builds still work. Desktop notifications still go through notify.go's notification routing.

package agent

import "sync/atomic"

// trayRunning is always false on non-desktop platforms (notifications directly go through the notifyViaCommand fallback).
var trayRunning atomic.Bool

// getTray has no tray on non-desktop platforms, returns nil.
func getTray() interface{ ShowNotification(string, string) } { return nil }

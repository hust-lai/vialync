//go:build !windows

package main

// startLinkServiceWatchdog is a no-op outside Windows: the link daemon is either a per-user process or a
// systemd service managed by systemctl, not an SCM service that can be restarted from here.
func startLinkServiceWatchdog() {}

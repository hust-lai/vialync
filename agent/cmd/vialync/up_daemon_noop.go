//go:build !linux && !darwin && !windows

package main

// maybeDaemonizeInteractive is a no-op on other uncommon platforms, where `vialync up` stays in the
// foreground as the daemon.
func maybeDaemonizeInteractive() {}

// maybeDaemonizeLink is a no-op on other uncommon platforms (keep the foreground behavior).
func maybeDaemonizeLink() bool { return false }

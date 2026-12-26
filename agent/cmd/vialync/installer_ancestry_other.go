//go:build !windows

package main

// startedByInstallerUninstaller is Windows-only (Inno Setup); elsewhere delegation never happens.
func startedByInstallerUninstaller() bool { return false }

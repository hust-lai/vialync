//go:build !windows

// service_other.go is the service management stub for non-Windows platforms.
// Linux uses systemd, macOS uses LaunchAgent/user processes, both managed elsewhere;
// this file only provides empty implementations to keep cross-platform builds working.

package main

// serviceName is only used on Windows; empty here.
const serviceName = ""

// InstallService is unavailable on non-Windows platforms.
func InstallService() error { return nil }

// StartService is unavailable on non-Windows platforms.
func StartService() error { return nil }

// RemoveService is unavailable on non-Windows platforms.
func RemoveService() error { return nil }

// ServiceInstalled returns false on non-Windows platforms.
func ServiceInstalled() (bool, error) { return false, nil }

// runServiceIfRequested does not enter service mode on non-Windows platforms.
func runServiceIfRequested() bool { return false }

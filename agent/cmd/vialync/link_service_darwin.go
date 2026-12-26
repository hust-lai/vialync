//go:build darwin

package main

// This file provides the link-service management symbols for the non-Linux, non-Windows platforms
// (darwin/others), where there is no system service backing for the link daemon — it stays a plain
// user-session daemon. These stubs exist so link.go and agent.go compile everywhere; they mirror the
// Runtime behavior of `vialync up`/`down` staying elevation-based on macOS.

// installLinkService / removeLinkService / linkServiceStatus are no-ops on macOS (no vialynclink service).
func installLinkService() string { return "此平台不支持" }
func removeLinkService() string  { return "此平台不支持" }
func linkServiceStatus() string  { return "连接服务状态：此平台不支持" }

// LinkServiceInstalled is never true on macOS (no vialynclink service).
func LinkServiceInstalled() (bool, error) { return false, nil }

// linkServiceRunning reports false on macOS.
func linkServiceRunning() bool { return false }

// waitForLinkServiceStopped always reports success on macOS (nothing to wait for).
func waitForLinkServiceStopped() bool { return true }

// startServiceNamed / stopServiceNamed are no-ops on macOS.
func startServiceNamed(_ string) error { return nil }
func stopServiceNamed(_ string) error  { return nil }

// runLinkServiceIfRequested is a no-op on macOS.
func runLinkServiceIfRequested() bool { return false }

// linkServiceUnitPath is Linux-only (systemd). Stub so agent.go compiles on macOS.
func linkServiceUnitPath() string { return "" }

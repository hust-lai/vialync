//go:build !windows

package main

// windowsUpdateReplace is a no-op off-Windows; the Linux/macOS update path replaces the binary directly (see
// update.go default branch) and restarts the systemd unit, so no helper is needed here. The function exists so
// the shared update.go can reference it (the call is guarded by runtime.GOOS=="windows" at runtime).
func windowsUpdateReplace(newBin, target string) string { return "" }

// ensureAgentRunningAfterUpdate is a no-op off-Windows: on Linux/macOS the update restarts the systemd unit /
// LaunchAgent, which is the authoritative lifecycle owner, so the CLI has nothing to reconcile.
func ensureAgentRunningAfterUpdate() {}

// purgeWindowsMachineData is a no-op off-Windows; the Windows purge path (agent.go) is runtime-guarded and only
// meaningful in the machine-level ProgramData layout that does not exist on Unix.
func purgeWindowsMachineData() []string { return nil }

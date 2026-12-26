//go:build !windows

// agent_running_other.go No-op SCM-service probe for non-Windows. On Linux the AgentProcessRunning
// fallback goes through systemdActiveCached; macOS has no equivalent service-state concept for the
// agent, so the tray relies solely on the PID file. This stub keeps the windows call site compiling.
package agent

// windowsServiceActiveCached reports false off-Windows; the branch is guarded by runtime.GOOS but
// the symbol must exist for the shared agent_running.go to compile on every platform.
func windowsServiceActiveCached() bool { return false }

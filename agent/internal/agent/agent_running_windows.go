//go:build windows

// agent_running_windows.go Windows implementation of the SCM-service liveness probe used by
// AgentProcessRunning. In system-service mode the core agent runs under the SCM as vialyncd
// (Session 0, before login), so the authoritative "is the agent up" signal is the service state —
// not the user-level PID file. Result is cached to avoid forking `sc query` on every tray poll.
package agent

import (
	"os/exec"
	"strings"
	"sync"
	"time"
)

// windowsServiceActive returns whether the vialyncd service exists and is currently RUNNING.
func windowsServiceActive() bool {
	out, err := exec.Command("sc", "query", "vialyncd").CombinedOutput()
	if err != nil {
		// sc returns non-zero and "does not exist" when the service is not registered.
		if strings.Contains(string(out), "does not exist") || strings.Contains(string(out), "FAILED") {
			return false
		}
		return false
	}
	return strings.Contains(string(out), "RUNNING")
}

var (
	winSvcMu    sync.Mutex
	winSvcOK    bool
	winSvcProbe time.Time
)

const winSvcTTL = 30 * time.Second

// windowsServiceActiveCached reports whether the vialyncd service is running, caching for winSvcTTL.
func windowsServiceActiveCached() bool {
	winSvcMu.Lock()
	defer winSvcMu.Unlock()
	if time.Since(winSvcProbe) < winSvcTTL {
		return winSvcOK
	}
	winSvcOK = windowsServiceActive()
	winSvcProbe = time.Now()
	return winSvcOK
}

// agent_running.go determines whether the core agent is running (for the tray to display the real
// status).
//
// In the two-process architecture, the core agent is a system-level service and the tray is a
// user-level companion process with independent lifecycles. The tray needs to sense whether the
// agent has gone offline, to truthfully show "stopped/running" instead of always showing "online".
package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hust-lai/vialync/core/transport"
)

// AgentProcessRunning determines whether the core agent is running.
// Preferentially checks agent.pid (written by `vialync up`); on Linux it additionally falls back
// to checking the systemd service, on Windows to the SCM-managed vialyncd service.
//
// On Windows the machine-level single-identity record can differ from the user-level path the tray's
// PID reader used historically, so both candidates are checked and the Windows service state is the
// authoritative source when the system service is installed.
func AgentProcessRunning() bool {
	if agentPIDAlive() {
		return true
	}
	switch runtime.GOOS {
	case "linux":
		// When the core agent runs as a system service, the pid file coexists with the service; the
		// fallback checks in one glance whether the service is active. Result is cached (P2-22) to
		// avoid forking systemctl every tray poll.
		return systemdActiveCached()
	case "windows":
		// When the core agent is installed as a system service (vialyncd) it runs in Session 0 under
		// SCM, and its agent.pid lives in the machine-level %ProgramData% dir. Unless the tray itself
		// reads exactly that path, it would never see the service and report a false "Stopped". The
		// authoritative check for service mode is the SCM state itself (cached to avoid forking sc).
		return windowsServiceActiveCached()
	}
	return false
}

// agentPIDAlive reads the agent PID file and checks whether the corresponding process is truly alive
// (PID file existence alone is not liveness — a stale PID after a crash must not report the agent as
// running, P2-21). The PID file's directory is the machine-level config dir on Windows and the
// per-user dir on Unix; we probe both the historical user path and the machine path so the tray keeps
// reporting correctly whether the agent wrote the old user-level file or (in system-service mode) the
// %ProgramData% one. Platform-specific liveness check lives in pidProcessAlive.
func agentPIDAlive() bool {
	// Machine-level path first: in system-service mode on Windows (and as the canonical location
	// everywhere), the agent writes agent.pid here.
	if dir, err := transport.MachineConfigDir(); err == nil {
		if path := filepath.Join(dir, "agent.pid"); pidFileAlive(path) {
			return true
		}
	}

	// Historical per-user fallback (~/.vialync/agent.pid on Unix, %LOCALAPPDATA%\vialync on Windows)
	// so a legacy per-user agent still reads as running.
	if home, err := os.UserHomeDir(); err == nil {
		path := filepath.Join(home, ".vialync", "agent.pid")
		// Windows may map the old location under AppData\Local\vialync too; try the modern one.
		if runtime.GOOS == "windows" {
			if v := os.Getenv("LOCALAPPDATA"); v != "" {
				alt := filepath.Join(v, "vialync", "agent.pid")
				if pidFileAlive(alt) {
					return true
				}
			}
			path = filepath.Join(home, ".vialync", "agent.pid")
		}
		if pidFileAlive(path) {
			return true
		}
	}

	return false
}

func pidFileAlive(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return false
	}
	return pidProcessAlive(pid)
}

// systemd service liveness probe cache. When the agent is down, the tray polls AgentProcessRunning
// every 2s; exec'ing `systemctl is-active` every time would fork a child process forever (P2-22).
// The probe result is cached for systemdTTL so the subprocess is spawned at most once per window.
var (
	systemdMu    sync.Mutex
	systemdOK    bool
	systemdProbe time.Time
)

const systemdTTL = 30 * time.Second

// systemdActiveCached probes whether the systemd service is active, caching the result for systemdTTL.
// Process liveness goes through agentPIDAlive (cheap); this service-state probe is only used when the PID
// is not found.
func systemdActiveCached() bool {
	systemdMu.Lock()
	defer systemdMu.Unlock()
	if time.Since(systemdProbe) < systemdTTL {
		return systemdOK
	}
	systemdOK = exec.Command("systemctl", "is-active", "--quiet", "vialyncd").Run() == nil
	systemdProbe = time.Now()
	return systemdOK
}

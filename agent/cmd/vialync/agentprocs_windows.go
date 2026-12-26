//go:build windows

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// splitWindowsArgs splits a Win32_Process CommandLine into argv, honoring double-quoted executable
// paths (e.g. `"C:\Program Files\Vialync\vialync.exe" up`).
func splitWindowsArgs(cmd string) []string {
	var args []string
	var b strings.Builder
	inQuote := false
	flush := func() {
		if b.Len() > 0 {
			args = append(args, b.String())
			b.Reset()
		}
	}
	for _, r := range cmd {
		switch r {
		case '"':
			inQuote = !inQuote
		case ' ', '\t':
			if inQuote {
				b.WriteRune(r)
			} else {
				flush()
			}
		default:
			b.WriteRune(r)
		}
	}
	flush()
	return args
}

// isVialyncAgentPID reports whether pid is currently a vialync CORE agent process on this host.
// The PID file must point at an actual `up`/`agent` process; a stale PID reused by an unrelated
// program or a vialync companion (`tray`/`link`) must not block starting the core agent.
func isVialyncAgentPID(pid int) bool {
	if pid <= 0 || pid == os.Getpid() {
		return false
	}
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
		fmt.Sprintf(`$p = Get-CimInstance Win32_Process -Filter "ProcessId=%d"; if ($p) { $p.CommandLine }`, pid)).Output()
	if err == nil {
		cmd := strings.TrimSpace(string(out))
		if cmd == "" {
			return false
		}
		return isVialyncAgentArgs(splitWindowsArgs(cmd))
	}
	// If PowerShell/WMI is unavailable, fall back to the image-name probe so we do not accidentally
	// drop a live agent's PID file on a locked-down host.
	return processIsVialyncAgentName(pid)
}

// vialyncAgentPIDs returns the PIDs of currently running vialync CORE agents (the `vialync up` / vialyncd
// service), excluding our own process. The unified binary runs every subcommand under the same image name, so
// it reads Win32_Process CommandLine to tell the agent (`up`/`agent`) apart from the tray (`tray`) and the
// connection-reuse link daemon (`link`). Returns nil if PowerShell is unavailable, so it degrades safely.
func vialyncAgentPIDs() []int {
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
		`Get-CimInstance Win32_Process -Filter "Name like '%vialync%'" | Select-Object ProcessId,CommandLine | ConvertTo-Json -Compress`).Output()
	if err != nil {
		return nil
	}
	trim := strings.TrimSpace(string(out))
	if trim == "" {
		return nil
	}
	// ConvertTo-Json emits a bare object for a single match and an array for many; normalize to an array.
	if !strings.HasPrefix(trim, "[") {
		trim = "[" + trim + "]"
	}
	var procs []struct {
		ProcessID   int    `json:"ProcessId"`
		CommandLine string `json:"CommandLine"`
	}
	if err := json.Unmarshal([]byte(trim), &procs); err != nil {
		return nil
	}
	var pids []int
	for _, p := range procs {
		if p.ProcessID <= 0 || p.ProcessID == os.Getpid() {
			continue
		}
		if !isVialyncAgentArgs(splitWindowsArgs(p.CommandLine)) {
			continue
		}
		pids = append(pids, p.ProcessID)
	}
	return pids
}

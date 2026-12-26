//go:build !windows

package main

import (
	"fmt"
	"os"
	"strings"
)

// processIsVialyncAgentName reports whether the process for pid is a vialync agent process (P2-14).
// Before SIGTERM/taskkill we verify the process is actually ours, so a stale PID file whose PID has been
// reused by an unrelated process cannot lead us to kill an innocent program. On Linux we inspect
// /proc/<pid>/cmdline|comm|exe and accept any of them naming a vialync binary (matches vialync,
// vialync-agent and the vialyncd service). A PID with no readable /proc entry is treated as not-agents,
// so the caller just clears the stale PID file instead of signaling anything.
func processIsVialyncAgentName(pid int) bool {
	if pid <= 0 {
		return false
	}
	for _, name := range []string{
		fmt.Sprintf("/proc/%d/cmdline", pid),
		fmt.Sprintf("/proc/%d/comm", pid),
		fmt.Sprintf("/proc/%d/exe", pid),
	} {
		data, err := os.Readlink(name) // /proc/<pid>/exe is a symlink; other files fall back to ReadFile below
		if err != nil {
			var b []byte
			b, err = os.ReadFile(name)
			if err != nil {
				continue
			}
			data = string(b)
		}
		if strings.Contains(data, "vialync") {
			return true
		}
	}
	return false
}

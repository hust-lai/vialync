//go:build linux

// agent_port_linux.go Precise UDP-port holder recovery for the agent's tunnel listener (Linux).
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// killStaleAgentByPort terminates only the vialync agent process(es) holding the given UDP port, so a
// starting agent can reclaim a leftover port WITHOUT blind-killing whatever else shares it. A blind
// `fuser -k <port>/udp` could take down unrelated services (e.g. tailscale) or, worse, the peer in a
// two-agent port fight — the cause of the endless mutual-SIGKILL crash loop. Returns true when at least
// one vialync holder was killed. Non-Linux returns false (see agent_port_other.go).
func killStaleAgentByPort(port string) bool {
	pids := udpPortOwnerPIDs(port)
	if len(pids) == 0 {
		return false
	}
	exe, err := os.Executable()
	if err != nil {
		exe = "vialync"
	}
	oursBase := strings.TrimSuffix(filepath.Base(exe), " (deleted)")

	var stale []int
	for _, p := range pids {
		// P3-75: only kill a holder that is (a) our binary's base name AND (b) owned by our effective user, so
		// a same-named binary run by another user is never signaled.
		if isOurBinaryPID(p, oursBase) && isSameOwnerPID(p) {
			_ = syscall.Kill(p, syscall.SIGTERM)
			stale = append(stale, p)
		}
	}
	if len(stale) == 0 {
		return false // holders are not vialync (e.g. another service) — do not touch them
	}
	// P3-75: give the stale holder time to clean up and exit to disk (grace period), then force-kill.
	time.Sleep(1500 * time.Millisecond)
	for _, p := range stale {
		_ = syscall.Kill(p, syscall.SIGKILL)
	}
	return true
}

// isSameOwnerPID reports whether the given PID's process owner is the current effective user. This keeps
// killStaleAgentByPort from ever signaling a same-named binary owned by another user (P3-75).
func isSameOwnerPID(pid int) bool {
	fi, err := os.Stat(fmt.Sprintf("/proc/%d", pid))
	if err != nil {
		return false
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid) == os.Geteuid()
	}
	return false
}

// isOurBinaryPID reports whether the given PID's executable base name matches the running vialync binary,
// i.e. the holder is (a stale) vialync agent rather than an unrelated process.
func isOurBinaryPID(pid int, expectedBase string) bool {
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return false
	}
	// a deleted-but-running binary shows "... (deleted)"; the base name (vialync) is what we match.
	base := strings.TrimSuffix(filepath.Base(exe), " (deleted)")
	return base == expectedBase
}

// udpPortOwnerPIDs returns the PIDs whose UDP sockets are bound to the given decimal port, by correlating
// /proc/net/udp[6] socket inodes with /proc/<pid>/fd "socket:[inode]" symlinks. No external tools required.
func udpPortOwnerPIDs(port string) []int {
	want, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil
	}
	inodes := map[string]bool{}
	for _, netfile := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		data, err := os.ReadFile(netfile)
		if err != nil {
			continue
		}
		lines := strings.Split(string(data), "\n")
		for _, line := range lines[1:] {
			fields := strings.Fields(line)
			if len(fields) < 10 {
				continue
			}
			la := fields[1] // "HEXIP:HEXPORT"
			colon := strings.LastIndexByte(la, ':')
			lp, perr := strconv.ParseUint(la[colon+1:], 16, 16)
			if perr != nil || lp != want {
				continue
			}
			if inode := fields[9]; inode != "0" {
				inodes[inode] = true
			}
		}
	}
	if len(inodes) == 0 {
		return nil
	}

	pids := map[int]bool{}
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		pid, perr := strconv.Atoi(e.Name())
		if perr != nil {
			continue
		}
		fds, ferr := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
		if ferr != nil {
			continue
		}
		for _, fd := range fds {
			link, lerr := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", pid, fd.Name()))
			if lerr != nil {
				continue
			}
			if strings.HasPrefix(link, "socket:[") && len(link) > 8 && link[len(link)-1] == ']' {
				if inodes[link[8:len(link)-1]] {
					pids[pid] = true
				}
			}
		}
	}
	out := make([]int, 0, len(pids))
	for p := range pids {
		out = append(out, p)
	}
	return out
}

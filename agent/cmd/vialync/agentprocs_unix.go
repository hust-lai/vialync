//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func readProcArgs(pid int) ([]string, bool) {
	cmd, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cmdline"))
	if err != nil {
		return nil, false
	}
	// A zombie/exiting process has an empty cmdline: treat it as not a live agent.
	if len(cmd) == 0 {
		return nil, false
	}
	return strings.Split(strings.TrimRight(string(cmd), "\x00"), "\x00"), true
}

// isVialyncAgentPID reports whether pid is currently a vialync CORE agent process on this host.
// Unlike pidAlive it also verifies the process identity from /proc/<pid>/cmdline, so a stale PID
// file whose PID was reused by an unrelated program (or a zombie) is not mistaken for an agent.
func isVialyncAgentPID(pid int) bool {
	if pid <= 0 || pid == os.Getpid() {
		return false
	}
	args, ok := readProcArgs(pid)
	if !ok {
		return false
	}
	return isVialyncAgentArgs(args)
}

// vialyncAgentPIDs returns the PIDs of currently running vialync CORE agents (the `vialync up` process / the
// vialyncd service), excluding our own process. It scans /proc instead of trusting the agent PID file, so it
// still finds an agent whose PID file is missing/stale — the exact gap that let a reinstall end up with two
// live agents sharing the same identity/code. The tray (`vialync tray`) and connection-reuse link daemon
// (`vialync link`) are NOT counted: their argv[1] subcommand differs, so a running tray/link never blocks
// starting the agent nor triggers an uninstall abort.
func vialyncAgentPIDs() []int {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []int
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		if pid == os.Getpid() {
			continue // never count ourselves as "another running agent"
		}
		args, ok := readProcArgs(pid)
		if !ok || !isVialyncAgentArgs(args) {
			continue
		}
		out = append(out, pid)
	}
	return out
}

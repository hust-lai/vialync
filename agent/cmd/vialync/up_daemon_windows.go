//go:build windows

// up_daemon_windows.go makes `vialync up` non-blocking on Windows too, matching `tailscale up`: when run
// from an interactive terminal (PowerShell/CMD), start the agent as a hidden detached background process
// and return to the prompt immediately. This does not affect the double-click install flow (a separate
// runWindowsDefault path that launches the tray), and the tray-spawned agent already runs with null stdio
// so it is never a TTY and is just left in place.

package main

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

// maybeDaemonizeLink is a no-op on Windows: the connection daemon is the SYSTEM service `vialynclink`,
// started/stopped through `vialync up` / `vialync down`, so a foreground `vialync link` is never the normal
// path there (and when the service is already up, `vialync link` reports that and returns).
func maybeDaemonizeLink() bool { return false }

// maybeDaemonizeInteractive backgrounds `vialync up` when invoked from an interactive terminal. It is a
// no-op (keep running in the foreground as the daemon) when:
//   - launched detached with null stdio (the tray's hidden spawnAgent), which has no controlling TTY, or
//   - re-executed as the detached background child (VIALYNC_UP_DAEMON=1).
func maybeDaemonizeInteractive() {
	if !terminalStdin() {
		return
	}
	if os.Getenv("VIALYNC_UP_DAEMON") == "1" {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	logFile, err := openAgentLog()
	if err != nil {
		return
	}
	// Re-exec ourselves (same args) as a hidden, detached background process with stdout/stderr redirected
	// to a log file, then return to the prompt.
	cmd := exec.Command(exe, os.Args[1:]...)
	cmd.Env = append(os.Environ(), "VIALYNC_UP_DAEMON=1")
	cmd.Stdin = nil
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	// DETACHED_PROCESS | CREATE_NO_WINDOW: no new console window, fully independent of this terminal.
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: winDetachedProcess | winCreateNoWindow}
	if err := cmd.Start(); err != nil {
		return
	}
	_ = logFile.Close() // the child holds its own dup; drop the parent's copy so no handle leaks here
	_ = cmd.Process.Release()
	fmt.Printf("代理正在后台启动（日志：%s）\n", logFile.Name())
	os.Exit(0)
}

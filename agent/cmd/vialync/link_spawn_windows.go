//go:build windows

// link_spawn_windows.go starts the link daemon on Windows as a fully detached background process.
//
// Context: `vialync ssh` is usually invoked by the user's system `ssh` as a short-lived ProxyCommand.
// If the link daemon were spawned as a plain child, it would inherit the caller's stdio (in ProxyCommand
// mode stdout/stdin carry the SSH data stream) and, without any separation flags, would be tied to the
// short-lived process that launched it — so it would never survive to be reused by the next ssh, and every
// connection would fall back to a standalone punch/relay. To make the reuse daemon persist across ssh
// invocations it must start its own detached, hidden process with stdio redirected to a log file, exactly
// like the `vialync up` daemon (up_daemon_windows.go) and the tray (launchTrayDetached).
package main

import (
	"os"
	"os/exec"
	"syscall"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/log"
)

// Windows process-creation flags used to detach background daemons (syscall.SysProcAttr.CreationFlags).
const (
	winDetachedProcess       = 0x00000008 // DETACHED_PROCESS: no console, fully independent of the caller
	winCreateNewProcessGroup = 0x00000200 // CREATE_NEW_PROCESS_GROUP
	winCreateNoWindow        = 0x08000000 // CREATE_NO_WINDOW
)

func spawnLinkBackground() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	logFile := func() *os.File {
		f, err := openAgentLog()
		if err == nil {
			return f
		}
		// Never inherit the caller's stdio (in ProxyCommand mode these carry the SSH data stream).
		// Redirect to the Windows null device instead so the daemon still starts detached and clean.
		nul, _ := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
		return nul
	}()
	// DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW: no new console window, fully independent of the
	// spawning process and of any terminal, so it keeps running after the `ssh` ProxyCommand exits (CREATE_NO_WINDOW
	// also keeps a stray console from flashing on the user's screen every time a cold start spawns the daemon).
	// Redirect stdio to a log file instead of inheriting the caller's pipes (which, in ProxyCommand
	// mode, are the SSH data stream): the daemon must never write onto those.
	cmd := exec.Command(exe, "link")
	cmd.Stdin = nil
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: winDetachedProcess | winCreateNewProcessGroup | winCreateNoWindow}
	if err := cmd.Start(); err != nil {
		log.Warn("spawn link background failed", zap.String("error", err.Error()))
		return
	}
	_ = logFile.Close() // the child holds its own dup; drop the parent's copy so no handle leaks here
	_ = cmd.Process.Release()
}

// spawnLinkBackgroundInteractive cold-starts the link daemon on controller demand. Windows has no Linux-style
// system-root-managed daemon (the CLI runs against the shared machine store unprivileged), so this is the same
// detached spawn as the passive path — there is nothing to elevate for the controller itself.
func spawnLinkBackgroundInteractive() {
	spawnLinkBackground()
}

//go:build !windows

package main

import (
	"os"
	"os/exec"
	"syscall"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/log"
)

// spawnLinkBackground starts the link daemon as a detached background process (not via a system
// service), so it can be pulled up right after login. Setsid detaches it from the controlling terminal,
// so it keeps running after the launching process/terminal exits and can be reused by later ssh/sftp
// commands instead of every invocation falling back to a standalone punch/relay.
func spawnLinkBackground() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	// In Linux system machine mode the daemon MUST run as root (it reads the root-owned /var/lib/vialync
	// identity and writes the machine /var/lib/vialync link.info). A non-root CLI cannot write that root log
	// dir, so for the elevated spawn redirect the root daemon's stdio to /dev/null instead (its real
	// diagnostics go to the machine log via the logging package). Run with `sudo -n` (non-interactive): the
	// common path is that the root agent already warmed the daemon at boot; a truly-cold non-interactive
	// start only succeeds with passwordless sudo, otherwise the CLI surfaces a clear hint. An already-root
	// caller (the agent) spawns directly.
	if linkDaemonNeedsRoot() && os.Geteuid() != 0 {
		nul, _ := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
		if nul == nil {
			return
		}
		cmd := exec.Command("sudo", "-n", exe, "link")
		cmd.Stdin = nil
		cmd.Stdout = nul
		cmd.Stderr = nul
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := cmd.Start(); err != nil {
			log.Warn("spawn root link background failed", zap.String("error", err.Error()))
			return
		}
		_ = nul.Close()
		_ = cmd.Process.Release()
		return
	}
	logFile, err := openAgentLog()
	if err != nil {
		return
	}
	cmd := exec.Command(exe, "link")
	cmd.Stdin = nil
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		log.Warn("spawn link background failed", zap.String("error", err.Error()))
		return
	}
	_ = logFile.Close() // the child holds its own dup; drop the parent's copy so no fd leaks here
	_ = cmd.Process.Release()
}

// spawnLinkBackgroundInteractive cold-starts the link daemon on controller demand (ssh/sftp/scp/forward).
// Unlike spawnLinkBackground — which is used by agent boot and login autostart and must never prompt — this
// variant MAY prompt for the sudo password ONCE on a genuine cold start in Linux system mode, so the user
// is not left to run `sudo vialync link` by hand (做法B). It stays non-interactive (`sudo -n`) when there is
// no controlling terminal (e.g. invoked as an ssh ProxyCommand), because a hidden process has nothing to
// prompt on and must not corrupt the SSH data stream.
func spawnLinkBackgroundInteractive() {
	if !linkDaemonNeedsRoot() || os.Geteuid() == 0 {
		// Not system root-managed, or already root: the plain detached spawn is sufficient.
		spawnLinkBackground()
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	if !terminalStdin() {
		// No tty (ProxyCommand / headless): passwordless-only attempt, same as the passive spawn.
		spawnLinkBackground()
		return
	}
	// Interactive cold start: `sudo -b` stays attached to our terminal long enough to read the password
	// (prompt shown to stderr, password read from stdin), then runs the root `vialync link` daemon in the
	// background and returns immediately. The backgrounded daemon's own stdio is redirected to /dev/null by
	// -b; its real diagnostics go to the machine log via the logging package.
	cmd := exec.Command("sudo", "-b", exe, "link")
	cmd.Stdin = os.Stdin
	cmd.Stdout = nil // background daemon output → /dev/null
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		log.Warn("interactive root link spawn failed", zap.String("error", err.Error()))
		return
	}
}

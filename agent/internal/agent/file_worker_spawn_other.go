//go:build !windows

// file_worker_spawn_other.go launches the user-context file worker on Unix.
//
// The worker is detached into its own session so a tray restart (or the tray exiting) does not take it down;
// it exits on its own after fileWorkerIdleTimeout.

package agent

import (
	"os/exec"
	"syscall"
)

// spawnFileWorkerProcess launches `<exe> file-worker` in a new session.
func spawnFileWorkerProcess(exe string) error {
	cmd := exec.Command(exe, "file-worker")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	// Reap the worker when it finally exits (it lives up to fileWorkerIdleTimeout). Release alone would leave a
	// zombie for the tray's entire lifetime — one per failed/expired spawn, which is what accumulated in ps.
	go func() { _ = cmd.Wait() }()
	return nil
}

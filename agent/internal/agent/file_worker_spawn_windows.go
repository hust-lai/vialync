//go:build windows

// file_worker_spawn_windows.go launches the user-context file worker on Windows.
//
// The tray (a user process) starts it with CREATE_NO_WINDOW so no console flashes on login; the worker's
// named pipe is then reachable by the SYSTEM agent service through its DACL.

package agent

import (
	"os/exec"
	"syscall"
)

// spawnFileWorkerProcess launches `<exe> file-worker` detached from the caller.
func spawnFileWorkerProcess(exe string) error {
	cmd := exec.Command(exe, "file-worker")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	// Reap the worker when it exits, otherwise every spawn attempt leaves a zombie process behind.
	go func() { _ = cmd.Wait() }()
	return nil
}

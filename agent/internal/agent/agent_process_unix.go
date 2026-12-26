//go:build !windows

package agent

import (
	"errors"
	"os"
	"syscall"
)

// pidProcessAlive reports whether the process for the given PID is truly alive (non-Windows): probes by
// sending signal 0 to the process.
func pidProcessAlive(pid int) bool {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	err = proc.Signal(syscall.Signal(0))
	if err == nil {
		return true
	}
	// P3-98: EPERM means the process exists but belongs to another user (e.g. a root agent probed by a
	// normal user's tray process) — it is still alive, not "not running". Only ESRCH (no such process)
	// means it is really gone.
	return errors.Is(err, syscall.EPERM)
}

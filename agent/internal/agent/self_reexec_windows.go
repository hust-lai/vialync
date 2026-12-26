//go:build windows

package agent

import (
	"os"
	"os/exec"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/log"
)

// reexecSelf starts the (updated) executable and exits, because Windows cannot replace a running image in place.
// The new tray re-registers its icon; the old one disappears with this process. It returns only when the spawn
// failed, in which case the caller keeps serving with the code it already loaded.
func reexecSelf(exe string) {
	log.Info("tray: binary replaced on disk, restarting to load the new version", zap.String("exe", exe))
	// Clear the single-instance record first: the successor must not see the OLD tray (still alive for a few
	// milliseconds) in tray.pid, decide "another tray is already running" and exit — that would leave no icon at all.
	// It writes its own pid at startup, and the old process no longer removes a record it does not own.
	_ = os.Remove(trayPidPath())
	cmd := exec.Command(exe, os.Args[1:]...)
	if err := cmd.Start(); err != nil {
		log.Warn("tray: self-restart failed; relaunch the tray to load the new version", zap.Error(err))
		return
	}
	os.Exit(0)
}

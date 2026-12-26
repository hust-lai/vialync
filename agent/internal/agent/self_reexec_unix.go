//go:build linux || darwin

package agent

import (
	"os"
	"syscall"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/log"
)

// reexecSelf replaces this process's image with the (updated) binary on disk, keeping the same pid and arguments so
// the desktop session, autostart entry and running tray widgets all pick up the new build. It returns only when the
// exec failed, in which case the caller keeps serving with the code it already loaded.
func reexecSelf(exe string) {
	log.Info("tray: binary replaced on disk, restarting to load the new version", zap.String("exe", exe))
	if err := syscall.Exec(exe, os.Args, os.Environ()); err != nil {
		log.Warn("tray: self-restart failed; relaunch the tray to load the new version", zap.Error(err))
	}
}

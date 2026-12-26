//go:build linux

package agent

import (
	"os"
	"path/filepath"
	"syscall"

	"github.com/hust-lai/vialync/core/log"
)

// initTrayLog opens ~/.vialync/tray.log only after this process has dropped to the desktop UID.
// O_NOFOLLOW plus owner/mode checks prevent a pre-existing symlink or group/world-writable file
// from turning the root coordinator's old log redirection into a privileged path attack.
func initTrayLog() {
	uid := os.Getuid()
	home := UserHomeDir()
	if home == "" {
		return
	}
	dir := filepath.Join(home, ".vialync")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return
	}
	if err := checkOwnedDir(dir, uid); err != nil {
		return
	}
	path := filepath.Join(dir, "tray.log")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); !ok || int(sys.Uid) != uid || st.Mode().Perm()&0077 != 0 {
		_ = f.Close()
		return
	}
	_ = log.InitFile(path)
}

//go:build !windows

package agent

import (
	"os"

	"github.com/hust-lai/vialync/core/transport"
)

// hardenControlDirAcl keeps the <state>/control IPC directory owner-only in system machine mode. It used to be
// 0733 so any local user (the non-admin tray) could signal the root agent; that also let ANY local user write
// exit-request / rotate-key and stop the machine-wide agent (P3). Machine-level control now requires root/admin
// (`sudo vialync down`); the non-admin tray only exits itself. Portable per-user mode is unchanged.
func hardenControlDirAcl(dir string) {
	if !transport.SystemMachineMode() {
		return
	}
	// Best-effort: a non-root caller (the tray runs this on its own path) cannot chmod a root-owned directory,
	// which is fine — the agent creates and hardens it as root at startup.
	_ = os.Chmod(dir, 0700)
}

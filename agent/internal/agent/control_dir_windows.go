//go:build windows

package agent

import (
	"os/exec"
	"path/filepath"
	"strings"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/log"
	"github.com/hust-lai/vialync/core/transport"
)

// hardenControlDirAcl keeps the <state>/control IPC directory restricted to the agent's own account
// (SYSTEM/Administrators). Previously it granted Users Modify so a non-admin tray could drop exit/rotate/
// disconnect files — but that also let ANY local user stop the machine-wide agent or disconnect sessions (P3).
// Machine-level control now requires an administrator (via `vialync down` / the link daemon); the non-admin
// tray only exits itself. Best-effort and idempotent.
func hardenControlDirAcl(dir string) {
	if dir == "" {
		return
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	// Remove any explicit Users grant left by an older version.
	if out, err := exec.Command("icacls", dir, "/remove:g", "Users", "/T", "/C").CombinedOutput(); err != nil {
		lower := strings.ToLower(string(out))
		// A fresh install has no legacy grant; icacls reports "No mapping between account names..." which is
		// expected and must not produce a warning on every start.
		if !strings.Contains(lower, "no mapping") && !strings.Contains(string(out), "找不到") {
			log.Warn("failed to remove legacy control-dir Users grant",
				zap.String("dir", dir), zap.Error(err), zap.ByteString("icacls_out", out))
		}
	}
	// Replace the DACL with the private one (SYSTEM/Administrators + owner). Relying on the parent's
	// inheritance is not enough on its own: %ProgramData% also grants Users "create files/write data", which
	// reached this directory and let ordinary users drop control requests. In system mode the owner is
	// Administrators (users excluded); a portable install's owner is the user, who keeps control.
	transport.ProtectPrivateDir(dir)
}

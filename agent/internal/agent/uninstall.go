// uninstall.go Cross-platform shared logic for `vialync uninstall` (phase I, release engineering).
//
// The uninstall flow is orchestrated by `vialync uninstall` in cmd/vialync:
//   1. Stop and delete the systemd service (Linux, see main.go)
//   2. Clean up the tray login autostart on each platform (this file + uninstall_*.go, the inverse
//      of install.sh/ensureAutostart)
//   3. Delete the binary itself (see main.go)
//   4. Delete the whole data root by default (PurgeVialyncDirs) — config/Access Key/session logs AND the
//      machine identity store. The device code is a pure function of the hardware OS install id
//      (core/transport.MachineID), so a reinstall reproduces the same code without keeping anything on disk;
//      `-keep` skips this deletion. Nothing is left behind.
//
// Each platform only needs to provide two small functions:
//   - extraHomes(): extra sources of candidate home directories (e.g. scan /home/* on Linux as root)
//   - uninstallAutostart(): clean up that platform's tray autostart, returning the list of items
//     cleaned

package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/log"
)

// VialyncDir returns the vialync data directory under the given home (~/.vialync).
func VialyncDir(home string) string {
	return filepath.Join(home, ".vialync")
}

// CandidateHomes returns the home directories that may need cleaning:
// the current user's home + per-platform extra candidates (e.g. scanning /root and /home/* when
// running as root on Linux, because install.sh installs via sudo so the tray/config files live in
// the sudoed user's directory).
func CandidateHomes() []string {
	var homes []string
	if h, err := os.UserHomeDir(); err == nil {
		homes = append(homes, h)
	}
	homes = append(homes, extraHomes()...)

	// dedupe
	seen := map[string]bool{}
	var out []string
	for _, h := range homes {
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// PurgeVialyncDirs deletes the config/Access Key/session logs under all candidate homes (~/.vialync), plus on
// Linux the system-level machine root when the host is in system single-identity mode. Returns the list of
// deleted paths. The whole machine data root is removed (identity included); the device code is redriven from
// the hardware OS install id on a reinstall, so nothing needs to survive an uninstall.
func PurgeVialyncDirs() []string {
	var removed []string
	for _, h := range CandidateHomes() {
		dir := VialyncDir(h)
		if _, err := os.Stat(dir); err != nil {
			continue
		}
		if err := os.RemoveAll(dir); err == nil {
			removed = append(removed, dir)
		}
	}
	if sysRoot := systemDataRootForPurge(); sysRoot != "" {
		removed = append(removed, purgeSystemDataRoot(sysRoot)...)
	}
	return removed
}

// purgeSystemDataRoot removes EVERYTHING under the system data root (config, logs, and the machine identity
// store). The device code is a pure function of the hardware OS install id, so a reinstall reproduces the same
// code without keeping anything on disk. Returns the removed paths.
func purgeSystemDataRoot(root string) []string {
	// P2-9: RemoveAll on an operator-supplied VIALYNC_DATA_DIR is catastrophic if it points at /var/lib or a
	// home directory. Only purge a directory that is clearly vialync's own data root.
	if !safePurgeRoot(root) {
		log.Error("refusing to purge an unexpected data root (not a vialync directory)", zap.String("root", root))
		return nil
	}
	var removed []string
	if err := os.RemoveAll(root); err == nil {
		removed = append(removed, root)
	}
	return removed
}

// safePurgeRoot reports whether root looks like vialync's own data directory and is at least two path
// segments deep (so "/", "/var", "/var/lib", "C:\\" or a bare name can never be RemoveAll'd).
func safePurgeRoot(root string) bool {
	clean := filepath.Clean(root)
	if clean == "." || clean == ".." || clean == string(filepath.Separator) {
		return false
	}
	base := strings.ToLower(filepath.Base(clean))
	if base != "vialync" && !strings.HasPrefix(base, "vialync-") {
		return false
	}
	parent := filepath.Dir(clean)
	return parent != "." && parent != string(filepath.Separator)
}

// systemDataRootForPurge returns the system-level machine data root to purge on Linux (where the whole machine
// is one identity under /var/lib/vialync), or "" when this host is not in system mode. An explicit
// VIALYNC_DATA_DIR override targets that directory instead; macOS/other always returns "" (per-user, handled by
// the per-home loop).
func systemDataRootForPurge() string {
	if root := os.Getenv("VIALYNC_DATA_DIR"); root != "" {
		return root
	}
	if runtime.GOOS != "linux" {
		return ""
	}
	return "/var/lib/vialync"
}

// UninstallAutostart cleans up the tray login autostart on each platform, returning the list of
// items cleaned.
func UninstallAutostart() []string {
	return uninstallAutostart()
}

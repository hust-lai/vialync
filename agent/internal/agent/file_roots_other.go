//go:build !windows

// file_roots_other.go Linux/macOS file-access policy tables: which roots the automatic read-all policy
// covers, and the built-in system locations client paths may never reach.

package agent

import (
	"os"
	"path/filepath"
	"strings"
)

// autoReadAllRoots returns a READ-ONLY "/" root plus the user's home directory. The home root is a subset of
// "/" but it is kept as its own entry because it is the natural landing page for a file browser; the merged
// list de-duplicates it when the home directory cannot be resolved.
func autoReadAllRoots() []FileRootConfig {
	out := []FileRootConfig{{RootID: "root", Path: "/", DisplayName: "根目录"}}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		out = append(out, FileRootConfig{RootID: "home", Path: home, DisplayName: "主目录", UserScoped: true, FromHome: true, HomeRel: "."})
	}
	return out
}

// builtinDenyPaths is the Unix exclusion list: kernel/pseudo file systems, the boot partition, the system
// configuration tree, this agent's machine data directories, and the per-user data directory (~/.vialync, which
// holds the config and Access Key on a per-user install). Without the per-user entry a read-all root would expose
// the device's own credentials (AGENT-P2-03).
//
// The platform-specific extra locations (macOS Application Support) come from platformDenyExtras, so the base
// list stays shared and testable.
func builtinDenyPaths() []string {
	paths := []string{
		"/proc", "/sys", "/dev", "/run", "/boot", "/etc",
		"/var/lib/vialync", "/var/log/vialync",
	}
	home := ""
	if h, err := os.UserHomeDir(); err == nil {
		home = strings.TrimSpace(h)
	}
	if home != "" {
		paths = append(paths, filepath.Join(home, ".vialync"))
	}
	return append(paths, platformDenyExtras(home)...)
}

//go:build darwin

// file_roots_darwin.go macOS-specific deny paths. macOS keeps application data in
// ~/Library/Application Support, so the per-user agent directory there must be excluded in addition to the
// shared Unix entries and ~/.vialync.

package agent

import "path/filepath"

// platformDenyExtras returns the macOS-only excluded locations under the given home directory.
func platformDenyExtras(home string) []string {
	if home == "" {
		return nil
	}
	return []string{filepath.Join(home, "Library", "Application Support", "vialync")}
}

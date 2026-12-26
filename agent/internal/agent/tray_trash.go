//go:build linux || windows || darwin

// tray_trash.go: the tray-side "回收站" menu — the graphical counterpart of `vialync files trash list|restore`.
//
// Only writable roots have a recycle bin (read-only roots never accept deletes), so the menu rows come from the
// roots that opted into writing. Listing is a read-only walk of the agent-side trash directory and restoring uses
// exactly the same helper as the CLI, so the two entry points cannot drift. The rows are part of the menu
// structure, so stateKey() folds in a trash fingerprint: a deletion or a restore rebuilds the menu.

package agent

import (
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/hust-lai/vialync/core/config"
)

// trayTrashMenuMax caps how many recycle-bin rows the tray shows; the rest stay reachable through
// `vialync files trash list`.
const trayTrashMenuMax = 8

// trayTrashEntry is one restorable entry shown in the tray's 回收站 submenu.
type trayTrashEntry struct {
	RootName    string
	RootPath    string
	Path        string // original relative path inside the root
	Entry       string // opaque id for RestoreTrashEntry
	DeletedUnix int64
}

// writableRoots returns the authorized folders that allow writes; only they have a recycle bin.
func writableRoots(cfg *config.Config) []config.FileRoot {
	if cfg == nil {
		return nil
	}
	out := make([]config.FileRoot, 0, len(cfg.FileRoots))
	for _, r := range cfg.FileRoots {
		if r.ReadWrite && r.Path != "" {
			out = append(out, r)
		}
	}
	return out
}

// loadTrayTrash snapshots the restorable entries of every writable root in deletion order (newest first), capped
// at trayTrashMenuMax, and also reports the total so the header can say how many entries exist.
func loadTrayTrash(cfg *config.Config) (entries []trayTrashEntry, total int) {
	var all []trayTrashEntry
	for _, r := range writableRoots(cfg) {
		items, err := ListTrashEntries(r.Path)
		if err != nil {
			continue
		}
		name := r.DisplayName
		if name == "" {
			name = filepath.Base(r.Path)
		}
		for _, it := range items {
			// Legacy entries have no record of where they came from, so there is nothing to restore them to.
			if !it.Restorable || it.Path == "" {
				continue
			}
			all = append(all, trayTrashEntry{
				RootName:    name,
				RootPath:    r.Path,
				Path:        it.Path,
				Entry:       it.Entry,
				DeletedUnix: it.DeletedUnix,
			})
		}
	}
	total = len(all)
	sort.Slice(all, func(i, j int) bool {
		if all[i].DeletedUnix != all[j].DeletedUnix {
			return all[i].DeletedUnix > all[j].DeletedUnix
		}
		return all[i].Entry > all[j].Entry // nanosecond names order within the same second
	})
	if len(all) > trayTrashMenuMax {
		all = all[:trayTrashMenuMax]
	}
	return all, total
}

// trashFingerprint summarizes the recycle-bin rows for stateKey: any deletion or restore changes it, which
// rebuilds the menu so the row set stays current.
func trashFingerprint(cfg *config.Config) string {
	entries, total := loadTrayTrash(cfg)
	if total == 0 {
		return "0"
	}
	var b strings.Builder
	b.WriteString(strconv.Itoa(total))
	for _, e := range entries {
		b.WriteString("|" + e.RootPath + ":" + e.Entry)
	}
	return b.String()
}

// trayTrashLabel is the submenu row text. With several writable roots the folder name is prefixed, so identical
// relative paths in different folders stay distinguishable.
func trayTrashLabel(e trayTrashEntry, withRoot bool) string {
	if withRoot && e.RootName != "" {
		return e.RootName + "：" + e.Path
	}
	return e.Path
}

// restoreTrashFromTray puts one entry back at its original path and returns a one-line result for the tray
// notification. It refuses to overwrite whatever now occupies the target.
func restoreTrashFromTray(rootPath, entry string) string {
	rel, err := RestoreTrashEntry(rootPath, entry, false)
	if err != nil {
		return "恢复失败：" + err.Error()
	}
	return "已恢复：" + filepath.Join(rootPath, rel)
}

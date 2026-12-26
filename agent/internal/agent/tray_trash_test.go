//go:build linux || windows || darwin

// tray_trash_test.go: the tray recycle-bin rows (writable roots only, newest first, capped) and the restore row
// action shared with the CLI.

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hust-lai/vialync/core/config"

	pb "github.com/hust-lai/vialync/core/proto"
)

// deleteIntoTrash removes one relative path through the same backend the CLI uses, so the entry and its sidecar
// are produced exactly as a remote delete would.
func deleteIntoTrash(t *testing.T, dir, rel string) {
	t.Helper()
	ops, err := trashOpsForDir(dir)
	if err != nil {
		t.Fatalf("open trash ops for %s: %v", dir, err)
	}
	defer ops.Close()
	if ack := ops.Delete(&pb.FileDelete{RootId: trashLocalRootID, Path: rel}); !ack.Success || !ack.Trashed {
		t.Fatalf("delete %q = %+v", rel, ack)
	}
}

// TestTrayTrashRows covers the tray menu snapshot and the restore action behind one row.
func TestTrayTrashRows(t *testing.T) {
	writable := t.TempDir()
	readonly := t.TempDir()
	mustWriteFile(t, filepath.Join(writable, "notes.txt"), "keep me")
	if err := os.Mkdir(filepath.Join(writable, "docs"), 0700); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(writable, "docs", "report.txt"), "quarterly")
	off := false // the automatic Downloads/Vialync root would depend on the real home directory
	binOff := false
	on := false // enable the bin explicitly: remote deletes are permanent by default
	cfg := &config.Config{FileReadAll: &off, FileWriteEnabled: &binOff, FileTrashDisabled: &on, FileRoots: []config.FileRoot{
		{RootID: "w", Path: writable, DisplayName: "文档", ReadWrite: true},
		{RootID: "r", Path: readonly, DisplayName: "只读", ReadWrite: false},
	}}

	if entries, total := loadTrayTrash(cfg); total != 0 || len(entries) != 0 {
		t.Fatalf("empty trash = %+v (total %d)", entries, total)
	}

	deleteIntoTrash(t, writable, "docs/report.txt")
	entries, total := loadTrayTrash(cfg)
	if total != 1 || len(entries) != 1 {
		t.Fatalf("trash rows = %+v (total %d), want 1", entries, total)
	}
	row := entries[0]
	if row.RootName != "文档" || row.RootPath != writable || row.Path != "docs/report.txt" || row.Entry == "" {
		t.Fatalf("row = %+v", row)
	}
	if got := trayTrashLabel(row, false); got != "docs/report.txt" {
		t.Errorf("label without root = %q", got)
	}
	if got := trayTrashLabel(row, true); got != "文档：docs/report.txt" {
		t.Errorf("label with root = %q", got)
	}
	// The fingerprint changes on a deletion, which is what makes the tray rebuild the menu.
	if trashFingerprint(cfg) == "0" {
		t.Error("fingerprint still reports an empty bin")
	}

	msg := restoreTrashFromTray(row.RootPath, row.Entry)
	if !strings.HasPrefix(msg, "已恢复：") || !strings.HasSuffix(msg, "report.txt") {
		t.Fatalf("restore message = %q", msg)
	}
	if got := readTestFile(t, filepath.Join(writable, "docs", "report.txt")); got != "quarterly" {
		t.Errorf("restored content = %q", got)
	}
	if entries, total := loadTrayTrash(cfg); total != 0 || len(entries) != 0 {
		t.Errorf("trash after restore = %+v (total %d)", entries, total)
	}

	// Read-only roots never contribute: their bin is not part of the menu.
	if len(writableRoots(cfg)) != 1 || writableRoots(cfg)[0].RootID != "w" {
		t.Errorf("writable roots = %+v", writableRoots(cfg))
	}
	if trashFingerprint(nil) != "0" {
		t.Errorf("nil config fingerprint = %q", trashFingerprint(nil))
	}
}

// TestTrashOffByDefault pins the product default: without an explicit `file_trash_disabled: false` the bin is
// off, so remote deletes are permanent and the tray has nothing to watch.
func TestTrashOffByDefault(t *testing.T) {
	cfg := &config.Config{}
	if !cfg.FileTrashOff() {
		t.Fatal("bin must be disabled when file_trash_disabled is absent")
	}
	if got := trashFingerprint(cfg); got != "0" {
		t.Errorf("fingerprint with the bin off = %q, want \"0\"", got)
	}
	on := false
	enabled := &config.Config{FileTrashDisabled: &on}
	if enabled.FileTrashOff() {
		t.Fatal("file_trash_disabled: false must enable the bin")
	}
}

// TestTrayTrashRowsCapped keeps the submenu bounded: only the newest trayTrashMenuMax rows are shown, while the
// header still reports the real total.
func TestTrayTrashRowsCapped(t *testing.T) {
	root := t.TempDir()
	off := false
	cfg := &config.Config{FileReadAll: &off, FileWriteEnabled: &off, FileRoots: []config.FileRoot{
		{RootID: "w", Path: root, DisplayName: "root", ReadWrite: true},
	}}
	total := trayTrashMenuMax + 4
	for i := 0; i < total; i++ {
		name := filepath.Join(root, "f"+string(rune('a'+i))+".txt")
		mustWriteFile(t, name, "x")
		deleteIntoTrash(t, root, filepath.Base(name))
	}

	entries, got := loadTrayTrash(cfg)
	if got != total || len(entries) != trayTrashMenuMax {
		t.Fatalf("rows = %d, total = %d, want %d rows (total %d)", len(entries), got, trayTrashMenuMax, total)
	}
	// Newest first: deleting in order means the last name written is the newest row.
	if entries[0].Path != "f"+string(rune('a'+total-1))+".txt" {
		t.Errorf("first row = %q, want the newest deletion", entries[0].Path)
	}
}

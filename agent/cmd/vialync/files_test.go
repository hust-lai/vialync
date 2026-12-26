// files_test.go `vialync files` path handling: canonicalization for allow, and the lenient form used by deny
// (revoking must keep working after the folder was moved or deleted).

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/hust-lai/vialync/core/config"
)

func TestSameFileRootPath(t *testing.T) {
	if !sameFileRootPath("/a/b", "/a/b/") {
		t.Fatal("trailing separator must compare equal")
	}
	if sameFileRootPath("/a/b", "/a/c") {
		t.Fatal("different paths compared equal")
	}
	same := sameFileRootPath("/a/B", "/a/b")
	if runtime.GOOS == "windows" && !same {
		t.Fatal("Windows paths must compare case-insensitively")
	}
	if runtime.GOOS != "windows" && same {
		t.Fatal("case-sensitive platforms must keep the paths distinct")
	}
}

func TestCanonicalBrowseDir(t *testing.T) {
	dir := t.TempDir()
	got, err := canonicalBrowseDir(dir)
	if err != nil {
		t.Fatalf("canonicalBrowseDir(%q): %v", dir, err)
	}
	if !filepath.IsAbs(got) {
		t.Fatalf("result %q is not absolute", got)
	}
	if st, serr := os.Stat(got); serr != nil || !st.IsDir() {
		t.Fatalf("result %q is not an existing directory: %v", got, serr)
	}

	file := filepath.Join(dir, "f.txt")
	if werr := os.WriteFile(file, []byte("x"), 0600); werr != nil {
		t.Fatalf("write temp file: %v", werr)
	}
	if _, err := canonicalBrowseDir(file); err == nil {
		t.Fatal("a regular file was accepted as a browse root")
	}
	if _, err := canonicalBrowseDir(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("a missing folder was accepted as a browse root")
	}
}

func TestCanonicalRootPathForRemove(t *testing.T) {
	// A removed/moved folder must still be revocable: no existence check, but the path is made absolute.
	gone := filepath.Join(t.TempDir(), "gone")
	got := canonicalRootPathForRemove(gone)
	if !filepath.IsAbs(got) || got != filepath.Clean(gone) {
		t.Fatalf("canonicalRootPathForRemove(%q) = %q", gone, got)
	}
}

// TestApplyFilesConfigOpAllowModeFlip covers the tray's read-only/read-write toggle: re-authorizing the same
// folder must keep exactly one entry and apply the requested mode in both directions.
func TestApplyFilesConfigOpAllowModeFlip(t *testing.T) {
	t.Setenv("VIALYNC_DATA_DIR", t.TempDir())
	dir := t.TempDir()

	if err := applyFilesConfigOp(ipcRequest{Op: "allow", Path: dir}); err != nil {
		t.Fatalf("allow read-only: %v", err)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("load after allow: %v", err)
	}
	if len(cfg.FileRoots) != 1 || cfg.FileRoots[0].ReadWrite {
		t.Fatalf("roots after read-only allow = %+v", cfg.FileRoots)
	}
	rootID := cfg.FileRoots[0].RootID
	if rootID == "" {
		t.Fatal("root id missing after allow")
	}

	// Granting write access to the same folder updates in place instead of appending a second entry.
	if err := applyFilesConfigOp(ipcRequest{Op: "allow", Path: dir, ReadWrite: true}); err != nil {
		t.Fatalf("allow read-write: %v", err)
	}
	cfg, err = config.Load()
	if err != nil {
		t.Fatalf("load after read-write: %v", err)
	}
	if len(cfg.FileRoots) != 1 || !cfg.FileRoots[0].ReadWrite || cfg.FileRoots[0].RootID != rootID {
		t.Fatalf("roots after read-write allow = %+v", cfg.FileRoots)
	}

	// And back to read-only through the same verb.
	if err := applyFilesConfigOp(ipcRequest{Op: "allow", Path: dir}); err != nil {
		t.Fatalf("allow read-only again: %v", err)
	}
	cfg, err = config.Load()
	if err != nil {
		t.Fatalf("load after second read-only: %v", err)
	}
	if len(cfg.FileRoots) != 1 || cfg.FileRoots[0].ReadWrite {
		t.Fatalf("roots after second read-only allow = %+v", cfg.FileRoots)
	}
}

// TestApplyFilesConfigOpTrash covers `vialync files trash on/off` persistence: the switch is a device-level flag,
// so it must round-trip through config.yaml in both directions.
func TestApplyFilesConfigOpTrash(t *testing.T) {
	t.Setenv("VIALYNC_DATA_DIR", t.TempDir())

	if err := applyFilesConfigOp(ipcRequest{Op: "trash", TrashDisabled: true}); err != nil {
		t.Fatalf("trash off: %v", err)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("load after trash off: %v", err)
	}
	if !cfg.FileTrashOff() {
		t.Fatal("file_trash_disabled not persisted after `files trash off`")
	}

	if err := applyFilesConfigOp(ipcRequest{Op: "trash"}); err != nil {
		t.Fatalf("trash on: %v", err)
	}
	cfg, err = config.Load()
	if err != nil {
		t.Fatalf("load after trash on: %v", err)
	}
	if cfg.FileTrashOff() {
		t.Fatal("file_trash_disabled still set after `files trash on`")
	}
}

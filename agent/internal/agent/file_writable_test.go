// file_writable_test.go per-path write hints in FILE_LIST_ACK: a read-only root that contains a separate
// writable root (the entry whose absolute path IS that writable root is the boundary case), the exclusion
// list's hidden count, and the file_allow_any_write switch.

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	pb "github.com/hust-lai/vialync/core/proto"
)

// newListTestOps builds a local backend over the given roots and deny paths without touching config/global state.
func newListTestOps(t *testing.T, cfgs []FileRootConfig, deny []string, allowAnyWrite bool) *localFileOps {
	t.Helper()
	roots := resolveFileRoots(cfgs)
	svc := &fileService{
		roots:         roots,
		rootByID:      rootMap(roots),
		deny:          newDenySet(deny),
		allowAnyWrite: allowAnyWrite,
	}
	ops := newLocalFileOps(svc)
	t.Cleanup(ops.Close)
	return ops
}

// TestListEntryWritable: listing a read-only root reports itself read-only but marks the nested writable root
// as writable; listing that writable root reports the directory itself as writable.
func TestListEntryWritable(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "sub")
	if err := os.MkdirAll(sub, 0700); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(root, "a.txt"), "a")
	mustWriteFile(t, filepath.Join(sub, "b.txt"), "b")

	ops := newListTestOps(t, []FileRootConfig{
		{RootID: "root", Path: root},
		{RootID: "sub", Path: sub, Writable: true},
	}, nil, false)

	list := ops.List(&pb.FileList{RootId: "root"})
	if !list.Success {
		t.Fatalf("list root = %+v", list)
	}
	if list.Writable {
		t.Error("the read-only root must report writable=false for itself")
	}
	var subEntry *pb.FileEntry
	for _, e := range list.Entries {
		if e.Name == "sub" {
			subEntry = e
		}
		if e.Name == "a.txt" && e.Writable {
			t.Errorf("a file in a read-only directory must inherit writable=false: %+v", e)
		}
	}
	if subEntry == nil || !subEntry.IsDir {
		t.Fatalf("entries = %+v, want the sub directory", list.Entries)
	}
	// sub's absolute path IS a writable root, which is the equality boundary of the containment check.
	if !subEntry.Writable {
		t.Error("the entry whose path is a writable root must report writable=true")
	}

	inner := ops.List(&pb.FileList{RootId: "root", Path: "sub"})
	if !inner.Success {
		t.Fatalf("list sub = %+v", inner)
	}
	if !inner.Writable {
		t.Error("listing a writable root must report the directory as writable")
	}
	for _, e := range inner.Entries {
		if !e.Writable {
			t.Errorf("entry %+v inside a writable directory must be writable", e)
		}
	}
}

// TestListHiddenCountsDeniedEntries: only entries removed by the exclusion list are counted in Hidden.
func TestListHiddenCountsDeniedEntries(t *testing.T) {
	root := t.TempDir()
	denied := filepath.Join(root, "secret")
	if err := os.MkdirAll(denied, 0700); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(denied, "s.txt"), "s")
	mustWriteFile(t, filepath.Join(root, "ok.txt"), "ok")

	ops := newListTestOps(t, []FileRootConfig{{RootID: "root", Path: root}}, []string{denied}, false)
	list := ops.List(&pb.FileList{RootId: "root"})
	if !list.Success {
		t.Fatalf("list = %+v", list)
	}
	if len(list.Entries) != 1 || list.Entries[0].Name != "ok.txt" {
		t.Fatalf("entries = %+v, want only the allowed file", list.Entries)
	}
	if list.Hidden != 1 {
		t.Errorf("hidden = %d, want exactly the denied directory", list.Hidden)
	}
}

// TestListWritableAllowAnyWrite: file_allow_any_write makes a read-only root writable, but the exclusion list
// still wins.
func TestListWritableAllowAnyWrite(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	ops := newListTestOps(t, []FileRootConfig{{RootID: "root", Path: root}}, nil, true)
	list := ops.List(&pb.FileList{RootId: "root"})
	if !list.Success {
		t.Fatalf("list = %+v", list)
	}
	if !list.Writable {
		t.Error("file_allow_any_write must make every root writable")
	}
	if len(list.Entries) != 1 || list.Entries[0].Name != "sub" || !list.Entries[0].Writable {
		t.Errorf("entries = %+v, want writable sub", list.Entries)
	}

	deniedOps := newListTestOps(t, []FileRootConfig{{RootID: "root", Path: root}},
		[]string{filepath.Join(root, "sub")}, true)
	denied := deniedOps.List(&pb.FileList{RootId: "root"})
	if !denied.Success || len(denied.Entries) != 0 || denied.Hidden != 1 {
		t.Errorf("denied list = %+v, want the excluded entry hidden even with allow_any_write", denied)
	}
}

// TestWriteThroughReadOnlyParentRoot: a write addressed as (read-only parent root, "sub/…") must succeed when
// that absolute path lies inside an independently writable root — otherwise the per-directory writable hint from
// ListDirJSON would be a dead end. Paths outside the writable root stay refused, and a delete made this way
// stays listable/restorable through the parent root's own recycle bin.
func TestWriteThroughReadOnlyParentRoot(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "sub")
	if err := os.MkdirAll(sub, 0700); err != nil {
		t.Fatal(err)
	}
	ops := newListTestOps(t, []FileRootConfig{
		{RootID: "root", Path: root},
		{RootID: "sub", Path: sub, Writable: true},
	}, nil, false)

	open := ops.OpenWrite(&pb.FileOpenWrite{RootId: "root", Path: "sub/f.txt", Truncate: true})
	if !open.Success {
		t.Fatalf("write inside a nested writable root through the parent id = %+v", open)
	}
	if ack := ops.WriteAt(&pb.FileWriteAt{Handle: open.Handle, Offset: 0, Data: []byte("ok")}); !ack.Success {
		t.Fatalf("write = %+v", ack)
	}

	// The parent root is still read-only outside the nested writable root.
	if ack := ops.Mkdir(&pb.FileMkdir{RootId: "root", Path: "new"}); ack.Success ||
		ack.ErrorCode != pb.ErrorCode_ERR_FILE_READ_ONLY {
		t.Errorf("mkdir outside the writable root = %+v", ack)
	}
	// A move may not cross from a writable location into a read-only one.
	if ack := ops.Rename(&pb.FileRename{RootId: "root", From: "sub/f.txt", To: "g.txt"}); ack.Success ||
		ack.ErrorCode != pb.ErrorCode_ERR_FILE_READ_ONLY {
		t.Errorf("rename into a read-only location = %+v", ack)
	}

	del := ops.Delete(&pb.FileDelete{RootId: "root", Path: "sub/f.txt"})
	if !del.Success || !del.Trashed {
		t.Fatalf("delete through the parent id = %+v", del)
	}
	if ack := ops.ListTrash(&pb.FileTrashList{RootId: "root"}); !ack.Success || len(ack.Entries) != 1 {
		t.Errorf("trash list of the parent root = %+v", ack)
	}
	entry := del.TrashPath
	if i := strings.LastIndex(entry, "/"); i >= 0 {
		entry = entry[i+1:]
	}
	if ack := ops.RestoreTrash(&pb.FileTrashRestore{RootId: "root", Entry: entry}); !ack.Success {
		t.Errorf("restore through the parent id = %+v", ack)
	}
}

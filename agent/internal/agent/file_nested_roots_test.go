// file_nested_roots_test.go covers AGENT-P2-02: the most specific root decides writability, so a read-only
// root nested in a writable parent cannot be written through the parent (and a writable child under a
// read-only parent can), consistently for operations and listing hints.

package agent

import (
	"os"
	"path/filepath"
	"testing"

	pb "github.com/hust-lai/vialync/core/proto"
)

// newNestedOps builds a file service from explicit root configs.
func newNestedOps(t *testing.T, cfgs ...FileRootConfig) (*localFileOps, map[string]*fileRoot) {
	t.Helper()
	roots := resolveFileRoots(cfgs)
	if len(roots) != len(cfgs) {
		t.Fatalf("resolved %d roots, want %d (%+v)", len(roots), len(cfgs), roots)
	}
	svc := &fileService{roots: roots, rootByID: rootMap(roots)}
	ops := newLocalFileOps(svc)
	t.Cleanup(ops.Close)
	return ops, rootMap(roots)
}

// TestReadOnlyChildBlocksWritesThroughWritableParent is the core P2-02 regression: writing "secret/x" via the
// writable PARENT root used to be allowed because the parent was writable.
func TestReadOnlyChildBlocksWritesThroughWritableParent(t *testing.T) {
	parent := t.TempDir()
	child := filepath.Join(parent, "secret")
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(child, "a.txt"), "x")

	ops, byID := newNestedOps(t,
		FileRootConfig{RootID: "parent", Path: parent, Writable: true},
		FileRootConfig{RootID: "child", Path: child}, // read-only
	)
	if byID["child"].readOnly != true {
		t.Fatalf("child root = %+v, want read-only", byID["child"])
	}

	// Every write-class operation routed through the PARENT must be refused inside the read-only child.
	if ack := ops.OpenWrite(&pb.FileOpenWrite{RootId: "parent", Path: "secret/new.txt", Create: true}); ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_READ_ONLY {
		t.Errorf("open_write in a read-only child via parent = %+v, want ERR_FILE_READ_ONLY", ack)
	}
	if ack := ops.Mkdir(&pb.FileMkdir{RootId: "parent", Path: "secret/dir"}); ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_READ_ONLY {
		t.Errorf("mkdir in a read-only child via parent = %+v, want ERR_FILE_READ_ONLY", ack)
	}
	if ack := ops.Rename(&pb.FileRename{RootId: "parent", From: "secret/a.txt", To: "secret/b.txt"}); ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_READ_ONLY {
		t.Errorf("rename in a read-only child via parent = %+v, want ERR_FILE_READ_ONLY", ack)
	}
	if ack := ops.Delete(&pb.FileDelete{RootId: "parent", Path: "secret/a.txt"}); ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_READ_ONLY {
		t.Errorf("delete in a read-only child via parent = %+v, want ERR_FILE_READ_ONLY", ack)
	}

	// The parent itself stays writable.
	if ack := ops.OpenWrite(&pb.FileOpenWrite{RootId: "parent", Path: "ok.txt", Create: true}); !ack.Success {
		t.Errorf("open_write outside the child subtree = %+v, want success", ack)
	}

	// Listing through the parent must advertise the same answer the write path enforces.
	list := ops.List(&pb.FileList{RootId: "parent"})
	if !list.Success {
		t.Fatalf("list = %+v", list)
	}
	seen := map[string]bool{}
	for _, e := range list.Entries {
		seen[e.Name] = e.Writable
	}
	if w, ok := seen["secret"]; !ok || w {
		t.Errorf("entry secret writable = %v (present=%v), want false", w, ok)
	}
	if w, ok := seen["ok.txt"]; !ok || !w {
		t.Errorf("entry ok.txt writable = %v (present=%v), want true", w, ok)
	}
}

// TestWritableChildUnderReadOnlyParent covers the opposite nesting: the narrower writable grant wins, and the
// parent itself remains read-only.
func TestWritableChildUnderReadOnlyParent(t *testing.T) {
	parent := t.TempDir()
	child := filepath.Join(parent, "open")
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}

	ops, _ := newNestedOps(t,
		FileRootConfig{RootID: "outer", Path: parent}, // read-only
		FileRootConfig{RootID: "inner", Path: child, Writable: true},
	)

	if ack := ops.OpenWrite(&pb.FileOpenWrite{RootId: "inner", Path: "new.txt", Create: true}); !ack.Success {
		t.Errorf("open_write through the writable child = %+v, want success", ack)
	}
	if ack := ops.OpenWrite(&pb.FileOpenWrite{RootId: "outer", Path: "open/x.txt", Create: true}); !ack.Success {
		t.Errorf("open_write inside the writable child via parent = %+v, want success", ack)
	}
	if ack := ops.OpenWrite(&pb.FileOpenWrite{RootId: "outer", Path: "root-level.txt", Create: true}); ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_READ_ONLY {
		t.Errorf("open_write at the read-only parent = %+v, want ERR_FILE_READ_ONLY", ack)
	}

	list := ops.List(&pb.FileList{RootId: "outer"})
	if !list.Success {
		t.Fatalf("list = %+v", list)
	}
	for _, e := range list.Entries {
		if e.Name == "open" && !e.Writable {
			t.Errorf("entry open writable = false, want true (narrower grant wins)")
		}
	}
}

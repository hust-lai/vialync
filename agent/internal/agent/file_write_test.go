// file_write_test.go stage-3 write path: authorization mode, open/write semantics, the escape suite, and the
// recycle bin (including pruning and the disabled switch).

package agent

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/hust-lai/vialync/core/proto"
)

// newWriteOps builds an in-process backend over one temp directory with the requested write mode.
func newWriteOps(t *testing.T, writable bool) (*localFileOps, string) {
	t.Helper()
	root := t.TempDir()
	roots := resolveFileRoots([]FileRootConfig{{RootID: "home", Path: root, Writable: writable}})
	if len(roots) != 1 {
		t.Fatalf("roots = %d, want 1", len(roots))
	}
	svc := &fileService{roots: roots, rootByID: rootMap(roots)}
	ops := newLocalFileOps(svc)
	t.Cleanup(ops.Close)
	return ops, root
}

// TestWriteRequiresExplicitGrant: a root without the write opt-in refuses every write operation.
func TestWriteRequiresExplicitGrant(t *testing.T) {
	ops, root := newWriteOps(t, false)
	mustWriteFile(t, filepath.Join(root, "a.txt"), "x")
	if err := os.Mkdir(filepath.Join(root, "d"), 0700); err != nil {
		t.Fatal(err)
	}

	open := ops.OpenWrite(&pb.FileOpenWrite{RootId: "home", Path: "a.txt", Truncate: true})
	if open.Success || open.ErrorCode != pb.ErrorCode_ERR_FILE_READ_ONLY {
		t.Errorf("open_write on read-only root = %+v", open)
	}
	if ack := ops.Mkdir(&pb.FileMkdir{RootId: "home", Path: "new"}); ack.Success ||
		ack.ErrorCode != pb.ErrorCode_ERR_FILE_READ_ONLY {
		t.Errorf("mkdir on read-only root = %+v", ack)
	}
	if ack := ops.Rename(&pb.FileRename{RootId: "home", From: "a.txt", To: "b.txt"}); ack.Success ||
		ack.ErrorCode != pb.ErrorCode_ERR_FILE_READ_ONLY {
		t.Errorf("rename on read-only root = %+v", ack)
	}
	if ack := ops.Delete(&pb.FileDelete{RootId: "home", Path: "a.txt"}); ack.Success ||
		ack.ErrorCode != pb.ErrorCode_ERR_FILE_READ_ONLY {
		t.Errorf("delete on read-only root = %+v", ack)
	}
	if _, err := os.Stat(filepath.Join(root, "a.txt")); err != nil {
		t.Errorf("read-only root was modified: %v", err)
	}
}

// TestOpenWriteModesAndSequentialWrite covers create/truncate/append/must-create, the offset contract and fsync.
func TestOpenWriteModesAndSequentialWrite(t *testing.T) {
	ops, root := newWriteOps(t, true)

	// Open without create on a missing file is NOT_FOUND.
	missing := ops.OpenWrite(&pb.FileOpenWrite{RootId: "home", Path: "missing.txt"})
	if missing.Success || missing.ErrorCode != pb.ErrorCode_ERR_FILE_NOT_FOUND {
		t.Fatalf("open missing = %+v", missing)
	}

	// create + sequential write.
	opened := ops.OpenWrite(&pb.FileOpenWrite{RootId: "home", Path: "f.txt", Create: true})
	if !opened.Success || opened.Size != 0 || opened.Handle == "" {
		t.Fatalf("open create = %+v", opened)
	}
	first := ops.WriteAt(&pb.FileWriteAt{Handle: opened.Handle, Offset: 0, Data: []byte("hello")})
	if !first.Success || first.NextOffset != 5 || !first.Synced {
		t.Fatalf("write1 = %+v", first)
	}
	// Wrong offset is refused and reports the real position; nothing is written.
	bad := ops.WriteAt(&pb.FileWriteAt{Handle: opened.Handle, Offset: 2, Data: []byte("X")})
	if bad.Success || bad.ErrorCode != pb.ErrorCode_ERR_FILE_OFFSET || bad.NextOffset != 5 {
		t.Fatalf("misaligned write = %+v", bad)
	}
	second := ops.WriteAt(&pb.FileWriteAt{Handle: opened.Handle, Offset: 5, Data: []byte(" world")})
	if !second.Success || second.NextOffset != 11 {
		t.Fatalf("write2 = %+v", second)
	}
	if ack := ops.CloseHandle(&pb.FileClose{Handle: opened.Handle}); !ack.Success {
		t.Fatalf("close = %+v", ack)
	}
	if got := readTestFile(t, filepath.Join(root, "f.txt")); got != "hello world" {
		t.Errorf("content = %q, want %q", got, "hello world")
	}

	// append starts at the current end.
	app := ops.OpenWrite(&pb.FileOpenWrite{RootId: "home", Path: "f.txt", Append: true})
	if !app.Success || app.Size != 11 || !app.Append {
		t.Fatalf("open append = %+v", app)
	}
	if ack := ops.WriteAt(&pb.FileWriteAt{Handle: app.Handle, Offset: 11, Data: []byte("!")}); !ack.Success {
		t.Fatalf("append write = %+v", ack)
	}
	ops.CloseHandle(&pb.FileClose{Handle: app.Handle})
	if got := readTestFile(t, filepath.Join(root, "f.txt")); got != "hello world!" {
		t.Errorf("appended content = %q", got)
	}

	// must_create on an existing file.
	exists := ops.OpenWrite(&pb.FileOpenWrite{RootId: "home", Path: "f.txt", MustCreate: true})
	if exists.Success || exists.ErrorCode != pb.ErrorCode_ERR_FILE_EXISTS {
		t.Errorf("must_create existing = %+v", exists)
	}

	// truncate clears the file and reopens at zero.
	tr := ops.OpenWrite(&pb.FileOpenWrite{RootId: "home", Path: "f.txt", Truncate: true})
	if !tr.Success || tr.Size != 0 {
		t.Fatalf("open truncate = %+v", tr)
	}
	ops.CloseHandle(&pb.FileClose{Handle: tr.Handle})
	if got := readTestFile(t, filepath.Join(root, "f.txt")); got != "" {
		t.Errorf("truncated content = %q", got)
	}

	// defer_sync reports synced=false per block but flushes on close.
	ds := ops.OpenWrite(&pb.FileOpenWrite{RootId: "home", Path: "defer.txt", Create: true, DeferSync: true})
	if !ds.Success {
		t.Fatalf("open defer_sync = %+v", ds)
	}
	w := ops.WriteAt(&pb.FileWriteAt{Handle: ds.Handle, Offset: 0, Data: []byte("d")})
	if !w.Success || w.Synced {
		t.Errorf("defer_sync write = %+v, want success without sync", w)
	}
	if ack := ops.CloseHandle(&pb.FileClose{Handle: ds.Handle}); !ack.Success {
		t.Errorf("defer_sync close = %+v", ack)
	}
	if got := readTestFile(t, filepath.Join(root, "defer.txt")); got != "d" {
		t.Errorf("defer_sync content = %q", got)
	}

	// A read handle cannot be written through.
	rd := ops.Open(&pb.FileOpen{RootId: "home", Path: "defer.txt"})
	if !rd.Success {
		t.Fatalf("open read = %+v", rd)
	}
	if ack := ops.WriteAt(&pb.FileWriteAt{Handle: rd.Handle, Offset: 0, Data: []byte("x")}); ack.Success ||
		ack.ErrorCode != pb.ErrorCode_ERR_FILE_PROTOCOL {
		t.Errorf("write through read handle = %+v", ack)
	}
	ops.CloseHandle(&pb.FileClose{Handle: rd.Handle})
}

// TestWriteEscapeSuite: every trick to address something outside the authorized root must be rejected.
func TestWriteEscapeSuite(t *testing.T) {
	ops, root := newWriteOps(t, true)
	mustWriteFile(t, filepath.Join(root, "a.txt"), "x")
	outside := t.TempDir()
	mustWriteFile(t, filepath.Join(outside, "secret.txt"), "secret")
	if err := os.Mkdir(filepath.Join(outside, "dir"), 0700); err != nil {
		t.Fatal(err)
	}

	for _, p := range []string{"../evil.txt", "/etc/passwd", `a\..\evil`, "a/../../evil", "a\x00b"} {
		ack := ops.OpenWrite(&pb.FileOpenWrite{RootId: "home", Path: p, Create: true})
		if ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_NOT_IN_ROOT {
			t.Errorf("open_write %q = %+v, want ERR_FILE_NOT_IN_ROOT", p, ack)
		}
		if ack := ops.Mkdir(&pb.FileMkdir{RootId: "home", Path: p}); ack.Success ||
			ack.ErrorCode != pb.ErrorCode_ERR_FILE_NOT_IN_ROOT {
			t.Errorf("mkdir %q = %+v, want ERR_FILE_NOT_IN_ROOT", p, ack)
		}
	}
	if ack := ops.Rename(&pb.FileRename{RootId: "home", From: "a.txt", To: "../moved.txt"}); ack.Success ||
		ack.ErrorCode != pb.ErrorCode_ERR_FILE_NOT_IN_ROOT {
		t.Errorf("rename escape = %+v", ack)
	}

	// Symlinked file and symlinked directory: refused instead of followed (skip if the OS forbids creating one).
	linkFile := filepath.Join(root, "link.txt")
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), linkFile); err == nil {
		ack := ops.OpenWrite(&pb.FileOpenWrite{RootId: "home", Path: "link.txt", Truncate: true})
		if ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_SYMLINK_DENIED {
			t.Errorf("open_write through symlink = %+v, want ERR_FILE_SYMLINK_DENIED", ack)
		}
		if ack := ops.Delete(&pb.FileDelete{RootId: "home", Path: "link.txt"}); ack.Success {
			t.Errorf("delete through symlink = %+v, want refusal", ack)
		}
	}
	linkDir := filepath.Join(root, "dirlink")
	if err := os.Symlink(filepath.Join(outside, "dir"), linkDir); err == nil {
		ack := ops.OpenWrite(&pb.FileOpenWrite{RootId: "home", Path: "dirlink/new.txt", Create: true})
		if ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_SYMLINK_DENIED {
			t.Errorf("open_write under symlinked dir = %+v", ack)
		}
		if ack := ops.Mkdir(&pb.FileMkdir{RootId: "home", Path: "dirlink/sub", Parents: true}); ack.Success {
			t.Errorf("mkdir under symlinked dir = %+v, want refusal", ack)
		}
		if ack := ops.Rename(&pb.FileRename{RootId: "home", From: "a.txt", To: "dirlink/a.txt"}); ack.Success {
			t.Errorf("rename under symlinked dir = %+v, want refusal", ack)
		}
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 2 {
		t.Errorf("outside dir was modified: entries=%d err=%v", len(entries), err)
	}
}

// TestMkdirAndRename covers recursive creation, idempotency and the overwrite contract.
func TestMkdirAndRename(t *testing.T) {
	ops, root := newWriteOps(t, true)

	if ack := ops.Mkdir(&pb.FileMkdir{RootId: "home", Path: "a/b/c", Parents: true}); !ack.Success {
		t.Fatalf("mkdir parents = %+v", ack)
	}
	if st, err := os.Stat(filepath.Join(root, "a", "b", "c")); err != nil || !st.IsDir() {
		t.Fatalf("recursive mkdir did not create the tree: %v", err)
	}
	// Missing parent without parents=true is refused.
	if ack := ops.Mkdir(&pb.FileMkdir{RootId: "home", Path: "x/y"}); ack.Success {
		t.Errorf("mkdir without parents = %+v, want failure", ack)
	}
	// Re-creating an existing directory is idempotent unless must_create is set.
	if ack := ops.Mkdir(&pb.FileMkdir{RootId: "home", Path: "a"}); !ack.Success {
		t.Errorf("idempotent mkdir = %+v", ack)
	}
	if ack := ops.Mkdir(&pb.FileMkdir{RootId: "home", Path: "a", MustCreate: true}); ack.Success ||
		ack.ErrorCode != pb.ErrorCode_ERR_FILE_EXISTS {
		t.Errorf("must_create dir = %+v", ack)
	}
	// A file in the way is an explicit conflict.
	mustWriteFile(t, filepath.Join(root, "file.txt"), "x")
	if ack := ops.Mkdir(&pb.FileMkdir{RootId: "home", Path: "file.txt"}); ack.Success ||
		ack.ErrorCode != pb.ErrorCode_ERR_FILE_EXISTS {
		t.Errorf("mkdir over file = %+v", ack)
	}

	// Rename without overwrite refuses an existing destination...
	mustWriteFile(t, filepath.Join(root, "dst.txt"), "old")
	mustWriteFile(t, filepath.Join(root, "src.txt"), "new")
	if ack := ops.Rename(&pb.FileRename{RootId: "home", From: "src.txt", To: "dst.txt"}); ack.Success ||
		ack.ErrorCode != pb.ErrorCode_ERR_FILE_EXISTS {
		t.Fatalf("rename without overwrite = %+v", ack)
	}
	// ...and replaces it when allowed.
	if ack := ops.Rename(&pb.FileRename{RootId: "home", From: "src.txt", To: "dst.txt", Overwrite: true}); !ack.Success {
		t.Fatalf("rename overwrite = %+v", ack)
	}
	if got := readTestFile(t, filepath.Join(root, "dst.txt")); got != "new" {
		t.Errorf("renamed content = %q", got)
	}
	if _, err := os.Stat(filepath.Join(root, "src.txt")); !os.IsNotExist(err) {
		t.Errorf("source still present after rename: %v", err)
	}
}

// TestDeleteTrashAndPrune: deletes move into .vialync-trash (hidden from listings), expire after the TTL, and
// the disabled switch deletes outright.
func TestDeleteTrashAndPrune(t *testing.T) {
	ops, root := newWriteOps(t, true)
	mustWriteFile(t, filepath.Join(root, "gone.txt"), "0123456789")
	if err := os.MkdirAll(filepath.Join(root, "tree", "inner"), 0700); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(root, "tree", "inner", "f.txt"), "y")

	// Non-recursive delete of a non-empty directory is refused.
	if ack := ops.Delete(&pb.FileDelete{RootId: "home", Path: "tree"}); ack.Success {
		t.Errorf("non-recursive delete of non-empty dir = %+v, want failure", ack)
	}

	ack := ops.Delete(&pb.FileDelete{RootId: "home", Path: "gone.txt"})
	if !ack.Success || !ack.Trashed || ack.Bytes != 10 || ack.TrashPath == "" {
		t.Fatalf("delete = %+v", ack)
	}
	if _, err := os.Stat(filepath.Join(root, "gone.txt")); !os.IsNotExist(err) {
		t.Errorf("deleted file still present: %v", err)
	}
	trashed, err := os.ReadDir(filepath.Join(root, fileTrashDir))
	if err != nil {
		t.Fatalf("trash dir: %v", err)
	}
	var trashedEntries []os.DirEntry
	for _, e := range trashed {
		if e.Name() != fileTrashMetaDir {
			trashedEntries = append(trashedEntries, e)
		}
	}
	if len(trashedEntries) != 1 {
		t.Fatalf("trash entries = %d, want 1", len(trashedEntries))
	}

	// The trash directory is invisible in listings and refused as a client path.
	list := ops.List(&pb.FileList{RootId: "home"})
	if !list.Success {
		t.Fatalf("list = %+v", list)
	}
	for _, e := range list.Entries {
		if e.Name == fileTrashDir {
			t.Errorf("listing leaked the recycle bin: %+v", e)
		}
	}
	if ack := ops.Delete(&pb.FileDelete{RootId: "home", Path: fileTrashDir + "/" + trashedEntries[0].Name()}); ack.Success ||
		ack.ErrorCode != pb.ErrorCode_ERR_FILE_NOT_IN_ROOT {
		t.Errorf("delete inside trash = %+v", ack)
	}

	// Recursive delete moves the whole tree in.
	if ack := ops.Delete(&pb.FileDelete{RootId: "home", Path: "tree", Recursive: true}); !ack.Success || !ack.Trashed {
		t.Fatalf("recursive delete = %+v", ack)
	}

	// Pruning: an entry whose prefix is older than the TTL disappears on the next delete; an unparseable entry
	// is left alone.
	oldName := strconv.FormatInt(time.Now().Add(-8*24*time.Hour).UnixNano(), 10) + "-old.txt"
	mustWriteFile(t, filepath.Join(root, fileTrashDir, oldName), "old")
	keepName := "operator-notes.txt"
	mustWriteFile(t, filepath.Join(root, fileTrashDir, keepName), "keep")
	mustWriteFile(t, filepath.Join(root, "second.txt"), "s")
	if ack := ops.Delete(&pb.FileDelete{RootId: "home", Path: "second.txt"}); !ack.Success {
		t.Fatalf("second delete = %+v", ack)
	}
	if _, err := os.Stat(filepath.Join(root, fileTrashDir, oldName)); !os.IsNotExist(err) {
		t.Errorf("expired trash entry was not pruned: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, fileTrashDir, keepName)); err != nil {
		t.Errorf("unparseable trash entry was pruned: %v", err)
	}

	// permanent=true bypasses the recycle bin.
	mustWriteFile(t, filepath.Join(root, "perm.txt"), "p")
	perm := ops.Delete(&pb.FileDelete{RootId: "home", Path: "perm.txt", Permanent: true})
	if !perm.Success || perm.Trashed {
		t.Errorf("permanent delete = %+v, want success without trash", perm)
	}
	if _, err := os.Stat(filepath.Join(root, "perm.txt")); !os.IsNotExist(err) {
		t.Errorf("permanent delete left the file: %v", err)
	}

	// The device-wide switch also bypasses it.
	svc := ops.svc
	svc.trashDisabled = true
	mustWriteFile(t, filepath.Join(root, "direct.txt"), "d")
	direct := ops.Delete(&pb.FileDelete{RootId: "home", Path: "direct.txt"})
	if !direct.Success || direct.Trashed {
		t.Errorf("delete with trash disabled = %+v", direct)
	}
	if _, err := os.Stat(filepath.Join(root, "direct.txt")); !os.IsNotExist(err) {
		t.Errorf("direct delete left the file: %v", err)
	}
}

// TestFileSessionWritePath drives the write messages through a real file session, including capability
// advertising and auditing-free protocol routing.
func TestFileSessionWritePath(t *testing.T) {
	root := t.TempDir()
	c, ack := startBrowseSession(t, FileServiceConfig{
		Roots: []FileRootConfig{{RootID: "home", Path: root, Writable: true}},
	}, 0)
	if !hasCapability(ack.Capabilities, CapabilityFileRW) {
		t.Errorf("capabilities = %v, want %s", ack.Capabilities, CapabilityFileRW)
	}

	c.send(t, pb.MessageType_FILE_MKDIR, &pb.FileMkdir{RootId: "home", Path: "dir", RequestId: "m1"})
	env := c.recv(t)
	if env.Type != pb.MessageType_FILE_MKDIR_ACK {
		t.Fatalf("mkdir reply type = %s", env.Type)
	}
	var mk pb.FileMkdirAck
	if err := proto.Unmarshal(env.Payload, &mk); err != nil || !mk.Success {
		t.Fatalf("mkdir ack = %+v (%v)", &mk, err)
	}

	c.send(t, pb.MessageType_FILE_OPEN_WRITE, &pb.FileOpenWrite{RootId: "home", Path: "dir/f.txt", Create: true, RequestId: "o1"})
	env = c.recv(t)
	if env.Type != pb.MessageType_FILE_OPEN_WRITE_ACK {
		t.Fatalf("open_write reply type = %s", env.Type)
	}
	var ow pb.FileOpenWriteAck
	if err := proto.Unmarshal(env.Payload, &ow); err != nil || !ow.Success {
		t.Fatalf("open_write ack = %+v (%v)", &ow, err)
	}

	c.send(t, pb.MessageType_FILE_WRITE_AT, &pb.FileWriteAt{Handle: ow.Handle, Offset: 0, Data: []byte("session write")})
	env = c.recv(t)
	if env.Type != pb.MessageType_FILE_WRITE_AT_ACK {
		t.Fatalf("write_at reply type = %s", env.Type)
	}
	var wa pb.FileWriteAtAck
	if err := proto.Unmarshal(env.Payload, &wa); err != nil || !wa.Success || wa.NextOffset != 13 {
		t.Fatalf("write_at ack = %+v (%v)", &wa, err)
	}

	// A refused block writes nothing but must leave an audit trace and keep the session usable.
	c.send(t, pb.MessageType_FILE_WRITE_AT, &pb.FileWriteAt{Handle: ow.Handle, Offset: 3, Data: []byte("X")})
	env = c.recv(t)
	var off pb.FileWriteAtAck
	if err := proto.Unmarshal(env.Payload, &off); err != nil || off.Success ||
		off.ErrorCode != pb.ErrorCode_ERR_FILE_OFFSET || off.NextOffset != 13 {
		t.Fatalf("misaligned block ack = %+v (%v)", &off, err)
	}

	// A block over the negotiated chunk size is rejected before the backend sees it.
	c.send(t, pb.MessageType_FILE_WRITE_AT, &pb.FileWriteAt{Handle: ow.Handle, Offset: 13, Data: make([]byte, int(ow.MaxChunkSize)+1)})
	env = c.recv(t)
	var big pb.FileWriteAtAck
	if err := proto.Unmarshal(env.Payload, &big); err != nil || big.Success ||
		big.ErrorCode != pb.ErrorCode_ERR_FILE_PROTOCOL {
		t.Fatalf("oversized block ack = %+v (%v)", &big, err)
	}

	c.send(t, pb.MessageType_FILE_CLOSE, &pb.FileClose{Handle: ow.Handle})
	env = c.recv(t)
	if env.Type != pb.MessageType_FILE_CLOSE_ACK {
		t.Fatalf("close reply type = %s", env.Type)
	}
	var cl pb.FileCloseAck
	if err := proto.Unmarshal(env.Payload, &cl); err != nil || !cl.Success {
		t.Fatalf("close ack = %+v (%v)", &cl, err)
	}
	if got := readTestFile(t, filepath.Join(root, "dir", "f.txt")); got != "session write" {
		t.Errorf("written content = %q", got)
	}

	c.send(t, pb.MessageType_FILE_RENAME, &pb.FileRename{RootId: "home", From: "dir/f.txt", To: "dir/g.txt"})
	env = c.recv(t)
	if env.Type != pb.MessageType_FILE_RENAME_ACK {
		t.Fatalf("rename reply type = %s", env.Type)
	}
	var rn pb.FileRenameAck
	if err := proto.Unmarshal(env.Payload, &rn); err != nil || !rn.Success {
		t.Fatalf("rename ack = %+v (%v)", &rn, err)
	}

	c.send(t, pb.MessageType_FILE_DELETE, &pb.FileDelete{RootId: "home", Path: "dir/g.txt"})
	env = c.recv(t)
	if env.Type != pb.MessageType_FILE_DELETE_ACK {
		t.Fatalf("delete reply type = %s", env.Type)
	}
	var dl pb.FileDeleteAck
	if err := proto.Unmarshal(env.Payload, &dl); err != nil || !dl.Success || !dl.Trashed {
		t.Fatalf("delete ack = %+v (%v)", &dl, err)
	}

	// The recycle-bin messages are routed by the same session loop.
	c.send(t, pb.MessageType_FILE_TRASH_LIST, &pb.FileTrashList{RootId: "home", RequestId: "tl1"})
	env = c.recv(t)
	if env.Type != pb.MessageType_FILE_TRASH_LIST_ACK {
		t.Fatalf("trash list reply type = %s", env.Type)
	}
	var tl pb.FileTrashListAck
	if err := proto.Unmarshal(env.Payload, &tl); err != nil || !tl.Success || len(tl.Entries) != 1 ||
		tl.Entries[0].Path != "dir/g.txt" {
		t.Fatalf("trash list ack = %+v (%v)", &tl, err)
	}

	c.send(t, pb.MessageType_FILE_TRASH_RESTORE, &pb.FileTrashRestore{RootId: "home", Entry: tl.Entries[0].Entry})
	env = c.recv(t)
	if env.Type != pb.MessageType_FILE_TRASH_RESTORE_ACK {
		t.Fatalf("trash restore reply type = %s", env.Type)
	}
	var tr pb.FileTrashRestoreAck
	if err := proto.Unmarshal(env.Payload, &tr); err != nil || !tr.Success || tr.Path != "dir/g.txt" {
		t.Fatalf("trash restore ack = %+v (%v)", &tr, err)
	}
	if got := readTestFile(t, filepath.Join(root, "dir", "g.txt")); got != "session write" {
		t.Errorf("restored content = %q", got)
	}
}

// TestReadOnlyRootAdvertisesNoRWCapability: a read-only root must not advertise file.rw.
func TestReadOnlyRootAdvertisesNoRWCapability(t *testing.T) {
	root := t.TempDir()
	_, ack := startBrowseSession(t, FileServiceConfig{
		Roots: []FileRootConfig{{RootID: "home", Path: root}},
	}, 0)
	if hasCapability(ack.Capabilities, CapabilityFileRW) {
		t.Errorf("capabilities = %v, must not include %s", ack.Capabilities, CapabilityFileRW)
	}
}

// TestTrashIsUnreachableFromEveryClientPath: the recycle bin is internal. Reads must not list/stat/open it, and
// write paths must not name it in any spelling (case, trailing dot), on any OS.
func TestTrashIsUnreachableFromEveryClientPath(t *testing.T) {
	ops, root := newWriteOps(t, true)
	mustWriteFile(t, filepath.Join(root, "secret.txt"), "s")
	del := ops.Delete(&pb.FileDelete{RootId: "home", Path: "secret.txt"})
	if !del.Success || !del.Trashed || del.TrashPath == "" {
		t.Fatalf("delete = %+v", del)
	}

	for _, alias := range []string{fileTrashDir, ".VIALYNC-TRASH", ".vialync-trash.", ".vialync-trash "} {
		for _, p := range []string{alias, alias + "/" + strconv.FormatInt(time.Now().UnixNano(), 10)} {
			if ack := ops.List(&pb.FileList{RootId: "home", Path: p}); ack.Success ||
				ack.ErrorCode != pb.ErrorCode_ERR_FILE_NOT_IN_ROOT {
				t.Errorf("list %q = %+v, want ERR_FILE_NOT_IN_ROOT", p, ack)
			}
			if ack := ops.Stat(&pb.FileStat{RootId: "home", Path: p}); ack.Success ||
				ack.ErrorCode != pb.ErrorCode_ERR_FILE_NOT_IN_ROOT {
				t.Errorf("stat %q = %+v, want ERR_FILE_NOT_IN_ROOT", p, ack)
			}
			if ack := ops.Open(&pb.FileOpen{RootId: "home", Path: p}); ack.Success ||
				ack.ErrorCode != pb.ErrorCode_ERR_FILE_NOT_IN_ROOT {
				t.Errorf("open %q = %+v, want ERR_FILE_NOT_IN_ROOT", p, ack)
			}
			if ack := ops.OpenWrite(&pb.FileOpenWrite{RootId: "home", Path: p, Truncate: true}); ack.Success ||
				ack.ErrorCode != pb.ErrorCode_ERR_FILE_NOT_IN_ROOT {
				t.Errorf("open_write %q = %+v, want ERR_FILE_NOT_IN_ROOT", p, ack)
			}
			if ack := ops.Mkdir(&pb.FileMkdir{RootId: "home", Path: p}); ack.Success ||
				ack.ErrorCode != pb.ErrorCode_ERR_FILE_NOT_IN_ROOT {
				t.Errorf("mkdir %q = %+v, want ERR_FILE_NOT_IN_ROOT", p, ack)
			}
		}
	}
	// The real trashed entry is unreachable too (not just directory-level aliases).
	if ack := ops.Open(&pb.FileOpen{RootId: "home", Path: del.TrashPath}); ack.Success ||
		ack.ErrorCode != pb.ErrorCode_ERR_FILE_NOT_IN_ROOT {
		t.Errorf("open trashed entry = %+v, want ERR_FILE_NOT_IN_ROOT", ack)
	}
	if ack := ops.Rename(&pb.FileRename{RootId: "home", From: "secret.txt", To: ".VIALYNC-TRASH/x"}); ack.Success {
		t.Errorf("rename into trash alias succeeded")
	}

	// The root listing still hides the bin entirely.
	if ack := ops.List(&pb.FileList{RootId: "home"}); !ack.Success {
		t.Fatalf("root list = %+v", ack)
	} else {
		for _, e := range ack.Entries {
			if isReservedName(e.Name) {
				t.Errorf("root listing leaked trash entry %q", e.Name)
			}
		}
	}
}

// TestAppendLandsAtRealEnd: an append handle uses O_APPEND, so a local writer appending between our open and our
// block cannot be overwritten — the block goes after it and the ACK reports the real new size.
func TestAppendLandsAtRealEnd(t *testing.T) {
	ops, root := newWriteOps(t, true)
	mustWriteFile(t, filepath.Join(root, "log.txt"), "base")

	ack := ops.OpenWrite(&pb.FileOpenWrite{RootId: "home", Path: "log.txt", Append: true})
	if !ack.Success || ack.Size != 4 || !ack.Append {
		t.Fatalf("open append = %+v", ack)
	}

	// A local appender (e.g. another process) sneaks in after the handle was opened.
	local, err := os.OpenFile(filepath.Join(root, "log.txt"), os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatalf("local append open: %v", err)
	}
	if _, err := local.WriteString("tail!"); err != nil {
		t.Fatalf("local append write: %v", err)
	}
	local.Close()

	// The stale offset from the open ACK must not overwrite "tail!".
	w := ops.WriteAt(&pb.FileWriteAt{Handle: ack.Handle, Offset: 4, Data: []byte("x")})
	if !w.Success || w.NextOffset != 10 {
		t.Fatalf("append write = %+v, want success at 10", w)
	}
	if c := ops.CloseHandle(&pb.FileClose{Handle: ack.Handle}); !c.Success {
		t.Fatalf("close = %+v", c)
	}
	if got := readTestFile(t, filepath.Join(root, "log.txt")); got != "basetail!x" {
		t.Fatalf("content = %q, want %q", got, "basetail!x")
	}
}

// TestNestedWritableRootIsClamped: write access on an inner root is removed when a writable root contains it,
// otherwise the outer root would silently grant writes to a folder authorized read-only.
func TestNestedWritableRootIsClamped(t *testing.T) {
	parent := t.TempDir()
	child := filepath.Join(parent, "secret")
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	roots := resolveFileRoots([]FileRootConfig{
		{RootID: "parent", Path: parent, Writable: true},
		{RootID: "child", Path: child, Writable: true},
	})
	if len(roots) != 2 {
		t.Fatalf("roots = %+v", roots)
	}
	byID := rootMap(roots)
	if byID["parent"] == nil || byID["parent"].readOnly {
		t.Errorf("outer root = %+v, want writable", byID["parent"])
	}
	if byID["child"] == nil || !byID["child"].readOnly {
		t.Errorf("inner root = %+v, want clamped read-only", byID["child"])
	}

	// A read-only outer root does not constrain an inner writable one: the outer cannot write anything.
	parent2 := t.TempDir()
	child2 := filepath.Join(parent2, "open")
	if err := os.Mkdir(child2, 0700); err != nil {
		t.Fatal(err)
	}
	roots2 := resolveFileRoots([]FileRootConfig{
		{RootID: "outer", Path: parent2},
		{RootID: "inner", Path: child2, Writable: true},
	})
	byID2 := rootMap(roots2)
	if byID2["inner"] == nil || byID2["inner"].readOnly {
		t.Errorf("inner root under a read-only outer = %+v, want writable", byID2["inner"])
	}
}

// TestTrashListAndRestore covers the recycle-bin management surface: listing deleted entries with their origin,
// restoring them, conflict handling, legacy entries without a restore record, and sidecar pruning.
func TestTrashListAndRestore(t *testing.T) {
	ops, root := newWriteOps(t, true)
	trashDir := filepath.Join(root, fileTrashDir)
	metaDir := filepath.Join(trashDir, fileTrashMetaDir)
	if err := os.MkdirAll(filepath.Join(root, "docs"), 0700); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(root, "docs", "report.txt"), "quarterly")

	// An empty bin answers successfully with no entries.
	empty := ops.ListTrash(&pb.FileTrashList{RootId: "home", RequestId: "l0"})
	if !empty.Success || len(empty.Entries) != 0 || empty.RequestId != "l0" {
		t.Fatalf("empty trash list = %+v", empty)
	}

	del := ops.Delete(&pb.FileDelete{RootId: "home", Path: "docs/report.txt"})
	if !del.Success || !del.Trashed {
		t.Fatalf("delete = %+v", del)
	}
	entry := strings.TrimPrefix(del.TrashPath, fileTrashDir+"/")

	list := ops.ListTrash(&pb.FileTrashList{RootId: "home"})
	if !list.Success || len(list.Entries) != 1 {
		t.Fatalf("trash list = %+v", list)
	}
	got := list.Entries[0]
	if got.Entry != entry || got.Path != "docs/report.txt" || got.Size != 9 || got.IsDir || !got.Restorable || got.DeletedUnix == 0 {
		t.Errorf("trash entry = %+v", got)
	}

	// Restoring puts the file back and drops its sidecar.
	res := ops.RestoreTrash(&pb.FileTrashRestore{RootId: "home", Entry: entry, RequestId: "r1"})
	if !res.Success || res.Path != "docs/report.txt" || res.RequestId != "r1" {
		t.Fatalf("restore = %+v", res)
	}
	if c := readTestFile(t, filepath.Join(root, "docs", "report.txt")); c != "quarterly" {
		t.Errorf("restored content = %q", c)
	}
	if after := ops.ListTrash(&pb.FileTrashList{RootId: "home"}); !after.Success || len(after.Entries) != 0 {
		t.Errorf("trash after restore = %+v", after)
	}
	if _, err := os.Stat(filepath.Join(metaDir, entry+".json")); !os.IsNotExist(err) {
		t.Errorf("restore left the sidecar behind: %v", err)
	}

	// Restoring onto an existing destination refuses unless overwrite is requested.
	again := ops.Delete(&pb.FileDelete{RootId: "home", Path: "docs/report.txt"})
	if !again.Success || !again.Trashed {
		t.Fatalf("second delete = %+v", again)
	}
	entry2 := strings.TrimPrefix(again.TrashPath, fileTrashDir+"/")
	mustWriteFile(t, filepath.Join(root, "docs", "report.txt"), "mine")
	if ack := ops.RestoreTrash(&pb.FileTrashRestore{RootId: "home", Entry: entry2}); ack.Success ||
		ack.ErrorCode != pb.ErrorCode_ERR_FILE_EXISTS {
		t.Errorf("restore over existing = %+v, want ERR_FILE_EXISTS", ack)
	}
	over := ops.RestoreTrash(&pb.FileTrashRestore{RootId: "home", Entry: entry2, Overwrite: true})
	if !over.Success {
		t.Fatalf("overwrite restore = %+v", over)
	}
	if c := readTestFile(t, filepath.Join(root, "docs", "report.txt")); c != "quarterly" {
		t.Errorf("overwritten content = %q", c)
	}

	// A pre-sidecar entry is listed but cannot be restored: its origin is unknown.
	legacy := strconv.FormatInt(time.Now().UnixNano(), 10) + "-legacy.txt"
	mustWriteFile(t, filepath.Join(trashDir, legacy), "old")
	list = ops.ListTrash(&pb.FileTrashList{RootId: "home"})
	var legacyEntry *pb.TrashEntry
	for _, e := range list.Entries {
		if e.Entry == legacy {
			legacyEntry = e
		}
	}
	if legacyEntry == nil || legacyEntry.Restorable || legacyEntry.Path != "" {
		t.Fatalf("legacy entry = %+v", legacyEntry)
	}
	if ack := ops.RestoreTrash(&pb.FileTrashRestore{RootId: "home", Entry: legacy}); ack.Success ||
		ack.ErrorCode != pb.ErrorCode_ERR_FILE_NOT_FOUND {
		t.Errorf("restore legacy entry = %+v, want ERR_FILE_NOT_FOUND", ack)
	}

	// Invalid or foreign entry names never reach the filesystem.
	for _, bad := range []string{"", "..", "abc", ".vialync-trash", "x/y"} {
		ack := ops.RestoreTrash(&pb.FileTrashRestore{RootId: "home", Entry: bad})
		if ack.Success ||
			(ack.ErrorCode != pb.ErrorCode_ERR_FILE_PROTOCOL && ack.ErrorCode != pb.ErrorCode_ERR_FILE_NOT_FOUND) {
			t.Errorf("restore %q = %+v", bad, ack)
		}
	}

	// Unknown and read-only roots refuse the whole surface.
	if ack := ops.ListTrash(&pb.FileTrashList{RootId: "nope"}); ack.Success ||
		ack.ErrorCode != pb.ErrorCode_ERR_FILE_NOT_IN_ROOT {
		t.Errorf("list unknown root = %+v", ack)
	}
	ro, _ := newWriteOps(t, false)
	if ack := ro.ListTrash(&pb.FileTrashList{RootId: "home"}); ack.Success ||
		ack.ErrorCode != pb.ErrorCode_ERR_FILE_READ_ONLY {
		t.Errorf("list on read-only root = %+v", ack)
	}
	if ack := ro.RestoreTrash(&pb.FileTrashRestore{RootId: "home", Entry: legacy}); ack.Success ||
		ack.ErrorCode != pb.ErrorCode_ERR_FILE_READ_ONLY {
		t.Errorf("restore on read-only root = %+v", ack)
	}

	// Pruning removes an expired entry's sidecar together with it, and leaves operator files alone.
	expired := strconv.FormatInt(time.Now().Add(-8*24*time.Hour).UnixNano(), 10) + "-expired.txt"
	mustWriteFile(t, filepath.Join(trashDir, expired), "e")
	mustWriteFile(t, filepath.Join(metaDir, expired+".json"), `{"path":"expired.txt"}`)
	mustWriteFile(t, filepath.Join(root, "trigger.txt"), "t")
	if ack := ops.Delete(&pb.FileDelete{RootId: "home", Path: "trigger.txt"}); !ack.Success {
		t.Fatalf("trigger delete = %+v", ack)
	}
	if _, err := os.Stat(filepath.Join(trashDir, expired)); !os.IsNotExist(err) {
		t.Errorf("expired entry was not pruned: %v", err)
	}
	if _, err := os.Stat(filepath.Join(metaDir, expired+".json")); !os.IsNotExist(err) {
		t.Errorf("expired entry kept its sidecar: %v", err)
	}
	if _, err := os.Stat(filepath.Join(trashDir, legacy)); err != nil {
		t.Errorf("unexpired legacy entry was pruned: %v", err)
	}
}

// TestOpenWriteVersionConflict: FILE_OPEN_WRITE may carry the (size, mtime) the client last saw. A version that
// no longer matches must be refused, and — critically — the refusal must leave the file's content intact.
func TestOpenWriteVersionConflict(t *testing.T) {
	ops, root := newWriteOps(t, true)
	target := filepath.Join(root, "doc.txt")
	stamp := time.Unix(1700000000, 0)
	// write resets the content and pins a deterministic mtime so the version is comparable.
	write := func(content string, mtime time.Time) (uint64, int64) {
		t.Helper()
		mustWriteFile(t, target, content)
		if err := os.Chtimes(target, mtime, mtime); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		return uint64(info.Size()), info.ModTime().Unix()
	}

	// The version the client saw still holds: the truncate is applied and the handle starts empty.
	size, mtime := write("v1", stamp)
	ok := ops.OpenWrite(&pb.FileOpenWrite{
		RootId: "home", Path: "doc.txt", Truncate: true,
		ExpectVersion: true, ExpectedSize: size, ExpectedMtimeUnix: mtime,
	})
	if !ok.Success || ok.Size != 0 {
		t.Fatalf("matching version = %+v", ok)
	}
	if ack := ops.CloseHandle(&pb.FileClose{Handle: ok.Handle}); !ack.Success {
		t.Fatalf("close = %+v", ack)
	}
	if got := readTestFile(t, target); got != "" {
		t.Errorf("matched truncate left %q, want empty", got)
	}

	// Same size, later mtime: the file was rewritten in place, so the open is refused and nothing is truncated.
	size, mtime = write("v2", stamp)
	stale := ops.OpenWrite(&pb.FileOpenWrite{
		RootId: "home", Path: "doc.txt", Truncate: true,
		ExpectVersion: true, ExpectedSize: size, ExpectedMtimeUnix: mtime + 1,
	})
	if stale.Success || stale.ErrorCode != pb.ErrorCode_ERR_FILE_CONFLICT {
		t.Errorf("stale mtime = %+v, want ERR_FILE_CONFLICT", stale)
	}
	if got := readTestFile(t, target); got != "v2" {
		t.Errorf("conflict truncated the file: %q", got)
	}

	// Right mtime, different size: also a conflict.
	size, mtime = write("v2", stamp)
	wrongSize := ops.OpenWrite(&pb.FileOpenWrite{
		RootId: "home", Path: "doc.txt", Create: true,
		ExpectVersion: true, ExpectedSize: size + 1, ExpectedMtimeUnix: mtime,
	})
	if wrongSize.Success || wrongSize.ErrorCode != pb.ErrorCode_ERR_FILE_CONFLICT {
		t.Errorf("wrong size = %+v, want ERR_FILE_CONFLICT", wrongSize)
	}

	// A file deleted behind the client's back is a conflict too, never a quiet re-create.
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	gone := ops.OpenWrite(&pb.FileOpenWrite{
		RootId: "home", Path: "doc.txt", Create: true, Truncate: true,
		ExpectVersion: true, ExpectedSize: size, ExpectedMtimeUnix: mtime,
	})
	if gone.Success || gone.ErrorCode != pb.ErrorCode_ERR_FILE_CONFLICT {
		t.Errorf("deleted file = %+v, want ERR_FILE_CONFLICT", gone)
	}
	if _, err := os.Stat(target); err == nil {
		t.Errorf("conflict re-created the file")
	}

	// expect_version and must_create contradict each other.
	_, mtime = write("v3", stamp)
	contradict := ops.OpenWrite(&pb.FileOpenWrite{
		RootId: "home", Path: "doc.txt", MustCreate: true,
		ExpectVersion: true, ExpectedSize: 0, ExpectedMtimeUnix: mtime,
	})
	if contradict.Success || contradict.ErrorCode != pb.ErrorCode_ERR_FILE_PROTOCOL {
		t.Errorf("expect_version + must_create = %+v, want ERR_FILE_PROTOCOL", contradict)
	}

	// A read-only root still answers READ_ONLY: the version check never overrides the authorization gate.
	ro, roRoot := newWriteOps(t, false)
	mustWriteFile(t, filepath.Join(roRoot, "x.txt"), "x")
	if ack := ro.OpenWrite(&pb.FileOpenWrite{
		RootId: "home", Path: "x.txt", Truncate: true,
		ExpectVersion: true, ExpectedSize: 1, ExpectedMtimeUnix: 0,
	}); ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_READ_ONLY {
		t.Errorf("expect_version on read-only root = %+v, want ERR_FILE_READ_ONLY", ack)
	}
}

func readTestFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

// file_deny_test.go the path exclusion list (built-in system locations + file_deny_paths) and the device-wide
// file_allow_any_write switch.

package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	pb "github.com/hust-lai/vialync/core/proto"
)

// TestDenySetMergesBuiltinAndUserPaths: the operator's entries are merged with the platform's built-in list, a
// duplicate (including one spelled with a trailing separator) is stored once, and matching covers the excluded
// entry itself plus everything below it, but not a sibling directory.
func TestDenySetMergesBuiltinAndUserPaths(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	if err := os.MkdirAll(secret, 0700); err != nil {
		t.Fatal(err)
	}
	deny := newDenySet([]string{secret + string(filepath.Separator), secret})
	entries := deny.entries()
	if len(entries) < len(builtinDenyPaths()) {
		t.Fatalf("merged entries = %d, want at least the %d built-in ones", len(entries), len(builtinDenyPaths()))
	}
	count := 0
	for _, p := range entries {
		if p == canonicalPolicyPath(secret) {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("excluded path stored %d times, want 1 (duplicates must collapse)", count)
	}
	for _, b := range builtinDenyPaths() {
		if !deny.match(b) {
			t.Errorf("built-in location %q is not matched", b)
		}
	}
	if !deny.match(secret) {
		t.Fatalf("excluded directory %q does not match itself", secret)
	}
	if !deny.match(filepath.Join(secret, "a", "b.txt")) {
		t.Fatal("a path below an excluded directory must match")
	}
	if deny.match(dir) || deny.match(filepath.Join(dir, "secret2")) {
		t.Fatal("a path outside the excluded directory must not match")
	}
	if deny.match(filepath.Join(dir, "ok.txt")) {
		t.Fatal("an unrelated sibling path must not match")
	}
}

// TestDenySetCaseFolding covers the platform difference: NTFS is case-insensitive, so a differently-cased spelling
// of the same path must still be refused there; on Unix the comparison stays exact.
func TestDenySetCaseFolding(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "Secret")
	if err := os.MkdirAll(secret, 0700); err != nil {
		t.Fatal(err)
	}
	deny := newDenySet([]string{secret})
	upper := strings.ToUpper(secret)
	if runtime.GOOS == "windows" {
		if !deny.match(upper) {
			t.Fatalf("uppercased excluded path %q must match on Windows", upper)
		}
		return
	}
	if deny.match(upper) {
		t.Fatalf("case-folded path %q matched on %s, where paths are case-sensitive", upper, runtime.GOOS)
	}
}

// TestDenyListFiltersEntriesAndRefusesOps: a client never sees an excluded entry, and every path-addressed
// operation on it answers ERR_FILE_PATH_FORBIDDEN instead of touching the disk.
func TestDenyListFiltersEntriesAndRefusesOps(t *testing.T) {
	root := t.TempDir()
	secret := filepath.Join(root, "secret")
	if err := os.MkdirAll(secret, 0700); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(root, "ok.txt"), "y")
	mustWriteFile(t, filepath.Join(secret, "s.txt"), "x")

	roots := resolveFileRoots([]FileRootConfig{{RootID: "home", Path: root, Writable: true}})
	if len(roots) != 1 {
		t.Fatalf("roots = %d, want 1", len(roots))
	}
	svc := &fileService{roots: roots, rootByID: rootMap(roots), deny: newDenySet([]string{secret})}
	ops := newLocalFileOps(svc)
	t.Cleanup(ops.Close)

	list := ops.List(&pb.FileList{RootId: "home"})
	if !list.Success {
		t.Fatalf("list = %+v", list)
	}
	if len(list.Entries) != 1 || list.Entries[0].Name != "ok.txt" {
		t.Fatalf("entries = %+v, want only the allowed file", list.Entries)
	}

	if ack := ops.List(&pb.FileList{RootId: "home", Path: "secret"}); ack.ErrorCode != pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN {
		t.Errorf("list of an excluded directory = %+v, want ERR_FILE_PATH_FORBIDDEN", ack)
	}
	if ack := ops.Stat(&pb.FileStat{RootId: "home", Path: "secret/s.txt"}); ack.ErrorCode != pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN {
		t.Errorf("stat of an excluded file = %+v, want ERR_FILE_PATH_FORBIDDEN", ack)
	}
	if ack := ops.Open(&pb.FileOpen{RootId: "home", Path: "secret/s.txt"}); ack.ErrorCode != pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN {
		t.Errorf("open of an excluded file = %+v, want ERR_FILE_PATH_FORBIDDEN", ack)
	}
	if ack := ops.OpenWrite(&pb.FileOpenWrite{RootId: "home", Path: "secret/s.txt", Truncate: true}); ack.ErrorCode != pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN {
		t.Errorf("open_write of an excluded file = %+v, want ERR_FILE_PATH_FORBIDDEN", ack)
	}
	if ack := ops.Mkdir(&pb.FileMkdir{RootId: "home", Path: "secret/new"}); ack.ErrorCode != pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN {
		t.Errorf("mkdir inside an excluded directory = %+v, want ERR_FILE_PATH_FORBIDDEN", ack)
	}
	// Moving an allowed entry INTO an excluded location is refused as well.
	if ack := ops.Rename(&pb.FileRename{RootId: "home", From: "ok.txt", To: "secret/ok.txt"}); ack.ErrorCode != pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN {
		t.Errorf("rename into an excluded directory = %+v, want ERR_FILE_PATH_FORBIDDEN", ack)
	}
	if ack := ops.Rename(&pb.FileRename{RootId: "home", From: "secret/s.txt", To: "moved.txt"}); ack.ErrorCode != pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN {
		t.Errorf("rename out of an excluded directory = %+v, want ERR_FILE_PATH_FORBIDDEN", ack)
	}
	if ack := ops.Delete(&pb.FileDelete{RootId: "home", Path: "secret/s.txt"}); ack.ErrorCode != pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN {
		t.Errorf("delete of an excluded file = %+v, want ERR_FILE_PATH_FORBIDDEN", ack)
	}
	if _, err := os.Stat(filepath.Join(secret, "s.txt")); err != nil {
		t.Errorf("excluded file was modified: %v", err)
	}
}

// TestDenyListRefusesRestoreIntoExcludedPath: restoring goes back to the recorded origin, so that location is
// checked as well (here the whole root is excluded, which also pins the "root entry matches its descendants" rule).
func TestDenyListRefusesRestoreIntoExcludedPath(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "ok.txt"), "y")

	roots := resolveFileRoots([]FileRootConfig{{RootID: "home", Path: root, Writable: true}})
	svc := &fileService{roots: roots, rootByID: rootMap(roots)}
	ops := newLocalFileOps(svc)
	t.Cleanup(ops.Close)
	deleted := ops.Delete(&pb.FileDelete{RootId: "home", Path: "ok.txt"})
	if !deleted.Success || !deleted.Trashed {
		t.Fatalf("delete = %+v, want a trashed entry", deleted)
	}
	entries := ops.ListTrash(&pb.FileTrashList{RootId: "home"})
	if !entries.Success || len(entries.Entries) != 1 {
		t.Fatalf("trash list = %+v", entries)
	}

	blocked := &fileService{roots: roots, rootByID: rootMap(roots), deny: newDenySet([]string{root})}
	opsBlocked := newLocalFileOps(blocked)
	t.Cleanup(opsBlocked.Close)
	restore := opsBlocked.RestoreTrash(&pb.FileTrashRestore{RootId: "home", Entry: entries.Entries[0].Entry})
	if restore.ErrorCode != pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN {
		t.Fatalf("restore into an excluded path = %+v, want ERR_FILE_PATH_FORBIDDEN", restore)
	}
}

// TestAllowAnyWriteMakesReadOnlyRootsWritable: file_allow_any_write turns every authorized root writable, while a
// path on the exclusion list stays refused.
func TestAllowAnyWriteMakesReadOnlyRootsWritable(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "a.txt"), "x")
	roots := resolveFileRoots([]FileRootConfig{{RootID: "home", Path: root}}) // read-only by default
	if len(roots) != 1 || !roots[0].readOnly {
		t.Fatalf("roots = %+v, want one read-only root", roots)
	}
	svc := &fileService{roots: roots, rootByID: rootMap(roots), allowAnyWrite: true, deny: newDenySet(nil)}
	ops := newLocalFileOps(svc)
	t.Cleanup(ops.Close)

	open := ops.OpenWrite(&pb.FileOpenWrite{RootId: "home", Path: "new.txt", Create: true})
	if !open.Success || open.Handle == "" {
		t.Fatalf("open_write with allow_any_write = %+v", open)
	}
	wrote := ops.WriteAt(&pb.FileWriteAt{Handle: open.Handle, Offset: 0, Data: []byte("hi")})
	if !wrote.Success {
		t.Fatalf("write_at = %+v", wrote)
	}
	if closed := ops.CloseHandle(&pb.FileClose{Handle: open.Handle}); !closed.Success {
		t.Fatalf("close = %+v", closed)
	}
	if mk := ops.Mkdir(&pb.FileMkdir{RootId: "home", Path: "sub"}); !mk.Success {
		t.Fatalf("mkdir with allow_any_write = %+v", mk)
	}

	// The exclusion list still wins over the write switch.
	blockedRoots := roots
	blockedSvc := &fileService{
		roots: blockedRoots, rootByID: rootMap(blockedRoots),
		allowAnyWrite: true, deny: newDenySet([]string{filepath.Join(root, "sub")}),
	}
	opsBlocked := newLocalFileOps(blockedSvc)
	t.Cleanup(opsBlocked.Close)
	if ack := opsBlocked.Mkdir(&pb.FileMkdir{RootId: "home", Path: "sub/deep"}); ack.ErrorCode != pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN {
		t.Errorf("mkdir inside an excluded directory with allow_any_write = %+v", ack)
	}
}

// TestDeniedRootsAreHidden: an explicitly authorized root that lies entirely inside the exclusion list is
// dropped from FILE_LIST_ROOTS and from the advertised capabilities, because every operation inside it would
// answer ERR_FILE_PATH_FORBIDDEN. Asking for it by id still fails instead of silently falling back.
func TestDeniedRootsAreHidden(t *testing.T) {
	allowed := t.TempDir()
	blockedRoot := t.TempDir()
	c, ack := startBrowseSession(t, FileServiceConfig{
		Roots: []FileRootConfig{
			{RootID: "ok", Path: allowed},
			{RootID: "blocked", Path: blockedRoot},
		},
		DenyPaths: []string{blockedRoot},
	}, 8)
	if !hasCapability(ack.Capabilities, CapabilityFileRO) {
		t.Errorf("capabilities = %v, want %s (one root is still visible)", ack.Capabilities, CapabilityFileRO)
	}

	c.send(t, pb.MessageType_FILE_LIST_ROOTS, &pb.FileListRoots{})
	env := c.recv(t)
	if env.Type != pb.MessageType_FILE_LIST_ROOTS_ACK {
		t.Fatalf("roots reply type = %s", env.Type)
	}
	var rootsAck pb.FileListRootsAck
	if err := proto.Unmarshal(env.Payload, &rootsAck); err != nil {
		t.Fatalf("unmarshal roots ack: %v", err)
	}
	if !rootsAck.Success || len(rootsAck.Roots) != 1 || rootsAck.Roots[0].RootId != "ok" {
		t.Fatalf("roots ack = %+v, want only the allowed root", &rootsAck)
	}

	c.send(t, pb.MessageType_FILE_LIST, &pb.FileList{RootId: "blocked"})
	env = c.recv(t)
	if env.Type != pb.MessageType_FILE_LIST_ACK {
		t.Fatalf("list reply type = %s", env.Type)
	}
	var listAck pb.FileListAck
	if err := proto.Unmarshal(env.Payload, &listAck); err != nil {
		t.Fatalf("unmarshal list ack: %v", err)
	}
	if listAck.Success || listAck.ErrorCode != pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN {
		t.Fatalf("list of a hidden root = %+v, want ERR_FILE_PATH_FORBIDDEN", &listAck)
	}
}

// TestDeniedRootsWithoutAnyVisibleRootAdvertiseNothing: when the exclusion list covers every root the browse
// capability disappears entirely, so clients never open a file entry they cannot use.
func TestDeniedRootsWithoutAnyVisibleRootAdvertiseNothing(t *testing.T) {
	root := t.TempDir()
	_, ack := startBrowseSession(t, FileServiceConfig{
		Roots:     []FileRootConfig{{RootID: "home", Path: root}},
		DenyPaths: []string{root},
	}, 8)
	if hasCapability(ack.Capabilities, CapabilityFileRO) {
		t.Errorf("capabilities = %v, want no %s when every root is excluded", ack.Capabilities, CapabilityFileRO)
	}
}

// TestAllowAnyWriteReportsWritableRoots: the session advertises file.rw and answers FILE_LIST_ROOTS with
// read_only=false for a root that never granted write access, because that is what it now enforces.
func TestAllowAnyWriteReportsWritableRoots(t *testing.T) {
	root := t.TempDir()
	c, ack := startBrowseSession(t, FileServiceConfig{
		Roots:         []FileRootConfig{{RootID: "home", Path: root}},
		AllowAnyWrite: true,
	}, 8)
	if !hasCapability(ack.Capabilities, CapabilityFileRW) {
		t.Errorf("capabilities = %v, want %s with file_allow_any_write", ack.Capabilities, CapabilityFileRW)
	}

	c.send(t, pb.MessageType_FILE_LIST_ROOTS, &pb.FileListRoots{})
	env := c.recv(t)
	if env.Type != pb.MessageType_FILE_LIST_ROOTS_ACK {
		t.Fatalf("roots reply type = %s", env.Type)
	}
	var rootsAck pb.FileListRootsAck
	if err := proto.Unmarshal(env.Payload, &rootsAck); err != nil {
		t.Fatalf("unmarshal roots ack: %v", err)
	}
	if !rootsAck.Success || len(rootsAck.Roots) != 1 {
		t.Fatalf("roots ack = %+v", &rootsAck)
	}
	if rootsAck.Roots[0].ReadOnly {
		t.Errorf("root reported read-only = %+v, want writable under file_allow_any_write", rootsAck.Roots[0])
	}

	c.send(t, pb.MessageType_FILE_OPEN_WRITE, &pb.FileOpenWrite{RootId: "home", Path: "new.txt", Create: true, RequestId: "w1"})
	env = c.recv(t)
	if env.Type != pb.MessageType_FILE_OPEN_WRITE_ACK {
		t.Fatalf("open_write reply type = %s", env.Type)
	}
	var writeAck pb.FileOpenWriteAck
	if err := proto.Unmarshal(env.Payload, &writeAck); err != nil {
		t.Fatalf("unmarshal open_write ack: %v", err)
	}
	if !writeAck.Success {
		t.Errorf("open_write through the session = %+v, want success", &writeAck)
	}
}

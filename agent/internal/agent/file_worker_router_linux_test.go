//go:build linux

package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"

	pb "github.com/hust-lai/vialync/core/proto"
)

type routeTestBackend struct {
	uid    int
	closed int
	reads  []string
	writes []string
	closes []string
	opened map[string]bool
}

func (f *routeTestBackend) List(req *pb.FileList) *pb.FileListAck {
	return listAck(req, pb.ErrorCode_ERR_NONE, "", []*pb.FileEntry{{Name: fmt.Sprintf("uid-%d", f.uid)}}, false, 1)
}
func (f *routeTestBackend) ListCtx(_ context.Context, req *pb.FileList) *pb.FileListAck {
	return f.List(req)
}
func (f *routeTestBackend) Stat(req *pb.FileStat) *pb.FileStatAck {
	return statAck(pb.ErrorCode_ERR_NONE, "", &pb.FileEntry{Name: req.Path})
}
func (f *routeTestBackend) StatCtx(_ context.Context, req *pb.FileStat) *pb.FileStatAck {
	return f.Stat(req)
}
func (f *routeTestBackend) Open(req *pb.FileOpen) *pb.FileOpenAck {
	h := "same-handle"
	f.opened[h] = true
	return openAck(req, pb.ErrorCode_ERR_NONE, "", h, 4, 0, "")
}
func (f *routeTestBackend) OpenCtx(_ context.Context, req *pb.FileOpen) *pb.FileOpenAck {
	return f.Open(req)
}
func (f *routeTestBackend) Read(req *pb.FileRead) *pb.FileReadAck {
	f.reads = append(f.reads, req.Handle)
	if !f.opened[req.Handle] {
		return readAck(req, pb.ErrorCode_ERR_FILE_NOT_FOUND, "unknown handle", nil, req.Offset, false)
	}
	return readAck(req, pb.ErrorCode_ERR_NONE, "", []byte{byte(f.uid & 0xff)}, req.Offset+1, true)
}
func (f *routeTestBackend) CloseHandle(req *pb.FileClose) *pb.FileCloseAck {
	f.closes = append(f.closes, req.Handle)
	delete(f.opened, req.Handle)
	return &pb.FileCloseAck{Success: true, Handle: req.Handle}
}
func (f *routeTestBackend) OpenWrite(req *pb.FileOpenWrite) *pb.FileOpenWriteAck {
	h := "same-handle"
	f.opened[h] = true
	return openWriteAck(req, pb.ErrorCode_ERR_NONE, "", h, 0, 0, req.Path, false)
}
func (f *routeTestBackend) WriteAt(req *pb.FileWriteAt) *pb.FileWriteAtAck {
	f.writes = append(f.writes, req.Handle)
	if !f.opened[req.Handle] {
		return writeAtAck(req, pb.ErrorCode_ERR_FILE_NOT_FOUND, "unknown handle", req.Offset, false)
	}
	return writeAtAck(req, pb.ErrorCode_ERR_NONE, "", req.Offset, false)
}
func (f *routeTestBackend) Mkdir(req *pb.FileMkdir) *pb.FileMkdirAck {
	return mkdirAck(req, pb.ErrorCode_ERR_NONE, "")
}
func (f *routeTestBackend) Rename(req *pb.FileRename) *pb.FileRenameAck {
	return renameAck(req, pb.ErrorCode_ERR_NONE, "")
}
func (f *routeTestBackend) Delete(req *pb.FileDelete) *pb.FileDeleteAck {
	return deleteAck(req, pb.ErrorCode_ERR_NONE, "", false, 0, "")
}
func (f *routeTestBackend) ListTrash(req *pb.FileTrashList) *pb.FileTrashListAck {
	return trashListAck(req, pb.ErrorCode_ERR_NONE, "", nil)
}
func (f *routeTestBackend) RestoreTrash(req *pb.FileTrashRestore) *pb.FileTrashRestoreAck {
	return trashRestoreAck(req, pb.ErrorCode_ERR_NONE, "", "")
}
func (f *routeTestBackend) Close() { f.closed++ }

func activeSessions(uids ...int) []LoginSession {
	var out []LoginSession
	for _, uid := range uids {
		out = append(out, LoginSession{ID: fmt.Sprintf("s%d", uid), UID: uid, Name: fmt.Sprintf("u%d", uid), Active: true, Class: "user"})
	}
	return out
}

func withRootOwners(t *testing.T, owners map[string]int) {
	t.Helper()
	old := rootOwnerUID
	rootOwnerUID = func(path string) (int, bool) {
		uid, ok := owners[path]
		return uid, ok
	}
	t.Cleanup(func() { rootOwnerUID = old })
}

func TestRouteRootsForUIDs(t *testing.T) {
	withRootOwners(t, map[string]int{
		"/a": 1000, "/b": 1001, "/": 0, "/missing": -1,
	})
	roots := []*fileRoot{
		{id: "a", path: "/a"},
		{id: "b", path: "/b"},
		{id: "system", path: "/"},
		{id: "home", path: "/root", userScoped: true, fromHome: true, homeRel: "."},
		{id: "upload", path: "/root/Downloads/Vialync", autoUpload: true, fromHome: true},
		{id: "inactive", path: "/inactive"},
	}
	withRootOwners(t, map[string]int{"/a": 1000, "/b": 1001, "/": 0, "/inactive": 1002})
	groups, unresolved := routeRootsForUIDs(roots, activeSessions(1000, 1001), 1001)
	if len(groups[1000]) != 1 || groups[1000][0].id != "a" {
		t.Fatalf("uid1000 roots=%+v", groups[1000])
	}
	var ids []string
	for _, r := range groups[1001] {
		ids = append(ids, r.id)
	}
	if len(ids) != 4 { // b, system, home, upload
		t.Fatalf("uid1001 roots=%v, want b/system/home/upload", ids)
	}
	if len(unresolved) != 1 || unresolved[0] != "inactive" {
		t.Fatalf("unresolved=%v, want [inactive]", unresolved)
	}

	missingOwner := []*fileRoot{{id: "missing", path: "/missing"}}
	withRootOwners(t, map[string]int{})
	groups, unresolved = routeRootsForUIDs(missingOwner, activeSessions(1000), 1000)
	if len(groups) != 0 || len(unresolved) != 1 {
		t.Fatalf("stat failure on explicit root must stay unresolved: groups=%+v unresolved=%v", groups, unresolved)
	}
}

func TestRouteRootsForUIDsHybridDesktopPrecedence(t *testing.T) {
	withRootOwners(t, map[string]int{"/a": 1000, "/b": 1001})
	roots := []*fileRoot{
		{id: "a", path: "/a"},
		{id: "b", path: "/b"},
		{id: "home", path: "/root", userScoped: true, fromHome: true, homeRel: "."},
	}
	laiDesktop := LoginSession{ID: "10", UID: 1000, Name: "lai", Active: true, Class: "user", Type: "wayland", Seat: "seat0"}
	develSSH := LoginSession{ID: "c7", UID: 1001, Name: "devel", Active: true, Class: "user", Type: "tty", Remote: true}

	groups, unresolved := routeRootsForUIDs(roots, []LoginSession{laiDesktop, develSSH}, 1000)
	if len(groups) != 1 || len(groups[1000]) != 2 {
		t.Fatalf("desktop-first groups=%+v, want only lai a/home", groups)
	}
	if len(unresolved) != 1 || unresolved[0] != "b" {
		t.Fatalf("desktop-first unresolved=%v, want [b]", unresolved)
	}

	// With no graphical login, the same SSH sessions remain valid on a headless host.
	groups, unresolved = routeRootsForUIDs(roots, []LoginSession{
		{ID: "c9", UID: 1000, Name: "lai", Active: true, Class: "user", Type: "tty", Remote: true},
		develSSH,
	}, 1000)
	if len(groups) != 2 || len(groups[1000]) != 2 || len(groups[1001]) != 1 {
		t.Fatalf("headless SSH groups=%+v, want lai a/home and devel b", groups)
	}
	if len(unresolved) != 0 {
		t.Fatalf("headless SSH unresolved=%v, want none", unresolved)
	}
}

func TestReconcileActivityDesktopSwitchClosesSSHWorkerWithoutMigratingHandle(t *testing.T) {
	fa := &routeTestBackend{uid: 1000, opened: map[string]bool{"a-local": true}}
	fb := &routeTestBackend{uid: 1001, opened: map[string]bool{"b-local": true}}
	r := &linuxRoutedOps{
		workers: map[int]*routedWorker{
			1000: {uid: 1000, ops: fa},
			1001: {uid: 1001, ops: fb},
		},
		byRoot: map[string]*routedWorker{
			"a": {uid: 1000, ops: fa},
			"b": {uid: 1001, ops: fb},
		},
		unavailableRoots: map[string]bool{},
		handles:          map[string]handleRoute{},
		stopWatch:        make(chan struct{}),
	}
	r.byRoot["a"] = r.workers[1000]
	r.byRoot["b"] = r.workers[1001]
	handleB := r.rememberHandle(1001, "b-local")
	laiDesktop := LoginSession{UID: 1000, Active: true, Class: "user", Type: "wayland", Seat: "seat0"}
	develSSH := LoginSession{UID: 1001, Active: true, Class: "user", Type: "tty", Remote: true}

	r.reconcileActivity([]LoginSession{laiDesktop, develSSH})
	if fb.closed != 1 {
		t.Fatalf("SSH worker close count=%d, want 1", fb.closed)
	}
	if fa.closed != 0 {
		t.Fatalf("desktop worker closed unexpectedly: %d", fa.closed)
	}
	if ack := r.List(&pb.FileList{RootId: "b"}); ack.ErrorCode != pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE {
		t.Fatalf("excluded SSH root code=%s, want unavailable", ack.ErrorCode)
	}
	if ack := r.Read(&pb.FileRead{Handle: handleB}); ack.ErrorCode != pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE {
		t.Fatalf("excluded SSH handle code=%s, want unavailable tombstone", ack.ErrorCode)
	}
	if ack := r.List(&pb.FileList{RootId: "a"}); !ack.Success {
		t.Fatalf("desktop root affected by SSH cleanup: %+v", ack)
	}

	// A later headless/SSH snapshot must not resurrect this route or rebind the old handle.
	r.reconcileActivity([]LoginSession{
		{UID: 1000, Active: true, Class: "user", Type: "tty", Remote: true},
		develSSH,
	})
	if fb.closed != 1 {
		t.Fatalf("closed worker resurrected; close count=%d", fb.closed)
	}
	if ack := r.Read(&pb.FileRead{Handle: handleB}); ack.ErrorCode != pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE {
		t.Fatalf("handle after headless fallback code=%s, want unavailable", ack.ErrorCode)
	}
	r.Close()
}

func TestLinuxRoutedOpsHandleAffinityAndRootOperations(t *testing.T) {
	fa := &routeTestBackend{uid: 1000, opened: map[string]bool{}}
	fb := &routeTestBackend{uid: 1001, opened: map[string]bool{}}
	r := &linuxRoutedOps{
		workers: map[int]*routedWorker{
			1000: {uid: 1000, ops: fa},
			1001: {uid: 1001, ops: fb},
		},
		byRoot: map[string]*routedWorker{
			"a": {uid: 1000, ops: fa},
			"b": {uid: 1001, ops: fb},
		},
		unavailableRoots: map[string]bool{},
		handles:          map[string]handleRoute{},
		stopWatch:        make(chan struct{}),
	}
	// Point root entries at the same worker objects stored in workers.
	r.byRoot["a"] = r.workers[1000]
	r.byRoot["b"] = r.workers[1001]

	if ack := r.List(&pb.FileList{RootId: "a"}); !ack.Success || ack.Entries[0].Name != "uid-1000" {
		t.Fatalf("list a=%+v", ack)
	}
	if ack := r.Mkdir(&pb.FileMkdir{RootId: "b"}); !ack.Success {
		t.Fatalf("mkdir b=%+v", ack)
	}
	oa := r.Open(&pb.FileOpen{RootId: "a", Path: "same"})
	ob := r.OpenWrite(&pb.FileOpenWrite{RootId: "b", Path: "same", Create: true})
	if !oa.Success || !ob.Success || oa.Handle == ob.Handle {
		t.Fatalf("opens: a=%+v b=%+v", oa, ob)
	}
	if ack := r.Read(&pb.FileRead{Handle: oa.Handle}); !ack.Success || len(ack.Data) != 1 || ack.Data[0] != byte(1000&0xff) {
		t.Fatalf("read a=%+v", ack)
	}
	if ack := r.WriteAt(&pb.FileWriteAt{Handle: ob.Handle, Data: []byte("x")}); !ack.Success {
		t.Fatalf("write b=%+v", ack)
	}
	if len(fa.reads) != 1 || fa.reads[0] != "same-handle" || len(fb.reads) != 0 {
		t.Fatalf("read routing a=%v b=%v", fa.reads, fb.reads)
	}
	if len(fb.writes) != 1 || len(fa.writes) != 0 {
		t.Fatalf("write routing a=%v b=%v", fa.writes, fb.writes)
	}
	if ack := r.CloseHandle(&pb.FileClose{Handle: oa.Handle}); !ack.Success {
		t.Fatalf("close a=%+v", ack)
	}
	if len(fa.closes) != 1 || len(fb.closes) != 0 {
		t.Fatalf("close routing a=%v b=%v", fa.closes, fb.closes)
	}
	if ack := r.Read(&pb.FileRead{Handle: oa.Handle}); ack.ErrorCode != pb.ErrorCode_ERR_FILE_NOT_FOUND {
		t.Fatalf("read after close=%+v", ack)
	}

	r.CloseWorkerUID(1001)
	if ack := r.Read(&pb.FileRead{Handle: ob.Handle}); ack.ErrorCode != pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE {
		t.Fatalf("read after logout=%+v", ack)
	}
	if ack := r.List(&pb.FileList{RootId: "b"}); ack.ErrorCode != pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE {
		t.Fatalf("root after logout=%+v", ack)
	}
	if ack := r.List(&pb.FileList{RootId: "a"}); !ack.Success {
		t.Fatalf("other UID route affected: %+v", ack)
	}
	r.Close()
	r.Close()
	if fa.closed != 1 || fb.closed != 1 {
		t.Fatalf("close counts a=%d b=%d, want exactly 1 each", fa.closed, fb.closed)
	}
}

func TestWorkerPolicyRootsPreserveCrossUIDNestedReadOnly(t *testing.T) {
	base := t.TempDir()
	parent := filepath.Join(base, "shared")
	child := filepath.Join(parent, "private")
	if err := os.MkdirAll(child, 0700); err != nil {
		t.Fatal(err)
	}
	all := resolveFileRoots([]FileRootConfig{
		{RootID: "parent", Path: parent, Writable: true},
		{RootID: "child", Path: child, Writable: false},
	})
	if len(all) != 2 {
		t.Fatalf("roots=%+v", all)
	}
	// The child is clamped read-only by global resolution; simulate a separate worker that
	// only received the parent but must still enforce the global child override.
	parentOnly := []*fileRoot{all[0]}
	ops, served := newWorkerLocalBackend(workerInit{Roots: rootConfigsOf(parentOnly)})
	defer ops.Close()
	ops.svc.roots = workerPolicyRoots(rootConfigsOf(all), rootConfigsOf(parentOnly))
	ops.svc.rootByID = rootMap(served)
	if ack := ops.OpenWrite(&pb.FileOpenWrite{RootId: "parent", Path: "private/new.txt", Create: true}); ack.ErrorCode != pb.ErrorCode_ERR_FILE_READ_ONLY {
		t.Fatalf("cross-UID nested write ack=%+v, want read-only", ack)
	}
	if _, ok := ops.svc.rootByID["child"]; ok {
		t.Fatal("policy-only child became directly addressable")
	}
}

func TestWorkerTargetUIDHandshakeRejectsMismatch(t *testing.T) {
	root := t.TempDir()
	roots := resolveFileRoots([]FileRootConfig{{RootID: "home", Path: root}})

	t.Run("matching uid", func(t *testing.T) {
		agentConn, workerConn := net.Pipe()
		go serveFileWorkerConn(workerConn, func() {}, testWorkerSecret)
		ops, _, err := newWorkerFileOpsForUID(agentConn, testWorkerAuth("pipe:test"), os.Getuid(), roots, false, nil, false, 0)
		if err != nil {
			t.Fatalf("matching target UID rejected: %v", err)
		}
		ops.Close()
	})

	t.Run("wrong uid", func(t *testing.T) {
		agentConn, workerConn := net.Pipe()
		go serveFileWorkerConn(workerConn, func() {}, testWorkerSecret)
		wrong := os.Getuid() + 1
		_, _, err := newWorkerFileOpsForUID(agentConn, testWorkerAuth("pipe:test"), wrong, roots, false, nil, false, 0)
		if err == nil {
			t.Fatal("worker accepted an init routed to another UID")
		}
		_ = agentConn.Close()
		_ = workerConn.Close()
	})
}

func TestUserScopedHomeReanchorsInWorker(t *testing.T) {
	home := t.TempDir()
	cfg := FileRootConfig{RootID: "home", Path: "/root", UserScoped: true, FromHome: true, HomeRel: "."}
	roots := resolveFileRoots([]FileRootConfig{cfg})
	if len(roots) != 1 || !roots[0].userScoped || roots[0].homeRel != "." {
		t.Fatalf("resolved home lost routing metadata: %+v", roots)
	}
	oldHome := currentUserHome
	currentUserHome = func() string { return home }
	t.Cleanup(func() { currentUserHome = oldHome })
	ops, served := newWorkerLocalBackend(workerInit{Roots: rootConfigsOf(roots)})
	defer ops.Close()
	if len(served) != 1 || served[0].path != filepath.Clean(home) {
		t.Fatalf("worker home=%q, want %q", served[0].path, filepath.Clean(home))
	}
}

func TestConnectLinuxWorkersPartialFailure(t *testing.T) {
	connect := func(uid int, roots []*fileRoot) (routedFileOps, []*fileRoot, error) {
		if uid == 1001 {
			return nil, nil, errors.New("boom")
		}
		return &routeTestBackend{uid: uid, opened: map[string]bool{}}, roots, nil
	}
	r, served, err := connectLinuxWorkers(map[int][]*fileRoot{
		1000: {{id: "a", path: "/a"}},
		1001: {{id: "b", path: "/b"}},
	}, connect)
	if err != nil {
		t.Fatalf("partial failure must not fail all: %v", err)
	}
	defer r.Close()
	if len(served) != 1 || served[0].id != "a" {
		t.Fatalf("served=%+v", served)
	}
	if ack := r.List(&pb.FileList{RootId: "b"}); ack.ErrorCode != pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE {
		t.Fatalf("failed UID root code=%s, want worker unavailable", ack.ErrorCode)
	}
	if ack := r.List(&pb.FileList{RootId: "unknown"}); ack.ErrorCode != pb.ErrorCode_ERR_FILE_NOT_IN_ROOT {
		t.Fatalf("unknown root code=%s, want not-in-root", ack.ErrorCode)
	}
}

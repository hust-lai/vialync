// file_worker_test.go privilege-separated reader: IPC round trip and the degraded (no worker) guard.

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	pb "github.com/hust-lai/vialync/core/proto"
)

// testWorkerSecret is a fake per-instance secret for the in-process net.Pipe handshake. It is never a real
// deployment secret (the worker generates a fresh random one at startup).
var testWorkerSecret = []byte("0123456789abcdef0123456789abcdef")

// testWorkerAuth builds the agent-side auth for an in-process connection: no OS identity to compare.
func testWorkerAuth(endpoint string) *workerAuth {
	return &workerAuth{secret: testWorkerSecret, endpoint: endpoint}
}

// TestPrivilegedNoWorkerBackendFailsClosed guards AGENT-P1-02: a root/LocalSystem agent that cannot reach the
// user-context worker must REFUSE browsable sessions. Serving them in-process would let the privileged account
// read every other user's home, browser data and SSH keys with root's DAC-bypassing rights. An inbox-only session
// (no browsable root configured) may still proceed, and it stays read-only.
func TestPrivilegedNoWorkerBackendFailsClosed(t *testing.T) {
	root := t.TempDir()
	roots := resolveFileRoots([]FileRootConfig{{RootID: "home", Path: root}})
	workerErr := errors.New("worker not reachable")

	served, ops, allowAnyWrite, err := privilegedNoWorkerBackend(
		&fileService{roots: roots, rootByID: rootMap(roots), allowAnyWrite: true}, workerErr)
	if err == nil {
		t.Fatal("browsable roots without a user-context worker must fail closed")
	}
	if served != nil || ops != nil || allowAnyWrite {
		t.Fatalf("failed-closed backend must return nothing, got served=%v ops=%v write=%v", served, ops, allowAnyWrite)
	}

	// Inbox-only (no browsable roots): allowed, no roots advertised, writes force-disabled.
	served, ops, allowAnyWrite, err = privilegedNoWorkerBackend(&fileService{allowAnyWrite: true}, workerErr)
	if err != nil {
		t.Fatalf("inbox-only session must not fail: %v", err)
	}
	t.Cleanup(ops.Close)
	if len(served) != 0 {
		t.Fatalf("inbox-only backend advertised roots: %+v", served)
	}
	if allowAnyWrite {
		t.Fatal("inbox-only backend must not advertise write-anywhere")
	}
}

// TestWorkerFileOpsRoundTrip drives the real worker over net.Pipe: the same framed protocol and protobuf ACKs
// the agent service uses, so a regression in either side of the split shows up here.
func TestWorkerFileOpsRoundTrip(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "a.txt"), "hello worker")
	mustWriteFile(t, filepath.Join(root, "b.txt"), "bb")
	roots := resolveFileRoots([]FileRootConfig{{RootID: "home", Path: root, Writable: true}})
	if len(roots) != 1 || roots[0].readOnly {
		t.Fatalf("roots = %+v, want one writable root", roots)
	}

	agentConn, workerConn := net.Pipe()
	go serveFileWorkerConn(workerConn, func() {}, testWorkerSecret)

	ops, served, err := newWorkerFileOps(agentConn, testWorkerAuth("pipe:test"), roots, false, nil, false, 4096)
	if err != nil {
		t.Fatalf("init handshake: %v", err)
	}
	t.Cleanup(ops.Close)

	// The worker echoes its own resolved roots back (including the write mode), so the agent can advertise only
	// what this login session can really serve.
	if len(served) != 1 || served[0].id != "home" || served[0].displayName == "" || served[0].readOnly {
		t.Fatalf("served roots = %+v", served)
	}

	// LIST
	list := ops.List(&pb.FileList{RootId: "home"})
	if !list.Success || len(list.Entries) != 2 {
		t.Fatalf("list = %+v", list)
	}
	if list.Entries[0].Name != "a.txt" || list.Entries[0].Size != 12 {
		t.Errorf("list[0] = %+v, want a.txt (12 bytes)", list.Entries[0])
	}

	// Unknown root keeps the structured error instead of a transport failure.
	bad := ops.List(&pb.FileList{RootId: "nope"})
	if bad.Success || bad.ErrorCode != pb.ErrorCode_ERR_FILE_NOT_IN_ROOT {
		t.Errorf("unknown root = %+v", bad)
	}

	// OPEN + chunked READ.
	opened := ops.Open(&pb.FileOpen{RootId: "home", Path: "a.txt", RequestId: "r1"})
	if !opened.Success || opened.Handle == "" || opened.Size != 12 || opened.Name != "a.txt" {
		t.Fatalf("open = %+v", opened)
	}
	if opened.Sha256 != "" {
		t.Errorf("open without want_sha256 returned a digest: %q", opened.Sha256)
	}
	// The digest is opt-in and covers the whole file, so a resumed download can verify its .part as well.
	hashed := ops.Open(&pb.FileOpen{RootId: "home", Path: "a.txt", RequestId: "r2", WantSha256: true})
	wantSum := sha256.Sum256([]byte("hello worker"))
	if !hashed.Success || hashed.Sha256 != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("hashed open = %+v, want %x", hashed, wantSum)
	}
	first := ops.Read(&pb.FileRead{Handle: opened.Handle, Offset: 0, Length: 5})
	if !first.Success || string(first.Data) != "hello" || first.NextOffset != 5 || first.Eof {
		t.Fatalf("read1 = %+v (%q)", first, first.Data)
	}
	second := ops.Read(&pb.FileRead{Handle: opened.Handle, Offset: first.NextOffset})
	if !second.Success || string(second.Data) != " worker" || !second.Eof || second.NextOffset != 12 {
		t.Fatalf("read2 = %+v (%q)", second, second.Data)
	}

	// CLOSE, then a second close is an explicit not-found.
	closed := ops.CloseHandle(&pb.FileClose{Handle: opened.Handle})
	if !closed.Success {
		t.Fatalf("close = %+v", closed)
	}
	again := ops.CloseHandle(&pb.FileClose{Handle: opened.Handle})
	if again.Success || again.ErrorCode != pb.ErrorCode_ERR_FILE_NOT_FOUND {
		t.Errorf("second close = %+v, want ERR_FILE_NOT_FOUND", again)
	}

	// Stage 3: the write path travels over the same IPC frames.
	openedW := ops.OpenWrite(&pb.FileOpenWrite{RootId: "home", Path: "new.txt", Create: true, RequestId: "w1"})
	if !openedW.Success || openedW.Handle == "" || openedW.Size != 0 {
		t.Fatalf("open_write = %+v", openedW)
	}
	wrote := ops.WriteAt(&pb.FileWriteAt{Handle: openedW.Handle, Offset: 0, Data: []byte("hello write")})
	if !wrote.Success || wrote.NextOffset != 11 || !wrote.Synced {
		t.Fatalf("write_at = %+v", wrote)
	}
	if mk := ops.Mkdir(&pb.FileMkdir{RootId: "home", Path: "sub"}); !mk.Success {
		t.Fatalf("mkdir = %+v", mk)
	}
	if ren := ops.Rename(&pb.FileRename{RootId: "home", From: "new.txt", To: "sub/new.txt"}); !ren.Success {
		t.Fatalf("rename = %+v", ren)
	}
	if del := ops.Delete(&pb.FileDelete{RootId: "home", Path: "sub/new.txt"}); !del.Success || !del.Trashed {
		t.Fatalf("delete = %+v", del)
	}
	if closed := ops.CloseHandle(&pb.FileClose{Handle: openedW.Handle}); !closed.Success {
		t.Fatalf("close write = %+v", closed)
	}

	// Recycle-bin management travels over the same IPC frames.
	listT := ops.ListTrash(&pb.FileTrashList{RootId: "home", RequestId: "t1"})
	if !listT.Success || len(listT.Entries) != 1 || listT.Entries[0].Path != "sub/new.txt" || !listT.Entries[0].Restorable {
		t.Fatalf("trash_list = %+v", listT)
	}
	restored := ops.RestoreTrash(&pb.FileTrashRestore{RootId: "home", Entry: listT.Entries[0].Entry, RequestId: "t2"})
	if !restored.Success || restored.Path != "sub/new.txt" {
		t.Fatalf("trash_restore = %+v", restored)
	}
}

// TestWorkerInitCarriesReadRate pins the agent→worker configuration field and verifies the worker backend
// installs a non-nil cancellable hash throttle from it (zero rate remains unlimited).
func TestWorkerInitCarriesReadRate(t *testing.T) {
	root := t.TempDir()
	roots := resolveFileRoots([]FileRootConfig{{RootID: "home", Path: root}})
	agentConn, workerConn := net.Pipe()
	defer agentConn.Close()
	serverDone := make(chan struct{})
	initSeen := make(chan bool, 1)
	go func() {
		defer close(serverDone)
		defer workerConn.Close()
		_, op, body, err := readWorkerFrame(workerConn)
		if err != nil || op != "init" {
			return
		}
		var init workerInit
		if json.Unmarshal(body, &init) == nil && init.ReadRate == 123456 {
			// The test only inspects the first frame. Closing here makes the agent handshake fail promptly;
			// the assertion is reported through initSeen below.
			initSeen <- true
		}
	}()
	_, _, _ = newWorkerFileOps(agentConn, testWorkerAuth("pipe:test"), roots, false, nil, false, 123456)
	select {
	case <-initSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("agent init frame did not carry read_rate=123456")
	}
	<-serverDone

	body, err := json.Marshal(workerInit{ReadRate: 123456})
	if err != nil {
		t.Fatal(err)
	}
	var decoded workerInit
	if err := json.Unmarshal(body, &decoded); err != nil || decoded.ReadRate != 123456 {
		t.Fatalf("read_rate JSON round trip = %+v, %v", decoded, err)
	}

	ops, _ := newWorkerLocalBackend(workerInit{
		Roots:    []FileRootConfig{{RootID: "home", Path: root}},
		ReadRate: 4096,
	})
	defer ops.Close()
	if ops.chargeContext == nil {
		t.Fatal("worker read_rate must install digest pre-read charging")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ops.chargeContext(ctx, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled worker charge = %v, want context.Canceled", err)
	}

	unlimited, _ := newWorkerLocalBackend(workerInit{Roots: []FileRootConfig{{RootID: "home", Path: root}}})
	defer unlimited.Close()
	if unlimited.charge != nil || unlimited.chargeContext != nil {
		t.Fatal("zero worker read_rate must stay unlimited")
	}
}

// TestWorkerHashProxyLimitAndCancel holds the shared proxy pool and cancels OpenCtx before any IPC request is
// written. This covers the agent-side half of cross-session hash admission.
func TestWorkerHashProxyLimitAndCancel(t *testing.T) {
	slots := make(chan struct{}, 1)
	slots <- struct{}{}
	ops := &workerFileOps{hashSlots: slots}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	ack := ops.OpenCtx(ctx, &pb.FileOpen{RootId: "home", Path: "a.bin", WantSha256: true})
	if ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE {
		t.Fatalf("cancelled proxy hash = %+v", ack)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("proxy hash slot wait did not honor cancellation")
	}
	if len(slots) != 1 {
		t.Fatalf("cancelled proxy waiter changed slot occupancy: %d", len(slots))
	}
}

// TestWorkerFileOpsEnforcesDenyPaths covers the second enforcement point: the exclusion list travels in the init
// frame, so the worker (a separate process under the user's account) refuses and hides the same paths the privileged
// agent does, and file_allow_any_write travels with it.
func TestWorkerFileOpsEnforcesDenyPaths(t *testing.T) {
	root := t.TempDir()
	secret := filepath.Join(root, "secret")
	if err := os.MkdirAll(secret, 0700); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(root, "ok.txt"), "y")
	mustWriteFile(t, filepath.Join(secret, "s.txt"), "x")
	roots := resolveFileRoots([]FileRootConfig{{RootID: "home", Path: root}}) // read-only, allow_any_write carries it

	agentConn, workerConn := net.Pipe()
	go serveFileWorkerConn(workerConn, func() {}, testWorkerSecret)
	ops, _, err := newWorkerFileOps(agentConn, testWorkerAuth("pipe:test"), roots, false, []string{secret}, true, 0)
	if err != nil {
		t.Fatalf("init handshake: %v", err)
	}
	t.Cleanup(ops.Close)

	list := ops.List(&pb.FileList{RootId: "home"})
	if !list.Success || len(list.Entries) != 1 || list.Entries[0].Name != "ok.txt" {
		t.Fatalf("list = %+v, want only the allowed entry", list)
	}
	if ack := ops.Stat(&pb.FileStat{RootId: "home", Path: "secret/s.txt"}); ack.ErrorCode != pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN {
		t.Errorf("stat over the IPC hop = %+v, want ERR_FILE_PATH_FORBIDDEN", ack)
	}
	if ack := ops.Open(&pb.FileOpen{RootId: "home", Path: "secret/s.txt"}); ack.ErrorCode != pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN {
		t.Errorf("open over the IPC hop = %+v, want ERR_FILE_PATH_FORBIDDEN", ack)
	}
	if ack := ops.OpenWrite(&pb.FileOpenWrite{RootId: "home", Path: "secret/s.txt", Truncate: true}); ack.ErrorCode != pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN {
		t.Errorf("open_write over the IPC hop = %+v, want ERR_FILE_PATH_FORBIDDEN", ack)
	}
	// The read-only root accepts writes because file_allow_any_write rode along in the same init frame.
	if ack := ops.OpenWrite(&pb.FileOpenWrite{RootId: "home", Path: "new.txt", Create: true}); !ack.Success {
		t.Errorf("open_write on a read-only root with allow_any_write = %+v", ack)
	}
}

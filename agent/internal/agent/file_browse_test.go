// file_browse_test.go stage-2 read-only browsing: happy path, paging/sorting, and the escape suite.

package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/hust-lai/vialync/core/proto"
)

// startBrowseSession runs one real file session with the given file-service config and completes HELLO/ACK.
func startBrowseSession(t *testing.T, cfg FileServiceConfig, maxChunk uint32) (*fileTestClient, *pb.FileSessionAck) {
	t.Helper()
	t.Setenv("VIALYNC_DATA_DIR", t.TempDir())
	if maxChunk == 0 {
		maxChunk = fileChunkSize
	}
	ConfigureFileService(cfg)
	t.Cleanup(func() { ConfigureFileService(FileServiceConfig{Enabled: false}) })

	cli, agentConn, cleanup := newTestTunnel(t)
	t.Cleanup(cleanup)
	go handleFileSession(agentConn, "p2p", "", "test-remote", "test-peer", time.Now())

	c := &fileTestClient{conn: cli}
	c.send(t, pb.MessageType_FILE_SESSION_HELLO, &pb.FileSessionHello{
		ProtocolVersion: fileProtocolVersion,
		MaxChunkSize:    maxChunk,
	})
	env := c.recv(t)
	if env.Type != pb.MessageType_FILE_SESSION_ACK {
		t.Fatalf("handshake reply type = %s, want FILE_SESSION_ACK", env.Type)
	}
	var ack pb.FileSessionAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		t.Fatalf("unmarshal ack: %v", err)
	}
	if !ack.Success {
		t.Fatalf("handshake failed: %s", ack.Error)
	}
	return c, &ack
}

func hasCapability(caps []string, want string) bool {
	for _, c := range caps {
		if c == want {
			return true
		}
	}
	return false
}

func recvListAck(t *testing.T, c *fileTestClient) *pb.FileListAck {
	t.Helper()
	env := c.recv(t)
	if env.Type != pb.MessageType_FILE_LIST_ACK {
		t.Fatalf("reply type = %s, want FILE_LIST_ACK", env.Type)
	}
	var ack pb.FileListAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		t.Fatalf("unmarshal FileListAck: %v", err)
	}
	return &ack
}

func recvStatAck(t *testing.T, c *fileTestClient) *pb.FileStatAck {
	t.Helper()
	env := c.recv(t)
	if env.Type != pb.MessageType_FILE_STAT_ACK {
		t.Fatalf("reply type = %s, want FILE_STAT_ACK", env.Type)
	}
	var ack pb.FileStatAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		t.Fatalf("unmarshal FileStatAck: %v", err)
	}
	return &ack
}

func recvOpenAck(t *testing.T, c *fileTestClient) *pb.FileOpenAck {
	t.Helper()
	env := c.recv(t)
	if env.Type != pb.MessageType_FILE_OPEN_ACK {
		t.Fatalf("reply type = %s, want FILE_OPEN_ACK", env.Type)
	}
	var ack pb.FileOpenAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		t.Fatalf("unmarshal FileOpenAck: %v", err)
	}
	return &ack
}

func recvReadAck(t *testing.T, c *fileTestClient) *pb.FileReadAck {
	t.Helper()
	env := c.recv(t)
	if env.Type != pb.MessageType_FILE_READ_ACK {
		t.Fatalf("reply type = %s, want FILE_READ_ACK", env.Type)
	}
	var ack pb.FileReadAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		t.Fatalf("unmarshal FileReadAck: %v", err)
	}
	return &ack
}

func recvCloseAck(t *testing.T, c *fileTestClient) *pb.FileCloseAck {
	t.Helper()
	env := c.recv(t)
	if env.Type != pb.MessageType_FILE_CLOSE_ACK {
		t.Fatalf("reply type = %s, want FILE_CLOSE_ACK", env.Type)
	}
	var ack pb.FileCloseAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		t.Fatalf("unmarshal FileCloseAck: %v", err)
	}
	return &ack
}

func mustWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// TestFileListScanBudget pins AGENT-P2-04: a directory larger than the scan budget must return
// ERR_FILE_RESOURCE_LIMIT instead of a silently truncated "complete" page.
func TestFileListScanBudget(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 10; i++ {
		mustWriteFile(t, filepath.Join(root, strings.Repeat("f", i+1)+".txt"), "x")
	}
	oldMax := fileListScanMax
	fileListScanMax = 5
	t.Cleanup(func() { fileListScanMax = oldMax })

	c, _ := startBrowseSession(t, FileServiceConfig{
		Roots: []FileRootConfig{{RootID: "home", Path: root}},
	}, 0)
	c.send(t, pb.MessageType_FILE_LIST, &pb.FileList{RootId: "home"})
	ack := recvListAck(t, c)
	if ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_RESOURCE_LIMIT {
		t.Fatalf("oversized directory = success=%v code=%s, want ERR_FILE_RESOURCE_LIMIT", ack.Success, ack.ErrorCode)
	}
}

// TestFileOpenHashBudget pins AGENT-P2-04: a digest request above the server budget fails closed with
// ERR_FILE_RESOURCE_LIMIT, while opening the same file without a digest still works.
func TestFileOpenHashBudget(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "big.bin"), strings.Repeat("x", 2048))
	oldMax := fileHashMaxBytes
	fileHashMaxBytes = 1024
	t.Cleanup(func() { fileHashMaxBytes = oldMax })

	c, _ := startBrowseSession(t, FileServiceConfig{
		Roots: []FileRootConfig{{RootID: "home", Path: root}},
	}, 0)

	c.send(t, pb.MessageType_FILE_OPEN, &pb.FileOpen{RootId: "home", Path: "big.bin", RequestId: "hash", WantSha256: true})
	hashed := recvOpenAck(t, c)
	if hashed.Success || hashed.ErrorCode != pb.ErrorCode_ERR_FILE_RESOURCE_LIMIT {
		t.Fatalf("oversized hash = success=%v code=%s, want ERR_FILE_RESOURCE_LIMIT", hashed.Success, hashed.ErrorCode)
	}

	c.send(t, pb.MessageType_FILE_OPEN, &pb.FileOpen{RootId: "home", Path: "big.bin", RequestId: "plain"})
	plain := recvOpenAck(t, c)
	if !plain.Success || plain.Sha256 != "" || plain.Size != 2048 {
		t.Fatalf("open without digest = %+v", plain)
	}
	c.send(t, pb.MessageType_FILE_CLOSE, &pb.FileClose{Handle: plain.Handle})
	_ = recvCloseAck(t, c)
}

// TestFileListInfoBudget pins the explicit post-ReadDir Info() cap independently of the scan-entry cap.
func TestFileListInfoBudget(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 8; i++ {
		mustWriteFile(t, filepath.Join(root, fmt.Sprintf("f%d.txt", i)), "x")
	}
	oldInfoMax := fileListInfoMax
	fileListInfoMax = 3
	t.Cleanup(func() { fileListInfoMax = oldInfoMax })

	roots := resolveFileRoots([]FileRootConfig{{RootID: "home", Path: root}})
	ops := newLocalFileOps(&fileService{roots: roots, rootByID: rootMap(roots)})
	defer ops.Close()
	ack := ops.List(&pb.FileList{RootId: "home"})
	if ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_RESOURCE_LIMIT || len(ack.Entries) != 0 {
		t.Fatalf("Info() budget = success=%v code=%s entries=%d, want empty resource-limit ACK", ack.Success, ack.ErrorCode, len(ack.Entries))
	}
}

// TestFileListSortAndStatCancel drives cancellation after directory scanning and through StatCtx. It verifies
// no successful partial listing/stat is returned when the request context is already dead.
func TestFileListSortAndStatCancel(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 32; i++ {
		mustWriteFile(t, filepath.Join(root, fmt.Sprintf("f%02d.txt", i)), "x")
	}
	roots := resolveFileRoots([]FileRootConfig{{RootID: "home", Path: root}})
	ops := newLocalFileOps(&fileService{roots: roots, rootByID: rootMap(roots)})
	defer ops.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if ack := ops.ListCtx(ctx, &pb.FileList{RootId: "home", Sort: "name"}); ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_RESOURCE_LIMIT || len(ack.Entries) != 0 {
		t.Fatalf("cancelled list = %+v, want empty ERR_FILE_RESOURCE_LIMIT", ack)
	}
	if ack := ops.StatCtx(ctx, &pb.FileStat{RootId: "home", Path: "f00.txt"}); ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_RESOURCE_LIMIT || ack.Entry != nil {
		t.Fatalf("cancelled stat = %+v, want empty ERR_FILE_RESOURCE_LIMIT", ack)
	}
	oldStatBudget := fileListStatBudget
	fileListStatBudget = -time.Second
	t.Cleanup(func() { fileListStatBudget = oldStatBudget })
	if ack := ops.Stat(&pb.FileStat{RootId: "home", Path: "f00.txt"}); ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_RESOURCE_LIMIT {
		t.Fatalf("stat time budget = %+v, want ERR_FILE_RESOURCE_LIMIT", ack)
	}
	fileListStatBudget = oldStatBudget

	entries := make([]*pb.FileEntry, 5000)
	for i := range entries {
		entries[i] = &pb.FileEntry{Name: fmt.Sprintf("f%05d", i), Path: fmt.Sprintf("f%05d", i)}
	}
	if err := sortFileEntriesCtx(ctx, entries, "name", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("sort with cancelled ctx = %v, want context.Canceled", err)
	}
	if cap(defaultHashSlots()) != 4 {
		t.Fatalf("default hash slot capacity = %d, want 4", cap(defaultHashSlots()))
	}
	if err := sortFileEntriesCtx(context.Background(), entries, "name", func() error {
		return errFileResourceLimit
	}); !errors.Is(err, errFileResourceLimit) {
		t.Fatalf("sort budget exhaustion = %v, want errFileResourceLimit", err)
	}
}

// TestLocalHashConcurrencyLimitAndCancel holds N slots, starts one real OpenCtx hash, and proves it waits for
// a slot; cancelling the waiter returns promptly without reading/hashing and releases no held slot.
func TestLocalHashConcurrencyLimitAndCancel(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "a.bin"), strings.Repeat("x", 4096))
	roots := resolveFileRoots([]FileRootConfig{{RootID: "home", Path: root}})
	ops := newLocalFileOps(&fileService{roots: roots, rootByID: rootMap(roots)})
	defer ops.Close()
	slots := make(chan struct{}, 1)
	ops.hashSlots = slots
	slots <- struct{}{}
	defer func() { <-slots }()

	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan *pb.FileOpenAck, 1)
	go func() { result <- ops.OpenCtx(ctx, &pb.FileOpen{RootId: "home", Path: "a.bin", WantSha256: true}) }()
	select {
	case ack := <-result:
		t.Fatalf("hash did not wait for the held slot: %+v", ack)
	case <-time.After(100 * time.Millisecond):
	}
	cancel()
	select {
	case ack := <-result:
		if ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE {
			t.Fatalf("cancelled hash = %+v, want hash-cancelled ACK", ack)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled hash did not return")
	}
	if len(slots) != 1 {
		t.Fatalf("cancelled waiter acquired/released a slot: len=%d", len(slots))
	}
}

// TestLocalHashThrottlePreChargesChunks proves charging happens before each digest read and remains
// cancellable. Ordinary Read() does not call this callback, avoiding double charging normal downloads.
func TestLocalHashThrottlePreChargesChunks(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "a.bin"), strings.Repeat("x", 2048))
	roots := resolveFileRoots([]FileRootConfig{{RootID: "home", Path: root}})
	ops := newLocalFileOps(&fileService{roots: roots, rootByID: rootMap(roots)})
	defer ops.Close()

	var mu sync.Mutex
	var charges []int
	ops.chargeContext = func(ctx context.Context, n int) error {
		mu.Lock()
		charges = append(charges, n)
		mu.Unlock()
		return context.Canceled
	}
	oldChunk := fileHashChunk
	fileHashChunk = 1024
	t.Cleanup(func() { fileHashChunk = oldChunk })

	ack := ops.Open(&pb.FileOpen{RootId: "home", Path: "a.bin", WantSha256: true})
	if ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE {
		t.Fatalf("charge cancellation = %+v, want hash cancelled", ack)
	}
	mu.Lock()
	got := append([]int(nil), charges...)
	mu.Unlock()
	if len(got) != 1 || got[0] != 1024 {
		t.Fatalf("pre-read charges = %v, want [1024] before the first read", got)
	}

	// A successful ordinary open/read must not invoke the hash-only charge callback.
	ops.chargeContext = func(context.Context, int) error {
		t.Error("ordinary FILE_READ must not use the digest pre-charge")
		return nil
	}
	plain := ops.Open(&pb.FileOpen{RootId: "home", Path: "a.bin"})
	if !plain.Success {
		t.Fatalf("plain open: %+v", plain)
	}
	if read := ops.Read(&pb.FileRead{Handle: plain.Handle, Offset: 0, Length: 128}); !read.Success || len(read.Data) != 128 {
		t.Fatalf("plain read: %+v", read)
	}
}

// TestFileBrowseRootsListRead covers the stage-2 happy path: roots, paging/sorting, stat, chunked download
// with offsets, and clean handle teardown.
func TestFileBrowseRootsListRead(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "a.txt"), "0123456789abcdef") // 16 bytes
	mustWriteFile(t, filepath.Join(root, "b.txt"), "bb")
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(root, "sub", "c.bin"), "xyz")

	c, ack := startBrowseSession(t, FileServiceConfig{
		Roots: []FileRootConfig{{RootID: "home", Path: root}},
	}, 8)
	if hasCapability(ack.Capabilities, CapabilityInboxWrite) {
		t.Error("inbox.write must not be advertised when the inbox is disabled")
	}
	if !hasCapability(ack.Capabilities, CapabilityFileRO) {
		t.Errorf("capabilities = %v, want %s", ack.Capabilities, CapabilityFileRO)
	}
	if ack.QuotaRemaining != 0 || ack.InboxName != "" {
		t.Errorf("browse-only ACK leaked inbox fields: quota=%d name=%q", ack.QuotaRemaining, ack.InboxName)
	}

	// FILE_LIST_ROOTS returns the configured root.
	c.send(t, pb.MessageType_FILE_LIST_ROOTS, &pb.FileListRoots{})
	env := c.recv(t)
	if env.Type != pb.MessageType_FILE_LIST_ROOTS_ACK {
		t.Fatalf("roots reply type = %s", env.Type)
	}
	var rootsAck pb.FileListRootsAck
	if err := proto.Unmarshal(env.Payload, &rootsAck); err != nil {
		t.Fatal(err)
	}
	if !rootsAck.Success || len(rootsAck.Roots) != 1 {
		t.Fatalf("roots = %+v, want one root", &rootsAck)
	}
	if rootsAck.Roots[0].RootId != "home" || rootsAck.Roots[0].DisplayName == "" || !rootsAck.Roots[0].ReadOnly {
		t.Errorf("root = %+v", rootsAck.Roots[0])
	}

	// Page 1: directories first, then names.
	c.send(t, pb.MessageType_FILE_LIST, &pb.FileList{RootId: "home", Limit: 2})
	page1 := recvListAck(t, c)
	if !page1.Success || len(page1.Entries) != 2 {
		t.Fatalf("page1 = %+v", page1)
	}
	if page1.Entries[0].Name != "sub" || !page1.Entries[0].IsDir {
		t.Errorf("page1[0] = %+v, want dir sub", page1.Entries[0])
	}
	if page1.Entries[1].Name != "a.txt" {
		t.Errorf("page1[1] = %+v, want a.txt", page1.Entries[1])
	}
	if !page1.HasMore || page1.NextOffset != 2 {
		t.Errorf("page1 has_more=%v next=%d, want true/2", page1.HasMore, page1.NextOffset)
	}

	// Page 2 with the returned offset.
	c.send(t, pb.MessageType_FILE_LIST, &pb.FileList{RootId: "home", Offset: page1.NextOffset, Limit: 2})
	page2 := recvListAck(t, c)
	if !page2.Success || len(page2.Entries) != 1 || page2.Entries[0].Name != "b.txt" || page2.HasMore {
		t.Fatalf("page2 = %+v", page2)
	}

	// Sorted by size descending (directories still first).
	c.send(t, pb.MessageType_FILE_LIST, &pb.FileList{RootId: "home", Sort: "size_desc"})
	sorted := recvListAck(t, c)
	if !sorted.Success || len(sorted.Entries) != 3 {
		t.Fatalf("sorted = %+v", sorted)
	}
	if sorted.Entries[0].Name != "sub" || sorted.Entries[1].Name != "a.txt" || sorted.Entries[2].Name != "b.txt" {
		t.Errorf("size_desc order = %v %v %v", sorted.Entries[0].Name, sorted.Entries[1].Name, sorted.Entries[2].Name)
	}

	// Subdirectory listing uses the root-relative path.
	c.send(t, pb.MessageType_FILE_LIST, &pb.FileList{RootId: "home", Path: "sub"})
	sub := recvListAck(t, c)
	if !sub.Success || len(sub.Entries) != 1 || sub.Entries[0].Path != "sub/c.bin" {
		t.Fatalf("sub = %+v", sub)
	}

	// STAT.
	c.send(t, pb.MessageType_FILE_STAT, &pb.FileStat{RootId: "home", Path: "a.txt"})
	st := recvStatAck(t, c)
	if !st.Success || st.Entry == nil || st.Entry.Size != 16 || st.Entry.IsDir {
		t.Fatalf("stat = %+v", st)
	}

	// OPEN + chunked READ with a negotiated 8-byte ceiling.
	c.send(t, pb.MessageType_FILE_OPEN, &pb.FileOpen{RootId: "home", Path: "a.txt", RequestId: "r1"})
	open := recvOpenAck(t, c)
	if !open.Success || open.Handle == "" || open.Size != 16 || open.Name != "a.txt" || open.MaxChunkSize != 8 {
		t.Fatalf("open = %+v", open)
	}

	c.send(t, pb.MessageType_FILE_READ, &pb.FileRead{Handle: open.Handle, Offset: 0})
	r1 := recvReadAck(t, c)
	if !r1.Success || string(r1.Data) != "01234567" || r1.NextOffset != 8 || r1.Eof {
		t.Fatalf("read1 = %+v (%q)", r1, r1.Data)
	}
	c.send(t, pb.MessageType_FILE_READ, &pb.FileRead{Handle: open.Handle, Offset: r1.NextOffset})
	r2 := recvReadAck(t, c)
	if !r2.Success || string(r2.Data) != "89abcdef" || r2.NextOffset != 16 || !r2.Eof {
		t.Fatalf("read2 = %+v (%q)", r2, r2.Data)
	}
	// offset == size: clean EOF with no data.
	c.send(t, pb.MessageType_FILE_READ, &pb.FileRead{Handle: open.Handle, Offset: 16})
	r3 := recvReadAck(t, c)
	if !r3.Success || len(r3.Data) != 0 || !r3.Eof || r3.NextOffset != 16 {
		t.Fatalf("read3 = %+v", r3)
	}
	// offset > size: explicit offset error.
	c.send(t, pb.MessageType_FILE_READ, &pb.FileRead{Handle: open.Handle, Offset: 17})
	r4 := recvReadAck(t, c)
	if r4.Success || r4.ErrorCode != pb.ErrorCode_ERR_FILE_OFFSET {
		t.Fatalf("read4 = %+v, want ERR_FILE_OFFSET", r4)
	}
	// Oversized length is clamped to the negotiated chunk.
	c.send(t, pb.MessageType_FILE_READ, &pb.FileRead{Handle: open.Handle, Offset: 0, Length: 4096})
	r5 := recvReadAck(t, c)
	if !r5.Success || len(r5.Data) != 8 {
		t.Fatalf("read5 length = %d, want 8", len(r5.Data))
	}
	// Unknown handle.
	c.send(t, pb.MessageType_FILE_READ, &pb.FileRead{Handle: "nope", Offset: 0})
	r6 := recvReadAck(t, c)
	if r6.Success || r6.ErrorCode != pb.ErrorCode_ERR_FILE_NOT_FOUND {
		t.Fatalf("read6 = %+v, want ERR_FILE_NOT_FOUND", r6)
	}

	c.send(t, pb.MessageType_FILE_CLOSE, &pb.FileClose{Handle: open.Handle})
	if ack := recvCloseAck(t, c); !ack.Success {
		t.Fatalf("close failed: %+v", ack)
	}
	c.send(t, pb.MessageType_FILE_READ, &pb.FileRead{Handle: open.Handle, Offset: 0})
	if ack := recvReadAck(t, c); ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_NOT_FOUND {
		t.Fatalf("read after close = %+v, want ERR_FILE_NOT_FOUND", ack)
	}

	// Writes are refused on a browse-only device.
	c.send(t, pb.MessageType_FILE_PUT_META, &pb.FilePutMeta{Name: "x.txt", Size: 1})
	if ack := recvPutAck(t, c); ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_DISABLED {
		t.Fatalf("put meta on browse-only = %+v, want ERR_FILE_DISABLED", ack)
	}
}

// TestFileBrowseOpeningDirectoryRefused: OPEN is for files only.
func TestFileBrowseOpeningDirectoryRefused(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	c, _ := startBrowseSession(t, FileServiceConfig{
		Roots: []FileRootConfig{{RootID: "r", Path: root}},
	}, 0)

	c.send(t, pb.MessageType_FILE_OPEN, &pb.FileOpen{RootId: "r", Path: "sub"})
	if ack := recvOpenAck(t, c); ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_NOT_IN_ROOT {
		t.Fatalf("open dir = %+v, want ERR_FILE_NOT_IN_ROOT", ack)
	}
	c.send(t, pb.MessageType_FILE_OPEN, &pb.FileOpen{RootId: "r", Path: ""})
	if ack := recvOpenAck(t, c); ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_NOT_IN_ROOT {
		t.Fatalf("open root = %+v, want ERR_FILE_NOT_IN_ROOT", ack)
	}
}

// TestFileBrowsePathEscape is the escape suite: every client path outside the root must be refused with
// ERR_FILE_NOT_IN_ROOT, before any filesystem access can succeed.
func TestFileBrowsePathEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "inside.txt"), "inside")
	mustWriteFile(t, filepath.Join(outside, "secret.txt"), "secret")

	c, _ := startBrowseSession(t, FileServiceConfig{
		Roots: []FileRootConfig{{RootID: "r", Path: root}},
	}, 0)

	bad := []string{
		"../secret.txt",
		"..",
		".",
		"/etc/passwd",
		`..\secret.txt`,
		`C:\Windows\win.ini`,
		"a/../../secret.txt",
		"a//b",
		"name:stream",
		"nul\x00byte",
	}
	for _, p := range bad {
		c.send(t, pb.MessageType_FILE_STAT, &pb.FileStat{RootId: "r", Path: p})
		ack := recvStatAck(t, c)
		if ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_NOT_IN_ROOT {
			t.Errorf("stat %q = success=%v code=%s, want ERR_FILE_NOT_IN_ROOT", p, ack.Success, ack.ErrorCode)
		}
		c.send(t, pb.MessageType_FILE_OPEN, &pb.FileOpen{RootId: "r", Path: p})
		openAck := recvOpenAck(t, c)
		if openAck.Success || openAck.ErrorCode != pb.ErrorCode_ERR_FILE_NOT_IN_ROOT {
			t.Errorf("open %q = success=%v code=%s, want ERR_FILE_NOT_IN_ROOT", p, openAck.Success, openAck.ErrorCode)
		}
	}

	// Unknown root IDs never resolve to a filesystem path.
	c.send(t, pb.MessageType_FILE_STAT, &pb.FileStat{RootId: "elsewhere", Path: "inside.txt"})
	if ack := recvStatAck(t, c); ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_NOT_IN_ROOT {
		t.Errorf("unknown root = %+v, want ERR_FILE_NOT_IN_ROOT", ack)
	}
	c.send(t, pb.MessageType_FILE_LIST, &pb.FileList{RootId: "elsewhere"})
	if ack := recvListAck(t, c); ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_NOT_IN_ROOT {
		t.Errorf("list unknown root = %+v, want ERR_FILE_NOT_IN_ROOT", ack)
	}
}

// TestFileBrowseSymlinkDenied covers symlinks inside the root (both directions), an intermediate symlink
// directory, and the TOCTOU case: a file listed as regular is replaced by a symlink before OPEN.
func TestFileBrowseSymlinkDenied(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "file.txt"), "hello")
	mustWriteFile(t, filepath.Join(root, "swap.txt"), "regular")
	mustWriteFile(t, filepath.Join(outside, "secret.txt"), "secret")

	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "link-out.txt")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.Symlink(filepath.Join(root, "file.txt"), filepath.Join(root, "link-in.txt")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "linkdir")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	c, _ := startBrowseSession(t, FileServiceConfig{
		Roots: []FileRootConfig{{RootID: "r", Path: root}},
	}, 0)

	// Listing hides symlinks instead of advertising entries the agent would refuse to open.
	c.send(t, pb.MessageType_FILE_LIST, &pb.FileList{RootId: "r"})
	list := recvListAck(t, c)
	if !list.Success {
		t.Fatalf("list failed: %+v", list)
	}
	for _, e := range list.Entries {
		if e.Name == "link-out.txt" || e.Name == "link-in.txt" || e.Name == "linkdir" {
			t.Errorf("symlink %q appeared in the listing", e.Name)
		}
	}

	// Symlink to an outside file, symlink to an inside file, and an intermediate symlink dir: all denied.
	for _, p := range []string{"link-out.txt", "link-in.txt", "linkdir/secret.txt"} {
		c.send(t, pb.MessageType_FILE_STAT, &pb.FileStat{RootId: "r", Path: p})
		ack := recvStatAck(t, c)
		if ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_SYMLINK_DENIED {
			t.Errorf("stat %q = success=%v code=%s, want ERR_FILE_SYMLINK_DENIED", p, ack.Success, ack.ErrorCode)
		}
	}
	c.send(t, pb.MessageType_FILE_LIST, &pb.FileList{RootId: "r", Path: "linkdir"})
	if ack := recvListAck(t, c); ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_SYMLINK_DENIED {
		t.Errorf("list linkdir = %+v, want ERR_FILE_SYMLINK_DENIED", ack)
	}

	// TOCTOU: "swap.txt" was listed as a regular file; replace it with a symlink and OPEN must refuse.
	c.send(t, pb.MessageType_FILE_LIST, &pb.FileList{RootId: "r"})
	list = recvListAck(t, c)
	found := false
	for _, e := range list.Entries {
		if e.Name == "swap.txt" {
			found = true
		}
	}
	if !found {
		t.Fatalf("swap.txt missing from the listing: %+v", list.Entries)
	}
	if err := os.Remove(filepath.Join(root, "swap.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "swap.txt")); err != nil {
		t.Skipf("cannot replace swap.txt with a symlink: %v", err)
	}
	c.send(t, pb.MessageType_FILE_OPEN, &pb.FileOpen{RootId: "r", Path: "swap.txt"})
	if ack := recvOpenAck(t, c); ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_SYMLINK_DENIED {
		t.Fatalf("open swapped symlink = %+v, want ERR_FILE_SYMLINK_DENIED", ack)
	}
}

// TestFileBrowseInvalidRootsSkipped: bad entries never take the service down; valid roots keep working.
func TestFileBrowseInvalidRootsSkipped(t *testing.T) {
	root := t.TempDir()
	ConfigureFileService(FileServiceConfig{Roots: []FileRootConfig{
		{RootID: "relative", Path: "not/absolute"},
		{RootID: "missing", Path: filepath.Join(t.TempDir(), "nope")},
		{RootID: "file", Path: filepath.Join(root, "regular.txt")},
		{RootID: "good", Path: root},
		{RootID: "good", Path: root}, // duplicate id
	}})
	defer ConfigureFileService(FileServiceConfig{Enabled: false})

	caps := Capabilities()
	if !hasCapability(caps, CapabilityFileRO) {
		t.Fatalf("capabilities = %v, want %s", caps, CapabilityFileRO)
	}
	svc := currentFileService()
	if svc == nil || len(svc.roots) != 1 || svc.roots[0].id != "good" {
		t.Fatalf("roots = %+v, want only the valid one", svc)
	}
}

// TestCapabilitiesFileRO pins when file.ro is advertised: exactly when browse roots are configured.
func TestCapabilitiesFileRO(t *testing.T) {
	ConfigureFileService(FileServiceConfig{Enabled: true, InboxDir: t.TempDir()})
	defer ConfigureFileService(FileServiceConfig{Enabled: false})
	if hasCapability(Capabilities(), CapabilityFileRO) {
		t.Error("file.ro advertised with no browse roots")
	}

	ConfigureFileService(FileServiceConfig{Roots: []FileRootConfig{{Path: t.TempDir()}}})
	caps := Capabilities()
	if !hasCapability(caps, CapabilityFileRO) {
		t.Errorf("capabilities = %v, want %s", caps, CapabilityFileRO)
	}
	if hasCapability(caps, CapabilityInboxWrite) {
		t.Error("inbox.write advertised with the inbox disabled")
	}
}

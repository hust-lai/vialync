package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hust-lai/vialync/agent/clientcore"
	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/transport"
)

// startInboxSession enables an inbox and serves one real file session over an in-memory Noise tunnel.
func startInboxSession(t *testing.T, inbox string) *transport.SecureConn {
	t.Helper()
	t.Setenv("VIALYNC_DATA_DIR", t.TempDir())
	ConfigureFileService(FileServiceConfig{
		Enabled:     true,
		InboxDir:    inbox,
		MaxFileSize: 16 << 20,
		Quota:       64 << 20,
	})
	t.Cleanup(func() { ConfigureFileService(FileServiceConfig{Enabled: false}) })

	cli, agentConn, cleanup := newTestTunnelTCP(t)
	t.Cleanup(cleanup)
	go handleFileSession(agentConn, "p2p", "", "test-remote", "test-peer", time.Now())
	return cli
}

// startUploadRootSession enables only the single writable upload root (no stage-1 inbox), like the default
// Windows file-write configuration, and serves one real file session over an in-memory Noise tunnel.
func startUploadRootSession(t *testing.T, root string) *transport.SecureConn {
	t.Helper()
	t.Setenv("VIALYNC_DATA_DIR", t.TempDir())
	ConfigureFileService(FileServiceConfig{
		Enabled:     false,
		Roots:       []FileRootConfig{{RootID: "vialync", Path: root, Writable: true}},
		MaxFileSize: 16 << 20,
	})
	t.Cleanup(func() { ConfigureFileService(FileServiceConfig{Enabled: false}) })

	cli, agentConn, cleanup := newTestTunnelTCP(t)
	t.Cleanup(cleanup)
	go handleFileSession(agentConn, "p2p", "", "test-remote", "test-peer", time.Now())
	return cli
}

// TestClientPutFilesUsesUploadRootWithoutInbox verifies the share-queue batch API falls back to the single
// writable upload root when an agent disables the legacy inbox, avoiding ERR_FILE_DISABLED on Windows defaults.
func TestClientPutFilesUsesUploadRootWithoutInbox(t *testing.T) {
	root := t.TempDir()
	existing := []byte("keep existing")
	if err := os.WriteFile(filepath.Join(root, "first.bin"), existing, 0600); err != nil {
		t.Fatal(err)
	}
	conn := startUploadRootSession(t, root)

	data1 := bytes.Repeat([]byte("root-upload-"), 300) // crosses multiple chunks
	data2 := []byte("second file")
	src1 := bytes.NewReader(data1)
	src2 := bytes.NewReader(data2)
	var progressCalls int
	var gotLimits *clientcore.FileLimits
	results, err := clientcore.PutFiles(context.Background(), conn, []clientcore.FileSource{
		{Name: "first.bin", Size: int64(len(data1)), Reader: src1, Seeker: src1},
		{Name: "second.txt", Size: int64(len(data2)), Reader: src2, Seeker: src2},
	}, clientcore.PutOptions{
		ChunkSize: 1024,
		Window:    3,
		Progress: func(_ int, _, _ int64) {
			progressCalls++
		},
		OnLimits: func(l clientcore.FileLimits) { gotLimits = &l },
	})
	if err != nil {
		t.Fatalf("PutFiles: %v", err)
	}
	if gotLimits == nil || gotLimits.InboxName != "" {
		t.Fatalf("limits = %+v, want no inbox", gotLimits)
	}
	hasRW, hasInbox := false, false
	for _, c := range gotLimits.Capabilities {
		if c == "file.rw" {
			hasRW = true
		}
		if c == "inbox.write" {
			hasInbox = true
		}
	}
	if !hasRW || hasInbox {
		t.Fatalf("capabilities = %v, want file.rw without inbox.write", gotLimits.Capabilities)
	}
	if len(results) != 2 {
		t.Fatalf("got %d results, want 2", len(results))
	}
	for i, r := range results {
		if r.Error != "" || r.Cancelled {
			t.Errorf("result %d failed: %+v", i, r)
		}
	}
	if results[0].StoredName != "first (1).bin" || results[1].StoredName != "second.txt" {
		t.Errorf("stored names = %q / %q", results[0].StoredName, results[1].StoredName)
	}
	if results[0].StartOffset != 0 || results[0].TransferredBytes != int64(len(data1)) {
		t.Errorf("result[0] offsets = %+v", results[0])
	}
	if progressCalls == 0 {
		t.Errorf("no progress callbacks")
	}
	for name, want := range map[string][]byte{"first.bin": existing, "first (1).bin": data1, "second.txt": data2} {
		got, rerr := os.ReadFile(filepath.Join(root, name))
		if rerr != nil {
			t.Fatalf("read %s: %v", name, rerr)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s content mismatch: %d bytes vs %d", name, len(got), len(want))
		}
	}
}

// TestClientPutFilesEndToEnd drives the real clientcore uploader against the real agent handler.
func TestClientPutFilesEndToEnd(t *testing.T) {
	inbox := t.TempDir()
	conn := startInboxSession(t, inbox)

	data1 := bytes.Repeat([]byte("hello-inbox-"), 5000) // ~60KB, crosses one chunk boundary
	data2 := []byte("second file")
	sum1 := sha256.Sum256(data1)

	var progressCalls int
	var maxDone int64
	var gotLimits *clientcore.FileLimits
	src1 := bytes.NewReader(data1)
	src2 := bytes.NewReader(data2)
	src3 := bytes.NewReader(nil)
	sources := []clientcore.FileSource{
		{Name: "first.bin", Size: int64(len(data1)), Reader: src1, Seeker: src1, PromisedSHA: sum1[:]},
		{Name: "second.txt", Size: int64(len(data2)), Reader: src2, Seeker: src2}, // no promised SHA
		{Name: "empty.txt", Size: 0, Reader: src3, Seeker: src3},
	}
	results, err := clientcore.PutFiles(context.Background(), conn, sources, clientcore.PutOptions{
		ChunkSize: 16 * 1024, // force multiple blocks/window turns
		Window:    4,
		Progress: func(_ int, done, _ int64) {
			progressCalls++
			if done > maxDone {
				maxDone = done
			}
		},
		OnLimits: func(l clientcore.FileLimits) { gotLimits = &l },
	})
	if err != nil {
		t.Fatalf("PutFiles: %v", err)
	}
	if gotLimits == nil || gotLimits.MaxFileSize != 16<<20 || gotLimits.QuotaRemaining <= 0 || gotLimits.InboxName == "" {
		t.Fatalf("handshake limits not surfaced: %+v", gotLimits)
	}
	if len(results) != 3 {
		t.Fatalf("got %d results, want 3", len(results))
	}
	for i, r := range results {
		if r.Error != "" || r.Cancelled {
			t.Errorf("result %d failed: %+v", i, r)
		}
	}
	if results[0].StoredName != "first.bin" || results[1].StoredName != "second.txt" || results[2].StoredName != "empty.txt" {
		t.Errorf("stored names = %q / %q / %q", results[0].StoredName, results[1].StoredName, results[2].StoredName)
	}
	if progressCalls == 0 || maxDone == 0 {
		t.Errorf("progress callbacks = %d, max done = %d", progressCalls, maxDone)
	}

	for name, want := range map[string][]byte{"first.bin": data1, "second.txt": data2, "empty.txt": {}} {
		got, rerr := os.ReadFile(filepath.Join(inbox, name))
		if rerr != nil {
			t.Fatalf("read %s: %v", name, rerr)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s content mismatch: %d bytes vs %d", name, len(got), len(want))
		}
	}
}

// TestClientPutFilesResumesFromPart primes a .part + sidecar, then verifies the uploader resumes at that
// offset (and still produces a checksum covering the whole file).
func TestClientPutFilesResumesFromPart(t *testing.T) {
	inbox := t.TempDir()
	data := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	prefix := data[:10]
	name := "resume.bin"

	root, err := os.OpenRoot(inbox)
	if err != nil {
		t.Fatal(err)
	}
	if err := root.MkdirAll(filePartDir, 0700); err != nil {
		t.Fatal(err)
	}
	key := contentKey(name, uint64(len(data)))
	partPath := filePartDir + "/" + key + ".part"
	sidecarPath := filePartDir + "/" + key + ".json"
	f, err := root.OpenFile(partPath, os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(prefix); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := writePartSidecar(root, sidecarPath, partSidecar{
		Name: name, Size: uint64(len(data)), Received: uint64(len(prefix)),
	}); err != nil {
		t.Fatal(err)
	}
	root.Close()

	conn := startInboxSession(t, inbox)
	// No promised SHA: the client must re-read the already-sent prefix to build the whole-file hash.
	src := bytes.NewReader(data)
	results, err := clientcore.PutFiles(context.Background(), conn, []clientcore.FileSource{{
		Name: name, Size: int64(len(data)), Reader: src, Seeker: src,
	}}, clientcore.PutOptions{ChunkSize: 8})
	if err != nil {
		t.Fatalf("PutFiles: %v", err)
	}
	if len(results) != 1 || results[0].Error != "" {
		t.Fatalf("result = %+v", results)
	}
	if results[0].StartOffset != int64(len(prefix)) {
		t.Errorf("start offset = %d, want %d", results[0].StartOffset, len(prefix))
	}
	if results[0].ResumeOffset != int64(len(data)) {
		t.Errorf("resume offset = %d, want %d after success", results[0].ResumeOffset, len(data))
	}
	if results[0].TransferredBytes != int64(len(data)-len(prefix)) {
		t.Errorf("transferred bytes = %d, want %d", results[0].TransferredBytes, len(data)-len(prefix))
	}
	got, err := os.ReadFile(filepath.Join(inbox, name))
	if err != nil {
		t.Fatalf("read uploaded file: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Errorf("resumed content = %q, want %q", got, data)
	}
}

// TestClientPutFilesUnseekableRestarts verifies the ESPIPE rule: a pipe source is declared restart=true and
// uploaded from offset 0 even when an old .part exists for the same (name,size).
func TestClientPutFilesUnseekableRestarts(t *testing.T) {
	inbox := t.TempDir()
	data := []byte("pipe-source-data")
	name := "pipe.bin"

	// Prime a stale .part with different bytes; restart must discard it.
	root, _ := os.OpenRoot(inbox)
	_ = root.MkdirAll(filePartDir, 0700)
	key := contentKey(name, uint64(len(data)))
	partPath := filePartDir + "/" + key + ".part"
	f, _ := root.OpenFile(partPath, os.O_CREATE|os.O_WRONLY, 0600)
	f.Write([]byte("stale"))
	f.Close()
	writePartSidecar(root, filePartDir+"/"+key+".json", partSidecar{Name: name, Size: uint64(len(data)), Received: 5})
	root.Close()

	conn := startInboxSession(t, inbox)
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write(data)
		_ = pw.Close()
	}()
	t.Cleanup(func() { _ = pr.Close() })

	results, err := clientcore.PutFiles(context.Background(), conn, []clientcore.FileSource{{
		Name: name, Size: int64(len(data)), Reader: pr, // Seeker nil = unseekable (SAF cloud provider pipe)
	}}, clientcore.PutOptions{})
	if err != nil {
		t.Fatalf("PutFiles: %v", err)
	}
	if len(results) != 1 || results[0].Error != "" {
		t.Fatalf("result = %+v", results)
	}
	if results[0].StartOffset != 0 {
		t.Errorf("unseekable source started at %d, want 0 (restart=true)", results[0].StartOffset)
	}
	got, err := os.ReadFile(filepath.Join(inbox, name))
	if err != nil {
		t.Fatalf("read uploaded file: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Errorf("content = %q, want %q", got, data)
	}
}

// TestClientPutFilesRestartDiscardsPart covers PutOptions.Restart — the UI's "resend": a stale .part must be
// dropped and the whole file re-sent from offset 0 even though the source is seekable.
func TestClientPutFilesRestartDiscardsPart(t *testing.T) {
	inbox := t.TempDir()
	data := []byte("restart-full-content")
	name := "restart.bin"
	stale := []byte("stale-prefix")

	root, err := os.OpenRoot(inbox)
	if err != nil {
		t.Fatal(err)
	}
	if err := root.MkdirAll(filePartDir, 0700); err != nil {
		t.Fatal(err)
	}
	key := contentKey(name, uint64(len(data)))
	f, err := root.OpenFile(filePartDir+"/"+key+".part", os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(stale); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := writePartSidecar(root, filePartDir+"/"+key+".json", partSidecar{
		Name: name, Size: uint64(len(data)), Received: uint64(len(stale)),
	}); err != nil {
		t.Fatal(err)
	}
	root.Close()

	conn := startInboxSession(t, inbox)
	src := bytes.NewReader(data) // seekable: without Restart this would resume at len(stale)
	results, err := clientcore.PutFiles(context.Background(), conn, []clientcore.FileSource{{
		Name: name, Size: int64(len(data)), Reader: src, Seeker: src,
	}}, clientcore.PutOptions{Restart: true, ChunkSize: 8})
	if err != nil {
		t.Fatalf("PutFiles: %v", err)
	}
	if len(results) != 1 || results[0].Error != "" {
		t.Fatalf("result = %+v", results)
	}
	if results[0].StartOffset != 0 {
		t.Errorf("start offset = %d, want 0 with Restart", results[0].StartOffset)
	}
	if results[0].TransferredBytes != int64(len(data)) {
		t.Errorf("transferred bytes = %d, want %d (whole file resent)", results[0].TransferredBytes, len(data))
	}
	got, err := os.ReadFile(filepath.Join(inbox, name))
	if err != nil {
		t.Fatalf("read uploaded file: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Errorf("content = %q, want %q (stale .part must not leak into the result)", got, data)
	}
}

// startWritableRootSession serves one real file session with a single explicitly writable root.
func startWritableRootSession(t *testing.T, root string) *transport.SecureConn {
	t.Helper()
	t.Setenv("VIALYNC_DATA_DIR", t.TempDir())
	ConfigureFileService(FileServiceConfig{
		Roots: []FileRootConfig{{RootID: "home", Path: root, Writable: true}},
	})
	t.Cleanup(func() { ConfigureFileService(FileServiceConfig{Enabled: false}) })

	cli, agentConn, cleanup := newTestTunnelTCP(t)
	t.Cleanup(cleanup)
	go handleFileSession(agentConn, "p2p", "", "test-remote", "test-peer", time.Now())
	return cli
}

// TestClientVersionConflictAndTrash drives clientcore's version-guarded upload plus the recycle-bin API against
// the real agent handler.
func TestClientVersionConflictAndTrash(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "doc.txt")
	mustWriteFile(t, target, "v1")
	old := time.Unix(1700000000, 0)
	if err := os.Chtimes(target, old, old); err != nil {
		t.Fatal(err)
	}

	conn := startWritableRootSession(t, root)
	sess, err := clientcore.OpenFileSession(conn, 16*1024)
	if err != nil {
		t.Fatalf("open file session: %v", err)
	}
	ctx := context.Background()

	info, err := sess.Stat(ctx, "home", "doc.txt")
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	version := clientcore.UploadRequest{
		RootID: "home", Path: "doc.txt", Size: 2, Truncate: true,
		ExpectVersion: true, ExpectedSize: uint64(info.Size), ExpectedMTimeUnix: info.MTimeUnix,
	}

	// The version the caller saw still holds, so the overwrite goes through.
	version.Reader = bytes.NewReader([]byte("v2"))
	if _, err := sess.Upload(ctx, version, clientcore.WriteOptions{}); err != nil {
		t.Fatalf("matching-version upload: %v", err)
	}
	if got := readTestFile(t, target); got != "v2" {
		t.Errorf("content after versioned upload = %q, want %q", got, "v2")
	}

	// The same version is stale now: the agent refuses and the newer content survives.
	version.Reader = bytes.NewReader([]byte("v3"))
	_, err = sess.Upload(ctx, version, clientcore.WriteOptions{})
	var opErr *clientcore.FileOpError
	if !errors.As(err, &opErr) || opErr.Code != pb.ErrorCode_ERR_FILE_CONFLICT {
		t.Fatalf("stale upload error = %v, want ERR_FILE_CONFLICT", err)
	}
	if got := readTestFile(t, target); got != "v2" {
		t.Errorf("refused upload changed the file: %q", got)
	}

	// Deletion goes to the recycle bin and the client can put the file back where it was.
	deleted, err := sess.Delete(ctx, "home", "doc.txt", false, false)
	if err != nil || !deleted.Trashed {
		t.Fatalf("delete = %+v, %v", deleted, err)
	}
	entries, err := sess.ListTrash(ctx, "home")
	if err != nil {
		t.Fatalf("list trash: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("trash entries = %+v, want 1", entries)
	}
	entry := entries[0]
	if entry.Path != "doc.txt" || !entry.Restorable || entry.IsDir || entry.Size != 2 || entry.DeletedUnix == 0 {
		t.Fatalf("trash entry = %+v", entry)
	}
	restored, err := sess.RestoreTrash(ctx, "home", entry.Entry, false)
	if err != nil || restored.Path != "doc.txt" {
		t.Fatalf("restore = %+v, %v", restored, err)
	}
	if got := readTestFile(t, target); got != "v2" {
		t.Errorf("restored content = %q, want %q", got, "v2")
	}
	if left, err := sess.ListTrash(ctx, "home"); err != nil || len(left) != 0 {
		t.Errorf("trash after restore = %+v, %v", left, err)
	}
}

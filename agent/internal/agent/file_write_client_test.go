// file_write_client_test.go end-to-end validation of the Go client half (clientcore) against the real agent
// stage-3 write path: upload (create/truncate/append/must-create), mkdir, rename, delete into the recycle bin,
// the read-only refusal, and cancellation.

package agent

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hust-lai/vialync/agent/clientcore"
	pb "github.com/hust-lai/vialync/core/proto"
)

// cancelAfterReader cancels the upload context once the given number of source bytes has been consumed, which is
// how a paused/killed mobile app looks to the client API mid-transfer.
type cancelAfterReader struct {
	r         io.Reader
	remaining int
	cancel    func()
}

func (c *cancelAfterReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.remaining -= n
	if c.remaining <= 0 {
		c.cancel()
	}
	return n, err
}

// openClientWriteSession starts a real agent file session on one side of a Noise tunnel and returns a clientcore
// session (announcing file.ro + file.rw) driving the other side.
func openClientWriteSession(t *testing.T, cfg FileServiceConfig, chunk int) *clientcore.ReadSession {
	t.Helper()
	t.Setenv("VIALYNC_DATA_DIR", t.TempDir())
	ConfigureFileService(cfg)
	t.Cleanup(func() { ConfigureFileService(FileServiceConfig{Enabled: false}) })

	// TCP rather than net.Pipe: the client pipelines write blocks, so an unbuffered transport would deadlock
	// against the agent's ACK writes (same reason the stage-1 upload tests use the TCP tunnel).
	cli, agentConn, cleanup := newTestTunnelTCP(t)
	t.Cleanup(cleanup)
	go handleFileSession(agentConn, "p2p", "", "test-remote", "test-peer", time.Now())

	sess, err := clientcore.OpenFileSession(cli, chunk)
	if err != nil {
		t.Fatalf("open write session: %v", err)
	}
	return sess
}

// wantFileOpCode asserts err is the structured rejection the agent promised, with the given code.
func wantFileOpCode(t *testing.T, err error, code pb.ErrorCode) {
	t.Helper()
	var opErr *clientcore.FileOpError
	if !errors.As(err, &opErr) {
		t.Fatalf("error = %v (%T), want *clientcore.FileOpError", err, err)
	}
	if opErr.Code != code {
		t.Fatalf("error code = %s, want %s (%v)", opErr.Code, code, err)
	}
}

// TestClientWriteUploadMkdirRenameDelete covers the write API a mobile UI drives: mkdir, upload, append,
// truncate, must-create, rename (with and without overwrite) and both delete modes.
func TestClientWriteUploadMkdirRenameDelete(t *testing.T) {
	root := t.TempDir()
	sess := openClientWriteSession(t, FileServiceConfig{
		Roots: []FileRootConfig{{RootID: "home", Path: root, Writable: true}},
	}, 16)
	ctx := context.Background()

	if !hasCapability(sess.Limits().Capabilities, "file.rw") {
		t.Errorf("capabilities = %v, want file.rw", sess.Limits().Capabilities)
	}
	roots, err := sess.ListRoots(ctx)
	if err != nil || len(roots) != 1 || roots[0].ReadOnly {
		t.Fatalf("roots = %+v, err = %v; want one writable root", roots, err)
	}

	if err := sess.Mkdir(ctx, "home", "dir", false, false); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	// A second mkdir without must_create is an idempotent success; with it, an explicit rejection.
	if err := sess.Mkdir(ctx, "home", "dir", false, false); err != nil {
		t.Fatalf("idempotent mkdir: %v", err)
	}
	wantFileOpCode(t, sess.Mkdir(ctx, "home", "dir", false, true), pb.ErrorCode_ERR_FILE_EXISTS)

	content := patternBytes(1000)
	var progressTotal, progressDone int64
	res, err := sess.Upload(ctx, clientcore.UploadRequest{
		RootID:     "home",
		Path:       "dir/up.bin",
		Size:       int64(len(content)),
		Reader:     bytes.NewReader(content),
		Create:     true,
		MustCreate: true,
	}, clientcore.WriteOptions{ChunkSize: 64, Window: 3, Progress: func(done, total int64) {
		progressDone, progressTotal = done, total
	}})
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	if res.Size != int64(len(content)) || res.StartOffset != 0 || res.BytesWritten != int64(len(content)) {
		t.Fatalf("upload result = %+v", res)
	}
	if progressDone != res.Size || progressTotal != res.Size {
		t.Errorf("progress = %d/%d, want %d/%d", progressDone, progressTotal, res.Size, res.Size)
	}
	if got, _ := os.ReadFile(filepath.Join(root, "dir", "up.bin")); !bytes.Equal(got, content) {
		t.Fatalf("uploaded content mismatch: %d bytes on disk, want %d", len(got), len(content))
	}

	// Append continues at the existing end.
	tail := []byte("tail")
	app, err := sess.Upload(ctx, clientcore.UploadRequest{
		RootID: "home", Path: "dir/up.bin", Size: int64(len(tail)), Reader: bytes.NewReader(tail), Append: true,
	}, clientcore.WriteOptions{ChunkSize: 64})
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	if app.StartOffset != int64(len(content)) || app.Size != int64(len(content)+len(tail)) {
		t.Fatalf("append result = %+v", app)
	}
	if got, _ := os.ReadFile(filepath.Join(root, "dir", "up.bin")); !bytes.HasSuffix(got, tail) {
		t.Fatal("appended bytes are missing from the file")
	}

	// Truncate replaces the content entirely.
	head := []byte("abc")
	tr, err := sess.Upload(ctx, clientcore.UploadRequest{
		RootID: "home", Path: "dir/up.bin", Size: int64(len(head)), Reader: bytes.NewReader(head), Truncate: true,
	}, clientcore.WriteOptions{ChunkSize: 64})
	if err != nil {
		t.Fatalf("truncate upload: %v", err)
	}
	if tr.Size != int64(len(head)) {
		t.Fatalf("truncate result = %+v", tr)
	}

	// DeferSync trades per-block fsync for one flush on close; the bytes must still be there afterwards.
	if _, err := sess.Upload(ctx, clientcore.UploadRequest{
		RootID: "home", Path: "dir/deferred.bin", Size: 7, Reader: strings.NewReader("defer!!"), Create: true, DeferSync: true,
	}, clientcore.WriteOptions{ChunkSize: 3, Window: 2}); err != nil {
		t.Fatalf("defer_sync upload: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(root, "dir", "deferred.bin")); string(got) != "defer!!" {
		t.Fatalf("deferred file = %q", got)
	}

	// must_create on an existing file is refused without touching it.
	_, err = sess.Upload(ctx, clientcore.UploadRequest{
		RootID: "home", Path: "dir/up.bin", Size: 1, Reader: strings.NewReader("x"), MustCreate: true,
	}, clientcore.WriteOptions{})
	wantFileOpCode(t, err, pb.ErrorCode_ERR_FILE_EXISTS)

	// Rename: a missing target succeeds; an existing one needs overwrite=true.
	if err := sess.Rename(ctx, "home", "dir/up.bin", "dir/moved.bin", false); err != nil {
		t.Fatalf("rename: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "dir", "up.bin")); !os.IsNotExist(err) {
		t.Fatalf("source still present after rename (err=%v)", err)
	}
	wantFileOpCode(t, sess.Rename(ctx, "home", "dir/moved.bin", "dir/deferred.bin", false), pb.ErrorCode_ERR_FILE_EXISTS)
	if err := sess.Rename(ctx, "home", "dir/moved.bin", "dir/deferred.bin", true); err != nil {
		t.Fatalf("overwriting rename: %v", err)
	}

	// Delete defaults to the recycle bin; the entry leaves its place but stays recoverable inside the root.
	del, err := sess.Delete(ctx, "home", "dir/deferred.bin", false, false)
	if err != nil {
		t.Fatalf("delete: %v", err)
	}
	if !del.Trashed || !strings.HasPrefix(del.TrashPath, fileTrashDir+"/") || del.Bytes == 0 {
		t.Fatalf("delete result = %+v", del)
	}
	if _, err := os.Stat(filepath.Join(root, del.TrashPath)); err != nil {
		t.Fatalf("trashed entry missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "dir", "deferred.bin")); !os.IsNotExist(err) {
		t.Fatalf("deleted entry still in place (err=%v)", err)
	}

	// Permanent delete skips the bin.
	if _, err := sess.Upload(ctx, clientcore.UploadRequest{
		RootID: "home", Path: "dir/gone.bin", Size: 2, Reader: strings.NewReader("gg"), Create: true,
	}, clientcore.WriteOptions{}); err != nil {
		t.Fatalf("seed permanent delete: %v", err)
	}
	perm, err := sess.Delete(ctx, "home", "dir/gone.bin", false, true)
	if err != nil || perm.Trashed {
		t.Fatalf("permanent delete = %+v, err = %v", perm, err)
	}
	if _, err := os.Stat(filepath.Join(root, "dir", "gone.bin")); !os.IsNotExist(err) {
		t.Fatalf("permanently deleted entry still present (err=%v)", err)
	}
}

// TestClientWriteRefusalsAndCancel covers the three client-visible failure shapes: a read-only root, a cancelled
// upload (handle released, partial prefix kept), and a path outside the root.
func TestClientWriteRefusalsAndCancel(t *testing.T) {
	root := t.TempDir()
	sess := openClientWriteSession(t, FileServiceConfig{
		Roots: []FileRootConfig{{RootID: "home", Path: root}}, // no write grant
	}, 0)
	ctx := context.Background()

	_, err := sess.Upload(ctx, clientcore.UploadRequest{
		RootID: "home", Path: "x.bin", Size: 1, Reader: strings.NewReader("x"), Create: true,
	}, clientcore.WriteOptions{})
	wantFileOpCode(t, err, pb.ErrorCode_ERR_FILE_READ_ONLY)

	if err := sess.Mkdir(ctx, "home", "sub", false, false); err == nil {
		t.Fatal("mkdir on a read-only root must be refused")
	} else {
		wantFileOpCode(t, err, pb.ErrorCode_ERR_FILE_READ_ONLY)
	}
	if _, err := sess.Delete(ctx, "home", "x.bin", false, false); err == nil {
		t.Fatal("delete on a read-only root must be refused")
	} else {
		wantFileOpCode(t, err, pb.ErrorCode_ERR_FILE_READ_ONLY)
	}

	// A writable session refuses client paths that try to leave the root.
	wroot := t.TempDir()
	writable := openClientWriteSession(t, FileServiceConfig{
		Roots: []FileRootConfig{{RootID: "home", Path: wroot, Writable: true}},
	}, 0)
	for _, p := range []string{"../escape.bin", "/abs.bin", ".vialync-trash/evil.bin"} {
		_, err := writable.Upload(ctx, clientcore.UploadRequest{
			RootID: "home", Path: p, Size: 1, Reader: strings.NewReader("x"), Create: true,
		}, clientcore.WriteOptions{})
		if err == nil {
			t.Fatalf("upload to %q must be refused", p)
		}
	}

	// Cancellation mid-upload: the prefix that was already acknowledged stays, the handle is released.
	cancelled, cancel := context.WithCancel(ctx)
	big := patternBytes(4096)
	src := &cancelAfterReader{r: bytes.NewReader(big), remaining: 1024, cancel: cancel}
	res, err := writable.Upload(cancelled, clientcore.UploadRequest{
		RootID: "home", Path: "big.bin", Size: int64(len(big)), Reader: src, Create: true,
	}, clientcore.WriteOptions{ChunkSize: 256, Window: 2})
	if !errors.Is(err, context.Canceled) || !res.Cancelled {
		t.Fatalf("cancel result = %+v, err = %v; want context.Canceled", res, err)
	}
	if res.BytesWritten == 0 || res.BytesWritten >= int64(len(big)) {
		t.Fatalf("cancelled after %d bytes, want a partial prefix", res.BytesWritten)
	}
	// The acknowledged prefix is on disk; FILE_CLOSE released the handle without failing the session.
	st, err := os.Stat(filepath.Join(wroot, "big.bin"))
	size := int64(-1)
	if st != nil {
		size = st.Size()
	}
	if err != nil || size != res.BytesWritten {
		t.Fatalf("partial file size = %d (err=%v), want %d", size, err, res.BytesWritten)
	}
}

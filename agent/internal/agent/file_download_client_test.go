// file_download_client_test.go end-to-end validation of the Go client half (clientcore) against the real agent
// read path: browse, download, three interrupted attempts that resume from the last verified byte, and the
// SHA-256 parity check the stage-2 acceptance criterion demands.

package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hust-lai/vialync/agent/clientcore"
	"github.com/hust-lai/vialync/core/proto"
)

// patternBytes returns deterministic pseudo-random bytes, so a large file can be compared without a literal.
func patternBytes(n int) []byte {
	b := make([]byte, n)
	x := uint32(2463534242)
	for i := range b {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		b[i] = byte(x)
	}
	return b
}

// openClientReadSession starts a real agent file session on one side of a Noise tunnel and returns a
// clientcore ReadSession driving the other side, plus a function that drops the tunnel (simulating a
// connection loss mid-download).
func openClientReadSession(t *testing.T, cfg FileServiceConfig, chunk int) (*clientcore.ReadSession, func()) {
	t.Helper()
	t.Setenv("VIALYNC_DATA_DIR", t.TempDir())
	ConfigureFileService(cfg)
	t.Cleanup(func() { ConfigureFileService(FileServiceConfig{Enabled: false}) })

	cli, agentConn, cleanup := newTestTunnel(t)
	t.Cleanup(cleanup)
	go handleFileSession(agentConn, "p2p", "", "test-remote", "test-peer", time.Now())

	sess, err := clientcore.OpenReadSession(cli, chunk)
	if err != nil {
		t.Fatalf("open read session: %v", err)
	}
	drop := func() {
		_ = cli.Close()
		_ = agentConn.Close()
		cleanup()
	}
	return sess, drop
}

// cutWriter accepts bytes and severs the tunnel once this attempt has taken its quota, which is what a network
// drop or app kill looks like to the client.
type cutWriter struct {
	dst     *bytes.Buffer
	left    int
	drop    func()
	dropped bool
}

func (w *cutWriter) Write(p []byte) (int, error) {
	n, err := w.dst.Write(p)
	if !w.dropped {
		w.left -= n
		if w.left <= 0 {
			w.dropped = true
			w.drop()
		}
	}
	return n, err
}

func TestClientDownloadBrowseAndResume(t *testing.T) {
	root := t.TempDir()
	data := patternBytes(150_000)
	mustWriteFile(t, filepath.Join(root, "big.bin"), string(data))
	mustWriteFile(t, filepath.Join(root, "small.txt"), "hello")

	cfg := FileServiceConfig{Roots: []FileRootConfig{{RootID: "r", Path: root}}}
	sess, _ := openClientReadSession(t, cfg, 32*1024)
	ctx := context.Background()

	roots, err := sess.ListRoots(ctx)
	if err != nil {
		t.Fatalf("list roots: %v", err)
	}
	if len(roots) != 1 || roots[0].RootID != "r" || !roots[0].ReadOnly {
		t.Fatalf("roots = %+v", roots)
	}

	page, err := sess.List(ctx, clientcore.ListRequest{RootID: "r", Sort: "name"})
	if err != nil {
		t.Fatalf("list dir: %v", err)
	}
	if len(page.Entries) != 2 || page.Entries[0].Name != "big.bin" {
		t.Fatalf("page = %+v", page)
	}

	stat, err := sess.Stat(ctx, "r", "big.bin")
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if stat.IsDir || stat.Size != int64(len(data)) {
		t.Fatalf("stat = %+v", stat)
	}
	// An escape attempt is an application refusal (typed), not a transport failure.
	if _, err := sess.Stat(ctx, "r", "../escape"); err == nil {
		t.Fatal("stat of an escaping path succeeded")
	} else if opErr, ok := err.(*clientcore.FileOpError); !ok || opErr.Code != proto.ErrorCode_ERR_FILE_NOT_IN_ROOT {
		t.Fatalf("escape stat error = %v, want ERR_FILE_NOT_IN_ROOT", err)
	}

	var full bytes.Buffer
	res, err := sess.Download(ctx, clientcore.DownloadRequest{
		RootID: "r", Path: "big.bin", Dest: &full, ExpectedSize: int64(len(data)), WantSHA256: true,
	}, clientcore.DownloadOptions{ChunkSize: 16 * 1024})
	if err != nil {
		t.Fatalf("download: %v", err)
	}
	if res.Size != int64(len(data)) || res.ResumeOffset != int64(len(data)) || res.TransferredBytes != int64(len(data)) {
		t.Fatalf("result = %+v", res)
	}
	if !bytes.Equal(full.Bytes(), data) {
		t.Fatal("downloaded bytes differ from the source")
	}
	// The whole-file digest is what Android compares its finished .part against.
	wantDigest := sha256.Sum256(data)
	if res.SourceSHA256 != hex.EncodeToString(wantDigest[:]) {
		t.Fatalf("source sha256 = %q, want %x", res.SourceSHA256, wantDigest)
	}
	// The pinned source mtime travels back with the result so the client can detect a changed file later.
	if info, serr := os.Stat(filepath.Join(root, "big.bin")); serr != nil || res.MTimeUnix != info.ModTime().Unix() {
		t.Fatalf("source mtime = %d, stat error %v", res.MTimeUnix, serr)
	}

	// A resumed attempt writes the already-verified prefix locally, then fetches only the tail.
	sess2, _ := openClientReadSession(t, cfg, 32*1024)
	const prefix = 100_000
	resumed := bytes.NewBuffer(append([]byte(nil), data[:prefix]...))
	res2, err := sess2.Download(ctx, clientcore.DownloadRequest{
		RootID: "r", Path: "big.bin", Dest: resumed, StartOffset: prefix, WantSHA256: true,
	}, clientcore.DownloadOptions{ChunkSize: 16 * 1024})
	if err != nil {
		t.Fatalf("resumed download: %v", err)
	}
	if res2.StartOffset != prefix || res2.TransferredBytes != int64(len(data)-prefix) ||
		res2.ResumeOffset != int64(len(data)) {
		t.Fatalf("resumed result = %+v", res2)
	}
	// A resumed attempt still gets the digest of the whole file, never just of the fetched tail.
	if res2.SourceSHA256 != hex.EncodeToString(wantDigest[:]) {
		t.Fatalf("resumed source sha256 = %q, want %x", res2.SourceSHA256, wantDigest)
	}
	sumSource := sha256.Sum256(data)
	sumResumed := sha256.Sum256(resumed.Bytes())
	if sumSource != sumResumed {
		t.Fatal("SHA-256 mismatch after resume")
	}
}

// TestClientDownloadInterruptedThreeTimes is the acceptance scenario: three dropped attempts, each resuming
// from the last ACKed offset, ending with a byte-identical file.
func TestClientDownloadInterruptedThreeTimes(t *testing.T) {
	root := t.TempDir()
	data := patternBytes(400_000)
	mustWriteFile(t, filepath.Join(root, "big.bin"), string(data))
	cfg := FileServiceConfig{Roots: []FileRootConfig{{RootID: "r", Path: root}}}
	ctx := context.Background()

	local := &bytes.Buffer{}
	offset := int64(0)
	for attempt := 1; attempt <= 3; attempt++ {
		sess, drop := openClientReadSession(t, cfg, 32*1024)
		w := &cutWriter{dst: local, left: 64 * 1024, drop: drop}
		res, err := sess.Download(ctx, clientcore.DownloadRequest{
			RootID: "r", Path: "big.bin", Dest: w, StartOffset: offset,
		}, clientcore.DownloadOptions{ChunkSize: 16 * 1024})
		if err == nil {
			t.Fatalf("attempt %d: expected the severed tunnel to fail the download", attempt)
		}
		if !w.dropped {
			t.Fatalf("attempt %d: writer never dropped the tunnel", attempt)
		}
		if res.Cancelled {
			t.Fatalf("attempt %d: a dropped tunnel must not be reported as a cancellation", attempt)
		}
		if res.ResumeOffset <= offset {
			t.Fatalf("attempt %d: resume offset did not advance (%d → %d)", attempt, offset, res.ResumeOffset)
		}
		offset = res.ResumeOffset
		drop()
	}

	sess, _ := openClientReadSession(t, cfg, 32*1024)
	res, err := sess.Download(ctx, clientcore.DownloadRequest{
		RootID: "r", Path: "big.bin", Dest: local, StartOffset: offset,
	}, clientcore.DownloadOptions{ChunkSize: 16 * 1024})
	if err != nil {
		t.Fatalf("final download: %v", err)
	}
	if res.ResumeOffset != int64(len(data)) {
		t.Fatalf("final offset = %d, want %d", res.ResumeOffset, len(data))
	}
	if !bytes.Equal(local.Bytes(), data) {
		t.Fatalf("reassembled file differs (got %d bytes, want %d)", local.Len(), len(data))
	}
	if sha256.Sum256(local.Bytes()) != sha256.Sum256(data) {
		t.Fatal("SHA-256 mismatch after three resumes")
	}
}

// TestClientDownloadRefusals: a changed size and an out-of-range resume offset are refused locally instead of
// producing a corrupt local file.
func TestClientDownloadRefusals(t *testing.T) {
	root := t.TempDir()
	data := patternBytes(10_000)
	mustWriteFile(t, filepath.Join(root, "f.bin"), string(data))
	sess, _ := openClientReadSession(t, FileServiceConfig{
		Roots: []FileRootConfig{{RootID: "r", Path: root}},
	}, 0)
	ctx := context.Background()

	_, err := sess.Download(ctx, clientcore.DownloadRequest{
		RootID: "r", Path: "f.bin", Dest: &bytes.Buffer{}, ExpectedSize: 42,
	}, clientcore.DownloadOptions{})
	wantFileOpCode(t, err, proto.ErrorCode_ERR_FILE_CHANGED)
	_, err = sess.Download(ctx, clientcore.DownloadRequest{
		RootID: "r", Path: "f.bin", Dest: &bytes.Buffer{}, StartOffset: int64(len(data)) + 1,
	}, clientcore.DownloadOptions{})
	wantFileOpCode(t, err, proto.ErrorCode_ERR_FILE_CHANGED)
	// A refused OPEN/CLOSE pair must leave the session usable.
	var buf bytes.Buffer
	if _, err := sess.Download(ctx, clientcore.DownloadRequest{
		RootID: "r", Path: "f.bin", Dest: &buf,
	}, clientcore.DownloadOptions{}); err != nil {
		t.Fatalf("download after refusals: %v", err)
	}
	if !bytes.Equal(buf.Bytes(), data) {
		t.Fatal("post-refusal download differs")
	}
}

// TestClientDownloadCancel: a cancelled context returns the partial result and the last verified offset.
func TestClientDownloadCancel(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "f.bin"), string(patternBytes(200_000)))
	sess, _ := openClientReadSession(t, FileServiceConfig{
		Roots: []FileRootConfig{{RootID: "r", Path: root}},
	}, 32*1024)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var buf bytes.Buffer
	first := true
	res, err := sess.Download(ctx, clientcore.DownloadRequest{
		RootID: "r", Path: "f.bin", Dest: &buf,
	}, clientcore.DownloadOptions{ChunkSize: 16 * 1024, Progress: func(done, total int64) {
		if first {
			first = false
			cancel()
		}
	}})
	if err == nil {
		t.Fatalf("cancelled download returned no error (result %+v)", res)
	}
	if !res.Cancelled || res.ResumeOffset < 0 || res.ResumeOffset > int64(buf.Len()) {
		t.Fatalf("cancel result = %+v (buffer %d)", res, buf.Len())
	}
}

package mobile

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNewDownloaderValidation(t *testing.T) {
	if _, err := NewDownloader(nil); err == nil {
		t.Error("nil options must fail")
	}
	if _, err := NewDownloader(&DownloadOptions{Path: "a", Fd: 0}); err == nil {
		t.Error("fd 0 must fail")
	}
	if _, err := NewDownloader(&DownloadOptions{Path: "", Fd: 1}); err == nil {
		t.Error("empty path must fail")
	}
	if _, err := NewDownloader(&DownloadOptions{Path: "a", Fd: 1, StartOffset: -1}); err == nil {
		t.Error("negative start offset must fail")
	}

	// A real fd is accepted; ownership passes to Go (Close releases it even when Start never ran).
	_, fd := tempFD(t)
	d, err := NewDownloader(&DownloadOptions{Path: "dir/a.bin", Fd: fd, Size: -1})
	if err != nil {
		t.Fatalf("NewDownloader: %v", err)
	}
	res := d.Result()
	if res.State != StateRunning || res.Path != "dir/a.bin" || res.ResumeOffset != 0 {
		t.Errorf("initial result = %+v", res)
	}
	if d.Route() != "" {
		t.Errorf("route before Start = %q", d.Route())
	}
	d.Close() // not started → closes the fd and returns immediately
}

// TestPositionPart: a .part with a stale tail is truncated to StartOffset, a shorter one is refused (the
// sidecar is ahead of the disk), and the descriptor ends positioned at the resume point.
func TestPositionPart(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.part")
	if err := os.WriteFile(p, []byte("0123456789"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(p, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	d := &Downloader{opts: DownloadOptions{StartOffset: 4, Path: "a.bin"}, file: f}
	if err := d.positionPart(); err != nil {
		t.Fatalf("positionPart: %v", err)
	}
	if info, err := f.Stat(); err != nil || info.Size() != 4 {
		t.Fatalf("part size after truncate = %v (%v)", info, err)
	}
	if pos, err := f.Seek(0, io.SeekCurrent); err != nil || pos != 4 {
		t.Fatalf("descriptor offset = %d (%v), want 4", pos, err)
	}
	_ = f.Close()

	// A sidecar claiming more bytes than the file holds must be refused instead of zero-filling.
	short, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	d2 := &Downloader{opts: DownloadOptions{StartOffset: 100, Path: "a.bin"}, file: short}
	if err := d2.positionPart(); err == nil {
		t.Fatal("a .part shorter than StartOffset was accepted")
	}
	_ = short.Close()
}

func TestPersistNetworkCompletionDoesNotMarkLocalFileDone(t *testing.T) {
	if err := Init(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	d := &Downloader{
		opts:       DownloadOptions{DeviceID: "123456789", TransferID: "tid-net-done", Path: "a.pdf", Size: 10},
		transferID: "tid-net-done",
		result: DownloadResult{
			Size: 10, TransferredBytes: 10, ResumeOffset: 10, State: StateDone,
		},
	}
	if err := d.persistNetworkCompletion(); err != nil {
		t.Fatal(err)
	}
	st := decodeHistory(t)
	if len(st.Transfers) != 1 {
		t.Fatalf("records = %d", len(st.Transfers))
	}
	rec := st.Transfers[0]
	if rec.State != StateRunning || len(rec.Files) != 1 || rec.Files[0].State != StateRunning {
		t.Fatalf("network completion must stay running before local commit: total=%q files=%+v", rec.State, rec.Files)
	}
	if rec.TransferredBytes != 10 || rec.Files[0].TransferredBytes != 10 {
		t.Fatalf("network byte counts were not preserved: total=%d file=%d", rec.TransferredBytes, rec.Files[0].TransferredBytes)
	}
	if err := UpdateTransferFinalPath("tid-net-done", "/downloads/a.pdf", ""); err != nil {
		t.Fatal(err)
	}
	rec = decodeHistory(t).Transfers[0]
	if rec.State != StateDone || rec.Files[0].State != StateDone || rec.FinalPath != "/downloads/a.pdf" {
		t.Fatalf("final-path commit did not atomically finish history: %+v files=%+v", rec, rec.Files)
	}
}

// TestDownloadPersistReceiveRecord: the download writes a "receive" record with root/source/target fields and
// one file row, so Android can show sends and receives in separate tabs.
func TestDownloadPersistReceiveRecord(t *testing.T) {
	if err := Init(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	d := &Downloader{
		opts: DownloadOptions{
			DeviceID: "123456789", TransferID: "tid-r1", RootID: "home",
			Path: "Downloads/2026/a.pdf", TargetURI: "content://tree/1", Size: 10,
		},
		transferID: "tid-r1",
		createdAt:  1000,
		result: DownloadResult{
			Path: "Downloads/2026/a.pdf", Size: 10, ResumeOffset: 10, TransferredBytes: 10,
			SourceMTime: 1750000000, Route: RouteDirect, State: StateRunning,
		},
	}
	d.persist(StateDone, 0, "")

	raw := ListTransfersJSON()
	var store transferStore
	if err := json.Unmarshal([]byte(raw), &store); err != nil {
		t.Fatalf("history is not valid JSON: %v", err)
	}
	if len(store.Transfers) != 1 {
		t.Fatalf("records = %d, want 1", len(store.Transfers))
	}
	rec := store.Transfers[0]
	if rec.Direction != DirectionReceive || rec.RootID != "home" ||
		rec.SourcePath != "Downloads/2026/a.pdf" || rec.TargetURI != "content://tree/1" {
		t.Fatalf("receive record = %+v", rec)
	}
	if rec.State != StateDone || rec.TransferredBytes != 10 || rec.TotalBytes != 10 {
		t.Fatalf("receive totals = %+v", rec)
	}
	f := rec.Files[0]
	if f.Name != "a.pdf" || f.State != StateDone || f.ResumeOffset != 10 || f.TransferredBytes != 10 {
		t.Fatalf("receive file row = %+v", f)
	}
	if !strings.Contains(raw, `"direction":"receive"`) {
		t.Errorf("persisted JSON misses direction: %s", raw)
	}
}

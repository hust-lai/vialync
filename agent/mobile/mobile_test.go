package mobile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/hust-lai/vialync/agent/clientcore"
)

func TestInitAndEmptyHistory(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if got := os.Getenv("VIALYNC_DATA_DIR"); got != dir {
		t.Errorf("VIALYNC_DATA_DIR = %q, want %q", got, dir)
	}
	raw := ListTransfersJSON()
	var store transferStore
	if err := json.Unmarshal([]byte(raw), &store); err != nil {
		t.Fatalf("empty history is not valid JSON: %v (%s)", err, raw)
	}
	if store.Version != 2 || len(store.Transfers) != 0 {
		t.Fatalf("empty history = %+v", store)
	}
}

func TestRunningRecordAndTerminalUpsert(t *testing.T) {
	if err := Init(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	entries := []coreFileEntry{{Name: "a.bin", Size: 10}, {Name: "b.txt", Size: 3}}
	u := NewUploader(&Options{DeviceID: "123456789", TransferID: "tid-1"})
	u.transferID = "tid-1"
	u.createdAt = 1000

	// First: a running record (what Start writes before any network work).
	u.persistRecord(runningFiles(entries), StateRunning, 0, "")
	var store transferStore
	if err := json.Unmarshal([]byte(ListTransfersJSON()), &store); err != nil {
		t.Fatal(err)
	}
	if len(store.Transfers) != 1 || store.Transfers[0].State != StateRunning {
		t.Fatalf("running store = %+v", store)
	}
	if store.Transfers[0].Files[0].State != StateRunning || store.Transfers[0].Files[0].ResumeOffset != 0 {
		t.Fatalf("running file = %+v", store.Transfers[0].Files[0])
	}

	// Then: the terminal update with the SAME transferId replaces it (no duplicate), preserving createdAt.
	files := []transferFile{
		{Name: "a.bin", StoredName: "a.bin", Size: 10, State: StateDone, TransferredBytes: 10, ResumeOffset: 10},
		{Name: "b.txt", Size: 3, State: StateFailed, ErrorCode: 12, Error: "quota", TransferredBytes: 1, ResumeOffset: 1},
	}
	u.persistRecord(files, StateFailed, 12, "quota")
	if err := json.Unmarshal([]byte(ListTransfersJSON()), &store); err != nil {
		t.Fatal(err)
	}
	if len(store.Transfers) != 1 {
		t.Fatalf("retry duplicated the record: %d", len(store.Transfers))
	}
	rec := store.Transfers[0]
	if rec.State != StateFailed || rec.CreatedAt != 1000 || rec.TotalBytes != 13 || rec.TransferredBytes != 11 {
		t.Fatalf("terminal record = %+v", rec)
	}
	if rec.Files[0].State != StateDone || rec.Files[1].State != StateFailed {
		t.Fatalf("per-file states = %+v", rec.Files)
	}
	if rec.Direction != DirectionSend {
		t.Errorf("upload direction = %q, want %q", rec.Direction, DirectionSend)
	}
	if rec.UpdatedAt < rec.CreatedAt {
		t.Errorf("updatedAt %d < createdAt %d", rec.UpdatedAt, rec.CreatedAt)
	}
}

func TestHistoryRetentionAndCorruptFallback(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir); err != nil {
		t.Fatal(err)
	}
	u := NewUploader(&Options{DeviceID: "1"})
	for i := 0; i < 105; i++ {
		u.transferID = "tid-" + string(rune('a'+i%26)) + "-" + strconv.Itoa(i)
		u.createdAt = int64(i)
		u.persistRecord([]transferFile{{Name: "f", Size: 1, State: StateDone}}, StateDone, 0, "")
	}
	var store transferStore
	if err := json.Unmarshal([]byte(ListTransfersJSON()), &store); err != nil {
		t.Fatal(err)
	}
	if len(store.Transfers) != 100 {
		t.Fatalf("retention kept %d records, want 100", len(store.Transfers))
	}
	if store.Transfers[0].TransferID != "tid-"+string(rune('a'+104%26))+"-104" {
		t.Errorf("newest record = %q", store.Transfers[0].TransferID)
	}
	// A corrupt file is moved aside and treated as empty; it never breaks the read path.
	path, err := historyPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	raw := ListTransfersJSON()
	if err := json.Unmarshal([]byte(raw), &store); err != nil || len(store.Transfers) != 0 {
		t.Fatalf("corrupt fallback = %s (err %v)", raw, err)
	}
	matches, _ := filepath.Glob(path + historyCorruptMark + "*")
	if len(matches) == 0 {
		t.Error("corrupt file was not moved aside")
	}
}

func TestBatchStateSemantics(t *testing.T) {
	cases := []struct {
		files []transferFile
		want  string
	}{
		{[]transferFile{{State: StateDone}, {State: StateDone}}, StateDone},
		{[]transferFile{{State: StateDone}, {State: StateFailed}}, StateFailed},
		{[]transferFile{{State: StateCancelled}, {State: StateCancelled}}, StateCancelled},
		// A user cancel with some files already done and no failures is still "cancelled", not failed.
		{[]transferFile{{State: StateDone}, {State: StateCancelled}}, StateCancelled},
	}
	for _, c := range cases {
		if got := batchState(c.files); got != c.want {
			t.Errorf("batchState(%v) = %s, want %s", c.files, got, c.want)
		}
	}
}

func TestAddFileValidation(t *testing.T) {
	if err := Init(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	u := NewUploader(&Options{DeviceID: "1"})
	if err := u.AddFile(nil); err == nil {
		t.Error("nil entry must fail")
	}
	if err := u.AddFile(&FileEntry{Name: "", Fd: 1}); err == nil {
		t.Error("empty name must fail")
	}
	if err := u.AddFile(&FileEntry{Name: "a.txt", Fd: 0}); err == nil {
		t.Error("fd 0 must fail")
	}

	// A real fd is accepted and owned by Go afterwards.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pw.Close()
	// The uploader owns and closes the read end; pin the wrapper so its late finalizer cannot close a
	// recycled descriptor (see finalizerFreeFiles).
	finalizerFreeFiles = append(finalizerFreeFiles, pr)
	if err := u.AddFile(&FileEntry{Name: "p.txt", Size: 0, Fd: int32(pr.Fd())}); err != nil {
		t.Fatalf("AddFile with a real fd: %v", err)
	}
	if u.ResultCount() != 0 {
		t.Error("no results before Start")
	}
	if u.Route() != "" {
		t.Errorf("route before Start = %q", u.Route())
	}
	u.Close() // not started → returns immediately
}

// TestLimitsViewJSON covers the handshake snapshot Android reads via Uploader.Limits(): camelCase fields and
// an always-array capabilities list (empty capabilities must not serialize as null).
func TestLimitsViewJSON(t *testing.T) {
	got := limitsViewJSON(&clientcore.FileLimits{
		InboxName:      "inbox",
		MaxFileSize:    1024,
		QuotaRemaining: 2048,
		Capabilities:   []string{"file.put"},
	})
	want := `{"inbox":"inbox","maxFileSize":1024,"quotaRemaining":2048,"capabilities":["file.put"]}`
	if got != want {
		t.Errorf("limits json = %s, want %s", got, want)
	}

	got = limitsViewJSON(&clientcore.FileLimits{})
	want = `{"inbox":"","maxFileSize":0,"quotaRemaining":0,"capabilities":[]}`
	if got != want {
		t.Errorf("empty limits json = %s, want %s", got, want)
	}

	// Before the tunnel is established there is nothing to report.
	if s := NewUploader(nil).Limits(); s != "" {
		t.Errorf("limits before handshake = %q, want empty", s)
	}
}

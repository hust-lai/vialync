// history_test.go covers ANDROID-P1-04: transfers.json is a single-writer, crash-safe document. Concurrent
// completions must not lose records, a reader must never see torn JSON, corrupt state is quarantined, and an
// unwritable store fails the transfer before any network work.

package mobile

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
)

// initHistoryDir points the mobile package at a fresh data dir and returns the history file path.
func initHistoryDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := Init(dir); err != nil {
		t.Fatalf("Init: %v", err)
	}
	path, err := historyPath()
	if err != nil {
		t.Fatalf("historyPath: %v", err)
	}
	return path
}

// decodeHistory parses the current history document.
func decodeHistory(t *testing.T) transferStore {
	t.Helper()
	var st transferStore
	if err := json.Unmarshal([]byte(ListTransfersJSON()), &st); err != nil {
		t.Fatalf("history is not valid JSON: %v", err)
	}
	return st
}

// TestUpdateTransferFinalPathWritesCommittedDestination covers ANDROID-P1-08: the receive record written by Go
// must end up carrying the on-device path Kotlin committed the .part to, without disturbing other fields.
func TestUpdateTransferFinalPathWritesCommittedDestination(t *testing.T) {
	initHistoryDir(t)
	rec := transferRecord{
		TransferID:       "job-1",
		Direction:        DirectionReceive,
		TargetDeviceID:   "device-1",
		RootID:           "root",
		SourcePath:       "docs/report.pdf",
		State:            StateRunning,
		CreatedAt:        100,
		UpdatedAt:        200,
		TotalBytes:       8,
		TransferredBytes: 8,
		Files:            []transferFile{{Name: "report.pdf", Size: 8, State: StateRunning}},
	}
	if err := persistTransferRecord(rec); err != nil {
		t.Fatalf("persistTransferRecord: %v", err)
	}

	if err := UpdateTransferFinalPath("job-1", "/storage/emulated/0/Download/report (1).pdf", "content://dl/1"); err != nil {
		t.Fatalf("UpdateTransferFinalPath: %v", err)
	}

	st := decodeHistory(t)
	if len(st.Transfers) != 1 {
		t.Fatalf("want 1 record, got %d", len(st.Transfers))
	}
	got := st.Transfers[0]
	if got.FinalPath != "/storage/emulated/0/Download/report (1).pdf" {
		t.Fatalf("finalPath = %q", got.FinalPath)
	}
	if got.TargetURI != "content://dl/1" {
		t.Fatalf("targetUri = %q", got.TargetURI)
	}
	if got.State != StateDone || len(got.Files) != 1 || got.Files[0].State != StateDone {
		t.Fatalf("final-path update must atomically mark the receive and file done: state=%q files=%+v", got.State, got.Files)
	}
	if got.SourcePath != "docs/report.pdf" || got.CreatedAt != 100 {
		t.Fatalf("unrelated fields changed: source=%q created=%d", got.SourcePath, got.CreatedAt)
	}
	if got.UpdatedAt <= 200 {
		t.Fatalf("updatedAt must advance, got %d", got.UpdatedAt)
	}
}

// TestUpdateTransferFinalPathRefusesUnknownRecord pins that the update API can never fabricate history.
func TestUpdateTransferFinalPathRefusesUnknownRecord(t *testing.T) {
	initHistoryDir(t)

	if err := UpdateTransferFinalPath("missing", "/tmp/x", ""); err == nil {
		t.Fatal("want an error for an unknown transfer id")
	}
	if got := len(decodeHistory(t).Transfers); got != 0 {
		t.Fatalf("unknown id must not create a record, got %d", got)
	}
}

// TestConcurrentPersistsKeepEveryRecord pins the lost-update bug: many concurrent read-modify-write cycles must
// end with every record present.
func TestConcurrentPersistsKeepEveryRecord(t *testing.T) {
	initHistoryDir(t)

	const n = 30
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			rec := transferRecord{
				TransferID: "tid-" + strconv.Itoa(i),
				CreatedAt:  int64(i + 1),
				UpdatedAt:  int64(i + 1),
				State:      StateDone,
				Files:      []transferFile{{Name: "f", Size: 1, State: StateDone}},
			}
			if err := persistTransferRecord(rec); err != nil {
				t.Errorf("persist %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()

	st := decodeHistory(t)
	if len(st.Transfers) != n {
		t.Fatalf("records = %d, want %d (a concurrent writer lost an update)", len(st.Transfers), n)
	}
	seen := make(map[string]bool, n)
	for _, rec := range st.Transfers {
		seen[rec.TransferID] = true
	}
	for i := 0; i < n; i++ {
		if id := "tid-" + strconv.Itoa(i); !seen[id] {
			t.Fatalf("record %s is missing", id)
		}
	}
}

// TestConcurrentReadsNeverSeeTornJSON pins the read side: List takes the read lock, so a UI parse never hits a
// half-written document.
func TestConcurrentReadsNeverSeeTornJSON(t *testing.T) {
	initHistoryDir(t)

	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			rec := transferRecord{
				TransferID: "tid-" + strconv.Itoa(i),
				CreatedAt:  int64(i + 1),
				UpdatedAt:  int64(i + 1),
				State:      StateDone,
				Files:      []transferFile{{Name: "f", Size: 1, State: StateDone}},
			}
			if err := persistTransferRecord(rec); err != nil {
				t.Errorf("persist %d: %v", i, err)
			}
		}
		close(stop)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			var st transferStore
			if err := json.Unmarshal([]byte(ListTransfersJSON()), &st); err != nil {
				t.Errorf("torn JSON observed: %v", err)
				return
			}
		}
	}()
	wg.Wait()
}

// TestDuplicateTransferIDUpsertsInPlace pins retry semantics: the same id updates one record, keeps createdAt
// and moves it to the front.
func TestDuplicateTransferIDUpsertsInPlace(t *testing.T) {
	initHistoryDir(t)

	first := transferRecord{TransferID: "tid-dup", CreatedAt: 111, UpdatedAt: 111, State: StateRunning,
		Files: []transferFile{{Name: "f", Size: 10, State: StateRunning}}}
	other := transferRecord{TransferID: "tid-other", CreatedAt: 222, UpdatedAt: 222, State: StateDone,
		Files: []transferFile{{Name: "g", Size: 1, State: StateDone}}}
	for _, rec := range []transferRecord{first, other} {
		if err := persistTransferRecord(rec); err != nil {
			t.Fatalf("persist: %v", err)
		}
	}
	retry := transferRecord{TransferID: "tid-dup", UpdatedAt: 333, State: StateDone,
		Files: []transferFile{{Name: "f", Size: 10, State: StateDone}}}
	if err := persistTransferRecord(retry); err != nil {
		t.Fatalf("persist retry: %v", err)
	}

	st := decodeHistory(t)
	if len(st.Transfers) != 2 {
		t.Fatalf("records = %d, want 2 (retry must update in place)", len(st.Transfers))
	}
	if st.Transfers[0].TransferID != "tid-dup" {
		t.Fatalf("newest record = %s, want the retried tid-dup", st.Transfers[0].TransferID)
	}
	if st.Transfers[0].CreatedAt != 111 {
		t.Fatalf("createdAt = %d, want the original 111", st.Transfers[0].CreatedAt)
	}
	if st.Transfers[0].State != StateDone {
		t.Fatalf("state = %s, want done", st.Transfers[0].State)
	}
}

// TestCorruptHistoryQuarantinedOnWrite pins corrupt-file recovery: the damaged bytes are kept aside and the
// write proceeds on a clean document.
func TestCorruptHistoryQuarantinedOnWrite(t *testing.T) {
	path := initHistoryDir(t)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{truncated"), 0600); err != nil {
		t.Fatal(err)
	}

	if err := persistTransferRecord(transferRecord{TransferID: "tid-1", State: StateDone,
		Files: []transferFile{{Name: "f", State: StateDone}}}); err != nil {
		t.Fatalf("persist on corrupt history: %v", err)
	}
	if matches, _ := filepath.Glob(path + historyCorruptMark + "*"); len(matches) != 1 {
		t.Fatalf("quarantine copies = %d, want 1", len(matches))
	}
	st := decodeHistory(t)
	if len(st.Transfers) != 1 || st.Version != 2 {
		t.Fatalf("rebuilt history = %+v", st)
	}
}

// TestHistoryIOErrorKeepsLastValidCopy pins the unwritable case: the operation is reported, nothing is moved or
// overwritten, and the error is classified as I/O rather than corruption.
func TestHistoryIOErrorKeepsLastValidCopy(t *testing.T) {
	path := initHistoryDir(t)
	// A directory at the file path makes the read fail with EISDIR/access-denied on every platform.
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}

	err := persistTransferRecord(transferRecord{TransferID: "tid-1", State: StateDone,
		Files: []transferFile{{Name: "f", State: StateDone}}})
	if err == nil {
		t.Fatal("persist must fail when the history path is unreadable")
	}
	if !errors.Is(err, ErrHistoryIO) {
		t.Fatalf("error = %v, want ErrHistoryIO", err)
	}
	if errors.Is(err, ErrHistoryCorrupt) {
		t.Fatal("an I/O failure must not be reported as corruption")
	}
	if fi, serr := os.Stat(path); serr != nil || !fi.IsDir() {
		t.Fatalf("the unreadable path must be left untouched, stat = %v", serr)
	}
	if matches, _ := filepath.Glob(path + historyCorruptMark + "*"); len(matches) != 0 {
		t.Fatalf("an I/O failure must not quarantine anything, found %d", len(matches))
	}
}

// TestV1DocumentIsReadAndRewrittenAsV2 pins the migration: an old document loads unchanged (no direction means
// send) and the next write upgrades the file to version 2 without losing records.
func TestV1DocumentIsReadAndRewrittenAsV2(t *testing.T) {
	path := initHistoryDir(t)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	v1 := `{"version":1,"transfers":[{"version":1,"transferId":"old-1","createdAt":5,"updatedAt":5,` +
		`"targetDeviceId":"dev","state":"done","totalBytes":3,"transferredBytes":3,` +
		`"files":[{"name":"a","size":3,"state":"done"}]}]}`
	if err := os.WriteFile(path, []byte(v1), 0600); err != nil {
		t.Fatal(err)
	}

	st := decodeHistory(t)
	if len(st.Transfers) != 1 || st.Transfers[0].TransferID != "old-1" {
		t.Fatalf("v1 history not loaded: %+v", st)
	}
	if st.Transfers[0].Direction != "" {
		t.Fatalf("direction = %q, want empty (legacy send semantics)", st.Transfers[0].Direction)
	}

	if err := persistTransferRecord(transferRecord{TransferID: "new-1", State: StateDone,
		AccountID: "acct-1", FinalPath: "/data/x", Files: []transferFile{{Name: "b", State: StateDone}}}); err != nil {
		t.Fatalf("persist: %v", err)
	}
	st = decodeHistory(t)
	if st.Version != 2 {
		t.Fatalf("version = %d, want 2 after a write", st.Version)
	}
	if len(st.Transfers) != 2 {
		t.Fatalf("records = %d, want the legacy record kept + the new one", len(st.Transfers))
	}
	if st.Transfers[0].AccountID != "acct-1" || st.Transfers[0].FinalPath != "/data/x" {
		t.Fatalf("v2 fields not persisted: %+v", st.Transfers[0])
	}
	if st.Transfers[0].Version != 2 {
		t.Fatalf("record version = %d, want 2", st.Transfers[0].Version)
	}
}

// TestRetryMergesCompletedFiles pins ANDROID-P1-13's history half: a retry that submits only the failed files
// must not drop the entries that already succeeded, and the totals are recomputed over the merged set.
func TestRetryMergesCompletedFiles(t *testing.T) {
	initHistoryDir(t)

	if err := persistTransferRecord(transferRecord{
		TransferID: "tid-partial", State: StateFailed,
		Files: []transferFile{
			{Name: "a.bin", Size: 10, State: StateDone, TransferredBytes: 10},
			{Name: "b.bin", Size: 20, State: StateFailed, ErrorCode: 7, Error: "source changed"},
		},
	}); err != nil {
		t.Fatalf("first attempt: %v", err)
	}
	// The retry submits ONLY the file that failed.
	if err := persistTransferRecord(transferRecord{
		TransferID: "tid-partial", State: StateDone,
		Files: []transferFile{{Name: "b.bin", Size: 20, State: StateDone, TransferredBytes: 20}},
	}); err != nil {
		t.Fatalf("retry: %v", err)
	}

	st := decodeHistory(t)
	if len(st.Transfers) != 1 {
		t.Fatalf("records = %d, want 1", len(st.Transfers))
	}
	rec := st.Transfers[0]
	if len(rec.Files) != 2 {
		t.Fatalf("files = %d, want the completed entry kept + the retried one", len(rec.Files))
	}
	if rec.Files[0].Name != "a.bin" || rec.Files[0].State != StateDone {
		t.Fatalf("first file = %+v, want a.bin/done preserved", rec.Files[0])
	}
	if rec.Files[1].Name != "b.bin" || rec.Files[1].State != StateDone || rec.Files[1].ErrorCode != 0 {
		t.Fatalf("retried file = %+v, want b.bin/done without the old error", rec.Files[1])
	}
	if rec.TotalBytes != 30 || rec.TransferredBytes != 30 {
		t.Fatalf("totals = %d/%d, want 30/30 over the merged set", rec.TransferredBytes, rec.TotalBytes)
	}
}

// TestStartsRefuseNetworkWhenHistoryUnwritable pins the fail-before-network rule for all three surfaces.
func TestStartsRefuseNetworkWhenHistoryUnwritable(t *testing.T) {
	path := initHistoryDir(t)
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}

	// Uploader.Start has no error return: the failure is reported through LastError and no goroutine runs.
	u := NewUploader(&Options{DeviceID: "dev-1", ControlPlane: "127.0.0.1:1", Token: "t"})
	u.Start(nil)
	u.Close()
	if msg := u.LastError(); msg == "" {
		t.Fatal("uploader must report the history failure")
	}
	if n := u.ResultCount(); n != 0 {
		t.Fatalf("uploader results = %d, want 0 (no network work)", n)
	}

	// Downloader/PathUploader return the error directly. Fd only has to pass `> 0` validation: Start fails on
	// the history write before the descriptor is ever used, so no real file is involved.
	d, err := NewDownloader(&DownloadOptions{DeviceID: "dev-1", Path: "a.txt", Fd: 999999, Size: 1})
	if err != nil {
		t.Fatalf("NewDownloader: %v", err)
	}
	if err := d.Start(nil); err == nil {
		t.Fatal("download must refuse to start without a durable record")
	}
	d.Close()

	pu, err := NewPathUploader(&PathUploadOptions{DeviceID: "dev-1", RootID: "r", Path: "a.txt", Fd: 999999, Size: 1})
	if err != nil {
		t.Fatalf("NewPathUploader: %v", err)
	}
	if err := pu.Start(nil); err == nil {
		t.Fatal("path upload must refuse to start without a durable record")
	}
	pu.Close()
}

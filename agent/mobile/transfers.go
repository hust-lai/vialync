// transfers.go the on-disk transfer history owned exclusively by Go.
//
// Contract (fourth-round alignment):
//   - Go is the ONLY writer of <filesDir>/.vialync/transfers.json; Kotlin reads it via ListTransfersJSON().
//   - A "running" record is written when an upload/download starts and again after network bytes finish,
//     because a download is not DONE until Kotlin verifies and commits its final local path.
//     UpdateTransferFinalPath atomically marks that receive record and its files done. A process kill
//     therefore leaves "running", which Kotlin derives as "interrupted" on cold start; Go never persists
//     "interrupted".
//   - Retries reuse the caller-provided transferId, so a retry updates the record in place instead of
//     appending a duplicate.
//   - Every file has its own state/errorCode/transferredBytes/startOffset/resumeOffset.
//   - Timestamps are Unix milliseconds; field names are camelCase; retention is the newest 100 transfers.
//   - A corrupt file is moved aside (bytes kept) and rebuilt; an unreadable file is never overwritten. History
//     I/O failures are returned to the caller and fail the transfer before it touches the network, so the
//     queue/snapshot Kotlin keeps is never dropped on a record that was not durably written (ANDROID-P1-04).
//   - Every read-modify-write of the file is serialized by historyMu, and List takes the read side, so
//     concurrent upload/download/path-upload completions can neither lose records nor expose torn JSON.

package mobile

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Typed history failures: a caller can tell "the file is damaged" (quarantine and rebuild) from "the storage
// refused the operation" (permissions/ENOSPC: never overwrite, keep the last valid copy).
var (
	ErrHistoryCorrupt = errors.New("transfer history corrupt")
	ErrHistoryIO      = errors.New("transfer history io error")
)

// historyMu guards the whole read→validate→merge→write cycle of transfers.json (ANDROID-P1-04). List takes the
// read side so a UI read can never observe a half-written document.
var historyMu sync.RWMutex

// Transfer/file states. "interrupted" is intentionally NOT a persisted state: Kotlin derives it from a
// leftover "running" record once the process restarts.
const (
	StateRunning   = "running"
	StateDone      = "done"
	StateFailed    = "failed"
	StateCancelled = "cancelled"
)

// Transfer directions. Records written before the field existed are read as sends, which is what the M1
// history holds; a download writes "receive" plus its root/source/target fields.
const (
	DirectionSend    = "send"
	DirectionReceive = "receive"
)

const (
	// historyVersion 2 adds accountId / finalPath; version 1 documents are still read (missing fields keep
	// their historical meaning, e.g. an absent direction is a send).
	historyVersion     = 2
	historyMaxRecords  = 100
	historyFileName    = "transfers.json"
	historySubDir      = ".vialync"
	historyTempSuffix  = ".tmp"
	historyCorruptMark = ".corrupt-"
)

// transferFile is the per-file terminal/running state in the history file.
type transferFile struct {
	Name             string `json:"name"`
	StoredName       string `json:"storedName,omitempty"`
	Size             int64  `json:"size"`
	State            string `json:"state"`
	ErrorCode        int32  `json:"errorCode"`
	Error            string `json:"error,omitempty"`
	TransferredBytes int64  `json:"transferredBytes"`
	StartOffset      int64  `json:"startOffset"`
	ResumeOffset     int64  `json:"resumeOffset"`
	PromisedSHA256   string `json:"promisedSha256,omitempty"`
}

// transferRecord is one logical transfer (batch).
type transferRecord struct {
	Version        int    `json:"version"`
	TransferID     string `json:"transferId"`
	CreatedAt      int64  `json:"createdAt"` // Unix ms, preserved across retries
	UpdatedAt      int64  `json:"updatedAt"` // Unix ms
	TargetDeviceID string `json:"targetDeviceId"`
	Direction      string `json:"direction,omitempty"`  // send/receive; absent = send (M1 history)
	RootID         string `json:"rootId,omitempty"`     // root-scoped transfer (receive, or send into a root)
	SourcePath     string `json:"sourcePath,omitempty"` // receive: path relative to the root
	TargetPath     string `json:"targetPath,omitempty"` // send into a writable root: destination path
	TargetURI      string `json:"targetUri,omitempty"`  // receive: Android SAF destination
	// AccountID and FinalPath are v2 fields. They stay omitempty so a v1 reader (older app build) can still
	// parse a document written by v2 without seeing unknown required fields.
	AccountID        string         `json:"accountId,omitempty"` // account the transfer belongs to
	FinalPath        string         `json:"finalPath,omitempty"` // receive: on-device path the .part was committed to
	Route            string         `json:"route,omitempty"`
	State            string         `json:"state"`
	ErrorCode        int32          `json:"errorCode"`
	Error            string         `json:"error,omitempty"`
	TotalBytes       int64          `json:"totalBytes"`
	TransferredBytes int64          `json:"transferredBytes"`
	Files            []transferFile `json:"files"`
}

// transferStore is the top-level JSON document (newest first).
type transferStore struct {
	Version   int              `json:"version"`
	Transfers []transferRecord `json:"transfers"`
}

func emptyStore() transferStore {
	return transferStore{Version: historyVersion, Transfers: []transferRecord{}}
}

// historyPath returns <dataDir>/.vialync/transfers.json.
func historyPath() (string, error) {
	base, err := dataDirectory()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, historySubDir, historyFileName), nil
}

// newTransferID returns a UUIDv4-format identifier for callers that did not supply one.
func newTransferID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("go-%d", time.Now().UnixNano())
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// loadStore reads and validates the history document. A missing file is an empty store; a document that does
// not parse (or carries no version) is ErrHistoryCorrupt; any other failure is ErrHistoryIO. It never writes,
// so callers decide whether a corrupt file may be quarantined.
func loadStore(path string) (transferStore, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return emptyStore(), nil
		}
		return emptyStore(), fmt.Errorf("%w: %v", ErrHistoryIO, err)
	}
	var st transferStore
	if err := json.Unmarshal(data, &st); err != nil {
		return emptyStore(), fmt.Errorf("%w: %v", ErrHistoryCorrupt, err)
	}
	if st.Version < 1 {
		return emptyStore(), fmt.Errorf("%w: missing version", ErrHistoryCorrupt)
	}
	if st.Transfers == nil {
		st.Transfers = []transferRecord{}
	}
	return st, nil
}

// loadStoreForWrite is loadStore plus corrupt-file recovery for the write path (the caller holds historyMu):
// a damaged document is renamed aside so its bytes stay recoverable, then the caller rebuilds an empty one.
// If the rename fails the write is refused, so the only copy is never overwritten.
func loadStoreForWrite(path string) (transferStore, error) {
	st, err := loadStore(path)
	if err == nil {
		return st, nil
	}
	if !errors.Is(err, ErrHistoryCorrupt) {
		return emptyStore(), err
	}
	aside := fmt.Sprintf("%s%s%d", path, historyCorruptMark, time.Now().UnixMilli())
	if rerr := os.Rename(path, aside); rerr != nil {
		return emptyStore(), fmt.Errorf("%w: quarantine: %v", ErrHistoryCorrupt, rerr)
	}
	return emptyStore(), nil
}

// upsertRecord inserts or replaces the record with the same transferId (retry semantics). The updated record
// moves to the front; createdAt is preserved from the existing record; retention is capped at 100.
func upsertRecord(st *transferStore, rec transferRecord) {
	rec.Version = historyVersion
	if rec.CreatedAt == 0 {
		rec.CreatedAt = rec.UpdatedAt
	}
	idx := -1
	for i := range st.Transfers {
		if st.Transfers[i].TransferID == rec.TransferID {
			idx = i
			if st.Transfers[i].CreatedAt > 0 {
				rec.CreatedAt = st.Transfers[i].CreatedAt
			}
			break
		}
	}
	if idx >= 0 {
		// ANDROID-P1-13: a retry submits only the files that did not land. Merge them into the existing record
		// (by name) so files that already succeeded keep their done entry instead of being replaced by a subset.
		rec.Files = mergeTransferFiles(st.Transfers[idx].Files, rec.Files)
		st.Transfers = append(st.Transfers[:idx], st.Transfers[idx+1:]...)
	}
	rec.TotalBytes, rec.TransferredBytes = aggregateBytes(rec.Files)
	st.Transfers = append([]transferRecord{rec}, st.Transfers...)
	if len(st.Transfers) > historyMaxRecords {
		st.Transfers = st.Transfers[:historyMaxRecords]
	}
}

// mergeTransferFiles folds a retry's file entries into the record's existing ones: a matching name is updated in
// place (keeping the original position), an unseen name is appended. Names are the only stable key the upload
// protocol exposes; a batch with two identical names would merge them, which the queue never produces because
// snapshots are written to per-file paths (ANDROID-P1-13).
func mergeTransferFiles(oldFiles, newFiles []transferFile) []transferFile {
	if len(oldFiles) == 0 {
		return newFiles
	}
	out := append([]transferFile(nil), oldFiles...)
	pos := make(map[string]int, len(out))
	for i, f := range out {
		pos[f.Name] = i
	}
	for _, nf := range newFiles {
		if i, ok := pos[nf.Name]; ok {
			out[i] = nf
			continue
		}
		pos[nf.Name] = len(out)
		out = append(out, nf)
	}
	return out
}

// writeStore persists the document atomically: unique temp file (0600) → write → fsync → close → rename.
// Every step is checked, and the temp file is removed on failure, so a partial or unsynced write can never
// replace the last valid history (ANDROID-P1-04).
func writeStore(path string, st transferStore) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("%w: %v", ErrHistoryIO, err)
	}
	data, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("%w: encode: %v", ErrHistoryIO, err)
	}
	tmp := fmt.Sprintf("%s.%d.%d%s", path, os.Getpid(), time.Now().UnixNano(), historyTempSuffix)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrHistoryIO, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("%w: write: %v", ErrHistoryIO, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("%w: sync: %v", ErrHistoryIO, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("%w: close: %v", ErrHistoryIO, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("%w: rename: %v", ErrHistoryIO, err)
	}
	return nil
}

// ListTransfersJSON returns the persisted transfer history as a JSON document
// ({"version":2,"transfers":[...]}, newest first). Kotlin parses it; the file is read-only from the app side.
func ListTransfersJSON() string {
	path, err := historyPath()
	if err != nil {
		return mustMarshal(emptyStore())
	}
	historyMu.RLock()
	st, lerr := loadStore(path)
	historyMu.RUnlock()
	if lerr != nil {
		// A corrupt document is repaired on read too (quarantine, then report empty): the bytes stay
		// recoverable and the next write starts from a clean file. An I/O failure is reported as empty
		// without touching anything.
		if errors.Is(lerr, ErrHistoryCorrupt) {
			historyMu.Lock()
			st, lerr = loadStoreForWrite(path)
			historyMu.Unlock()
			if lerr != nil {
				return mustMarshal(emptyStore())
			}
		} else {
			return mustMarshal(emptyStore())
		}
	}
	data, err := json.Marshal(st)
	if err != nil {
		return mustMarshal(emptyStore())
	}
	return string(data)
}

func mustMarshal(v any) string {
	data, _ := json.Marshal(v)
	return string(data)
}

// persistTransferRecord upserts one record into transfers.json under the process-wide write lock. It returns
// the storage failure so callers can refuse to start a transfer (no durable record → no network) or keep a
// finished transfer's queue entry instead of treating the unrecorded result as success (ANDROID-P1-04).
func persistTransferRecord(rec transferRecord) error {
	path, err := historyPath()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrHistoryIO, err)
	}
	rec.Version = historyVersion
	historyMu.Lock()
	defer historyMu.Unlock()
	st, err := loadStoreForWrite(path)
	if err != nil {
		return err
	}
	upsertRecord(&st, rec)
	st.Version = historyVersion
	return writeStore(path, st)
}

// UpdateTransferFinalPath records the verified on-device path and atomically marks a receive record done
// (ANDROID-P1-08/R4). The record must already exist: the update can never fabricate history for an unknown id.
// Network completion alone is not a local commit, so Downloader persists RUNNING before this call.
func UpdateTransferFinalPath(transferID, finalPath, targetURI string) error {
	if transferID == "" {
		return fmt.Errorf("%w: empty transfer id", ErrHistoryIO)
	}
	path, err := historyPath()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrHistoryIO, err)
	}
	historyMu.Lock()
	defer historyMu.Unlock()
	st, err := loadStoreForWrite(path)
	if err != nil {
		return err
	}
	idx := -1
	for i := range st.Transfers {
		if st.Transfers[i].TransferID == transferID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("mobile: transfer %s not found", transferID)
	}
	st.Transfers[idx].FinalPath = finalPath
	if targetURI != "" {
		st.Transfers[idx].TargetURI = targetURI
	}
	st.Transfers[idx].State = StateDone
	st.Transfers[idx].ErrorCode = 0
	st.Transfers[idx].Error = ""
	for i := range st.Transfers[idx].Files {
		st.Transfers[idx].Files[i].State = StateDone
		st.Transfers[idx].Files[i].ErrorCode = 0
		st.Transfers[idx].Files[i].Error = ""
	}
	st.Transfers[idx].UpdatedAt = time.Now().UnixMilli()
	st.Transfers[idx].Version = historyVersion
	st.Version = historyVersion
	return writeStore(path, st)
}

// historyFailureText is the user-facing note attached to a transfer whose history record could not be
// written. Kotlin treats it like any other failure and keeps the queue/snapshot (ANDROID-P1-04).
func historyFailureText(err error) string { return "历史写入失败：" + err.Error() }

// ===== record construction =====

// runningFiles snapshots the batch as running before any network activity.
func runningFiles(entries []coreFileEntry) []transferFile {
	files := make([]transferFile, 0, len(entries))
	for _, e := range entries {
		f := transferFile{
			Name:           e.Name,
			Size:           e.Size,
			State:          StateRunning,
			PromisedSHA256: hexSHA(e.PromisedSHA),
		}
		files = append(files, f)
	}
	return files
}

// finalizeFiles maps core results onto the entry list. Unattempted entries (results shorter than entries)
// are marked failed with the batch error, so the UI always has one row per queued file.
func finalizeFiles(entries []coreFileEntry, results []fileResultView, batchErr string, batchCode int32) []transferFile {
	files := runningFiles(entries)
	for i := range files {
		if i < len(results) {
			r := results[i]
			f := &files[i]
			f.StoredName = r.StoredName
			f.Size = r.Size
			f.ErrorCode = r.ErrorCode
			f.Error = r.Error
			f.TransferredBytes = r.TransferredBytes
			f.StartOffset = r.StartOffset
			f.ResumeOffset = r.ResumeOffset
			switch {
			case r.Cancelled:
				f.State = StateCancelled
			case r.Error != "":
				f.State = StateFailed
			default:
				f.State = StateDone
			}
			continue
		}
		// Never attempted because the session failed earlier.
		files[i].State = StateFailed
		files[i].Error = batchErr
		files[i].ErrorCode = batchCode
	}
	return files
}

// batchState derives the single batch state from the per-file states. There is no "partial" state: a batch
// with any failed file is failed; per-file states carry the partial-success detail.
func batchState(files []transferFile) string {
	anyFailed := false
	anyCancelled := false
	allDone := len(files) > 0
	for _, f := range files {
		switch f.State {
		case StateDone:
		case StateCancelled:
			anyCancelled = true
			allDone = false
		default:
			anyFailed = true
			allDone = false
		}
	}
	switch {
	case allDone:
		return StateDone
	case anyCancelled && !anyFailed:
		return StateCancelled
	default:
		return StateFailed
	}
}

func aggregateBytes(files []transferFile) (total, transferred int64) {
	for _, f := range files {
		total += f.Size
		transferred += f.TransferredBytes
	}
	return total, transferred
}

func hexSHA(b []byte) string {
	if len(b) != 32 {
		return ""
	}
	return hex.EncodeToString(b)
}

// errNoDataDir is returned when ListTransfersJSON/persist is called before Init.
var errNoDataDir = errors.New("mobile: Init has not been called")

// coreFileEntry is the metadata subset needed for history (avoids importing clientcore types in signatures).
type coreFileEntry struct {
	Name        string
	Size        int64
	PromisedSHA []byte
}

// fileResultView is the history-relevant subset of clientcore.FileResult.
type fileResultView struct {
	Name             string
	StoredName       string
	Size             int64
	StartOffset      int64
	ResumeOffset     int64
	TransferredBytes int64
	ErrorCode        int32
	Error            string
	Cancelled        bool
}

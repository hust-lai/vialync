// write.go stage-3 write operations bound for the Android AAR (M3).
//
// Two shapes, mirroring the read side:
//   - control operations (mkdir/rename/delete/recycle bin) are synchronous calls on the existing FileSession
//     that always answer JSON: {"ok":true,...} or {"ok":false,"errorCode":22,"error":"…"} for an application
//     refusal (agent is read-only, target exists, …). Transport failures stay Go errors so they can be retried;
//   - writing a file into a root is a PathUploader, one file per tunnel, with the same Start/callback surface as
//     the inbox Uploader. Root writes have no server-side resume, so a retry sends the file again.
package mobile

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/hust-lai/vialync/agent/clientcore"
	"github.com/hust-lai/vialync/core/transport"
)

const fileSessionWriteTimeout = 20 * time.Second

// MkdirJSON creates one directory in a writable root. parents creates missing ancestors; mustCreate turns an
// existing directory into ERR_FILE_EXISTS instead of a no-op success.
func (s *FileSession) MkdirJSON(rootID, path string, parents, mustCreate bool) (string, error) {
	return s.runWrite(func(ctx context.Context, rs *clientcore.ReadSession) (string, error) {
		if err := rs.Mkdir(ctx, rootID, path, parents, mustCreate); err != nil {
			return "", err
		}
		return mustMarshal(opView{Version: browseJSONVersion, OK: true, Path: path}), nil
	})
}

// RenameJSON renames or moves one entry inside a writable root. overwrite replaces an existing regular file
// (or an empty directory) instead of answering ERR_FILE_EXISTS.
func (s *FileSession) RenameJSON(rootID, from, to string, overwrite bool) (string, error) {
	return s.runWrite(func(ctx context.Context, rs *clientcore.ReadSession) (string, error) {
		if err := rs.Rename(ctx, rootID, from, to, overwrite); err != nil {
			return "", err
		}
		return mustMarshal(opView{Version: browseJSONVersion, OK: true, Path: to}), nil
	})
}

// DeleteJSON removes one entry inside a writable root. By default the agent moves it to its recycle bin
// (trashed=true, trashPath set); permanent skips the bin.
func (s *FileSession) DeleteJSON(rootID, path string, recursive, permanent bool) (string, error) {
	return s.runWrite(func(ctx context.Context, rs *clientcore.ReadSession) (string, error) {
		res, err := rs.Delete(ctx, rootID, path, recursive, permanent)
		if err != nil {
			return "", err
		}
		return mustMarshal(opView{
			Version:   browseJSONVersion,
			OK:        true,
			Path:      res.Path,
			Trashed:   res.Trashed,
			Bytes:     int64(res.Bytes),
			TrashPath: res.TrashPath,
		}), nil
	})
}

// ListTrashJSON lists the recycle bin of one writable root, newest deletion first.
func (s *FileSession) ListTrashJSON(rootID string) (string, error) {
	out := ""
	err := s.withSession(fileSessionWriteTimeout, func(ctx context.Context, rs *clientcore.ReadSession) error {
		entries, err := rs.ListTrash(ctx, rootID)
		if err != nil {
			return err
		}
		view := trashView{Version: browseJSONVersion, RootID: rootID, Entries: make([]trashEntryView, 0, len(entries))}
		for _, e := range entries {
			view.Entries = append(view.Entries, trashEntryView{
				Entry:      e.Entry,
				Path:       e.Path,
				Dir:        e.IsDir,
				Size:       int64(e.Size),
				Deleted:    e.DeletedUnix,
				Restorable: e.Restorable,
			})
		}
		out = mustMarshal(view)
		return nil
	})
	return out, err
}

// RestoreTrashJSON puts one recycle-bin entry back where it was deleted from.
func (s *FileSession) RestoreTrashJSON(rootID, entry string, overwrite bool) (string, error) {
	return s.runWrite(func(ctx context.Context, rs *clientcore.ReadSession) (string, error) {
		res, err := rs.RestoreTrash(ctx, rootID, entry, overwrite)
		if err != nil {
			return "", err
		}
		return mustMarshal(opView{Version: browseJSONVersion, OK: true, Path: res.Path}), nil
	})
}

// runWrite executes one control operation. An application refusal (ERR_FILE_READ_ONLY, ERR_FILE_EXISTS,
// ERR_FILE_CONFLICT, …) is a normal answer carrying its code; only transport/protocol failures are errors.
func (s *FileSession) runWrite(fn func(ctx context.Context, rs *clientcore.ReadSession) (string, error)) (string, error) {
	out := ""
	err := s.withSession(fileSessionWriteTimeout, func(ctx context.Context, rs *clientcore.ReadSession) error {
		success, err := fn(ctx, rs)
		if err != nil {
			var opErr *clientcore.FileOpError
			if errors.As(err, &opErr) {
				out = mustMarshal(opView{Version: browseJSONVersion, ErrorCode: int32(opErr.Code), Error: opErr.Msg})
				return nil
			}
			return err
		}
		out = success
		return nil
	})
	return out, err
}

// PathUploadOptions configures one file write into a writable root.
type PathUploadOptions struct {
	ControlPlane       string
	Token              string
	DeviceID           string // TARGET device code
	AccessKey          string
	SecurityPassword   string
	RelayHint          string
	DirectDialBudgetMs int32
	// AccountID scopes the persisted history entry to one account (ANDROID-P1-06).
	AccountID string
	// KeyRefresher is consulted once when the CP rejects AccessKey with "access denied" (the agent rotates
	// its Key every 24h and the app's cached copy may be stale): a fresh Key is fetched and the tunnel open
	// retried once. Nil disables the retry. Ignored when SecurityPassword is set.
	KeyRefresher KeyRefresher

	// TransferID is the Android queue's UUIDv4; retries reuse it so the record is updated in place.
	TransferID string
	RootID     string
	// Path is the destination relative path inside the root (may differ from Name).
	Path string
	// Name is the display name persisted in the history; empty = base name of Path.
	Name string
	// Size is the number of bytes Fd will yield.
	Size      int64
	MTimeUnix int64

	// Mode flags, mirroring FILE_OPEN_WRITE. Create/Truncate/MustCreate/Append are mutually exclusive in
	// spirit: Truncate implies create, Append starts at the current end, MustCreate refuses an existing file.
	Create     bool
	Truncate   bool
	MustCreate bool
	Append     bool
	// DeferSync trades durability for throughput: one flush at close instead of per block.
	DeferSync bool

	// ExpectVersion turns the write into an optimistic-concurrency write: the agent refuses it with
	// ERR_FILE_CONFLICT unless the remote file still has ExpectedSize and ExpectedMTimeUnix (from a prior
	// Stat/List). A refused open leaves the existing content untouched.
	ExpectVersion bool
	ExpectedSize  int64
	ExpectedMTime int64

	// Fd is the Android source ParcelFileDescriptor.detachFd(): ownership passes to Go.
	Fd int32
}

// PathUploader is one file written into a root over one file tunnel. ProgressCallback's fileIndex is 0.
type PathUploader struct {
	mu         sync.Mutex
	opts       PathUploadOptions
	file       *os.File
	cb         ProgressCallback
	cancel     context.CancelFunc
	conn       *transport.SecureConn
	route      string
	started    bool
	done       chan struct{}
	result     FileResult
	transferID string
	createdAt  int64
	// ANDROID-P2-01: a Cancel that races Start is remembered and checked before every network step.
	cancelled bool
	// ANDROID-P1-06: exactly-once done plus the account-registry release.
	doneOnce sync.Once
	release  sync.Once
	untrack  func()
}

// NewPathUploader wraps the source descriptor and validates the request; Start does the network work.
func NewPathUploader(opts *PathUploadOptions) (*PathUploader, error) {
	if opts == nil {
		return nil, errors.New("mobile: nil PathUploadOptions")
	}
	// A detached transfer handle is always a real file descriptor (>= 3 on Android and in tests).
	// Wrapping the process's own stdio would hand it to the uploader, and the ownership rule below
	// closes the fd on a validation error — which would silence the caller (or the test binary).
	if opts.Fd <= 2 {
		return nil, errors.New("mobile: invalid file descriptor (detached fd must be >= 3)")
	}
	name := opts.Name
	if name == "" {
		name = downloadBaseName(opts.Path)
	}
	f := os.NewFile(uintptr(opts.Fd), name)
	if f == nil {
		return nil, errors.New("mobile: cannot wrap file descriptor")
	}
	// ANDROID-P2-02: the detached fd belongs to Go from the moment it is passed in — every validation
	// error below closes it instead of leaking the Kotlin-detached descriptor.
	if opts.RootID == "" || opts.Path == "" {
		_ = f.Close()
		return nil, errors.New("mobile: root id and destination path are required")
	}
	if opts.Size < 0 {
		_ = f.Close()
		return nil, errors.New("mobile: file size must not be negative")
	}
	u := &PathUploader{
		opts: *opts,
		file: f,
		done: make(chan struct{}),
		result: FileResult{
			Name:       name,
			StoredName: opts.Path,
			Size:       opts.Size,
			State:      StateRunning,
		},
	}
	u.untrack = registerAccountSession(u)
	return u, nil
}

// Start launches the write on a Go goroutine and returns immediately. Calling it twice is a no-op.
func (u *PathUploader) Start(cb ProgressCallback) error {
	if u == nil {
		return errors.New("mobile: nil path uploader")
	}
	u.mu.Lock()
	if u.started {
		u.mu.Unlock()
		return nil
	}
	u.started = true
	u.cb = cb
	if u.opts.TransferID != "" {
		u.transferID = u.opts.TransferID
	} else {
		u.transferID = newTransferID()
	}
	u.createdAt = time.Now().UnixMilli()
	u.mu.Unlock()

	// ANDROID-P2-01: Cancel before Start means no history write, no tunnel and exactly one OnDone.
	if u.isCancelled() {
		u.mu.Lock()
		u.result.State = StateCancelled
		u.result.Cancelled = true
		cb := u.cb
		u.cb = nil
		u.mu.Unlock()
		u.closeFile()
		u.releaseSession()
		u.finishDone()
		if cb != nil {
			cb.OnDone()
		}
		return nil
	}

	// ANDROID-P1-04: a transfer whose running record cannot be written must not open a tunnel — otherwise the
	// terminal record is lost and Kotlin deletes the queue entry for an unrecorded transfer.
	if err := u.persist(StateRunning, 0, ""); err != nil {
		u.mu.Lock()
		u.result.State = StateFailed
		u.result.Error = historyFailureText(err)
		u.mu.Unlock()
		u.closeFile()
		u.releaseSession()
		u.finishDone()
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	u.mu.Lock()
	u.cancel = cancel
	u.mu.Unlock()
	go u.run(ctx)
	return nil
}

func (u *PathUploader) run(ctx context.Context) {
	// done is closed BEFORE OnDone so a Kotlin callback that calls Close() cannot deadlock.
	defer func() {
		u.mu.Lock()
		cb := u.cb
		u.cb = nil
		u.mu.Unlock()
		if cb != nil {
			cb.OnDone()
		}
	}()
	defer u.finishDone()
	defer u.closeFile()
	defer u.releaseSession()

	if u.isCancelled() {
		u.finishCancelled()
		return
	}

	fail := func(code int32, msg string) {
		u.mu.Lock()
		u.result.State = StateFailed
		u.result.ErrorCode = code
		u.result.Error = msg
		u.mu.Unlock()
		u.persist(StateFailed, code, msg)
	}

	coreOpts, err := fileTunnelOptions(u.opts.ControlPlane, u.opts.Token, u.opts.DeviceID, u.opts.AccessKey,
		u.opts.SecurityPassword, u.opts.RelayHint, u.opts.DirectDialBudgetMs)
	if err != nil {
		fail(0, err.Error())
		return
	}
	u.mu.Lock()
	file := u.file
	u.mu.Unlock()
	if file == nil {
		fail(0, "mobile: source descriptor already released")
		return
	}

	tunnel, err := openTunnel(ctx, coreOpts, u.opts.KeyRefresher)
	if err != nil {
		fail(0, fmt.Sprintf("mobile: open session: %v", err))
		return
	}
	// ANDROID-P2-01: a cancel during dial closes the new tunnel before it is registered.
	if u.isCancelled() {
		tunnel.Close()
		u.finishCancelled()
		return
	}
	u.mu.Lock()
	u.conn = tunnel.Conn
	u.route = tunnel.Route
	u.result.Route = tunnel.Route
	u.mu.Unlock()
	unregister := clientcore.RegisterFileSession(tunnel.Conn)
	defer unregister()
	defer tunnel.Close()

	rs, err := clientcore.OpenFileSession(tunnel.Conn, 0)
	if err != nil {
		fail(0, fmt.Sprintf("mobile: file handshake: %v", err))
		return
	}
	expectedSize := u.opts.ExpectedSize
	if expectedSize < 0 {
		expectedSize = 0
	}
	res, uerr := rs.Upload(ctx, clientcore.UploadRequest{
		RootID:            u.opts.RootID,
		Path:              u.opts.Path,
		Size:              u.opts.Size,
		MTimeUnix:         u.opts.MTimeUnix,
		Reader:            file,
		Create:            u.opts.Create,
		Truncate:          u.opts.Truncate,
		MustCreate:        u.opts.MustCreate,
		Append:            u.opts.Append,
		DeferSync:         u.opts.DeferSync,
		ExpectVersion:     u.opts.ExpectVersion,
		ExpectedSize:      uint64(expectedSize),
		ExpectedMTimeUnix: u.opts.ExpectedMTime,
	}, clientcore.WriteOptions{
		Progress: func(bytesDone, total int64) {
			if u.isCancelled() {
				u.Cancel()
			}
			u.mu.Lock()
			cb := u.cb
			u.mu.Unlock()
			if cb != nil {
				cb.OnProgress(0, bytesDone, total)
			}
		},
	})

	u.mu.Lock()
	u.result.Size = res.Size
	u.result.StartOffset = res.StartOffset
	u.result.TransferredBytes = res.BytesWritten
	u.result.ResumeOffset = res.Size // no server-side resume: a retry starts from zero again
	u.result.Cancelled = res.Cancelled
	u.mu.Unlock()

	if uerr == nil {
		u.mu.Lock()
		u.result.State = StateDone
		u.mu.Unlock()
		if err := u.persist(StateDone, 0, ""); err != nil {
			// The bytes were written but the record was not: report it as a failure so the caller keeps the
			// queue entry instead of deleting an unrecorded transfer (ANDROID-P1-04).
			u.mu.Lock()
			u.result.State = StateFailed
			u.result.Error = historyFailureText(err)
			u.mu.Unlock()
		}
		return
	}
	code := int32(0)
	var opErr *clientcore.FileOpError
	if errors.As(uerr, &opErr) {
		code = int32(opErr.Code)
	}
	if res.Cancelled || ctx.Err() != nil {
		u.mu.Lock()
		u.result.State = StateCancelled
		u.result.Cancelled = true
		u.mu.Unlock()
		u.persist(StateCancelled, code, uerr.Error())
		return
	}
	fail(code, uerr.Error())
}

// Cancel aborts the write; the agent closes the handle and keeps whatever it already stored. The flag
// is set before the handles are read so a Cancel racing Start is never lost (ANDROID-P2-01).
func (u *PathUploader) Cancel() {
	u.mu.Lock()
	u.cancelled = true
	cancel := u.cancel
	conn := u.conn
	u.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if conn != nil {
		_ = conn.Close()
	}
}

func (u *PathUploader) isCancelled() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.cancelled
}

func (u *PathUploader) finishCancelled() {
	u.mu.Lock()
	u.result.State = StateCancelled
	u.result.Cancelled = true
	u.mu.Unlock()
	u.persist(StateCancelled, 0, "已取消")
}

// Close cancels, waits for the goroutine with a bounded timeout and releases the source descriptor.
func (u *PathUploader) Close() {
	_ = u.CloseTimeout(0)
}

// CloseTimeout is Close with an explicit wait bound (ANDROID-P2-01); false means the goroutine is
// still unwinding and will release its own resources.
func (u *PathUploader) CloseTimeout(timeoutMs int32) bool {
	u.mu.Lock()
	started := u.started
	u.mu.Unlock()
	if !started {
		u.closeFile()
		u.releaseSession()
		u.finishDone()
		return true
	}
	u.Cancel()
	return u.AwaitDoneTimeout(timeoutMs)
}

// AwaitDoneTimeout waits for the terminal state; false means the timeout expired.
func (u *PathUploader) AwaitDoneTimeout(timeoutMs int32) bool {
	u.mu.Lock()
	started := u.started
	u.mu.Unlock()
	if !started {
		return true
	}
	return waitTransferDone(u.done, timeoutMs)
}

// finishDone closes done exactly once (the run goroutine, a start failure and logout can race).
func (u *PathUploader) finishDone() {
	u.doneOnce.Do(func() { close(u.done) })
}

func (u *PathUploader) releaseSession() {
	u.release.Do(func() {
		if u.untrack != nil {
			u.untrack()
		}
	})
}

// abort is the account-wide cancel used by Logout; it releases the source descriptor too.
func (u *PathUploader) abort() {
	u.Cancel()
	u.closeFile()
	u.mu.Lock()
	started := u.started
	u.mu.Unlock()
	if !started {
		u.finishDone()
	}
}

func (u *PathUploader) doneCh() <-chan struct{} { return u.done }

// AwaitDone blocks until the write finishes (tests/non-UI callers).
func (u *PathUploader) AwaitDone() {
	u.mu.Lock()
	started := u.started
	u.mu.Unlock()
	if !started {
		return
	}
	<-u.done
}

// Result returns the current outcome (State/ErrorCode/TransferredBytes).
func (u *PathUploader) Result() *FileResult {
	u.mu.Lock()
	defer u.mu.Unlock()
	res := u.result
	return &res
}

// Route returns the chosen data route ("direct"/"self"/"official"); empty before the tunnel is established.
func (u *PathUploader) Route() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.route
}

func (u *PathUploader) closeFile() {
	u.mu.Lock()
	f := u.file
	u.file = nil
	u.mu.Unlock()
	if f != nil {
		_ = f.Close()
	}
}

// persist upserts this write into transfers.json as a "send" record scoped to the destination root.
func (u *PathUploader) persist(state string, code int32, errMsg string) error {
	u.mu.Lock()
	res := u.result
	rec := transferRecord{
		Version:        historyVersion,
		TransferID:     u.transferID,
		CreatedAt:      u.createdAt,
		UpdatedAt:      time.Now().UnixMilli(),
		TargetDeviceID: u.opts.DeviceID,
		AccountID:      u.opts.AccountID,
		Direction:      DirectionSend,
		RootID:         u.opts.RootID,
		TargetPath:     u.opts.Path,
		Route:          res.Route,
		State:          state,
		ErrorCode:      code,
		Error:          errMsg,
		Files: []transferFile{{
			Name:             res.Name,
			StoredName:       res.StoredName,
			Size:             res.Size,
			State:            state,
			ErrorCode:        code,
			Error:            errMsg,
			TransferredBytes: res.TransferredBytes,
			StartOffset:      res.StartOffset,
			ResumeOffset:     res.ResumeOffset,
		}},
	}
	u.mu.Unlock()
	return persistTransferRecord(rec)
}

// ===== JSON views (M3 control operations) =====

type opView struct {
	Version   int    `json:"version"`
	OK        bool   `json:"ok"`
	ErrorCode int32  `json:"errorCode"`
	Error     string `json:"error"`
	Path      string `json:"path"`
	Trashed   bool   `json:"trashed"`
	Bytes     int64  `json:"bytes"`
	TrashPath string `json:"trashPath"`
}

type trashView struct {
	Version int              `json:"version"`
	RootID  string           `json:"rootId"`
	Entries []trashEntryView `json:"entries"`
}

type trashEntryView struct {
	Entry      string `json:"entry"`
	Path       string `json:"path"`
	Dir        bool   `json:"dir"`
	Size       int64  `json:"size"`
	Deleted    int64  `json:"deleted"` // Unix seconds
	Restorable bool   `json:"restorable"`
}

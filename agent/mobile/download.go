// download.go one-file download bound for the Android AAR.
//
// A Downloader follows the Uploader shape: Start launches a goroutine, progress arrives on a Go thread, and
// the terminal state is written to transfers.json BEFORE OnDone fires. Resume is entirely client-side: Android
// keeps the .part plus its sidecar and passes StartOffset; the agent only reads from that offset (it holds no
// write state, so there is no .part lock to release).
package mobile

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/hust-lai/vialync/agent/clientcore"
	"github.com/hust-lai/vialync/core/transport"
)

// DownloadOptions configures one download (one tunnel session).
type DownloadOptions struct {
	ControlPlane       string
	Token              string
	DeviceID           string // TARGET device code
	AccessKey          string
	SecurityPassword   string
	RelayHint          string
	DirectDialBudgetMs int32
	// AccountID scopes the persisted history entry to one account (ANDROID-P1-06).
	AccountID string

	// TransferID is the Android queue's UUIDv4. Retries MUST reuse it so the persisted record is updated in
	// place. Empty = Go generates one (a retry with an empty id then becomes a new record).
	TransferID string
	RootID     string
	Path       string // relative to the root
	// Size is the size known from the listing; -1 (or 0) lets the agent's OPEN reply decide. When > 0 it is
	// enforced: a different size means the source changed and the download is refused with ERR_FILE_CHANGED.
	Size int64
	// StartOffset is the resume point (the .part's verified byte count).
	StartOffset int64
	// Fd is the Android .part ParcelFileDescriptor.detachFd(): ownership passes to Go, which closes it. The
	// Kotlin side must NOT close it afterwards.
	Fd int32
	// TargetURI is the Android SAF destination, persisted into transfers.json for the receive record only.
	TargetURI string
	// WantSHA256 asks the agent for the whole-file SHA-256 at OPEN, so Android can verify the finished .part.
	// It costs one extra full read on the agent, so enable it only for downloads the UI verifies; an old agent
	// leaves DownloadResult.SourceSHA256 empty.
	WantSHA256 bool
	// KeyRefresher is consulted once when the CP rejects AccessKey with "access denied" (the agent rotates its
	// Key every 24h and the app's cached copy may be stale): a fresh Key is fetched and the tunnel open retried
	// once. Nil disables the retry. Ignored when SecurityPassword is set (ANDROID-P1-05).
	KeyRefresher KeyRefresher
}

// DownloadResult is the outcome of one download. Offsets are absolute file offsets: StartOffset is this
// attempt's start and ResumeOffset is the last verified byte (a retry resumes there).
type DownloadResult struct {
	Path             string
	Size             int64
	StartOffset      int64
	ResumeOffset     int64
	TransferredBytes int64
	SourceMTime      int64  // Unix seconds, pinned by the agent at OPEN
	SourceSHA256     string // hex, whole file; empty unless DownloadOptions.WantSHA256 and the agent supports it
	Route            string
	State            string // running/done/failed/cancelled
	ErrorCode        int32
	Error            string
	Cancelled        bool
}

// Downloader is one download over one file tunnel. ProgressCallback's fileIndex is always 0.
type Downloader struct {
	mu         sync.Mutex
	opts       DownloadOptions
	file       *os.File
	cb         ProgressCallback
	cancel     context.CancelFunc
	conn       *transport.SecureConn
	route      string
	started    bool
	done       chan struct{}
	result     DownloadResult
	transferID string
	createdAt  int64
	// ANDROID-P2-01: Cancel before Start must not be lost; the flag is checked before every network
	// step (context creation, dial, session registration) and on every progress callback.
	cancelled bool
	// ANDROID-P1-06: exactly-once done plus the account-registry release.
	doneOnce sync.Once
	release  sync.Once
	untrack  func()
}

// NewDownloader wraps the .part descriptor and validates the request; Start does the network work.
func NewDownloader(opts *DownloadOptions) (*Downloader, error) {
	if opts == nil {
		return nil, errors.New("mobile: nil DownloadOptions")
	}
	// A detached transfer handle is always a real file descriptor (>= 3 on Android and in tests).
	// Wrapping the process's own stdio would hand it to the downloader, and the ownership rule below
	// closes the fd on a validation error — which would silence the caller (or the test binary).
	if opts.Fd <= 2 {
		return nil, errors.New("mobile: invalid file descriptor (detached fd must be >= 3)")
	}
	f := os.NewFile(uintptr(opts.Fd), downloadBaseName(opts.Path))
	if f == nil {
		return nil, errors.New("mobile: cannot wrap file descriptor")
	}
	// ANDROID-P2-02: the detached fd belongs to Go from the moment it is passed in — every validation
	// error below closes it instead of leaking the Kotlin-detached descriptor.
	if opts.Path == "" {
		_ = f.Close()
		return nil, errors.New("mobile: download path is required")
	}
	if opts.StartOffset < 0 {
		_ = f.Close()
		return nil, errors.New("mobile: start offset must not be negative")
	}
	d := &Downloader{
		opts: *opts,
		file: f,
		done: make(chan struct{}),
		result: DownloadResult{
			Path:         opts.Path,
			Size:         opts.Size,
			StartOffset:  opts.StartOffset,
			ResumeOffset: opts.StartOffset,
			State:        StateRunning,
		},
	}
	d.untrack = registerAccountSession(d)
	return d, nil
}

// Start launches the download on a Go goroutine and returns immediately. Calling it twice is a no-op.
func (d *Downloader) Start(cb ProgressCallback) error {
	if d == nil {
		return errors.New("mobile: nil downloader")
	}
	d.mu.Lock()
	if d.started {
		d.mu.Unlock()
		return nil
	}
	d.started = true
	d.cb = cb
	if d.opts.TransferID != "" {
		d.transferID = d.opts.TransferID
	} else {
		d.transferID = newTransferID()
	}
	d.createdAt = time.Now().UnixMilli()
	d.mu.Unlock()

	// ANDROID-P2-01: a Cancel that arrived before Start wins — no history write, no tunnel, one OnDone.
	if d.isCancelled() {
		d.mu.Lock()
		d.result.State = StateCancelled
		d.result.Cancelled = true
		cb := d.cb
		d.cb = nil
		d.mu.Unlock()
		d.closeFile()
		d.releaseSession()
		d.finishDone()
		if cb != nil {
			cb.OnDone()
		}
		return nil
	}

	// Persist the running record before any network work, same recovery contract as the uploader.
	// ANDROID-P1-04: if it cannot be written the download must not start, or the terminal record is lost.
	if err := d.persist(StateRunning, 0, ""); err != nil {
		d.mu.Lock()
		d.result.State = StateFailed
		d.result.Error = historyFailureText(err)
		d.mu.Unlock()
		d.closeFile()
		d.releaseSession()
		d.finishDone()
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	d.mu.Lock()
	d.cancel = cancel
	d.mu.Unlock()
	go d.run(ctx)
	return nil
}

// run positions the .part, downloads, persists the terminal state and fires OnDone.
func (d *Downloader) run(ctx context.Context) {
	// Defers run LIFO: done is closed BEFORE OnDone so a Kotlin callback that calls Close() cannot deadlock.
	defer func() {
		d.mu.Lock()
		cb := d.cb
		d.cb = nil
		d.mu.Unlock()
		if cb != nil {
			cb.OnDone()
		}
	}()
	defer d.finishDone()
	defer d.closeFile()
	defer d.releaseSession()

	if d.isCancelled() {
		d.finishCancelled()
		return
	}

	fail := func(code int32, msg string) {
		d.mu.Lock()
		d.result.State = StateFailed
		d.result.ErrorCode = code
		d.result.Error = msg
		d.mu.Unlock()
		d.persist(StateFailed, code, msg)
	}

	if err := d.positionPart(); err != nil {
		fail(0, err.Error())
		return
	}

	coreOpts, err := fileTunnelOptions(d.opts.ControlPlane, d.opts.Token, d.opts.DeviceID, d.opts.AccessKey,
		d.opts.SecurityPassword, d.opts.RelayHint, d.opts.DirectDialBudgetMs)
	if err != nil {
		fail(0, err.Error())
		return
	}

	// ANDROID-P1-05: route through the shared opener so a rotated Access Key is refreshed and retried exactly
	// like uploads, instead of failing the download with "access denied" until the app restarts.
	tunnel, err := openTunnel(ctx, coreOpts, d.opts.KeyRefresher)
	if err != nil {
		fail(0, fmt.Sprintf("mobile: open session: %v", err))
		return
	}
	// ANDROID-P2-01: Cancel during dial or right after a successful dial still closes the new tunnel
	// immediately, before any session registration or file request.
	if d.isCancelled() {
		tunnel.Close()
		d.finishCancelled()
		return
	}
	d.mu.Lock()
	d.conn = tunnel.Conn
	d.route = tunnel.Route
	d.result.Route = tunnel.Route
	d.mu.Unlock()
	unregister := clientcore.RegisterFileSession(tunnel.Conn)
	defer unregister()
	defer tunnel.Close()

	rs, err := clientcore.OpenReadSession(tunnel.Conn, 0)
	if err != nil {
		fail(0, fmt.Sprintf("mobile: file handshake: %v", err))
		return
	}
	res, derr := rs.Download(ctx, clientcore.DownloadRequest{
		RootID:       d.opts.RootID,
		Path:         d.opts.Path,
		Dest:         d.file,
		StartOffset:  d.opts.StartOffset,
		ExpectedSize: d.opts.Size,
		WantSHA256:   d.opts.WantSHA256,
	}, clientcore.DownloadOptions{
		Progress: func(bytesDone, total int64) {
			// ANDROID-P2-01: a cancel arriving mid-transfer unblocks the read instead of waiting for it.
			if d.isCancelled() {
				d.Cancel()
			}
			d.mu.Lock()
			cb := d.cb
			d.mu.Unlock()
			if cb != nil {
				cb.OnProgress(0, bytesDone, total)
			}
		},
	})

	d.mu.Lock()
	d.result.Size = res.Size
	d.result.SourceMTime = res.MTimeUnix
	d.result.SourceSHA256 = res.SourceSHA256
	d.result.StartOffset = res.StartOffset
	d.result.ResumeOffset = res.ResumeOffset
	d.result.TransferredBytes = res.TransferredBytes
	d.mu.Unlock()

	if derr == nil {
		d.mu.Lock()
		d.result.State = StateDone
		d.mu.Unlock()
		// The network bytes are complete, but Kotlin still has to validate the local commit and choose
		// (or verify) the final path. Persist RUNNING until UpdateTransferFinalPath atomically records
		// that commit and marks the history done. Otherwise a rejected/ambiguous local commit would
		// leave a misleading Go `done` history that retries cannot correct (Review R4).
		if err := d.persistNetworkCompletion(); err != nil {
			// ANDROID-P1-04: keep the finished download visible as a failure rather than letting the caller
			// delete its queue entry for a record that never landed.
			d.mu.Lock()
			d.result.State = StateFailed
			d.result.Error = historyFailureText(err)
			d.mu.Unlock()
		}
		return
	}
	code := int32(0)
	var opErr *clientcore.FileOpError
	if errors.As(derr, &opErr) {
		code = int32(opErr.Code)
	}
	if res.Cancelled || ctx.Err() != nil {
		d.mu.Lock()
		d.result.State = StateCancelled
		d.result.Cancelled = true
		d.mu.Unlock()
		d.persist(StateCancelled, code, derr.Error())
		return
	}
	fail(code, derr.Error())
}

// positionPart makes the .part match StartOffset exactly: a shorter file means the sidecar is ahead of the
// disk (the caller must restart), a longer one keeps a stale tail that would corrupt the resumed file.
func (d *Downloader) positionPart() error {
	if d.file == nil {
		return errors.New("mobile: download descriptor already released")
	}
	info, err := d.file.Stat()
	if err != nil {
		return fmt.Errorf("mobile: stat .part: %w", err)
	}
	if info.Size() < d.opts.StartOffset {
		return fmt.Errorf("本地 .part 只有 %d 字节，少于续传偏移 %d", info.Size(), d.opts.StartOffset)
	}
	if info.Size() > d.opts.StartOffset {
		if err := d.file.Truncate(d.opts.StartOffset); err != nil {
			return fmt.Errorf("mobile: truncate .part: %w", err)
		}
	}
	if _, err := d.file.Seek(d.opts.StartOffset, io.SeekStart); err != nil {
		return fmt.Errorf("mobile: seek .part: %w", err)
	}
	return nil
}

// Cancel stops the download (the agent drops the read handle); the .part and its committed prefix stay.
// The cancelled flag is set first so a Cancel that races Start is never lost (ANDROID-P2-01).
func (d *Downloader) Cancel() {
	d.mu.Lock()
	d.cancelled = true
	cancel := d.cancel
	conn := d.conn
	d.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if conn != nil {
		_ = conn.Close()
	}
}

func (d *Downloader) isCancelled() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cancelled
}

func (d *Downloader) finishCancelled() {
	d.mu.Lock()
	d.result.State = StateCancelled
	d.result.Cancelled = true
	d.mu.Unlock()
	d.persist(StateCancelled, 0, "已取消")
}

// Close cancels, waits for the download goroutine with a bounded timeout and releases the .part
// descriptor. Idempotent; a timed-out Close returns without touching the file the goroutine still owns.
func (d *Downloader) Close() {
	_ = d.CloseTimeout(0)
}

// CloseTimeout is Close with an explicit wait bound (ANDROID-P2-01); false means the goroutine did not
// finish in time and will release its own resources when the tunnel finally errors out.
func (d *Downloader) CloseTimeout(timeoutMs int32) bool {
	d.mu.Lock()
	started := d.started
	d.mu.Unlock()
	if !started {
		d.closeFile()
		d.releaseSession()
		d.finishDone()
		return true
	}
	d.Cancel()
	return d.AwaitDoneTimeout(timeoutMs)
}

// AwaitDoneTimeout waits for the terminal state; false means the timeout expired.
func (d *Downloader) AwaitDoneTimeout(timeoutMs int32) bool {
	d.mu.Lock()
	started := d.started
	d.mu.Unlock()
	if !started {
		return true
	}
	return waitTransferDone(d.done, timeoutMs)
}

// AwaitDone blocks until the download finishes (tests/non-UI callers).
func (d *Downloader) AwaitDone() {
	d.mu.Lock()
	started := d.started
	d.mu.Unlock()
	if !started {
		return
	}
	<-d.done
}

// Result returns the current outcome; before a retry it carries ResumeOffset, the offset to resume from.
func (d *Downloader) Result() *DownloadResult {
	d.mu.Lock()
	defer d.mu.Unlock()
	res := d.result
	return &res
}

// Route returns the chosen data route ("direct"/"self"/"official"); empty before the tunnel is established.
func (d *Downloader) Route() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.route
}

func (d *Downloader) closeFile() {
	d.mu.Lock()
	f := d.file
	d.file = nil
	d.mu.Unlock()
	if f != nil {
		_ = f.Close()
	}
}

// finishDone closes done exactly once (the run goroutine, a start failure and logout can race).
func (d *Downloader) finishDone() {
	d.doneOnce.Do(func() { close(d.done) })
}

func (d *Downloader) releaseSession() {
	d.release.Do(func() {
		if d.untrack != nil {
			d.untrack()
		}
	})
}

// abort is the account-wide cancel used by Logout; it releases the .part descriptor too.
func (d *Downloader) abort() {
	d.Cancel()
	d.closeFile()
	d.mu.Lock()
	started := d.started
	d.mu.Unlock()
	if !started {
		d.finishDone()
	}
}

func (d *Downloader) doneCh() <-chan struct{} { return d.done }

// persistNetworkCompletion records completed byte counts without prematurely marking the local file DONE.
// It snapshots the network result while keeping both total and file rows in RUNNING state.
func (d *Downloader) persistNetworkCompletion() error {
	d.mu.Lock()
	res := d.result
	res.State = StateRunning
	d.mu.Unlock()
	return d.persistResult(res, StateRunning, 0, "")
}

// persist upserts this download into transfers.json as a "receive" record.
func (d *Downloader) persist(state string, code int32, errMsg string) error {
	d.mu.Lock()
	res := d.result
	d.mu.Unlock()
	return d.persistResult(res, state, code, errMsg)
}

func (d *Downloader) persistResult(res DownloadResult, state string, code int32, errMsg string) error {
	size := res.Size
	if size < 0 {
		size = 0 // the agent has not reported the real size yet
	}
	rec := transferRecord{
		Version:        historyVersion,
		TransferID:     d.transferID,
		CreatedAt:      d.createdAt,
		UpdatedAt:      time.Now().UnixMilli(),
		TargetDeviceID: d.opts.DeviceID,
		AccountID:      d.opts.AccountID,
		Direction:      DirectionReceive,
		RootID:         d.opts.RootID,
		SourcePath:     d.opts.Path,
		TargetURI:      d.opts.TargetURI,
		Route:          res.Route,
		State:          state,
		ErrorCode:      code,
		Error:          errMsg,
		Files: []transferFile{{
			Name:             downloadBaseName(d.opts.Path),
			Size:             size,
			State:            state,
			ErrorCode:        code,
			Error:            errMsg,
			TransferredBytes: res.TransferredBytes,
			StartOffset:      res.StartOffset,
			ResumeOffset:     res.ResumeOffset,
		}},
	}
	return persistTransferRecord(rec)
}

// downloadBaseName returns the last path element; agent paths always use "/", but a stray "\" is tolerated.
func downloadBaseName(p string) string {
	return path.Base(strings.ReplaceAll(p, "\\", "/"))
}

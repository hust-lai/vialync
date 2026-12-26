// download.go: the M2-3 download surface (computer -> phone), a gomobile-friendly wrapper over the
// agent module's mobile.Downloader. Like filetransfer.go/filebrowse.go it keeps the app on exactly
// ONE gomobile AAR: exported signatures only use goclient types and primitives, and the mobile
// handle stays a private field.
//
// Contract: the caller (Kotlin)
// owns the .part + sidecar, passes the verified StartOffset, and Go truncates/seeks the descriptor
// before dialing. Ownership of Fd passes to Go once NewDownloader succeeds.
package goclient

import (
	"context"
	"encoding/json"

	"github.com/hust-lai/vialync/agent/mobile"
)

// DownloadOptions configures one file download (one tunnel session).
type DownloadOptions struct {
	ControlPlane       string
	Token              string
	DeviceID           string // TARGET device code
	AccessKey          string
	SecurityPassword   string
	RelayHint          string
	DirectDialBudgetMs int32

	// TransferID is the Android queue's UUIDv4. Retries MUST reuse it so the persisted history
	// record is updated in place. Empty = Go generates one.
	TransferID string
	RootID     string
	Path       string // relative to the root
	// Size is the size known from the listing; -1 (or 0) lets the agent's OPEN reply decide. When > 0
	// it is enforced: a different size means the source changed (ERR_FILE_CHANGED).
	Size int64
	// StartOffset is the resume point (the .part's verified byte count).
	StartOffset int64
	// Fd is ParcelFileDescriptor.detachFd(): ownership passes to Go, which closes it. Kotlin must
	// NOT close it afterwards.
	Fd int32
	// TargetURI is persisted into transfers.json for the receive record only.
	TargetURI string
	// WantSHA256 asks the agent for the whole-file SHA-256 at OPEN so Kotlin can verify the .part.
	WantSHA256 bool
}

// Downloader wraps mobile.Downloader so Kotlin keeps using the goclient API surface.
type Downloader struct {
	inner *mobile.Downloader
}

// NewDownloader creates one download from explicit admission fields. It validates the descriptor
// and path, so it returns an error (gomobile maps that to `throws Exception`).
func (c *Client) NewDownloader(opts *DownloadOptions) (*Downloader, error) {
	o := &mobile.DownloadOptions{}
	if opts != nil {
		o.ControlPlane = opts.ControlPlane
		o.Token = opts.Token
		o.DeviceID = opts.DeviceID
		o.AccessKey = opts.AccessKey
		o.SecurityPassword = opts.SecurityPassword
		o.RelayHint = opts.RelayHint
		o.DirectDialBudgetMs = opts.DirectDialBudgetMs
		o.TransferID = opts.TransferID
		o.RootID = opts.RootID
		o.Path = opts.Path
		o.Size = opts.Size
		o.StartOffset = opts.StartOffset
		o.Fd = opts.Fd
		o.TargetURI = opts.TargetURI
		o.WantSHA256 = opts.WantSHA256
	}
	// ANDROID-P1-05: downloads, browsing and uploads all refresh a rotated Access Key through the same
	// refresh-and-retry-once path instead of failing until the app is restarted.
	o.KeyRefresher = c
	// ANDROID-P1-06: scope the history entry to the logged-in account.
	o.AccountID = c.Email()
	d, err := mobile.NewDownloader(o)
	if err != nil {
		return nil, err
	}
	return &Downloader{inner: d}, nil
}

// NewDownloaderForDevice builds a download for deviceID with this client's control-plane address,
// login token and cached Access Key (fetched from the CP when the cache is empty).
//
// It may perform one CP round-trip, so call it from a background thread, not the UI thread.
func (c *Client) NewDownloaderForDevice(deviceID, transferID, rootID, path string,
	size, startOffset int64, fd int32, targetURI string, wantSHA256 bool) (*Downloader, error) {
	epoch, err := c.accountEpoch()
	if err != nil {
		// Kotlin already detached the fd; no constructor runs on this path, so Go must close it or it leaks.
		mobile.CloseDetachedFD(fd)
		return nil, err
	}
	c.mu.Lock()
	controlPlane := c.cfg.ControlPlane
	token := c.cfg.Token
	c.mu.Unlock()

	// Same expiry-aware cache as forwards/uploads: a Key left over from before an agent rotation is
	// re-fetched instead of being sent once and rejected (ANDROID-P1-05).
	keyCtx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	accessKey := c.resolveAccessKey(keyCtx, deviceID)
	cancel()
	d, err := c.NewDownloader(&DownloadOptions{
		ControlPlane: controlPlane,
		Token:        token,
		DeviceID:     deviceID,
		AccessKey:    accessKey,
		TransferID:   transferID,
		// Same P2P budget as forwards, otherwise LAN downloads fall back to the relay.
		DirectDialBudgetMs: directDialBudgetMs,
		RootID:             rootID,
		Path:               path,
		Size:               size,
		StartOffset:        startOffset,
		Fd:                 fd,
		TargetURI:          targetURI,
		WantSHA256:         wantSHA256,
	})
	if err != nil {
		return nil, err
	}
	if err := c.epochValid(epoch); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// UpdateTransferFinalPath records the on-device path the download was committed to (ANDROID-P1-08). It updates the
// existing receive record in transfers.json; an unknown transfer id is an error and never creates a record.
func (c *Client) UpdateTransferFinalPath(transferID, finalPath, targetURI string) error {
	return mobile.UpdateTransferFinalPath(transferID, finalPath, targetURI)
}

// Start launches the download and returns immediately. Safe to call once; repeated calls are no-ops.
func (d *Downloader) Start(listener FileProgressListener) error {
	return d.inner.Start(&progressAdapter{l: listener})
}

// Cancel stops the download; the .part and its committed prefix stay on disk for a later resume.
func (d *Downloader) Cancel() { d.inner.Cancel() }

// Close cancels and waits for the Go goroutine to finish, releasing Fd and the Java callback ref.
func (d *Downloader) Close() { d.inner.Close() }

// CloseTimeout is Close with an explicit wait bound (ANDROID-P2-01); false means the Go goroutine is
// still unwinding after Cancel and will release its own resources.
func (d *Downloader) CloseTimeout(timeoutMs int32) bool { return d.inner.CloseTimeout(timeoutMs) }

// AwaitDoneTimeout waits for the terminal state; false means the timeout expired.
func (d *Downloader) AwaitDoneTimeout(timeoutMs int32) bool {
	return d.inner.AwaitDoneTimeout(timeoutMs)
}

// AwaitDone blocks until the download finishes (tests/non-UI callers).
func (d *Downloader) AwaitDone() { d.inner.AwaitDone() }

// Route returns "direct"/"self"/"official"; empty before the tunnel is established.
func (d *Downloader) Route() string { return d.inner.Route() }

// LastErrorCode returns the structured ERR_FILE_* code of the terminal state (0 = none/unknown).
func (d *Downloader) LastErrorCode() int32 { return d.inner.Result().ErrorCode }

// ResultJSON returns the terminal/running outcome as a JSON object. Kotlin parses it after OnDone
// and uses ResumeOffset + ErrorCode to decide between resume and restart.
func (d *Downloader) ResultJSON() string {
	r := d.inner.Result()
	if r == nil {
		return "{}"
	}
	data, err := json.Marshal(downloadResultJSON{
		Path:             r.Path,
		Size:             r.Size,
		StartOffset:      r.StartOffset,
		ResumeOffset:     r.ResumeOffset,
		TransferredBytes: r.TransferredBytes,
		SourceMTime:      r.SourceMTime,
		SourceSHA256:     r.SourceSHA256,
		Route:            r.Route,
		State:            r.State,
		ErrorCode:        r.ErrorCode,
		Error:            r.Error,
		Cancelled:        r.Cancelled,
	})
	if err != nil {
		return "{}"
	}
	return string(data)
}

type downloadResultJSON struct {
	Path             string `json:"path"`
	Size             int64  `json:"size"`
	StartOffset      int64  `json:"startOffset"`
	ResumeOffset     int64  `json:"resumeOffset"`
	TransferredBytes int64  `json:"transferredBytes"`
	SourceMTime      int64  `json:"sourceMTime"`
	SourceSHA256     string `json:"sourceSha256"`
	Route            string `json:"route"`
	State            string `json:"state"`
	ErrorCode        int32  `json:"errorCode"`
	Error            string `json:"error"`
	Cancelled        bool   `json:"cancelled"`
}

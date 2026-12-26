// File transfer surface (阶段 1): a thin gomobile-friendly wrapper over the agent module's
// mobile.Uploader / transfers store. Keeping the wrapper inside goclient means the app still ships
// exactly ONE gomobile AAR (one Go runtime); the delivered cn.vialync.mobile AAR is the contract
// reference and cannot be linked alongside core.aar (duplicate go.Seq + libgojni.so).
package goclient

import (
	"context"
	"encoding/json"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/agent/mobile"
)

// UploadOptions configures one upload batch (one file tunnel). Mirrors mobile.Options.
type UploadOptions struct {
	ControlPlane       string
	Token              string
	DeviceID           string
	AccessKey          string
	SecurityPassword   string
	RelayHint          string
	DirectDialBudgetMs int32
	// TransferID is the Android queue's UUIDv4. Retries MUST reuse it so the persisted history record
	// is updated in place. Empty = Go generates one.
	TransferID string
	// Restart discards the agent's existing .part and resends from offset 0 ("send again"), instead of
	// resuming from the agent's committed offset ("retry").
	Restart bool
}

// FileProgressListener receives upload progress. Methods are called on a Go goroutine (attach JVM);
// the Kotlin implementation must only forward to a SharedFlow/StateFlow, never touch UI directly.
type FileProgressListener interface {
	OnProgress(fileIndex int32, bytesDone int64, total int64)
	OnDone()
}

// FileUploader wraps mobile.Uploader so Kotlin keeps using the goclient API surface.
type FileUploader struct {
	u *mobile.Uploader
}

// NewUploader creates an empty batch for the target device described by opts.
func (c *Client) NewUploader(opts *UploadOptions) *FileUploader {
	mo := &mobile.Options{}
	if opts != nil {
		mo.ControlPlane = opts.ControlPlane
		mo.Token = opts.Token
		mo.DeviceID = opts.DeviceID
		mo.AccessKey = opts.AccessKey
		mo.SecurityPassword = opts.SecurityPassword
		mo.RelayHint = opts.RelayHint
		mo.DirectDialBudgetMs = opts.DirectDialBudgetMs
		mo.TransferID = opts.TransferID
		mo.Restart = opts.Restart
	}
	// Uploads open their own tunnel on a Go goroutine; this lets mobile.Uploader refresh a rejected Key
	// from the CP and retry once, instead of failing with "access denied" until the app is restarted.
	mo.KeyRefresher = c
	// ANDROID-P1-06: scope the history entry to the logged-in account.
	mo.AccountID = c.Email()
	return &FileUploader{u: mobile.NewUploader(mo)}
}

// NewUploaderForDevice builds an uploader for deviceID using this client's control-plane address,
// login token and Access Key. The Key is resolved through the same expiry-aware cache as forwards (a Key
// left over from before an agent rotation is re-fetched instead of being sent once and rejected).
//
// restart=true discards the agent's partial file and resends from the beginning; false resumes.
// It may perform one CP round-trip, so call it from a background thread, not the UI thread.
//
// ANDROID-P1-06: returns an error when there is no logged-in account (or a logout started meanwhile),
// instead of handing Kotlin an uploader that would open a tunnel with cleared credentials.
func (c *Client) NewUploaderForDevice(deviceID, transferID string, restart bool) (*FileUploader, error) {
	epoch, err := c.accountEpoch()
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	controlPlane := c.cfg.ControlPlane
	token := c.cfg.Token
	c.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	accessKey := c.resolveAccessKey(ctx, deviceID)
	cancel()
	u := c.NewUploader(&UploadOptions{
		ControlPlane: controlPlane,
		Token:        token,
		DeviceID:     deviceID,
		AccessKey:    accessKey,
		TransferID:   transferID,
		Restart:      restart,
		// Same P2P budget as forwards, otherwise LAN uploads fall back to the relay.
		DirectDialBudgetMs: directDialBudgetMs,
	})
	if err := c.epochValid(epoch); err != nil {
		u.Close()
		return nil, err
	}
	return u, nil
}

// RefreshAccessKey fetches the device's current Access Key from the CP and updates the local cache.
// Upload/download/browse retries use this after a CP "access denied" (the agent may have rotated its Key).
// Concurrent callers for the same device share one round-trip (ANDROID-P1-05).
// Performs one CP round-trip: call from a background thread.
func (c *Client) RefreshAccessKey(deviceID string) string {
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	key, expiresAt, err := c.fetchAccessKeyShared(ctx, deviceID)
	if err != nil {
		logWarn("access key fetch failed", zap.String("device", deviceID), zap.Error(err))
		return ""
	}
	if key == "" {
		logWarn("access key fetch returned empty", zap.String("device", deviceID))
		return ""
	}
	c.rememberDeviceKey(deviceID, key, expiresAt)
	return key
}

// AddFile registers one source. The fd comes from ParcelFileDescriptor.detachFd(): ownership passes
// to Go (closed after the transfer), so Kotlin must NOT close that descriptor afterwards.
func (u *FileUploader) AddFile(fd int32, name string, size, mtimeUnix int64, promisedSHA []byte) error {
	return u.u.AddFile(&mobile.FileEntry{
		Name:        name,
		Size:        size,
		MTimeUnix:   mtimeUnix,
		Fd:          fd,
		PromisedSHA: promisedSHA,
	})
}

type progressAdapter struct {
	l FileProgressListener
}

func (a *progressAdapter) OnProgress(fileIndex int32, bytesDone, total int64) {
	if a.l != nil {
		a.l.OnProgress(fileIndex, bytesDone, total)
	}
}

func (a *progressAdapter) OnDone() {
	if a.l != nil {
		a.l.OnDone()
	}
}

// Start launches the upload and returns immediately. Safe to call once; repeated calls are no-ops.
func (u *FileUploader) Start(listener FileProgressListener) {
	u.u.Start(&progressAdapter{l: listener})
}

// Cancel stops the upload (terminal state "cancelled" when no file failed).
func (u *FileUploader) Cancel() { u.u.Cancel() }

// Close cancels and waits for the Go goroutine to finish, releasing the Java callback reference.
func (u *FileUploader) Close() { u.u.Close() }

// CloseTimeout is Close with an explicit wait bound (ANDROID-P2-01).
func (u *FileUploader) CloseTimeout(timeoutMs int32) bool { return u.u.CloseTimeout(timeoutMs) }

// Route returns "direct"/"self"/"official"; empty before the tunnel is established.
func (u *FileUploader) Route() string { return u.u.Route() }

// LastError returns the batch-level failure ("" when only per-file failures happened).
func (u *FileUploader) LastError() string { return u.u.LastError() }

// ResultCount returns the number of per-file results recorded so far.
func (u *FileUploader) ResultCount() int32 { return u.u.ResultCount() }

// ResultsJSON returns the per-file results as a JSON array (Kotlin parses it after OnDone).
// Fields match the history schema so the UI can reuse one parser.
func (u *FileUploader) ResultsJSON() string {
	n := int(u.u.ResultCount())
	items := make([]fileResultJSON, 0, n)
	for i := 0; i < n; i++ {
		r := u.u.ResultAt(int32(i))
		if r == nil {
			continue
		}
		items = append(items, fileResultJSON{
			Name:             r.Name,
			StoredName:       r.StoredName,
			Size:             r.Size,
			StartOffset:      r.StartOffset,
			ResumeOffset:     r.ResumeOffset,
			TransferredBytes: r.TransferredBytes,
			Route:            r.Route,
			State:            r.State,
			Error:            r.Error,
			ErrorCode:        r.ErrorCode,
			Cancelled:        r.Cancelled,
		})
	}
	data, err := json.Marshal(items)
	if err != nil {
		return "[]"
	}
	return string(data)
}

// ListTransfersJSON returns Go's transfer history ({"version":1,"transfers":[...]}, newest first).
// Kotlin only reads this; Go is the sole writer of <filesDir>/.vialync/transfers.json.
func (c *Client) ListTransfersJSON() string { return mobile.ListTransfersJSON() }

// CloseAllFileSessions closes every tracked file tunnel. Call from TunnelService.onDestroy();
// idempotent and safe to call concurrently.
func (c *Client) CloseAllFileSessions() { mobile.CloseAllFileSessions() }

type fileResultJSON struct {
	Name             string `json:"name"`
	StoredName       string `json:"storedName"`
	Size             int64  `json:"size"`
	StartOffset      int64  `json:"startOffset"`
	ResumeOffset     int64  `json:"resumeOffset"`
	TransferredBytes int64  `json:"transferredBytes"`
	Route            string `json:"route"`
	State            string `json:"state"`
	Error            string `json:"error"`
	ErrorCode        int32  `json:"errorCode"`
	Cancelled        bool   `json:"cancelled"`
}

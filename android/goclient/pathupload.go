// pathupload.go: the "write into the agent's fixed upload root" surface (phone -> computer).
//
// Contract: the agent may
// disable write permission entirely; when it is on there is exactly ONE writable root with
// RootID "vialync" (default ~/Downloads/Vialync, configurable on the PC). The phone must not choose
// a directory: it only supplies the destination file name inside that root. Go is the sole writer of
// the `send` record in transfers.json.
package goclient

import (
	"encoding/json"

	"github.com/hust-lai/vialync/agent/mobile"
)

// UploadRootID is the single fixed writable root advertised by the agent (never chosen by the UI).
const UploadRootID = "vialync"

// PathUploader wraps one mobile.PathUploader (one file, one tunnel). Kotlin only sees this type.
type PathUploader struct {
	inner *mobile.PathUploader
}

// NewPathUploaderForDevice creates one single-file write into the agent's upload root.
//
// path is the relative destination inside RootID "vialync" (file name, no directory selection);
// MustCreate is set so an existing file is never overwritten — the caller retries with a suffixed
// name when it receives ERR_FILE_EXISTS (23). The fd comes from ParcelFileDescriptor.detachFd():
// ownership passes to Go once this returns without error, so Kotlin must NOT close it.
//
// It may perform one CP round-trip (Access Key), so call it from a background thread.
func (c *Client) NewPathUploaderForDevice(deviceID, transferID, path, name string,
	size, mtimeUnix int64, fd int32) (*PathUploader, error) {
	epoch, err := c.accountEpoch()
	if err != nil {
		// See download.go: the factory never receives the fd on this path, so close the detached descriptor here.
		mobile.CloseDetachedFD(fd)
		return nil, err
	}
	c.mu.Lock()
	controlPlane := c.cfg.ControlPlane
	token := c.cfg.Token
	accessKey := c.cfg.DeviceKey(deviceID)
	c.mu.Unlock()

	if accessKey == "" && token != "" {
		accessKey = c.RefreshAccessKey(deviceID)
	}
	u, err := mobile.NewPathUploader(&mobile.PathUploadOptions{
		ControlPlane: controlPlane,
		Token:        token,
		DeviceID:     deviceID,
		AccessKey:    accessKey,
		KeyRefresher: c,
		TransferID:   transferID,
		RootID:       UploadRootID,
		Path:         path,
		Name:         name,
		Size:         size,
		MTimeUnix:    mtimeUnix,
		Create:       true,
		MustCreate:   true,
		Fd:           fd,
		// Same P2P budget as forwards, otherwise LAN uploads fall back to the relay.
		DirectDialBudgetMs: directDialBudgetMs,
		// ANDROID-P1-06: scope the history entry to the logged-in account.
		AccountID: c.Email(),
	})
	if err != nil {
		return nil, err
	}
	p := &PathUploader{inner: u}
	if err := c.epochValid(epoch); err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}

// Start launches the write and returns immediately. Safe to call once; repeated calls are no-ops.
func (u *PathUploader) Start(listener FileProgressListener) error {
	return u.inner.Start(&progressAdapter{l: listener})
}

// Cancel aborts the write; the agent keeps whatever it already stored.
func (u *PathUploader) Cancel() { u.inner.Cancel() }

// Close cancels, waits for the Go goroutine and releases Fd/the callback reference. Idempotent.
func (u *PathUploader) Close() { u.inner.Close() }

// CloseTimeout is Close with an explicit wait bound (ANDROID-P2-01).
func (u *PathUploader) CloseTimeout(timeoutMs int32) bool { return u.inner.CloseTimeout(timeoutMs) }

// Route returns "direct"/"self"/"official"; empty before the tunnel is established.
func (u *PathUploader) Route() string { return u.inner.Route() }

// State is running/done/failed/cancelled.
func (u *PathUploader) State() string {
	if r := u.inner.Result(); r != nil {
		return r.State
	}
	return ""
}

// ErrorCode is the structured ERR_FILE_* code of the terminal state (0 = none/unknown).
func (u *PathUploader) ErrorCode() int32 {
	if r := u.inner.Result(); r != nil {
		return r.ErrorCode
	}
	return 0
}

// Error is the terminal failure message ("" on success).
func (u *PathUploader) Error() string {
	if r := u.inner.Result(); r != nil {
		return r.Error
	}
	return ""
}

// StoredName is the relative destination the agent actually wrote (shown to the user).
func (u *PathUploader) StoredName() string {
	if r := u.inner.Result(); r != nil {
		return r.StoredName
	}
	return ""
}

// ResultJSON returns the terminal outcome as a JSON object (same shape as the history file entry).
func (u *PathUploader) ResultJSON() string {
	r := u.inner.Result()
	if r == nil {
		return "{}"
	}
	data, err := json.Marshal(fileResultJSON{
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
	if err != nil {
		return "{}"
	}
	return string(data)
}

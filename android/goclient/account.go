// account.go: account session lifecycle (ANDROID-P1-06).
//
// Logout must do more than clear the token: every forward, upload, download and browse handle that
// belongs to the account has to stop first, and work that was still dialing must not be adopted
// afterwards. The epoch below is the fence between those two states.
package goclient

import (
	"errors"
	"time"

	"github.com/hust-lai/vialync/agent/clientcore"
	"github.com/hust-lai/vialync/agent/mobile"
)

// errAccountChanged reports work started before a logout or a new login: it must be dropped rather
// than retried, because the credentials it carries may already belong to another account.
var errAccountChanged = errors.New("账号状态已变更，请重新登录")

// logoutSessionWait bounds how long Logout waits for data goroutines to exit. A provider stuck in a
// blocking read is already unblocked by the handle close; this is only the escape hatch.
const logoutSessionWait = 3 * time.Second

// LogoutResult reports the two halves separately: local secret cleanup always runs, server-side
// token revocation fails when offline and the UI must then tell the user instead of claiming a
// complete logout.
type LogoutResult struct {
	LocalClean    bool
	RemoteRevoked bool
	RemoteError   string
}

// accountEpoch returns the generation of the current account session, or an error when there is no
// usable account. Creation sites capture it and re-check with epochValid after network work, so a
// tunnel that finished opening during a logout is closed instead of adopted.
func (c *Client) accountEpoch() (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.accountEpochLocked()
}

func (c *Client) accountEpochLocked() (uint64, error) {
	if c.loggingOut {
		return 0, errAccountChanged
	}
	if c.cfg.Token == "" {
		return 0, errNotLoggedIn
	}
	return c.epoch, nil
}

// epochValid reports whether work created at epoch may still use the account.
func (c *Client) epochValid(epoch uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.loggingOut || c.epoch != epoch {
		return errAccountChanged
	}
	if c.cfg.Token == "" {
		return errNotLoggedIn
	}
	return nil
}

// LogoutDetailed tears the account session down in a fixed order:
//  1. latch loggingOut and bump the epoch, so no new forward or data session can start;
//  2. stop every forward and abort every data handle (dialing, connected, browsing);
//  3. revoke the server-side token;
//  4. clear token, email, DeviceKeys, the Access-Key cache and the persistent forwards locally.
func (c *Client) LogoutDetailed() *LogoutResult {
	c.mu.Lock()
	if c.loggingOut {
		c.mu.Unlock()
		return &LogoutResult{}
	}
	c.loggingOut = true
	c.epoch++
	token := c.cfg.Token
	addr := c.cfg.ControlPlane
	c.mu.Unlock()

	c.StopAllForwards()
	mobile.CloseAllSessions(logoutSessionWait)
	clientcore.CloseAllFileSessions()

	res := &LogoutResult{}
	if token != "" && addr != "" {
		if err := c.revokeServerToken(addr, token); err != nil {
			res.RemoteError = err.Error()
		} else {
			res.RemoteRevoked = true
		}
	}

	// Local cleanup must happen even when the token could not be revoked (offline logout).
	c.mu.Lock()
	c.cfg.Token = ""
	c.cfg.Email = ""
	c.cfg.DeviceKeys = nil
	c.keyExpiry = make(map[string]int64)
	c.keyFetches = make(map[string]*keyFetch)
	saveErr := errReadOnly
	if !c.readOnly {
		saveErr = c.cfg.Save()
	}
	readOnly := c.readOnly
	c.loggingOut = false
	c.mu.Unlock()

	if saveErr != nil && !readOnly {
		c.noteWriteFailure(saveErr)
	}
	fwdErr := c.fwdState.resetAndSave()
	res.LocalClean = saveErr == nil && fwdErr == nil
	return res
}

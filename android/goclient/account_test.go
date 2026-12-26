package goclient

import (
	"errors"
	"testing"
	"time"
)

func newAccountTestClient(t *testing.T) *Client {
	t.Helper()
	c, err := NewClient(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

// TestLogoutClearsAccountStateAndBlocksNewWork is the ANDROID-P1-06 acceptance for the local half:
// after logout no token/email/device key/persistent forward survives, and no new forward, upload or
// browse handle can be created. The CP address is unreachable, so the remote half must be reported
// as failed rather than silently swallowed.
func TestLogoutClearsAccountStateAndBlocksNewWork(t *testing.T) {
	c := newAccountTestClient(t)
	c.mu.Lock()
	c.cfg.Token = "test-token"
	c.cfg.Email = "user@example.com"
	c.cfg.ControlPlane = "127.0.0.1:1"
	c.cfg.SetDeviceKey("123456789", "device-key")
	c.keyExpiry["123456789"] = time.Now().Add(time.Hour).Unix()
	c.mu.Unlock()
	if err := c.fwdState.setPersistent("123456789", true); err != nil {
		t.Fatalf("setPersistent: %v", err)
	}

	res := c.LogoutDetailed()
	if !res.LocalClean {
		t.Fatalf("local cleanup failed: %+v", res)
	}
	if res.RemoteRevoked {
		t.Fatal("unreachable control plane must not be reported as revoked")
	}
	if res.RemoteError == "" {
		t.Fatal("offline revocation failure must be reported to the caller")
	}

	c.mu.Lock()
	token, email, keys, expiries := c.cfg.Token, c.cfg.Email, len(c.cfg.DeviceKeys), len(c.keyExpiry)
	c.mu.Unlock()
	if token != "" || email != "" || keys != 0 || expiries != 0 {
		t.Fatalf("secrets left after logout: token=%q email=%q keys=%d expiries=%d", token, email, keys, expiries)
	}
	if ids := c.fwdState.persistentIDs(); len(ids) != 0 {
		t.Fatalf("persistent forwards left after logout: %v", ids)
	}
	if c.IsLoggedIn() {
		t.Fatal("client still reports logged in after logout")
	}

	if _, err := c.StartForward("123456789", 0); !errors.Is(err, errNotLoggedIn) {
		t.Fatalf("StartForward after logout: want errNotLoggedIn, got %v", err)
	}
	if _, err := c.NewUploaderForDevice("123456789", "transfer-1", false); !errors.Is(err, errNotLoggedIn) {
		t.Fatalf("NewUploaderForDevice after logout: want errNotLoggedIn, got %v", err)
	}
	if err := c.NewFileSessionForDevice("123456789").Connect(); !errors.Is(err, errNotLoggedIn) {
		t.Fatalf("browse handle after logout: want errNotLoggedIn, got %v", err)
	}
}

// TestFileSessionEpochGuardBlocksBeforeDial pins the wrapper-side pre-call check: an account switch
// after handle creation cannot pass validation and enter mobile's dial path.
func TestFileSessionEpochGuardBlocksBeforeDial(t *testing.T) {
	c := newAccountTestClient(t)
	c.mu.Lock()
	c.cfg.Token = "test-token"
	c.epoch = 1
	c.mu.Unlock()
	fs := c.NewFileSession(&FileSessionOptions{DeviceID: "123456789", ControlPlane: "127.0.0.1:1"})
	c.mu.Lock()
	c.epoch++
	c.cfg.Token = ""
	c.mu.Unlock()

	if err := fs.Connect(); !errors.Is(err, errAccountChanged) {
		t.Fatalf("Connect after epoch change = %v, want errAccountChanged", err)
	}
	if _, err := fs.ListRootsJSON(); !errors.Is(err, errAccountChanged) {
		t.Fatalf("ListRootsJSON after epoch change = %v, want errAccountChanged", err)
	}
	if err := fs.Close(); err != nil {
		t.Fatalf("Close must remain idempotent: %v", err)
	}
}

// TestLoginIsRejectedWhileLoggingOut keeps an account switch from starting in the middle of a
// logout teardown.
func TestLoginIsRejectedWhileLoggingOut(t *testing.T) {
	c := newAccountTestClient(t)
	c.mu.Lock()
	c.loggingOut = true
	c.mu.Unlock()

	if err := c.Login("user@example.com", "password", false); !errors.Is(err, errAccountChanged) {
		t.Fatalf("want errAccountChanged, got %v", err)
	}
}

// TestSecondLogoutIsANoOp documents the concurrent double-tap path: the second call must not clear a
// new session that started in between.
func TestSecondLogoutIsANoOp(t *testing.T) {
	c := newAccountTestClient(t)
	c.mu.Lock()
	c.loggingOut = true
	c.mu.Unlock()

	res := c.LogoutDetailed()
	if res.LocalClean || res.RemoteRevoked {
		t.Fatalf("logout during an in-flight logout must be a no-op: %+v", res)
	}
}

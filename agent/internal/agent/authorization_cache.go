package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/log"
	"github.com/hust-lai/vialync/core/transport"
)

// AuthorizationCache is the locally persisted snapshot of the Control Plane's authoritative root
// authorization state for this device (device_authorizations): which account the machine's local root
// authorized to manage its long-lived security password, and when. It exists so `vialync status` can show
// that state without a network round-trip — especially on public/shared computers where the machine owner
// needs to see which account the device was handed to even when no personal account is logged in locally.
//
// SyncedAt is the local time of the most recent CP confirmation (register/heartbeat ack). A missing cache
// file means "never synced yet", which status renders distinctly from "confirmed unauthorized".
type AuthorizationCache struct {
	Account      string `json:"account,omitempty"`
	AuthorizedAt int64  `json:"authorized_at,omitempty"`
	SyncedAt     int64  `json:"synced_at,omitempty"`
}

var authorizationCacheMu sync.Mutex

func authorizationCachePath() (string, error) {
	dir, err := transport.MachineConfigDataDir()
	if err != nil {
		return "", err
	}
	if dir == "" {
		return "", os.ErrNotExist
	}
	return filepath.Join(dir, "authorization.json"), nil
}

// LoadAuthorizationCache reads the local authorization cache. It returns nil when the cache does not exist
// or cannot be decoded (callers treat that as "not synced yet", never as a fatal error).
func LoadAuthorizationCache() *AuthorizationCache {
	authorizationCacheMu.Lock()
	defer authorizationCacheMu.Unlock()
	return loadAuthorizationCacheLocked()
}

func loadAuthorizationCacheLocked() *AuthorizationCache {
	path, err := authorizationCachePath()
	if err != nil {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var c AuthorizationCache
	if err := json.Unmarshal(data, &c); err != nil {
		return nil
	}
	return &c
}

// SaveAuthorizationCache atomically persists the latest CP-confirmed authorization state, stamped with the
// current time as SyncedAt. Empty account means "confirmed unauthorized" (or a local immediate update after
// logout/unauthorize); callers should prefer the heartbeat/register ack when online so the cache converges.
func SaveAuthorizationCache(account string, authorizedAt int64) error {
	authorizationCacheMu.Lock()
	defer authorizationCacheMu.Unlock()
	return saveAuthorizationCacheLocked(account, authorizedAt)
}

func saveAuthorizationCacheLocked(account string, authorizedAt int64) error {
	account = strings.TrimSpace(account)
	if account == "" {
		authorizedAt = 0
	}
	path, err := authorizationCachePath()
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	data, err := json.Marshal(&AuthorizationCache{
		Account:      account,
		AuthorizedAt: authorizedAt,
		SyncedAt:     time.Now().Unix(),
	})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".authorization-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	transport.ProtectPrivateFile(path)
	return nil
}

// syncAuthorizationFromAck applies the authorization fields carried by a DeviceRegisterAck/HeartbeatAck.
// included=false (an older CP that does not send authorization state, or a transient CP lookup error) is
// deliberately a no-op so the existing cache is never wiped by a peer that simply did not report the fields.
func syncAuthorizationFromAck(account string, authorizedAt int64, included bool) {
	if !included {
		return
	}
	account = strings.TrimSpace(account)
	if account == "" {
		authorizedAt = 0
	}
	prev := LoadAuthorizationCache()
	if err := SaveAuthorizationCache(account, authorizedAt); err != nil {
		log.Warn("persist device authorization cache failed", zap.Error(err))
		return
	}
	if prev == nil || prev.Account != account || prev.AuthorizedAt != authorizedAt {
		log.Info("device authorization state synced from control plane",
			zap.String("authorized_account", account),
			zap.Int64("authorized_at", authorizedAt))
	}
}

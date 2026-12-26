// identitychange.go records an automatic identity bump (device-code change) so the change is VISIBLE to the
// user afterwards. Until now the only trace was a line on the agent's stderr — which, for a systemd/SCM
// service, lands in journald/Session-0 and is never seen. The user then discovered the change only by
// noticing a same-name duplicate in `vialync devices`.
//
// The record is written next to the machine config (world-readable in system mode) so every local consumer
// can read it without privileges: `vialync status` shows it, and the desktop tray turns it into a
// notification / menu hint. It is overwritten by the next change and cleared by `vialync identity reset`.

package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/hust-lai/vialync/core/transport"
)

// identityChangeFile is the notice filename inside the machine config dir.
const identityChangeFile = "identity-change.json"

// Automatic identity-change reasons (mirrors the Control-Plane rejection the agent reacted to).
const (
	// IdentityChangeReasonConflict: the CP reported the device code as held by another live machine
	// (device_code_conflict_bump_generation).
	IdentityChangeReasonConflict = "device_code_conflict"
	// IdentityChangeReasonMismatch: the CP rejected the persisted public-key / signing anchor.
	IdentityChangeReasonMismatch = "identity_mismatch"
)

// IdentityChangeNotice is the durable record of one automatic identity bump.
type IdentityChangeNotice struct {
	OldDeviceID string `json:"old_device_id"`
	NewDeviceID string `json:"new_device_id"`
	Generation  uint64 `json:"generation"`
	Reason      string `json:"reason"`
	At          int64  `json:"at"` // unix seconds
}

// IdentityChangePath returns the notice file path (created on demand by RecordIdentityChange).
func IdentityChangePath() (string, error) {
	dir, err := transport.MachineConfigDataDir()
	if err != nil || dir == "" {
		return "", err
	}
	return filepath.Join(dir, identityChangeFile), nil
}

// RecordIdentityChange persists the latest identity change. Best-effort: a failed write must never affect
// the reconnect path, so errors are swallowed (the caller still logs/notifies and reports on stderr).
func RecordIdentityChange(oldID, newID string, generation uint64, reason string) {
	p, err := IdentityChangePath()
	if err != nil || p == "" {
		return
	}
	b, jerr := json.MarshalIndent(IdentityChangeNotice{
		OldDeviceID: oldID,
		NewDeviceID: newID,
		Generation:  generation,
		Reason:      reason,
		At:          time.Now().Unix(),
	}, "", "  ")
	if jerr != nil {
		return
	}
	// 0644 on purpose: the CLI and the per-user tray run as a different (unprivileged) user than the
	// service on Linux system mode, and this file holds no secret (both codes are public locators).
	_ = os.WriteFile(p, b, 0644)
}

// LoadIdentityChange returns the last recorded notice, or nil when there is none / it is unreadable.
func LoadIdentityChange() *IdentityChangeNotice {
	p, err := IdentityChangePath()
	if err != nil || p == "" {
		return nil
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var n IdentityChangeNotice
	if json.Unmarshal(b, &n) != nil || n.OldDeviceID == "" || n.NewDeviceID == "" {
		return nil
	}
	return &n
}

// ClearIdentityChange removes the notice (used by a manual `vialync identity reset`, which supersedes it).
func ClearIdentityChange() {
	if p, err := IdentityChangePath(); err == nil && p != "" {
		_ = os.Remove(p)
	}
}

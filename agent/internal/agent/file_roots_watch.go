// file_roots_watch.go keeps the authorized browse roots, the recycle-bin setting and the remote-power switch in
// sync with config.yaml.
//
// `vialync files allow/deny/trash` and `vialync power on/off` (CLI and tray both go through them) edit config.yaml
// while the agent is already running. Without this watcher the new policy would only take effect after a restart —
// the agent snapshots it once at startup for capability advertising. A short mtime poll re-resolves the policy,
// so the very next session sees the change; a power switch change additionally forces one re-registration because
// capabilities are only sent at DEVICE_REGISTER and cached by the CP.
package agent

import (
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/log"
)

// fileRootsPollInterval bounds how long an authorization edit waits before it is served. The poll is a single
// stat of config.yaml, so it stays cheap even on a machine with a busy disk; a config edit is a rare, explicit
// user action and a couple of seconds of latency is imperceptible.
const fileRootsPollInterval = 3 * time.Second

var fileRootsWatchOnce sync.Once

// StartFileRootsWatcher starts the config.yaml browse-root watcher. Called once at agent startup, after
// ConfigureFileService.
func StartFileRootsWatcher() {
	fileRootsWatchOnce.Do(func() {
		// Seed with the state the agent just started from (mtime read BEFORE the load, so a write that races this
		// window is seen as a change on the next tick and reloaded idempotently).
		mt, _ := config.FileModTime()
		fp := ""
		trashDisabled := false
		var readRate int64
		powerOn := false
		if cfg, err := config.Load(); err == nil && cfg != nil {
			fp = fileAccessFingerprint(cfg)
			trashDisabled = cfg.FileTrashOff()
			readRate = cfg.FileReadRate
			powerOn = cfg.PowerControlEnabled
		}
		go watchFileRoots(mt, fp, trashDisabled, readRate, powerOn)
	})
}

// watchFileRoots polls config.yaml and reloads the policy whenever the authorized roots, the read-all/write-any
// switches, the exclusion list, the recycle-bin setting, the per-session read rate or the remote-power switch
// changes. A missing or unreadable config is not an error to surface: it leaves the current snapshot.
func watchFileRoots(lastMod time.Time, lastFP string, lastTrash bool, lastRate int64, lastPowerOn bool) {
	ticker := time.NewTicker(fileRootsPollInterval)
	defer ticker.Stop()
	for range ticker.C {
		mt, err := config.FileModTime()
		if err != nil || mt.Equal(lastMod) {
			continue
		}
		lastMod = mt
		cfg, err := config.Load()
		if err != nil || cfg == nil {
			continue
		}
		fp := fileAccessFingerprint(cfg)
		powerOn := cfg.PowerControlEnabled
		if fp == lastFP && cfg.FileTrashOff() == lastTrash && cfg.FileReadRate == lastRate && powerOn == lastPowerOn {
			continue // config changed, but not the file access policy or the power switch (e.g. key rotation)
		}
		lastFP, lastTrash, lastRate = fp, cfg.FileTrashOff(), cfg.FileReadRate
		powerChanged := powerOn != lastPowerOn
		lastPowerOn = powerOn
		if powerChanged {
			SetPowerControlEnabled(powerOn)
			log.Info("remote power switch reloaded from config", zap.Bool("enabled", powerOn))
			// Advertise the new capability set immediately instead of waiting for the next restart.
			go RequestReRegister()
		}
		ReloadFileRoots(
			FileRootConfigs(cfg, UserHomeDir()),
			cfg.FileTrashOff(),
			cfg.FileReadRate,
			cfg.FileDenyPaths,
			cfg.FileAllowAnyWrite,
		)
		log.Info("file access policy reloaded from config",
			zap.Int("roots", len(cfg.FileRoots)),
			zap.Bool("read_all", cfg.FileReadAllEnabled()),
			zap.Bool("allow_any_write", cfg.FileAllowAnyWrite),
			zap.Int("deny_paths", len(cfg.FileDenyPaths)),
			zap.Bool("trash_disabled", cfg.FileTrashOff()),
			zap.Int64("read_rate", cfg.FileReadRate),
		)
	}
}

// fileAccessFingerprint renders the whole file-access policy (roots, read-all/write-any switches, exclusion
// list) as a comparable string, so a poll only acts when the policy actually changed rather than on any unrelated
// config write. The trash and read-rate fields are compared next to it because they are cheap scalars.
func fileAccessFingerprint(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString(fileRootsFingerprint(cfg.FileRoots))
	b.WriteByte(0)
	b.WriteString(cfg.FileUploadDir)
	b.WriteByte(0)
	if cfg.FileReadAllEnabled() {
		b.WriteByte('1')
	} else {
		b.WriteByte('0')
	}
	b.WriteByte(0)
	if cfg.FileWriteEnabledOn() {
		b.WriteByte('W')
	} else {
		b.WriteByte('r')
	}
	b.WriteByte(0)
	if cfg.FileAllowAnyWrite {
		b.WriteByte('w')
	} else {
		b.WriteByte('r')
	}
	b.WriteByte(0)
	for _, p := range cfg.FileDenyPaths {
		b.WriteString(p)
		b.WriteByte(0)
	}
	return b.String()
}

// fileRootsFingerprint renders the root list (including each root's read/write mode) as a comparable string, so a
// poll only acts when the authorization actually changed rather than on any unrelated config write.
func fileRootsFingerprint(roots []config.FileRoot) string {
	if len(roots) == 0 {
		return ""
	}
	var b strings.Builder
	for _, r := range roots {
		b.WriteString(r.RootID)
		b.WriteByte(0)
		b.WriteString(r.Path)
		b.WriteByte(0)
		b.WriteString(r.DisplayName)
		b.WriteByte(0)
		if r.ReadWrite {
			b.WriteByte('w')
		} else {
			b.WriteByte('r')
		}
		b.WriteByte(0)
		b.WriteByte(1)
	}
	return b.String()
}

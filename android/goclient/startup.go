// startup.go: recoverable startup failures (ANDROID-P1-12).
//
// A truncated/empty config, an unreadable credential file or a damaged identity used to fail NewClient and
// take the app down with it. Android cannot afford that crash loop, so startup now degrades:
//
//   - non-secret state that does not parse (config.yaml, forwards.json) is quarantined (renamed, bytes kept)
//     and rebuilt, and the UI is told about it;
//   - anything that cannot be READ (permissions, IO) puts the client in read-only safe mode: nothing is
//     overwritten, and no tunnel is opened;
//   - a corrupt/unreadable identity NEVER triggers key generation — the client keeps identity = nil, blocks
//     every tunnel and reports the fault, because a silently new identity breaks all existing pairings;
//   - credentials (secrets.yaml) are never rebuilt silently either: a corrupt file is quarantined so the
//     user can log in again, but the bytes are preserved for manual recovery.
package goclient

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/transport"
)

// Startup issue kinds (stable strings the Kotlin layer branches on).
const (
	IssueConfigCorrupt      = "config_corrupt"
	IssueConfigUnreadable   = "config_unreadable"
	IssueSecretsCorrupt     = "secrets_corrupt"
	IssueSecretsUnreadable  = "secrets_unreadable"
	IssueIdentityCorrupt    = "identity_corrupt"
	IssueIdentityUnreadable = "identity_unreadable"
	IssueForwardsCorrupt    = "forwards_corrupt"
	IssueForwardsUnreadable = "forwards_unreadable"
	IssueWriteFailed        = "write_failed"
)

// StartupIssue is one non-fatal startup problem. It never carries file contents or secrets.
type StartupIssue struct {
	Kind string `json:"kind"`
	// Message is a user-facing, content-free description (no credentials, no file bytes).
	Message string `json:"message"`
	// QuarantinedTo is the new path of a damaged file kept for manual recovery ("" = nothing moved).
	QuarantinedTo string `json:"quarantinedTo,omitempty"`
	// Recovered is true when the client rebuilt the state and can run normally.
	Recovered bool `json:"recovered"`
	// BlocksNetwork is true when no tunnel may be opened (identity unusable or read-only safe mode).
	BlocksNetwork bool `json:"blocksNetwork"`
}

// errIdentityUnavailable is returned by every tunnel path when the identity could not be loaded. Using the
// device's pairing would be a lie and generating a new key would break them, so the call fails closed.
var errIdentityUnavailable = errors.New("本机身份不可用（启动故障），已进入安全模式")

// errReadOnly is returned by write paths while the client is in read-only safe mode.
var errReadOnly = errors.New("启动时状态文件不可读，已进入只读安全模式，拒绝覆盖")

// StartupIssuesJSON returns the startup problems as a JSON array (always valid, "[]" when clean). The UI
// surfaces them on the login/fault page.
func (c *Client) StartupIssuesJSON() string {
	c.mu.Lock()
	issues := make([]StartupIssue, len(c.issues))
	copy(issues, c.issues)
	c.mu.Unlock()
	data, err := json.Marshal(issues)
	if err != nil {
		return "[]"
	}
	return string(data)
}

// SafeMode reports whether networking is disabled because startup state could not be trusted. Boot restore
// and the foreground service check this before opening anything.
func (c *Client) SafeMode() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.safeMode
}

// recordIssue stores one startup problem and applies its mode flags.
func (c *Client) recordIssue(issue StartupIssue) {
	c.mu.Lock()
	c.issues = append(c.issues, issue)
	if issue.BlocksNetwork {
		c.safeMode = true
	}
	c.mu.Unlock()
}

// quarantineFile renames a damaged file aside so the next load starts clean while the bytes stay available
// for manual recovery. It never reads or logs the content. Returns the new path, or "" when it could not
// move the file (in which case the caller must not overwrite it).
func quarantineFile(path string) string {
	if path == "" {
		return ""
	}
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	dst := fmt.Sprintf("%s.corrupt-%d", path, time.Now().Unix())
	if err := os.Rename(path, dst); err != nil {
		return ""
	}
	return dst
}

// loadConfigState loads config.yaml with recovery on top of the read-only default.
func (c *Client) loadConfigState() {
	cfg, err := config.Load()
	if err == nil {
		c.mu.Lock()
		c.cfg = cfg
		c.mu.Unlock()
		return
	}

	switch {
	case errors.Is(err, config.ErrSecretsCorrupt):
		// config.yaml is fine; only the credential file is damaged. Quarantine it (bytes preserved) and
		// reload: the app starts logged out instead of letting the next login overwrite the only copy.
		sp, _ := config.SecretsFilePath()
		if q := quarantineFile(sp); q != "" {
			if cfg2, err2 := config.Load(); err2 == nil {
				c.mu.Lock()
				c.cfg = cfg2
				c.mu.Unlock()
				c.recordIssue(StartupIssue{
					Kind: IssueSecretsCorrupt, QuarantinedTo: q, Recovered: true,
					Message: "凭据文件已损坏，已隔离保留；请重新登录",
				})
				return
			}
		}
		c.useDefaultConfig()
		c.recordIssue(StartupIssue{
			Kind: IssueSecretsCorrupt, BlocksNetwork: true,
			Message: "凭据文件损坏且无法隔离，已进入安全模式；请检查应用存储",
		})

	case errors.Is(err, config.ErrSecretsUnreadable):
		c.useDefaultConfig()
		c.recordIssue(StartupIssue{
			Kind: IssueSecretsUnreadable, BlocksNetwork: true,
			Message: "凭据文件无法读取（权限或存储故障），已进入只读安全模式",
		})

	case errors.Is(err, config.ErrConfigCorrupt):
		cp, _ := config.ConfigFilePath()
		if q := quarantineFile(cp); q != "" {
			c.useDefaultConfig()
			c.recordIssue(StartupIssue{
				Kind: IssueConfigCorrupt, QuarantinedTo: q, Recovered: true,
				Message: "配置文件已损坏，已隔离保留并恢复默认设置",
			})
			return
		}
		c.useDefaultConfig()
		c.mu.Lock()
		c.readOnly = true
		c.mu.Unlock()
		c.recordIssue(StartupIssue{
			Kind: IssueConfigCorrupt, BlocksNetwork: true,
			Message: "配置文件损坏且无法隔离，已进入只读安全模式",
		})

	case errors.Is(err, config.ErrConfigUnreadable):
		c.useDefaultConfig()
		c.mu.Lock()
		c.readOnly = true
		c.mu.Unlock()
		c.recordIssue(StartupIssue{
			Kind: IssueConfigUnreadable, BlocksNetwork: true,
			Message: "配置文件无法读取（权限或存储故障），已进入只读安全模式",
		})

	default:
		c.useDefaultConfig()
		c.recordIssue(StartupIssue{
			Kind: IssueConfigUnreadable, BlocksNetwork: true,
			Message: "配置加载失败，已进入安全模式",
		})
	}
}

// useDefaultConfig installs in-memory defaults without touching the disk copy.
func (c *Client) useDefaultConfig() {
	c.mu.Lock()
	c.cfg = config.Default()
	c.mu.Unlock()
}

// loadIdentityState loads the Noise identity, refusing to invent one when the stored one is damaged.
func (c *Client) loadIdentityState() {
	id, err := transport.LoadIdentity()
	if err == nil {
		c.mu.Lock()
		c.identity = id
		c.mu.Unlock()
		// ANDROID-P3-01: identity_seed backs the signing keys; migrate it eagerly so no plaintext
		// copy survives on a device that loads an already-existing identity file.
		if serr := transport.EnsureIdentitySeedSealed(); serr != nil {
			c.recordIssue(StartupIssue{
				Kind: IssueIdentityUnreadable, BlocksNetwork: true,
				Message: "本机身份种子不可用，已进入安全模式（不会生成新身份）",
			})
		}
		return
	}
	kind := IssueIdentityUnreadable
	if errors.Is(err, transport.ErrIdentityCorrupt) {
		kind = IssueIdentityCorrupt
	}
	c.mu.Lock()
	c.identity = nil
	c.mu.Unlock()
	// Deliberately no quarantine and no regeneration: the file may still be recoverable, and a new keypair
	// would silently break every pairing this device already has.
	c.recordIssue(StartupIssue{
		Kind: kind, BlocksNetwork: true,
		Message: "本机身份文件不可用，已进入安全模式（不会生成新身份）",
	})
}

// loadForwardsState loads forwards.json, quarantining a corrupt store and honouring read-only mode.
func (c *Client) loadForwardsState() {
	st, err := loadFwdStore(c.configDir())
	if err == nil {
		c.mu.Lock()
		st.readOnly = c.readOnly
		c.fwdState = st
		c.mu.Unlock()
		return
	}

	if errors.Is(err, errForwardsCorrupt) {
		empty := newFwdStore(c.configDir())
		q := quarantineFile(empty.Path())
		if q != "" {
			c.mu.Lock()
			c.fwdState = empty
			c.mu.Unlock()
			c.recordIssue(StartupIssue{
				Kind: IssueForwardsCorrupt, QuarantinedTo: q, Recovered: true,
				Message: "转发记录已损坏，已隔离保留并重建",
			})
			return
		}
		c.mu.Lock()
		empty.readOnly = true
		c.readOnly = true
		c.fwdState = empty
		c.mu.Unlock()
		c.recordIssue(StartupIssue{
			Kind: IssueForwardsCorrupt, BlocksNetwork: true,
			Message: "转发记录损坏且无法隔离，已进入只读安全模式",
		})
		return
	}

	empty := newFwdStore(c.configDir())
	c.mu.Lock()
	empty.readOnly = true
	c.readOnly = true
	c.fwdState = empty
	c.mu.Unlock()
	c.recordIssue(StartupIssue{
		Kind: IssueForwardsUnreadable, BlocksNetwork: true,
		Message: "转发记录无法读取（权限或存储故障），已进入只读安全模式",
	})
}

// noteWriteFailure puts the client into read-only safe mode after a failed persist (e.g. ENOSPC), so the
// app stops trying to overwrite state it cannot store and tells the user instead.
func (c *Client) noteWriteFailure(err error) {
	c.mu.Lock()
	already := c.readOnly
	c.readOnly = true
	if c.fwdState != nil {
		c.fwdState.readOnly = true
	}
	c.mu.Unlock()
	if already {
		return
	}
	c.recordIssue(StartupIssue{
		Kind: IssueWriteFailed, BlocksNetwork: true,
		Message: "无法写入本地状态（存储已满或权限不足），已进入只读安全模式",
	})
}

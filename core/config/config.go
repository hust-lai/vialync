// Package config manages vialync's user configuration file (~/.vialync/config.yaml).
//
// Config file format:
//
//	control_plane: your-server:4242
//	devices:
//	  home-server: "abc123def456"
//	  vps: "xyz789ghi012"
package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/hust-lai/vialync/core/secret"
	"github.com/hust-lai/vialync/core/transport"
)

// Typed load failures (ANDROID-P1-12) so a caller can choose recovery over a hard stop:
//   - Corrupt: the bytes exist but do not parse. Non-secret state (config.yaml, forwards.json) may be
//     quarantined and rebuilt; credentials may not, because a rebuilt credential is a silently new secret.
//   - Unreadable: the file exists but cannot be read (permissions, IO error). The only safe response is a
//     read-only safe mode: never overwrite, never treat the data as absent.
var (
	ErrConfigCorrupt     = errors.New("config corrupt")
	ErrConfigUnreadable  = errors.New("config unreadable")
	ErrSecretsCorrupt    = errors.New("secrets corrupt")
	ErrSecretsUnreadable = errors.New("secrets unreadable")
)

// configMu serializes the config file's read-modify-write (P2-19).
// Different goroutines within the agent process — the message loop (KeyPolicyPush), the Key rotation
// ticker, and ensureFreshAccessKey — may concurrently Load→modify→Save; if they run concurrently, each
// writes based on its own stale copy and they overwrite each other, losing a key field just persisted by
// the other side (typically key_expires_at: the new rotation expiry gets overwritten by a concurrent
// policy push, and the clock is rolled back on restart).
// Update/Lock/Unlock are exposed to callers to lock the *whole* read-modify-write instead of a single I/O.
var configMu sync.Mutex

// Lock locks the config read/write critical section. Always pair with Unlock for a read-modify-write that
// spans multiple calls; in most cases prefer Update (which does Load+modify+Save under the lock).
func Lock() { configMu.Lock() }

// Unlock releases the config lock acquired by Lock.
func Unlock() { configMu.Unlock() }

// Update performs a complete config "read-modify-write" under one mutex: load the config, call apply to
// modify it in place, then save. If apply returns a non-nil error, nothing is written. This keeps the whole
// read-modify-write atomic so concurrent writes cannot drop fields (e.g. key_expires_at); it is the unified
// path for the agent's multi-goroutine / rotation / policy-push flows.
func Update(apply func(c *Config) error) error {
	configMu.Lock()
	defer configMu.Unlock()
	cfg, err := Load()
	if err != nil {
		return err
	}
	if err := apply(cfg); err != nil {
		return err
	}
	return cfg.Save()
}

// Config is vialync's user configuration.
type Config struct {
	ControlPlane string `yaml:"control_plane"`
	// ConsoleBaseURL is the optional web-console origin (scheme + host + optional port/base path) used
	// for account APIs. Empty means "derive from the official CP host"; a self-hosted CP must set it,
	// because the console is not guaranteed to live on the Control-Plane port.
	ConsoleBaseURL string `yaml:"console_base_url,omitempty"`
	// ControlPlaneCandidates lists optional alternate Control Plane front-ends (e.g. a domestic gateway in
	// addition to the overseas CP). The agent probes them and picks the lowest-RTT one at startup, so a
	// domestic device can reach the CP over a stable short path instead of a long, lossy international one.
	// Empty means use ControlPlane directly. ControlPlane itself is always included as the last (fallback).
	ControlPlaneCandidates []string          `yaml:"control_plane_candidates,omitempty"`
	DeviceID               string            `yaml:"device_id,omitempty"`       // device ID assigned by the CP, persisted after first registration
	Token                  string            `yaml:"token,omitempty"`           // login token (stage A), persists the login state
	Email                  string            `yaml:"email,omitempty"`           // login email (for display)
	KeyPolicy              string            `yaml:"key_policy,omitempty"`      // Access Key policy (rotate_24h/fixed/one_time), persisted on the controlled end, kept across restarts
	KeyExpiresAt           int64             `yaml:"key_expires_at,omitempty"`  // Access Key expiry time (Unix seconds), persisted to disk so reconnects/restarts do not reset it; ensureFreshAccessKey checks it to trigger rotation
	RelayRegion            string            `yaml:"relay_region,omitempty"`    // nearest relay region (e.g. cn/global; empty = use CP default relay, phase L2)
	RelayHint              string            `yaml:"relay_hint,omitempty"`      // global self-hosted relay address (ip:port#token; preferred after P2P fails, phase M2)
	UpdateBaseURL          string            `yaml:"update_base_url,omitempty"` // download base recorded at install (`--base-url`), so `vialync update` reuses the same self-hosted/Gitee source instead of falling back to GitHub
	UpdateMirror           string            `yaml:"update_mirror,omitempty"`   // download mirror recorded at install (`--mirror gitee`); ""=official GitHub. Combined with UpdateBaseURL (for gitee it is https://gitee.com/<owner>/<repo>)
	Devices                map[string]string `yaml:"devices"`                   // alias → device ID (resolved by `vialync ssh <alias>`)
	DeviceKeys             map[string]string `yaml:"device_keys,omitempty"`     // device ID → Access Key (saved locally on the controlling end, for ssh without typing a Key; plaintext stored only on this machine)
	KeyStates              map[string]string `yaml:"key_states,omitempty"`      // device ID → SSH passwordless state (unset/pushed; controlling end local, phase K)
	ForwardRules           []ForwardRule     `yaml:"forward_rules,omitempty"`   // persistent auto-maintained port forwards; only devices listed here are auto-forwarded on startup
	// ForwardAllowlist is the CONTROLLED-END policy (P2-54): the destinations this device permits a
	// controlling end to forward to through it (`host:port`, e.g. "127.0.0.1:3000"). It is the authoritative
	// allowlist enforced by this machine's agent when dialing a forward (-L / multiplex forward: substream)
	// target, so a controller holding a valid Access Key still cannot make this device dial arbitrary
	// internal addresses (SSRF / lateral movement). Empty = not configured = allow any (backward compatible).
	ForwardAllowlist []string `yaml:"forward_allowlist,omitempty"`
	// KeyInstallUsers is the CONTROLLED-END policy for passwordless key installs (P1-4): a root/SYSTEM agent may
	// otherwise be told to append a controller's public key to ANY local account's authorized_keys, including
	// root/Administrator. The agent's own run account is always allowed; every other account must be listed here.
	KeyInstallUsers    []string `yaml:"key_install_users,omitempty"`
	DirectDialBudgetMs int      `yaml:"direct_dial_budget_ms,omitempty"` // controlling end: max ms to wait for a bounded P2P direct connect before falling back to relay (0 = default). Raised/tunable so direct-capable (incl. hole-punchable) devices reliably go direct, at the cost of up to this long on a relay-bound first connect.
	// TunnelAddr / SSHDAddr / KeyRotation are the agent data-channel, target sshd, and Key-rotation period.
	// They exist so the Windows system service (which runs as `vialync up --service`, without the interactive
	// flags) can honor user-configured values instead of the hard-coded defaults (P3-71). Empty = use the
	// service defaults (":8443" / "localhost:22" / "24h"); portable `up` still takes its values from --flags.
	TunnelAddr  string `yaml:"tunnel_addr,omitempty"`  // agent data listen address (host:port), e.g. ":8443"
	SSHDAddr    string `yaml:"sshd_addr,omitempty"`    // target sshd on this device, e.g. "localhost:22"
	KeyRotation string `yaml:"key_rotation,omitempty"` // Access Key rotation period as a Go duration string, e.g. "24h"
	// ConfigReadable, on a Linux system-level install, makes config.yaml world-readable (0644) so any user can
	// run read-only commands (devices/info/ssh) without sudo. When false (default) the file stays root-only
	// (0600) and read commands re-exec via sudo. The host machine-identity keys are never affected. Windows/macOS
	// ignore this (their layouts keep the owner-only default).
	ConfigReadable bool `yaml:"config_readable,omitempty"`
	// FileAccess enables the stage-1 inbox: a one-way phone→PC file drop served by the agent itself over the
	// existing Noise tunnel (session_kind="file"), with no sshd or SSH credentials involved. Off by default:
	// the write surface stays closed until the operator opts in. While off, the agent neither advertises
	// "inbox.write" nor accepts file sessions, so clients hide the entry.
	FileAccess bool `yaml:"file_access,omitempty"`
	// FileInbox is the inbox directory (absolute path; empty = <machine data root>/inbox, e.g.
	// %ProgramData%\Vialync\inbox or /var/lib/vialync/inbox). Files are written here only.
	FileInbox string `yaml:"file_inbox,omitempty"`
	// FileMaxSize caps one file (bytes; 0 = default 10GB). Oversized transfers are refused before any data.
	FileMaxSize int64 `yaml:"file_max_size,omitempty"`
	// FileQuota caps the inbox total, including in-progress *.part files (bytes; 0 = default 2GB).
	FileQuota int64 `yaml:"file_quota,omitempty"`
	// FileReadRate caps the read/download throughput one file session may consume, in bytes per second
	// (0 = unlimited, the default). It protects the link and the disk from a controller that reads as fast as
	// the transport allows; the bucket is per session and shared by all open handles.
	FileReadRate int64 `yaml:"file_read_rate,omitempty"`
	// FileUploadDir is the ONE folder where phone/controller uploads land (the file browser exposes a single
	// writable root with a fixed root_id). Empty (the default) means <home>/Downloads/Vialync, which the
	// user-context file worker resolves against the logged-in user's real home and creates on demand. Set it to
	// override that destination; a `~/...` or relative value is still resolved against the user's home. Unlike
	// `file_roots` this is a scalar on purpose: one destination means the client never asks the user to pick a
	// folder, and "where did my file go?" always has one answer.
	FileUploadDir string `yaml:"file_upload_dir,omitempty"`
	// FileWriteEnabled controls the single upload folder (the only writable root). It is **absent = true**: a
	// bound controller may drop files into FileUploadDir. `file_write_enabled: false` (or `vialync files write
	// off`) removes that root entirely, so uploads are refused and clients hide the entry; reading is unaffected.
	FileWriteEnabled *bool `yaml:"file_write_enabled,omitempty"`
	// FileRoots lists directories this device authorizes a controlling end to browse and download from (stage 2
	// read-only, stage 3 with an explicit per-root write opt-in). Each root gets a stable root_id used in audit
	// records (the full path is never logged). Empty = no browse roots, so the agent does not advertise
	// "file.ro". This is independent of FileAccess: the inbox is a single write-only drop directory, while
	// FileRoots opens browsing.
	FileRoots []FileRoot `yaml:"file_roots,omitempty"`
	// FileReadAll generates read-only browse roots automatically: one per fixed local disk on Windows (C, D, …)
	// and "/" plus the user's home directory on Linux/macOS. It is **absent = true**, so the whole machine's
	// fixed disks become browsable — read-only — for every account already bound to this device. This is the
	// intended default for the file browser; upgrading an old install therefore widens what a bound account can
	// READ (never write). Set `file_read_all: false` to restore the previous whitelist-only behaviour where only
	// the entries in `file_roots` are reachable. Explicit `file_roots` are always added on top.
	FileReadAll *bool `yaml:"file_read_all,omitempty"`
	// FileDenyPaths lists extra absolute paths (directories or files) that client file operations may never
	// touch. They are merged with a built-in list of system locations (%SystemRoot%, /etc, /proc, pagefile.sys,
	// …) and enforced on every browse/write operation; a hit answers ERR_FILE_PATH_FORBIDDEN (27) and is
	// filtered out of directory listings.
	FileDenyPaths []string `yaml:"file_deny_paths,omitempty"`
	// FileAllowAnyWrite makes EVERY authorized root writable, as if each one carried `read_write: true`. It is
	// off by default. When on, any account bound to this device can create/modify/delete files anywhere a root
	// covers (including the read-all roots), except paths that hit the deny list. Only enable it on a device
	// dedicated to remote file management.
	FileAllowAnyWrite bool `yaml:"file_allow_any_write,omitempty"`
	// FileTrashDisabled controls the per-root recycle bin. It is **absent = true**: a delete through a writable
	// root removes the entry immediately instead of moving it to <root>/.vialync-trash. Remote deletes are
	// therefore permanent by default (matching RustDesk/ToDesk/AnyDesk behaviour); set
	// `file_trash_disabled: false` (or run `vialync files trash on`) to get the 7-day bin back.
	FileTrashDisabled *bool `yaml:"file_trash_disabled,omitempty"`
	// PowerControlEnabled allows a bound controller (phone) to reboot or shut down this machine over the
	// authenticated tunnel (session_kind="power"). **Off by default**: a remote power-off is destructive and
	// must be explicitly enabled here, with `vialync power on`, or from the tray's 电源操作 menu. While off the
	// agent advertises no power.* capability and refuses the session with error code 3.
	PowerControlEnabled bool `yaml:"power_control_enabled,omitempty"`
}

// FileTrashOff reports whether deletes skip the recycle bin. An absent key (nil) means off: deletes are
// permanent unless the bin was explicitly enabled with `file_trash_disabled: false`.
func (c *Config) FileTrashOff() bool {
	if c == nil || c.FileTrashDisabled == nil {
		return true
	}
	return *c.FileTrashDisabled
}

// FileReadAllEnabled reports whether the automatic read-all roots are active. This is OPT-IN: a missing key
// (nil), or a nil config, means DISABLED. A fresh install or a hand-written config therefore never exposes the
// machine's whole filesystem (or a disk root such as "/") to every bound controller by default — the user must
// explicitly enable it with `vialync files read on` (file_read_all: true).
func (c *Config) FileReadAllEnabled() bool {
	return c != nil && c.FileReadAll != nil && *c.FileReadAll
}

// FileWriteEnabledOn reports whether the single upload folder is served. This is OPT-IN: a missing key (nil), or
// a nil config, means the upload root is NOT served.
func (c *Config) FileWriteEnabledOn() bool {
	return c != nil && c.FileWriteEnabled != nil && *c.FileWriteEnabled
}

// FileRoot is one authorized browse root. It is read-only unless write access was explicitly granted with
// `vialync files allow <dir> --rw` (persisted as read_write: true). A missing field therefore means read-only,
// so a config written by stage-2 tooling — or edited by hand — never silently becomes writable.
type FileRoot struct {
	RootID      string `yaml:"root_id"`                // stable audit key; empty = derived from the path
	Path        string `yaml:"path"`                   // absolute directory path
	DisplayName string `yaml:"display_name,omitempty"` // display name; empty = basename of Path
	ReadWrite   bool   `yaml:"read_write,omitempty"`   // explicit write opt-in; false/absent = read-only
}

// ReadOnly reports whether this root must be served read-only (the default unless write was granted).
func (r FileRoot) ReadOnly() bool { return !r.ReadWrite }

// DeriveFileRootID returns the stable root key for a browse root. It is derived from the CANONICAL
// (symlink-resolved) absolute path, so the CLI that writes an entry and the agent that serves it agree without
// persisting a second value. Only the root id — never the full path — reaches audit records.
func DeriveFileRootID(canonicalPath string) string {
	sum := sha256.Sum256([]byte(canonicalPath))
	return "root-" + hex.EncodeToString(sum[:4])
}

// ForwardRule is one persistent port-forward rule. It is created by `vialync forward add <device>`
// (which auto-allocates a fixed LocalPort), persisted in config, and maintained by the connection-reuse
// daemon (link): the daemon keeps a local listener on LocalPort that auto-forwards to the device's SSH.
// Devices NOT listed here are never auto-forwarded, so adding a device is an explicit opt-in.
type ForwardRule struct {
	Device    string `yaml:"device"`           // normalized device ID (alias is resolved at add-time; stored as ID so it survives alias renames)
	Alias     string `yaml:"alias,omitempty"`  // device alias at add-time (informational, for `forward list`)
	LocalPort int    `yaml:"local_port"`       // fixed local port auto-allocated by the program (stable across restarts)
	Remote    string `yaml:"remote,omitempty"` // target host:port on the device; defaults to device sshd "127.0.0.1:22"
	Enabled   bool   `yaml:"enabled"`          // reserved: allow temporarily disabling without removing the rule
}

// Passwordless state values.
const (
	KeyStateUnset  = "unset"
	KeyStatePushed = "pushed"
)

// Default returns the default config.
//
// control_plane defaults to the production Control Plane (vialync.cn:4242), not a development localhost, so a
// machine with no config.yaml yet will still `vialync up` and register against the real service out of the box —
// requiring users to hand-write config before first use is unacceptable for an installer. Deployers pin a
// different CP for self-hosting via the ControlPlane field / --cp / VIALYNC_CP, not by editing this default.
func Default() *Config {
	return &Config{
		ControlPlane: "vialync.cn:4242",
		Devices:      make(map[string]string),
	}
}

// DefaultControlPlaneCandidates lists alternate Control Plane front-ends bundled into the binary (e.g. a
// domestic gateway in front of the overseas Control Plane). A freshly installed device seeds this into the
// config when it has no candidates yet, so a machine that cannot reach the overseas CP directly can still
// bootstrap via the closer front-end instead of being permanently stuck. Deployers override it at build time
// via -ldflags ("-X github.com/hust-lai/vialync/core/config.DefaultControlPlaneCandidates=gw:4242,cp:4242"), and install.sh may
// write a region-specific list. Empty disables seeding.
// The default below is this deployment's Control-Plane front-end set. Empty = seeding disabled, so a fresh
// install uses only cfg.ControlPlane (the typical shape once the whole deployment lives in one region, e.g.
// mainland China, where no domestic gateway is needed). Override for other deployments at build time:
// -ldflags "-X 'github.com/hust-lai/vialync/core/config.DefaultControlPlaneCandidates=gw1:4242,gw2:4242'" (-X wins over this
// initializer). install.sh may also seed a region-specific list, which simply overwrites this.
var DefaultControlPlaneCandidates = []string{}

// Control-plane route cache: stores the last measured Control Plane front-end ordering so CLI commands never
// wait on probing (commands read this; probing runs periodically in the long-lived agent daemon).
// File: ~/.vialync/cp_route.
const controlPlaneRouteFile = "cp_route"

// ControlPlaneRouteTTL is how long a cached route is trusted by commands before falling back to the configured
// candidate order. It only affects ordering (fastest-first), never correctness — the dial still escalates
// UDP→TCP and falls back across candidates. The agent refreshes the cache on the same cadence, so machines
// running the agent always have a fresh route.
const ControlPlaneRouteTTL = 10 * time.Minute

type controlPlaneRoute struct {
	MeasuredAt int64    `json:"measured_at"`
	Order      []string `json:"order"`
}

func controlPlaneRoutePath() (string, error) {
	dir, err := transport.MachineConfigDataDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, controlPlaneRouteFile), nil
}

// ReadControlPlaneRoute returns the cached front-end order if it is still fresh, else nil (the caller then
// falls back to the configured candidate order). Never probes.
func ReadControlPlaneRoute() []string {
	p, err := controlPlaneRoutePath()
	if err != nil {
		return nil
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var r controlPlaneRoute
	if err := json.Unmarshal(data, &r); err != nil || r.MeasuredAt <= 0 {
		return nil
	}
	if time.Since(time.Unix(r.MeasuredAt, 0)) > ControlPlaneRouteTTL {
		return nil
	}
	return r.Order
}

// WriteControlPlaneRoute persists a freshly measured front-end order. Called only by the agent daemon's
// periodic probe (best-effort; errors ignored).
func WriteControlPlaneRoute(order []string) {
	if len(order) == 0 {
		return
	}
	p, err := controlPlaneRoutePath()
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return
	}
	data, _ := json.Marshal(&controlPlaneRoute{MeasuredAt: time.Now().Unix(), Order: order})
	_ = os.WriteFile(p, data, 0600)
}

// EnsureDefaultControlPlaneCandidates seeds the bundled default candidate list into this config only when it
// has none. It never overwrites a CP-pushed or user-set list. Returns true when the list was changed so the
// caller can persist it.
func (c *Config) EnsureDefaultControlPlaneCandidates() bool {
	if c == nil || len(c.ControlPlaneCandidates) > 0 || len(DefaultControlPlaneCandidates) == 0 {
		return false
	}
	c.ControlPlaneCandidates = append([]string{}, DefaultControlPlaneCandidates...)
	return true
}

// configPath returns the config file path (Windows machine-level root /config/config.yaml, Unix ~/.vialync/config.yaml).
func configPath() (string, error) {
	dir, err := transport.MachineConfigDataDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "config.yaml"), nil
}

// ConfigFilePath returns the non-secret config file path. Exported for callers that must quarantine a
// corrupt config.yaml and rebuild it (ANDROID-P1-12); credentials are never in this file.
func ConfigFilePath() (string, error) { return configPath() }

// SecretsFilePath returns the credential file path next to config.yaml. Exported so a caller that must
// treat unreadable credentials as fatal (the Android app: break-page instead of a silent logout) can
// inspect it before Load, without duplicating the layout (ANDROID-P1-12).
func SecretsFilePath() (string, error) { return secretsPath() }

// secretsPath returns the credential file path next to config.yaml (always 0600).
// Login token and per-device Access Keys live HERE, never in the possibly world-readable config.yaml (P1-6).
func secretsPath() (string, error) {
	p, err := configPath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(p), "secrets.yaml"), nil
}

// secretsFile is the minimal credential subset split out of Config.
type secretsFile struct {
	Token      string            `yaml:"token,omitempty"`
	DeviceKeys map[string]string `yaml:"device_keys,omitempty"`
}

// writeFileAtomic writes data to path via a same-directory temp file + rename, so a crash can never leave a
// truncated config/secrets file (P2-15).
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}

// Load loads the config from ~/.vialync/config.yaml.
// Returns the default config (without an error) when the file does not exist.
func Load() (*Config, error) {
	path, err := configPath()
	if err != nil {
		return nil, err
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return Default(), nil
		}
		return nil, fmt.Errorf("%w: %v", ErrConfigUnreadable, err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrConfigCorrupt, err)
	}
	// Capture credentials that a LEGACY config still stores inline, so they can be migrated out below.
	inlineCreds := cfg.Token != "" || len(cfg.DeviceKeys) > 0

	// P1-6: credentials are stored in secrets.yaml (0600). Legacy configs that still carry them inline keep
	// working (the merge below only overrides when the secrets file has values).
	// ANDROID-P1-12: an unreadable or corrupt secrets file is a hard error, never "no credentials". Silently
	// dropping it makes the app look logged out, and the next login overwrites the only copy.
	if sp, perr := secretsPath(); perr == nil {
		secData, rerr := os.ReadFile(sp)
		switch {
		case rerr == nil:
			// ANDROID-P3-01: Android seals secrets.yaml with a Keystore-backed protector. Legacy
			// plaintext is migrated on first load (seal → atomic replace → read back → compare); any
			// failure preserves the original bytes and fails closed instead of losing credentials.
			plain, derr := secret.Open(secData, secret.PurposeSecrets)
			if derr != nil {
				return nil, fmt.Errorf("%w: %v", ErrSecretsCorrupt, derr)
			}
			if secret.Enabled() && !secret.IsSealed(secData) {
				if merr := migrateSealed(sp, plain); merr != nil {
					return nil, fmt.Errorf("%w: %v", ErrSecretsUnreadable, merr)
				}
			}
			var sf secretsFile
			if uerr := yaml.Unmarshal(plain, &sf); uerr != nil {
				return nil, fmt.Errorf("%w: %v", ErrSecretsCorrupt, uerr)
			}
			if sf.Token != "" {
				cfg.Token = sf.Token
			}
			if len(sf.DeviceKeys) > 0 {
				if cfg.DeviceKeys == nil {
					cfg.DeviceKeys = make(map[string]string, len(sf.DeviceKeys))
				}
				for k, v := range sf.DeviceKeys {
					cfg.DeviceKeys[k] = v
				}
			}
		case os.IsNotExist(rerr):
			// No secrets file: legacy inline credentials or a fresh install.
		default:
			return nil, fmt.Errorf("%w: %v", ErrSecretsUnreadable, rerr)
		}
	}

	// P1-6 residual: an upgraded deployment may still have token/DeviceKeys inline in a config.yaml that is
	// world-readable under `config_readable`. Migrate them on first load: Save() writes secrets.yaml (0600)
	// and rewrites config.yaml without them. Best-effort — a read-only caller (non-root CLI) still uses the
	// merged in-memory values even when it cannot write the machine config.
	if inlineCreds {
		_ = cfg.Save()
	}

	if cfg.ControlPlane == "" {
		cfg.ControlPlane = Default().ControlPlane
	}
	if cfg.Devices == nil {
		cfg.Devices = make(map[string]string)
	}
	if cfg.DeviceKeys == nil {
		cfg.DeviceKeys = make(map[string]string)
	}
	if cfg.KeyStates == nil {
		cfg.KeyStates = make(map[string]string)
	}

	return &cfg, nil
}

// Save persists the config to ~/.vialync/config.yaml.
// Credentials (login token, device Access Keys) are split into secrets.yaml, which stays 0600 even when
// ConfigReadable makes config.yaml world-readable (P1-6).
func (c *Config) Save() error {
	path, err := configPath()
	if err != nil {
		return err
	}

	if sp, serr := secretsPath(); serr == nil {
		sec, merr := yaml.Marshal(&secretsFile{Token: c.Token, DeviceKeys: c.DeviceKeys})
		if merr != nil {
			return fmt.Errorf("marshal secrets: %w", merr)
		}
		sec, merr = secret.Seal(sec, secret.PurposeSecrets)
		if merr != nil {
			return fmt.Errorf("seal secrets: %w", merr)
		}
		if err := writeFileAtomic(sp, sec, 0600); err != nil {
			return fmt.Errorf("write secrets: %w", err)
		}
		// 0600 has no effect on Windows; enforce SYSTEM/Administrators-only access (P1-6 / P2-16).
		transport.ProtectPrivateFile(sp)
	}

	// Marshal a copy without the credential fields so they never land in the shareable config file.
	out := *c
	out.Token = ""
	out.DeviceKeys = nil
	data, err := yaml.Marshal(&out)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	if err := writeFileAtomic(path, data, 0600); err != nil {
		return fmt.Errorf("write config: %w", err)
	}

	// Linux system single-identity mode: the root agent owns config.yaml. When config_readable is set, make it
	// world-readable (0644) so normal users can run read-only commands (devices/info/ssh) without sudo; otherwise
	// keep it root-only (0600) and those commands re-exec via sudo. The machine-identity keys and the secrets
	// file stay root-only.
	// macOS/Windows keep the owner-only default.
	if runtime.GOOS == "linux" && os.Getenv("VIALYNC_DATA_DIR") == "" {
		perm := os.FileMode(0600)
		if c.ConfigReadable {
			perm = 0644
		}
		_ = os.Chmod(path, perm)
	}

	return nil
}

// migrateSealed seals [plain] for [path], replaces the file atomically, then reads it back and
// verifies the round trip. The previous plaintext stays authoritative until the new bytes are durable.
func migrateSealed(path string, plain []byte) error {
	sealed, err := secret.Seal(plain, secret.PurposeSecrets)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(path, sealed, 0600); err != nil {
		return err
	}
	readBack, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	opened, err := secret.Open(readBack, secret.PurposeSecrets)
	if err != nil || !bytes.Equal(opened, plain) {
		return fmt.Errorf("sealed secrets read-back mismatch")
	}
	transport.ProtectPrivateFile(path)
	return nil
}

// FileModTime returns the config file's last modification time. Returns the zero time and an error if the
// file does not exist. High-frequency pollers (e.g. the tray) use it to reload only when the file changes,
// avoiding a full YAML parse on every poll (P2-23).
func FileModTime() (time.Time, error) {
	p, err := configPath()
	if err != nil {
		return time.Time{}, err
	}
	st, err := os.Stat(p)
	if err != nil {
		return time.Time{}, err
	}
	return st.ModTime(), nil
}

// ResolveDevice resolves a device identifier: if it is an alias, returns the corresponding ID, otherwise
// returns it unchanged.
func (c *Config) ResolveDevice(name string) string {
	if id, ok := c.Devices[name]; ok {
		return id
	}
	return name
}

// DeviceKey returns the Access Key saved locally for the given device (an empty string if none is saved).
func (c *Config) DeviceKey(deviceID string) string {
	if c.DeviceKeys == nil {
		return ""
	}
	return c.DeviceKeys[deviceID]
}

// SetDeviceKey saves a device's Access Key to the local config (passing an empty string deletes it).
// Plaintext is stored only on the controlling end machine (0600), used so `ssh <alias>` needs no Key.
func (c *Config) SetDeviceKey(deviceID, key string) {
	if c.DeviceKeys == nil {
		c.DeviceKeys = make(map[string]string)
	}
	if key == "" {
		delete(c.DeviceKeys, deviceID)
		return
	}
	c.DeviceKeys[deviceID] = key
}

// SetDeviceAlias records a device alias mapping (devices: alias → deviceID).
func (c *Config) SetDeviceAlias(alias, deviceID string) {
	if c.Devices == nil {
		c.Devices = make(map[string]string)
	}
	c.Devices[alias] = deviceID
}

// DeviceKeyState returns the device's passwordless state; unset when it is not recorded.
func (c *Config) DeviceKeyState(deviceID string) string {
	if c.KeyStates == nil {
		return KeyStateUnset
	}
	if s := c.KeyStates[deviceID]; s != "" {
		return s
	}
	return KeyStateUnset
}

// SetDeviceKeyState sets the device's passwordless state (unset/pushed).
func (c *Config) SetDeviceKeyState(deviceID, state string) {
	if c.KeyStates == nil {
		c.KeyStates = make(map[string]string)
	}
	if state == "" {
		delete(c.KeyStates, deviceID)
		return
	}
	c.KeyStates[deviceID] = state
}

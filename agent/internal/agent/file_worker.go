// file_worker.go privilege-separated file reader: backend selection, user-context worker entry, and dialing.
//
// The core agent may run as SYSTEM (Windows service) or root (Linux systemd). Reading a user's folders from
// that privileged process would let a compromised service read any account's files. The plan's hard rule is
// therefore: read operations execute in the logged-in user's own context. This file provides that split:
//
//   - `vialync file-worker` is a user-context process (started at login by the tray) that opens the
//     authorized roots with os.Root and serves LIST/STAT/OPEN/READ/CLOSE over local IPC.
//   - the privileged agent proxies each session's read operations to the worker (workerFileOps), so it never
//     touches another user's files directly.
//   - on a per-user install (agent already runs as the desktop user) and on macOS the in-process backend is
//     used unchanged.
//   - when the privileged agent cannot reach a worker, browsable roots fail closed ("worker unavailable"); only
//     an inbox-only session (no browsable root) may proceed, and it stays read-only.

package agent

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/log"
)

const (
	// fileWorkerIdleTimeout reaps an idle worker so the binary is not pinned forever after logout. The tray
	// re-spawns it on demand, so an exit here is cheap.
	fileWorkerIdleTimeout = 30 * time.Minute
	// fileWorkerSpawnCooldown throttles re-spawn attempts from the tray's periodic loop.
	fileWorkerSpawnCooldown = 30 * time.Second
	// fileWorkerHandshakeTimeout bounds the v2 challenge handshake so a hung or hostile endpoint cannot stall
	// a file session.
	fileWorkerHandshakeTimeout = 5 * time.Second
	// errFileWorkerUnavailable is the client-visible message when a privileged agent has no authenticated
	// worker; the privileged process never falls back to reading user files in its own context.
	errFileWorkerUnavailable = "user-context file worker is unavailable"
)

// workerInit is the first frame on a worker connection: the authorized roots to serve plus the device-wide
// delete and write policy. The worker runs as the logged-in user, so it still opens these paths under that user's
// OS permissions; write access only applies to roots whose config carries the explicit opt-in.
//
// Version/ClientNonce/PolicyDigest bracket the v2 challenge handshake (see file_worker_auth.go); the identity
// fields are echoed by the worker so the agent can compare them with what the OS reports.
//
// DenyPaths carries the merged exclusion list because the worker is a second enforcement point: a path on it must
// be refused there too, not only in the privileged agent that talks to the client.
type workerInit struct {
	Version       int              `json:"version"`
	ClientNonce   string           `json:"client_nonce,omitempty"`
	PolicyDigest  string           `json:"policy_digest,omitempty"`
	Endpoint      string           `json:"endpoint,omitempty"`
	ServerNonce   string           `json:"server_nonce,omitempty"`
	WorkerUID     int              `json:"worker_uid,omitempty"`
	WorkerSID     string           `json:"worker_sid,omitempty"`
	WorkerSession uint32           `json:"worker_session,omitempty"`
	WorkerPID     int              `json:"worker_pid,omitempty"`
	AuthTag       string           `json:"auth_tag,omitempty"`
	Roots         []FileRootConfig `json:"roots"`
	// PolicyRoots contains the complete nested-root write policy. Unlike Roots, these entries
	// never become directly addressable in rootByID; they only let writableAt choose the most
	// specific override across UID boundaries.
	PolicyRoots   []FileRootConfig `json:"policy_roots,omitempty"`
	TrashDisabled bool             `json:"trash_disabled,omitempty"`
	DenyPaths     []string         `json:"deny_paths,omitempty"`
	AllowAnyWrite bool             `json:"allow_any_write,omitempty"`
	// ReadRate is the opening session's file_read_rate. A worker connection serves exactly one agent file
	// session, so its digest throttle has the same scope as the agent-side session bucket. Zero means unlimited.
	ReadRate int64 `json:"read_rate,omitempty"`
	// TargetUID is the active account selected by the privileged router. It is covered by the
	// authenticated transcript and lets the worker reject a misrouted init before serving roots.
	TargetUID int `json:"target_uid,omitempty"`
}

// identity returns the worker identity declared in an init/init_ack frame.
func (w workerInit) identity() workerPeerIdentity {
	return workerPeerIdentity{UID: w.WorkerUID, SID: w.WorkerSID, Session: w.WorkerSession, PID: w.WorkerPID}
}

// bindReadOps chooses the filesystem backend for one session and returns the roots actually served plus the
// effective write-anywhere switch.
//
// On a PRIVILEGED agent (root / LocalSystem) reads must happen in the logged-in user's context. If the
// user-context worker cannot be reached there is NO in-process fallback for browsable roots: the privileged
// process would otherwise read files with root's DAC-bypassing rights, turning "some user's controller can
// browse" into "this account can read every user's home, browser data and SSH keys". Only an inbox-only session
// (no browsable root configured at all) may be served without a worker.
func bindReadOps(svc *fileService) ([]*fileRoot, fileOps, bool, error) {
	if !requiresPrivilegeSeparation() {
		// Per-user install (or macOS): the agent already runs as the desktop user, so in-process reads are
		// exactly the intended security boundary.
		return svc.roots, newLocalFileOps(svc), svc.allowAnyWrite, nil
	}

	// Privileged service: the worker canonicalizes the roots under ITS account, so the advertised list is the
	// worker's resolved set (a root this user cannot reach is not offered, instead of failing on every request).
	served, ops, err := dialPrivilegedFileWorker(svc)
	if err == nil {
		log.Info("file session: using user-context file worker", zap.Int("roots", len(served)))
		return served, ops, svc.allowAnyWrite, nil
	}
	return privilegedNoWorkerBackend(svc, err)
}

// privilegedNoWorkerBackend decides what a root/LocalSystem agent serves when no user-context worker could be
// reached. Browsable roots fail closed; an inbox-only session (nothing user-scoped configured) may proceed
// in-process because there is no cross-user filesystem access to make.
func privilegedNoWorkerBackend(svc *fileService, workerErr error) ([]*fileRoot, fileOps, bool, error) {
	if len(svc.roots) > 0 {
		log.Error("file session: user-context file worker unavailable; refusing to serve browsable roots from the privileged agent",
			zap.Error(workerErr), zap.Int("configured_roots", len(svc.roots)))
		return nil, nil, false, fmt.Errorf("file worker unavailable: %w", workerErr)
	}
	log.Info("file session: no browsable roots configured; serving inbox only without a user-context worker")
	// Writes are force-disabled: without the worker the agent cannot apply the user's own OS permissions.
	return svc.roots, newLocalFileOps(svc), false, nil
}

// ===== worker process =====

// RunFileWorker runs the user-context file worker (blocking until it exits). It listens on the local IPC
// endpoint and serves read operations for the privileged agent. The worker holds no credentials: it only
// reads paths the agent tells it to, under this user's own OS permissions. Its per-instance secret authenticates
// both ends of the IPC (P1-04); if the secret/endpoint could not be secured the worker refuses to start.
func RunFileWorker() {
	ln, endpoint, secret, err := listenFileWorker()
	if err != nil {
		log.Error("file worker: listen failed", zap.String("endpoint", endpoint), zap.Error(err))
		return
	}
	defer ln.Close()
	log.Info("file worker started", zap.String("endpoint", endpoint))

	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())
	touch := func() { lastActivity.Store(time.Now().UnixNano()) }

	exe, snap := selfBinary()

	// Idle exit: a worker whose user logged out must not pin the binary on disk forever.
	// Updated-binary exit: `vialync update` replaces the file but cannot restart a user-session worker, and a stale
	// worker keeps being dialed by the tray (it only spawns when dialing fails) — so the device would silently keep
	// running old code until logout. Leaving here makes the tray start the new worker within a few seconds.
	go func() {
		t := time.NewTicker(binaryWatchInterval)
		defer t.Stop()
		for range t.C {
			if installedBinaryChanged(exe, snap) {
				log.Info("file worker: binary was replaced, exiting so the tray starts the new version")
				_ = ln.Close()
				return
			}
			if time.Since(time.Unix(0, lastActivity.Load())) >= fileWorkerIdleTimeout {
				log.Info("file worker: idle timeout, exiting")
				_ = ln.Close()
				return
			}
		}
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		touch()
		go func(c net.Conn) {
			defer touch()
			serveFileWorkerConn(c, touch, secret)
		}(conn)
	}
}

// dialFileWorker connects to the user-context worker and performs the authenticated roots handshake.
func dialFileWorker(svc *fileService) ([]*fileRoot, fileOps, error) {
	conn, auth, err := dialFileWorkerConn(svc.roots)
	if err != nil {
		return nil, nil, err
	}
	ops, served, err := newWorkerFileOps(conn, auth, svc.roots, svc.trashDisabled, svc.deny.entries(), svc.allowAnyWrite, svc.readRate)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return served, ops, nil
}

// newWorkerFileOps performs the authenticated init handshake on an already-connected transport, returning the
// proxy and the roots the worker actually resolved under its own account. auth carries the worker's per-instance
// secret and the identity the OS reported for the endpoint; the handshake is rejected if either side cannot prove
// itself or if the worker's policy is not a subset of what was sent.
func newWorkerFileOps(conn net.Conn, auth *workerAuth, roots []*fileRoot, trashDisabled bool, denyPaths []string, allowAnyWrite bool, readRate ...int64) (*workerFileOps, []*fileRoot, error) {
	return newWorkerFileOpsForUID(conn, auth, 0, roots, trashDisabled, denyPaths, allowAnyWrite, readRate...)
}

// newWorkerFileOpsForUID is the Linux router entry point. targetUID is bound into both challenge
// transcripts and checked by the worker; zero preserves the original single-user test protocol.
func newWorkerFileOpsForUID(conn net.Conn, auth *workerAuth, targetUID int, roots []*fileRoot, trashDisabled bool, denyPaths []string, allowAnyWrite bool, readRate ...int64) (*workerFileOps, []*fileRoot, error) {
	return newWorkerFileOpsWithPolicy(conn, auth, targetUID, roots, nil, trashDisabled, denyPaths, allowAnyWrite, readRate...)
}

func newWorkerFileOpsWithPolicy(conn net.Conn, auth *workerAuth, targetUID int, roots, policyRoots []*fileRoot, trashDisabled bool, denyPaths []string, allowAnyWrite bool, readRate ...int64) (*workerFileOps, []*fileRoot, error) {
	var hashRate int64
	if len(readRate) > 0 {
		hashRate = readRate[0]
	}
	policyRootConfigs := rootConfigsOf(policyRoots)
	if len(policyRootConfigs) == 0 {
		policyRootConfigs = rootConfigsOf(roots)
	}
	if auth == nil || len(auth.secret) == 0 {
		return nil, nil, fmt.Errorf("file worker: missing authentication secret")
	}
	clientNonce, err := newWorkerNonce()
	if err != nil {
		return nil, nil, fmt.Errorf("file worker: nonce: %w", err)
	}
	sent := workerInit{
		Version:       fileWorkerIPCVersion,
		ClientNonce:   clientNonce,
		PolicyDigest:  workerPolicyDigest(rootConfigsOf(roots), trashDisabled, denyPaths, allowAnyWrite, targetUID, policyRootConfigs),
		Endpoint:      auth.endpoint,
		Roots:         rootConfigsOf(roots),
		PolicyRoots:   policyRootConfigs,
		TrashDisabled: trashDisabled,
		DenyPaths:     denyPaths,
		AllowAnyWrite: allowAnyWrite,
		ReadRate:      hashRate,
		TargetUID:     targetUID,
	}
	body, err := json.Marshal(sent)
	if err != nil {
		return nil, nil, err
	}
	// Bound the handshake so a hung/hostile endpoint cannot stall a file session.
	_ = conn.SetReadDeadline(time.Now().Add(fileWorkerHandshakeTimeout))
	if err := writeWorkerFrame(conn, 0, "init", body); err != nil {
		return nil, nil, err
	}
	_, op, resp, err := readWorkerFrame(conn)
	if err != nil {
		return nil, nil, err
	}
	if op != "init_ack" {
		return nil, nil, fmt.Errorf("file worker: unexpected handshake reply %q", op)
	}
	var ack workerInit
	if len(resp) > 0 {
		if err := json.Unmarshal(resp, &ack); err != nil {
			return nil, nil, fmt.Errorf("file worker: bad handshake reply: %w", err)
		}
	}
	// 1) Version: pre-P1-04 workers reply without a version; require an explicit restart/upgrade.
	if ack.Version != fileWorkerIPCVersion {
		return nil, nil, fmt.Errorf("%s", errFileWorkerProtocol)
	}
	// 2) Mutual challenge: the worker must prove knowledge of its per-instance secret over a transcript that
	//    binds version, identity, endpoint, both nonces and the policy digest.
	if ack.ServerNonce == "" || ack.ServerNonce == clientNonce || len(auth.secret) == 0 {
		return nil, nil, fmt.Errorf("file worker: invalid authentication challenge")
	}
	serverTranscript := workerAuthTranscript("server", ack.identity(), auth.endpoint, clientNonce, ack.ServerNonce, sent.PolicyDigest, targetUID)
	if !verifyWorkerAuthTag(auth.secret, serverTranscript, ack.AuthTag) {
		return nil, nil, fmt.Errorf("file worker: authentication failed")
	}
	// 3) Bind the declared identity to the identity the OS reported for this endpoint.
	if auth.checkIdentity && !ack.identity().equal(auth.expect) {
		return nil, nil, fmt.Errorf("file worker: identity mismatch (expected %+v, got %+v)", auth.expect, ack.identity())
	}
	// 4) The resolved policy may only narrow what we sent.
	if err := validateWorkerInitAck(sent, ack); err != nil {
		return nil, nil, err
	}
	// 5) Prove to the worker that we hold the secret too, before it serves any file operation.
	clientTranscript := workerAuthTranscript("client", ack.identity(), auth.endpoint, clientNonce, ack.ServerNonce, sent.PolicyDigest, targetUID)
	if err := writeWorkerFrame(conn, 0, "init_auth", []byte(workerAuthTag(auth.secret, clientTranscript))); err != nil {
		return nil, nil, err
	}
	_ = conn.SetReadDeadline(time.Time{})
	// Record the verified target account so a session's file operations are traceable to exactly one identity.
	log.Info("file worker: authenticated",
		zap.Int("uid", ack.WorkerUID),
		zap.String("sid", ack.WorkerSID),
		zap.Uint32("session", ack.WorkerSession),
		zap.Int("pid", ack.WorkerPID),
		zap.Int("roots", len(ack.Roots)),
	)
	return &workerFileOps{conn: conn}, fileRootsOf(ack.Roots), nil
}

// fileRootsOf rebuilds the worker's resolved roots from its init_ack (already canonical on the worker side).
func fileRootsOf(cfgs []FileRootConfig) []*fileRoot {
	if len(cfgs) == 0 {
		return nil
	}
	out := make([]*fileRoot, 0, len(cfgs))
	for _, c := range cfgs {
		out = append(out, &fileRoot{id: c.RootID, path: c.Path, displayName: c.DisplayName, readOnly: !c.Writable,
			autoUpload: c.AutoUpload, fromHome: c.FromHome, homeRel: c.HomeRel, userScoped: c.UserScoped})
	}
	return out
}

func rootConfigsOf(roots []*fileRoot) []FileRootConfig {
	if len(roots) == 0 {
		return nil
	}
	out := make([]FileRootConfig, 0, len(roots))
	for _, r := range roots {
		out = append(out, FileRootConfig{RootID: r.id, Path: r.path, DisplayName: r.displayName, Writable: !r.readOnly,
			AutoUpload: r.autoUpload, FromHome: r.fromHome, HomeRel: r.homeRel, UserScoped: r.userScoped})
	}
	return out
}

// ===== worker lifecycle (tray side) =====

var (
	fileWorkerSpawnMu   sync.Mutex
	fileWorkerLastSpawn time.Time
)

// ensureFileWorkerRunning makes sure a user-context worker is listening when this user has authorized browse
// roots. Called from the tray's periodic loop (the tray already runs in the logged-in user's session).
//
// Only a privileged agent needs the worker: the SCM service on Windows (serviceInstalled) and the root
// systemd service on Linux. A portable per-user install reads in-process, so spawning a worker there would
// only leave an unused process behind.
func ensureFileWorkerRunning() {
	if runtime.GOOS == "darwin" || !serviceInstalled() {
		return
	}
	cfg, err := config.Load()
	// Nothing to serve (no explicit roots, read-all off, uploads off) → no worker needed. Uploads alone DO need
	// the worker, otherwise the privileged agent would fall back to reading/writing user files in its own context.
	if err == nil && len(cfg.FileRoots) == 0 && !cfg.FileReadAllEnabled() && !cfg.FileWriteEnabledOn() {
		return
	}
	// An unreadable config (a root-only config.yaml on Linux without config_readable) is NOT a reason to skip:
	// the agent sends the roots in the init frame, so the worker never needs to read config itself.
	// Probe THIS user's own worker record. The privileged agent's console-session lookup is wrong here: the
	// tray can run in an RDP session while the physical console has nobody logged in, which used to make this
	// probe fail forever and spawn a fresh worker every cooldown.
	if conn, _, err := dialOwnFileWorker(); err == nil {
		_ = conn.Close()
		return
	}

	fileWorkerSpawnMu.Lock()
	defer fileWorkerSpawnMu.Unlock()
	if time.Since(fileWorkerLastSpawn) < fileWorkerSpawnCooldown {
		return
	}
	fileWorkerLastSpawn = time.Now()
	if err := spawnFileWorker(); err != nil {
		log.Warn("file worker: spawn failed", zap.Error(err))
		return
	}
	log.Info("file worker: spawned for this login session")
}

// spawnFileWorker launches `<exe> file-worker` in the background (platform files hide its console on Windows).
func spawnFileWorker() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return spawnFileWorkerProcess(exe)
}

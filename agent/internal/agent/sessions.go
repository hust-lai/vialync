// sessions.go multi-session tracking (two-process architecture, multi-connection support).
//
// The core agent can accept multiple controller connections at once (P2P or Relay), each
// independent of the others. Each active session:
//   - writes a state file to ~/.vialync/sessions/<id> (time|mode|source), deleted at session end
//   - registers its sshd connection in memory, for "disconnect by session"
//
// The companion tray process polls the sessions directory to display each connection and uses
// the control directory to request disconnecting a specific session.

package agent

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/log"
	"github.com/hust-lai/vialync/core/transport"
)

// agentStateDir returns the directory holding agent IPC/state files (rotate-key, sessions, control, exit
// requests, session logs). On Unix this stays at the traditional ~/.vialync. On Windows machine mode it must
// be the machine-level %ProgramData%\vialync: the agent runs as the LocalSystem service in Session 0, whose
// os.UserHomeDir() resolves to the system profile — NOT the interactive user's home — so a per-user path would
// silently split every IPC channel from the CLI/tray that runs under the logged-in user (the "agent is running
// but could not refresh its key" symptom: the CLI writes rotate-key to the user home, the service agent polls
// the system home and never sees it).
func agentStateDir() string {
	// MachineDataDir mirrors agentPidPath's use of transport.MachineConfigDir: on non-Windows it is ~/.vialync;
	// on Windows machine mode it is %ProgramData%\vialync, so the SCM service and every user share one state dir.
	dir, err := transport.MachineConfigDir()
	if err != nil {
		return ""
	}
	return dir
}

// newSessionID generates a session ID (hex of nanosecond timestamp, unique enough).
// (P3-87) Recorded decision: it is not directly usable as a CSRF/guess-resistant secret, but it is only a
// local correlator used by the tray + IPC for display/disconnect; audited session IDs come from the CP
// (PeerIntro), not here. Kept as-is.
func newSessionID() string {
	return fmt.Sprintf("%x", time.Now().UnixNano())
}

// sessionsDirPath returns the active-session state directory.
func sessionsDirPath() string {
	dir := agentStateDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "sessions")
}

// ActiveSessionInfo holds info about one active session (for display by the companion process).
type ActiveSessionInfo struct {
	ID        string
	StartedAt time.Time
	Mode      string
	Remote    string
	// Peer is the stable identity of the controlling end (fingerprint of its static Noise public key,
	// verified during the handshake). The tray groups connections by it, because Remote is a transport
	// address: on a relay session that is the RELAY's address, so grouping by Remote would merge every
	// controller reached through the same relay into one entry and disconnect them all together. Empty when
	// the path could not supply one — callers then fall back to Remote.
	Peer string
}

// readSessionFile parses a single session state file.
func readSessionFile(path string) (ActiveSessionInfo, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ActiveSessionInfo{}, false
	}
	parts := strings.Split(strings.TrimSpace(string(data)), "|")
	if len(parts) < 3 {
		return ActiveSessionInfo{}, false
	}
	ts, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return ActiveSessionInfo{}, false
	}
	info := ActiveSessionInfo{
		StartedAt: time.Unix(ts, 0),
		Mode:      parts[1],
		Remote:    parts[2],
	}
	if len(parts) >= 4 {
		info.Peer = parts[3]
	}
	return info, true
}

// PruneStaleSessions clears all leftover session state files at agent startup.
// Session files are owned exclusively by the agent process: a file is written when a controller
// connects and deleted when it disconnects (EndSession). If the process is terminated abruptly
// (software update, killByPort, system shutdown) the delete never runs, leaving stale files that would
// otherwise be shown forever by `vialync who` and the tray — even across agent restarts. After a
// restart there can be no genuinely active inbound connection, so clearing the directory here is safe.
func PruneStaleSessions() {
	dir := sessionsDirPath()
	if dir == "" {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		_ = os.Remove(filepath.Join(dir, e.Name()))
	}
}

// ActiveSessions lists all current active sessions (ascending by start time).
func ActiveSessions() []ActiveSessionInfo {
	out, _ := readActiveSessions()
	return out
}

// readActiveSessions is ActiveSessions with the directory-read error preserved, so the tray can distinguish
// "no sessions" from "state dir is unreadable" (system-service mode restricts it to the agent's account and the
// unprivileged desktop tray then has to ask the link daemon over IPC).
func readActiveSessions() ([]ActiveSessionInfo, error) {
	dir := sessionsDirPath()
	if dir == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []ActiveSessionInfo
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, ok := readSessionFile(filepath.Join(dir, e.Name()))
		if !ok {
			continue
		}
		info.ID = e.Name()
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.Before(out[j].StartedAt) })
	return out, nil
}

// startSession registers a new active session and returns the session ID.
func startSession(mode, remote, peer string) string {
	id := newSessionID()
	dir := sessionsDirPath()
	if dir == "" {
		return ""
	}
	// Session visibility follows config_readable (P3): the default is owner-only (0700/0600), because the state
	// file exposes the controller's source IP/fingerprint. In Linux system mode a non-root tray can only see
	// active sessions when the operator explicitly opts into config_readable (0750/0640).
	private := true
	if cfg, cerr := config.Load(); cerr == nil && cfg.ConfigReadable {
		private = false
	}
	dirPerm, filePerm := os.FileMode(0700), os.FileMode(0600)
	if !private {
		dirPerm, filePerm = 0750, 0640
	}
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return ""
	}
	_ = os.Chmod(dir, dirPerm)
	if private {
		// os.Chmod has no ACL effect on Windows; enforce SYSTEM/Administrators-only explicitly.
		transport.ProtectPrivateDir(dir)
	}
	stateFile := filepath.Join(dir, id)
	if err := os.WriteFile(stateFile, []byte(fmt.Sprintf("%d|%s|%s|%s\n", time.Now().Unix(), mode, remote, peer)), filePerm); err != nil {
		return ""
	}
	if private {
		transport.ProtectPrivateFile(stateFile)
	}
	return id
}

// endSession ends an active session (deletes its state file).
func endSession(id string) {
	if id == "" {
		return
	}
	dir := sessionsDirPath()
	if dir == "" {
		return
	}
	_ = os.Remove(filepath.Join(dir, id))
}

// ===== sshd connection registration (disconnect by session) =====

var (
	sessMu    sync.Mutex
	sessConns = make(map[string]net.Conn)
)

// registerSshdConn registers a session's sshd connection.
func registerSshdConn(id string, c net.Conn) {
	if id == "" || c == nil {
		return
	}
	sessMu.Lock()
	sessConns[id] = c
	sessMu.Unlock()
}

// unregisterSshdConn unregisters a session's sshd connection.
func unregisterSshdConn(id string) {
	sessMu.Lock()
	delete(sessConns, id)
	sessMu.Unlock()
}

// disconnectSession closes the sshd connection of the specified session (ends that session).
func disconnectSession(id string) {
	sessMu.Lock()
	c := sessConns[id]
	sessMu.Unlock()
	if c != nil {
		log.Info("disconnect session by request", zap.String("session", id))
		_ = c.Close()
	}
}

// ===== active controller connections (immediate teardown on shutdown) =====
//
// Every accepted controller data-channel connection (P2P, relay, or the multiplexed primary of the link
// daemon) is registered here. This exists because the data channel is QUIC, which has no OS-level FIN: when
// the agent exits, the kernel closes the UDP socket without ever sending a QUIC CONNECTION_CLOSE, so the
// controller's `vialync ssh` sees nothing and only notices the drop after the QUIC idle timeout — the
// "upgrade finished but the session hangs / eventually times out" symptom. Closing these connections
// explicitly runs SecureConn.Close -> qconn.CloseWithError, which DOES emit the CONNECTION_CLOSE frame, so
// the controller exits at once. Called by the agent on shutdown (systemctl stop/restart, `vialync down`,
// software update).
var (
	activeConnMu sync.Mutex
	activeConns  = make(map[*transport.SecureConn]struct{})
)

// registerActiveConn tracks a controller connection so it can be torn down promptly on shutdown.
func registerActiveConn(c *transport.SecureConn) {
	if c == nil {
		return
	}
	activeConnMu.Lock()
	activeConns[c] = struct{}{}
	activeConnMu.Unlock()
}

// unregisterActiveConn stops tracking a controller connection once it ends on its own.
func unregisterActiveConn(c *transport.SecureConn) {
	activeConnMu.Lock()
	delete(activeConns, c)
	activeConnMu.Unlock()
}

// CloseActiveConns closes every controller connection currently being served, so each controller is told to
// disconnect immediately (a QUIC CONNECTION_CLOSE) instead of waiting out the idle timeout. Idempotent and
// safe to call during shutdown; a connection already closed elsewhere is simply a no-op.
func CloseActiveConns() {
	activeConnMu.Lock()
	conns := make([]*transport.SecureConn, 0, len(activeConns))
	for c := range activeConns {
		conns = append(conns, c)
	}
	activeConnMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// ===== disconnect control channel (companion tray → core agent) =====

// reservedControlNames are the agent-level control files (self-stop / key rotation) living in the control
// directory. They are NOT session IDs and must be skipped by WatchDisconnectControl (P3-88).
var reservedControlNames = map[string]struct{}{
	"exit-request":   {},
	"rotate-key":     {},
	"rotate-key-now": {},
}

// controlDirPath returns the control-command directory (<state>/control). The companion tray and other
// local processes drop one file here per request: a file named after the session ID to disconnect it,
// `exit-request` to stop the agent, and `rotate-key`/`rotate-key-now` to trigger key rotation. Keeping all
// control/IPC files in this dedicated subdirectory (instead of alongside the identity/access-key in the state
// root) means only this child needs to be user-writable, letting the parent stay Users-RX on Windows (P3-88).
var controlDirOnce sync.Once

func controlDirPath() string {
	dir := agentStateDir()
	if dir == "" {
		return ""
	}
	cdir := filepath.Join(dir, "control")
	controlDirOnce.Do(func() {
		if err := os.MkdirAll(cdir, 0700); err == nil {
			hardenControlDirAcl(cdir) // best-effort Windows: restrict this IPC dir to the agent's account
		}
	})
	return cdir
}

// ControlRequestDir returns the dedicated control/IPC directory used by companion processes to signal the
// running agent (session disconnect, self-stop, key rotation), ensuring it exists with the proper platform
// ACL (P3-88). Exported for the CLI so `vialync key rotate` drops its marker on the same directory the agent
// watches.
func ControlRequestDir() string { return controlDirPath() }

// writeControlRequest drops one control request file into the control directory, replacing any stale
// leftover first. Callers are companion processes running as the ordinary user while the state root belongs
// to the root agent (Linux system mode), so the write depends on the directory permission granted by
// hardenControlDirAcl. A refused write is logged instead of swallowed: to the user it otherwise looks
// exactly like "the menu item does nothing".
func writeControlRequest(name, content string) error {
	dir := controlDirPath()
	if dir == "" {
		return fmt.Errorf("控制目录不可用")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		log.Warn("control request: control dir unavailable", zap.String("dir", dir), zap.Error(err))
		return err
	}
	p := filepath.Join(dir, name)
	// A leftover request can be owned by root with mode 0600 (written before the last agent restart).
	// Removing it needs only directory write permission, whereas overwriting it would need write
	// permission on the file itself, which an ordinary user does not have.
	_ = os.Remove(p)
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		log.Warn("control request: write failed", zap.String("file", p), zap.Error(err))
		return fmt.Errorf("需要管理员权限才能执行该操作（写入 %s 失败：%w）", p, err)
	}
	return nil
}

// ===== agent self-stop request (companion tray → core agent) =====
//
// The tray runs as an ordinary user and cannot stop a root/systemd-managed agent directly (and pkexec
// is unreliable from a tray with no controlling terminal). Instead the tray writes a "stop request" here
// as its own user; the core agent (running privileged) polls this file and, on seeing it, stops itself.
// This is the ToDesk-style service-layer self-stop: the privileged side performs the actual stop.

// exitReqPath returns the agent self-stop request file path (<state>/control/exit-request), kept in the
// dedicated control subdirectory (P3-88).
func exitReqPath() string {
	dir := controlDirPath()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "exit-request")
}

// RequestAgentExit requests the local core agent to stop itself immediately (called by the tray Quit).
// In system machine mode the control directory is owner-only, so only root/an administrator can drop the
// request; an ordinary user's tray gets an error (and only exits the tray itself).
func RequestAgentExit() error {
	return writeControlRequest("exit-request", "stop")
}

// ClearAgentExitRequest removes any existing agent self-stop request. The request file is transient
// control signaling only (it does not keep the agent stopped — Restart=on-failure does that after a
// clean exit), so a fresh start (manual `systemctl restart` or boot) must clear stale leftovers left
// behind by a previous quit; otherwise the watcher would immediately self-stop the new run.
func ClearAgentExitRequest() {
	p := exitReqPath()
	if p != "" {
		_ = os.Remove(p)
	}
}

// WatchAgentExit polls the agent self-stop request file and, when a stop request is present, invokes the
// provided stop callback (which performs the privileged stop, e.g. systemctl stop) exactly once, returns
// true, and stops watching. The callback returning nil means the agent has been stopped or is stopping;
// the poller then exits. Called once by the core agent at startup.
func WatchAgentExit(stop func() error, stopCh <-chan struct{}) {
	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
			}
			p := exitReqPath()
			if p == "" {
				continue
			}
			if _, err := os.Stat(p); err != nil {
				continue
			}
			if stop != nil {
				if err := stop(); err != nil {
					log.Warn("agent self-stop request failed", zap.Error(err))
					// keep the request file so it is retried on the next poll
					continue
				}
			}
			_ = os.Remove(p)
			return
		}
	}()
}

// ===== access-key rotation request (companion processes → core agent) =====
//
// `vialync status` and the tray are separate short-lived processes that read the local Access Key
// (and its persisted expiry) but cannot rotate it: rotation must be executed by the running agent,
// which holds the Control Plane connection to atomically switch the key. They instead drop a small
// request file here; WatchKeyRotationRequest (running inside the agent) picks it up and triggers
// ensureFreshAccessKey immediately, so the key rotates at query time instead of waiting for the next
// heartbeat. Content is irrelevant; presence of the file is the signal.

// rotateKeyReqPath returns the key-rotation request file path (<state>/control/rotate-key), in the control
// subdirectory (P3-88).
func rotateKeyReqPath() string {
	dir := controlDirPath()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "rotate-key")
}

// RequestKeyRotation asks the running agent to check whether the Access Key needs rotating.
// Safe to call from any process (status command, tray). If no agent is running, the file simply
// remains until the next agent start clears it (see WatchKeyRotationRequest).
func RequestKeyRotation() error {
	return writeControlRequest("rotate-key", "rotate")
}

// ClearKeyRotationRequest removes any pending key-rotation request (e.g. on agent startup, so a stale
// request left by a prior status invocation is not repeatedly acted upon).
func ClearKeyRotationRequest() {
	if p := rotateKeyReqPath(); p != "" {
		_ = os.Remove(p)
	}
	if p := rotateNowPath(); p != "" {
		_ = os.Remove(p)
	}
}

// rotateNowPath returns the unconditional force-rotation request file path (<state>/control/rotate-key-now),
// in the control subdirectory (P3-88).
func rotateNowPath() string {
	dir := controlDirPath()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "rotate-key-now")
}

// RequestKeyRotationNow asks the running agent to rotate THIS device's Access Key immediately and
// unconditionally (not just when it has reached its persisted expiry). Unlike RequestKeyRotation, it is
// only invoked by a privileged local operator (`sudo vialync key rotate`); the root/sudo password is the
// authorization, so no vialync account login is required to rotate the device's own key. Writes a marker
// file that WatchKeyRotationRequest consumes; the running agent (the process that holds the CP connection)
// performs the actual rotation and reports the new key to the CP.
func RequestKeyRotationNow() error {
	return writeControlRequest("rotate-key-now", "rotate-now")
}

// WatchKeyRotationRequest polls the rotation request files and acts on whichever is present:
//   - rotate-key-now:  unconditional forced rotation (root/sudo `vialync key rotate`, see RequestKeyRotationNow);
//   - rotate-key:      conditional "ensure fresh" rotation (status/tray read-triggered, see RequestKeyRotation).
//
// It drops the request file after handling. Called once by the core agent at startup.
func WatchKeyRotationRequest(stopCh <-chan struct{}) {
	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
			}
			cli := getActiveClient()

			// Unconditional force-rotate first.
			if p := rotateNowPath(); p != "" {
				if _, err := os.Stat(p); err == nil {
					if cli != nil {
						// Serialize with the keyRotationLoop / ensureFreshAccessKey paths so two concurrent
						// rotations can never interleave their request/ACK exchanges (P1-9).
						cli.rotateMu.Lock()
						err := cli.rotateAccessKey()
						cli.rotateMu.Unlock()
						if err != nil {
							log.Warn("access key forced rotation failed", zap.Error(err))
						} else {
							log.Info("access key rotated (forced, local)")
						}
					}
					_ = os.Remove(p)
				}
			}

			// Conditional ensure-fresh rotate.
			if p := rotateKeyReqPath(); p != "" {
				if _, err := os.Stat(p); err == nil {
					if cli != nil {
						if cli.ensureFreshAccessKey() {
							log.Info("access key rotated on status request")
						}
					}
					_ = os.Remove(p)
				}
			}
		}
	}()
}

// RequestDisconnect requests disconnecting the specified session (called by the companion tray,
// writes a control file).
func RequestDisconnect(sessionID string) error {
	if sessionID == "" {
		return nil
	}
	return writeControlRequest(sessionID, "disconnect")
}

// WatchDisconnectControl polls the control directory and disconnects the session of each command
// file. Started once by the core agent; deletes the command file after executing.
func WatchDisconnectControl(stopCh <-chan struct{}) {
	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
			}
			dir := controlDirPath()
			entries, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				id := e.Name()
				if _, reserved := reservedControlNames[id]; reserved {
					continue // agent-level signal (exit/rotate), not a session-disconnect command (P3-88)
				}
				disconnectSession(id)
				_ = os.Remove(filepath.Join(dir, id))
			}
		}
	}()
}

// ===== multi-controller public key set (MITM protection, parallel support) =====
//
// cliKeys is a TTL-bounded set of the CLI public keys currently authorized to open the local sshd / reverse-
// forward data channel. A key is added on each PeerIntro and refreshed on every successful match, and pruned
// when it has not been (re)authorized within cliKeyTTL (N1). This stops the set from growing without bound and
// means "once authorized" does NOT equal "authorized forever": a stale controller must re-report via PeerIntro
// (which it naturally does on its next connect) instead of holding permissions indefinitely after a logout /
// unbind / key rotation. Bounding protects against memory growth on a long-lived agent with many transient
// controllers.

var (
	cliKeyMu    sync.RWMutex
	cliKeys     = make(map[string]time.Time) // pub (raw key bytes as map key) -> last-authorized time
	cliKeyTTL   = 15 * time.Minute
	cliKeyMax   = 512 // hard bound on the set size; expired entries are swept before adding once this is hit
	cliKeySweep = 64  // reap up to this many expired entries per call to keep the sweep bounded
)

// cliKeyString is a stable map key for a raw public key.
func cliKeyString(pub []byte) string { return string(pub) }

// sweepExpired removes entries whose authorization has lapsed; called under cliKeyMu.
func sweepExpiredLocked(now time.Time) {
	var expired []string
	for k, last := range cliKeys {
		if now.Sub(last) > cliKeyTTL {
			expired = append(expired, k)
			if len(expired) >= cliKeySweep {
				break
			}
		}
	}
	for _, k := range expired {
		delete(cliKeys, k)
	}
}

// AddExpectedCLIPubKey records a CLI public key that is expected to connect (supports parallel
// multi-controller operation). Each PeerIntro refreshes the key's TTL.
func AddExpectedCLIPubKey(pub []byte) {
	if len(pub) == 0 {
		return
	}
	cliKeyMu.Lock()
	now := time.Now()
	sweepExpiredLocked(now)
	// Cap the set as a backstop: if sweeps have not kept up (e.g. many distinct live keys), drop the oldest
	// entry so the map never grows unbounded. Refreshing an existing key does not grow the set.
	if _, exists := cliKeys[cliKeyString(pub)]; !exists && len(cliKeys) >= cliKeyMax {
		var oldestKey string
		var oldest time.Time
		for k, last := range cliKeys {
			if oldestKey == "" || last.Before(oldest) {
				oldestKey, oldest = k, last
			}
		}
		delete(cliKeys, oldestKey)
	}
	cliKeys[cliKeyString(pub)] = now
	cliKeyMu.Unlock()
}

// RemoveExpectedCLIPubKey revokes the expectation for one controller key immediately (unbind/delete/ban/revoke).
// Without this a revoked controller could still reach the data-channel accept check until its TTL lapsed.
func RemoveExpectedCLIPubKey(pub []byte) {
	if len(pub) == 0 {
		return
	}
	cliKeyMu.Lock()
	delete(cliKeys, cliKeyString(pub))
	cliKeyMu.Unlock()
}

// ExpectCLIPubKey determines whether to accept a given CLI public key. A legitimate controller's key is added by
// AddExpectedCLIPubKey when it reports via PeerIntro before tunneling, so strict matching does not harm normal
// operation. FAIL-CLOSED (P0-4): an empty expectation set must NOT accept everyone — that would expose the local
// sshd / reverse-forward data channel to any peer able to reach this tunnel port before the first legitimate
// controller has connected. Returns true only for a key explicitly in the (unexpired) expectation set.
//
// AGENT-P1-01: a successful match does NOT extend the authorization. Only a fresh PeerIntro from the control plane
// (AddExpectedCLIPubKey) renews it. The old sliding refresh let a controller whose CP session had already ended —
// logout, unbind, key rotation — keep reconnecting within the TTL and stay authorized forever.
func ExpectCLIPubKey(pub []byte) bool {
	cliKeyMu.Lock()
	defer cliKeyMu.Unlock()
	if len(cliKeys) == 0 {
		return false
	}
	now := time.Now()
	sweepExpiredLocked(now)
	last, ok := cliKeys[cliKeyString(pub)]
	return ok && now.Sub(last) <= cliKeyTTL
}

// Package goclient is the vialync Android control-side (initiator) library.
//
// It is a pure-Go reimplementation of the CLI's connection path (agent/cmd/vialync's establish/devices/
// auth commands) against github.com/hust-lai/vialync/core, exposed through gomobile bind. It only ACTS as the tunnel
// initiator: it logs into the Control Plane, lists devices, and forwards 127.0.0.1:<port> TCP
// connections to a target device's sshd through per-connection Noise tunnels (P2P with relay fallback).
// It never registers a device, never listens as an agent, and never bridges inbound sessions.
//
// Path adaptation: core's config/identity layers resolve their storage via os.UserHomeDir()/machine
// roots, which do not exist in an Android app process. NewClient points VIALYNC_DATA_DIR (identity
// store, checked first by core's machineDataRoot) and HOME (config.yaml at <dir>/.vialync) at the
// app's private data directory, so core works unmodified.
package goclient

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/hust-lai/vialync/agent/mobile"
	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/transport"
)

// Tunnel states reported through EventListener.OnTunnelState.
const (
	// StateListening: the local loopback listener is up; no tunnel is established yet (on-demand
	// tunnels build one per accepted connection).
	StateListening = "listening"
	// StateConnected: the latest probe/forwarding tunnel succeeded (persistent devices probe
	// periodically; on-demand devices set this after the StartForward validation tunnel).
	StateConnected = "connected"
	// StateReconnecting: a persistent device's probe failed; retrying with backoff.
	StateReconnecting = "reconnecting"
	// StateError: the device gave up retrying (persistent exhausted the probe budget) or the
	// StartForward validation tunnel failed.
	StateError = "error"
	// StateStopped: the forward was stopped by the user.
	StateStopped = "stopped"
)

// EventListener receives asynchronous tunnel state changes. Implementations are called from Go
// goroutines (NOT the Android main thread); post to the main thread from the Kotlin bridge layer.
type EventListener interface {
	OnTunnelState(deviceID, state, mode, errMsg string)
}

// Client is the top-level goclient entry point. Create one per app process via NewClient and reuse
// it; all methods are safe for concurrent use.
type Client struct {
	mu       sync.Mutex
	dataDir  string
	cfg      *config.Config
	identity *transport.Identity
	listener EventListener

	forwards          map[string]*fwd   // device ID → running forward
	fwdState          *fwdStore         // persisted port assignments + persistent set
	forwardAuthorizer ForwardAuthorizer // raw TCP approval; authenticated credentials bypass this UI prompt
	// forwardTuning is a test-only seam: StartForward applies it to a freshly built forward BEFORE the
	// accept loop and validation goroutine start. Tests need to install shorter timeouts and an offline
	// establish hook; doing that after StartForward races with the connection-serving goroutines.
	forwardTuning func(*fwd)

	// keyExpiry caches, per device ID, the Access Key expiry (Unix seconds) reported by KEY_FETCH_ACK.
	// A cached Key is only reused while it is known to be fresh; an unknown / expired entry is re-fetched
	// from the CP, which is how the agent's 24h rotation stops producing a first-connection denial.
	keyExpiry map[string]int64
	// keyFetches deduplicates concurrent KEY_FETCH round-trips per device (ANDROID-P1-05): a burst of
	// downloads/browses/uploads rejected at the same moment triggers exactly one CP fetch.
	keyFetches map[string]*keyFetch

	// ANDROID-P1-12 startup state: issues are the non-fatal problems the UI must surface, safeMode blocks
	// every tunnel, and readOnly refuses to overwrite state files that could not be read.
	issues   []StartupIssue
	safeMode bool
	readOnly bool

	// ANDROID-P1-06 account lifecycle: epoch invalidates workers created before a logout or a new
	// login, and loggingOut refuses new forwards/sessions while Logout tears the old ones down.
	epoch      uint64
	loggingOut bool
}

// NewClient initializes the client against the app-private data directory (Android:
// context.filesDir). It adapts core's storage paths via VIALYNC_DATA_DIR/HOME (see package comment),
// loads the config and the Noise static identity (generating one on first run), and loads the
// persisted forward table. Pass nil listener to receive no callbacks.
func NewClient(dataDir string, listener EventListener) (*Client, error) {
	if dataDir == "" {
		return nil, fmt.Errorf("dataDir must not be empty")
	}
	// The file-transfer surface lives in github.com/hust-lai/vialync/agent/mobile and needs its own data root for
	// <dataDir>/.vialync/transfers.json. Call it BEFORE the VIALYNC_DATA_DIR override below: mobile.Init
	// sets the env var to dataDir, and the next line moves the identity store to <dataDir>/data, so the
	// Noise identity used by SSH/forward and by uploads stays the SAME (no fingerprint change).
	if err := mobile.Init(dataDir); err != nil {
		return nil, fmt.Errorf("init mobile data dir: %w", err)
	}
	// Identity store: <dataDir>/data (VIALYNC_DATA_DIR wins over every platform default in core's
	// machineDataRoot, so Android never reaches the UserHomeDir failure path).
	if err := os.Setenv("VIALYNC_DATA_DIR", filepath.Join(dataDir, "data")); err != nil {
		return nil, fmt.Errorf("set VIALYNC_DATA_DIR: %w", err)
	}
	// Config root: <dataDir>/.vialync (core's Unix layout under HOME). Android app processes have
	// no HOME, so defining it only enables core's own resolution.
	if err := os.Setenv("HOME", dataDir); err != nil {
		return nil, fmt.Errorf("set HOME: %w", err)
	}
	// On Windows os.UserHomeDir() reads USERPROFILE (HOME is ignored); redirect it too so the same
	// path adaptation holds when this library runs under tests on a Windows host.
	if runtime.GOOS == "windows" {
		if err := os.Setenv("USERPROFILE", dataDir); err != nil {
			return nil, fmt.Errorf("set USERPROFILE: %w", err)
		}
	}
	// ANDROID-P2-07: logging defaults to Warn (set in logging.go) and Kotlin raises it to Debug only
	// for debug builds via SetDebugLogging. gomobile bridges stderr into logcat, so release logging
	// must never carry device IDs, paths or raw transport errors.

	// ANDROID-P1-12: startup never fails on damaged state. Each loader either recovers (quarantine +
	// rebuild for non-secret files) or switches to read-only safe mode, recording a StartupIssue the UI
	// shows. A damaged identity leaves identity nil and blocks every tunnel instead of generating a new key.
	c := &Client{
		dataDir:    dataDir,
		listener:   listener,
		forwards:   make(map[string]*fwd),
		keyExpiry:  make(map[string]int64),
		keyFetches: make(map[string]*keyFetch),
	}
	c.loadConfigState()
	c.loadIdentityState()
	c.loadForwardsState()
	return c, nil
}

// configDir returns the directory holding config.yaml / forwards.json (<dataDir>/.vialync).
func (c *Client) configDir() string {
	return filepath.Join(c.dataDir, ".vialync")
}

// emit notifies the listener (best effort, never blocks: dropped if the listener panics).
func (c *Client) emit(deviceID, state, mode, errMsg string) {
	if c.listener == nil {
		return
	}
	defer func() { _ = recover() }()
	c.listener.OnTunnelState(deviceID, state, mode, errMsg)
}

// IdentityFingerprint returns the Noise static public-key fingerprint of this device, for
// diagnostics/display.
func (c *Client) IdentityFingerprint() string {
	c.mu.Lock()
	id := c.identity
	c.mu.Unlock()
	if id == nil {
		return "" // ANDROID-P1-12: startup fault (identity unusable); the UI shows the issue instead
	}
	return id.Fingerprint()
}

// dialTimeout bounds every Control-Plane dial + auth + request round.
const dialTimeout = 20 * time.Second

// dialCP connects to the Control Plane and authenticates with the persisted token.
// Returns a ready-to-use authenticated connection. Callers must Close it.
func (c *Client) dialCP(ctx context.Context) (*transport.SecureConn, error) {
	c.mu.Lock()
	addr := c.cfg.ControlPlane
	token := c.cfg.Token
	c.mu.Unlock()

	if addr == "" {
		return nil, fmt.Errorf("no control-plane address configured")
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	conn, err := transport.DialControlPlane(ctx, addr, transport.GenerateClientTLSConfig())
	if err != nil {
		return nil, fmt.Errorf("connect to control plane: %w", err)
	}
	if err := authenticateConn(ctx, conn, token); err != nil {
		conn.Close()
		return nil, err
	}
	// A dial that finished just as the caller stopped must not hand back a live connection.
	if err := ctx.Err(); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

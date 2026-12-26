// Package agent provides the Agent (managed endpoint) client logic.
//
// The Agent connects to the Control Plane, completes device registration and
// heartbeat, and notifies the upper layer when a PeerIntro is received
// (in preparation for a P2P connection).
package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/log"
	"github.com/hust-lai/vialync/core/nat"
	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/relayticket"
	"github.com/hust-lai/vialync/core/sessionid"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"
)

// registerReplyTimeout bounds how long register() waits for the CP's DEVICE_REGISTER_ACK (P3-81). A CP that
// is slow to answer within this window is treated as unreachable and the caller's retry loop re-attempts.
const registerReplyTimeout = 15 * time.Second

// ErrIdentityMismatch is returned by register() when the CP rejects registration because this machine's
// identity key does not match the anchor recorded for its device code (a reinstall / OS-user switch changed the
// key while keeping the derived code). It is a typed, structural signal — not a fragile string match — and is
// exported so the reconnect loop in cmd/vialync can react by bumping to a fresh identity and re-registering.
var ErrIdentityMismatch = errors.New("device identity mismatch: the stored identity key does not match this device code")

// ErrAgentTooOld is returned by register() when the Control Plane refuses this build because its version is below
// the operator's minimum (ERR_AGENT_TOO_OLD). Unlike ErrIdentityMismatch this is NOT recoverable by changing
// identity — retrying with a new code would fail the same way — so the reconnect loop must keep the identity and
// just surface an "upgrade the client" message, backing off instead of spinning.
var ErrAgentTooOld = errors.New("this client is too old for the control plane; an upgrade is required")

// activeClient records the currently connected Client (platform independent),
// used for session-end audit reporting (SESSION_END) and similar.
var activeClient atomic.Pointer[Client]

// setActiveClient records the current Client (called after a successful Connect).
func setActiveClient(c *Client) { activeClient.Store(c) }

// getActiveClient returns the current Client (may be nil).
func getActiveClient() *Client { return activeClient.Load() }

// ReportOfflineOnExit sends a device-offline notice on the active CP connection (if any) so the CP drops this
// device from its online registry immediately during graceful shutdown, instead of after the ~5-minute
// heartbeat-staleness sweep. Best-effort and safe to call exactly once before the process exits; no-op when no
// connection is currently registered (the CP then falls back to connection-close / staleness detection).
func ReportOfflineOnExit() {
	if c := getActiveClient(); c != nil {
		c.ReportOffline()
	}
}

// Client is the connection between the Agent and the Control Plane.
type Client struct {
	conn        *transport.SecureConn
	deviceID    string
	name        string
	tunnelAddr  string // data channel listen address, reported to CP
	identity    *transport.Identity
	relayRegion string // nearest relay region (e.g. cn/global; empty = use CP default relay, phase L2)

	// Device Ed25519 signing key (approach B): its public key is registered as the CP signing anchor
	// at first registration; every KEY_REPORT is signed with the private key so the CP can verify the
	// report truly comes from this device (closes "offline id-hijack → key overwrite"). Nil on legacy
	// load failure keeps the pre-B path (report without signature).
	signingPriv ed25519.PrivateKey
	signingPub  ed25519.PublicKey

	// Access Key (phase B) configuration
	keyPolicy    string        // rotate_24h / one_time
	keyExpiresAt int64         // current Key expiry time (Unix seconds), 0 = no expiry
	rotation     time.Duration // rotation period, <=0 means one_time (validity bounded by the CP window)
	policyCh     chan string   // notification channel for CP-pushed policy changes (drives keyRotationLoop dynamically)

	// rotateMu serializes access-key rotation. ensureFreshAccessKey is invoked from
	// multiple read paths (heartbeat, status, tray, connection setup); the lock prevents
	// concurrent triggers from rotating twice and persisting a double-forward expiry.
	rotateMu sync.Mutex

	// lastAck records the last time a heartbeat acknowledgment (HeartbeatAck)
	// was received from the CP. Used for liveness monitoring: after a CP restart
	// the Agent's QUIC connection is stale, but UDP heartbeats are still sent
	// without error, so only the absence of an ACK reveals the lost connection
	// and triggers a reconnect.
	lastAck atomic.Int64

	// Req/Reply dispatch (phase B+): synchronous request/response RPCs on the CP
	// connection (e.g. KEY_REPORT -> KEY_REPORT_ACK from the key rotation loop)
	// must NOT read from the shared conn directly, because messageLoop owns the
	// single reader on that conn. Instead they register a one-shot waiter keyed by
	// the expected reply type; messageLoop delivers matching replies to it.
	// Guards against the frame-stealing race between keyRotationLoop.RotateAccessKey
	// (reportKey) and messageLoop both calling wire.ReadMessage on the same conn,
	// which previously made rotateAccessKey lose its KEY_REPORT_ACK and never write
	// the new Key (access_key stuck / rotation silently not happening).
	replyMu sync.Mutex
	waiters map[pb.MessageType]chan *pb.Envelope // one-shot reply waiters by expected reply type

	// sendMu serializes frame-level writes to c.conn (P1-7). wire.WriteMessage performs TWO underlying writes
	// (a 4-byte length prefix, then the payload); transport.SecureConn.writeMu only guards a single Write, so
	// concurrent writers on different goroutines could interleave length-prefix + payload and corrupt the
	// length-prefixed stream. heartbeatLoop, keyRotationLoop, probeAndReportRtt, reportSessionEnd and the
	// messageLoop all send on the same conn, so the frame (length+payload) must be built and flushed atomically.
	sendMu sync.Mutex

	// OnPeerIntro is called when a peer intro is received (the CLI wants to connect to you).
	OnPeerIntro func(intro *pb.PeerIntro)

	// OnHeartbeatAck is called when a heartbeat acknowledgment is received.
	OnHeartbeatAck func()

	// done is closed by Close, letting keyRotationLoop / heartbeatLoop exit cleanly instead of
	// leaking a goroutine (and its ticker) on every reconnect cycle (P1-C6).
	done      chan struct{}
	closeOnce sync.Once
}

// Connect connects to the Control Plane and completes device registration.
// cpAddrs lists the Control Plane front-ends to try in order (a domestic gateway + the overseas CP etc.);
// the first one that connects wins, so a single unreachable front-end never strands the device.
// tunnelAddr is the Agent's data channel listen address (e.g. ":8443"), which the CP tells the CLI.
// deviceID is the saved device ID (empty on first run, assigned then persisted by the CP); providing it avoids swapping IDs on reconnect.
// identity is the device's Noise static identity; the public key is reported to the CP for CLI verification (XX-mode MITM protection).
// keyPolicy is the explicit policy (rotate_24h/one_time); if empty it defaults to rotate_24h
// (short credentials no longer support a permanent "no-rotation" tier, so any positive rotation
// maps to the daily-rotation policy). keyRotation is kept only for API compatibility.
// relayRegion is the device's nearest relay region (e.g. cn/global); empty means use the CP default relay (phase L2).
func Connect(cpAddrs []string, name, tunnelAddr, deviceID string, identity *transport.Identity, _ time.Duration, keyPolicy string, relayRegion string) (*Client, error) {
	tlsConf := transport.GenerateClientTLSConfig()
	if len(cpAddrs) == 0 {
		return nil, fmt.Errorf("no control-plane address configured")
	}
	var (
		conn *transport.SecureConn
		err  error
	)
	for _, addr := range cpAddrs {
		c, derr := transport.DialControlPlane(context.Background(), addr, tlsConf)
		if derr == nil {
			conn = c
			log.Info("connected to control plane front-end", zap.String("cp", addr))
			break
		}
		log.Warn("control plane front-end unreachable, trying next", zap.String("cp", addr), zap.Error(derr))
		err = derr
	}
	if conn == nil {
		return nil, fmt.Errorf("dial control plane: all front-ends unreachable, last error: %w", err)
	}

	if keyPolicy == "" {
		keyPolicy = "rotate_24h"
	}
	c := &Client{
		conn:        conn,
		name:        name,
		tunnelAddr:  tunnelAddr,
		deviceID:    deviceID,
		identity:    identity,
		relayRegion: relayRegion,
		keyPolicy:   keyPolicy,
		rotation:    policyToDuration(keyPolicy),
		policyCh:    make(chan string, 1),
		waiters:     make(map[pb.MessageType]chan *pb.Envelope),
		done:        make(chan struct{}),
	}
	// Load (or first-time generate) the device Ed25519 signing key; report its public key to the CP
	// as the signing anchor so the CP can verify later KEY_REPORTs are signed by this device (approach B).
	if priv, pub, err := LoadOrCreateDeviceSigningKey(); err != nil {
		log.Warn("device signing key unavailable; falling back to unsigned key report", zap.Error(err))
	} else {
		c.signingPriv = priv
		c.signingPub = pub
	}
	c.lastAck.Store(time.Now().Unix())

	// Access Key policy: if rotating, expiry = the persisted value (survives reconnect/restart)
	// or now + period when no expiry has been recorded yet. Persisting - but never resetting -
	// the expiry to a fixed point is what stops a reconnect from repeatedly pushing rotation back.
	if c.rotation > 0 {
		cfg, err := config.Load()
		if err != nil {
			log.Warn("load config failed", zap.Error(err))
			cfg = config.Default()
		}
		if cfg.KeyExpiresAt > 0 {
			c.keyExpiresAt = cfg.KeyExpiresAt
		} else {
			c.keyExpiresAt = time.Now().Add(c.rotation).Unix()
		}
	}

	if err := c.register(); err != nil {
		conn.Close()
		return nil, fmt.Errorf("register: %w", err)
	}

	// Report the Access Key hash after registration (phase B admission)
	if err := c.reportAccessKey(); err != nil {
		log.Warn("report access key failed", zap.Error(err))
	}

	// Record the current client for session-end audit reporting (SESSION_END) and similar
	setActiveClient(c)

	log.Info("agent connected",
		zap.String("id", c.deviceID),
		zap.String("name", name),
		zap.String("key_policy", c.keyPolicy),
		zap.String("pubkey_fp", identity.Fingerprint()),
	)
	return c, nil
}

// DeviceID returns the device ID assigned by the CP.
func (c *Client) DeviceID() string {
	return c.deviceID
}

// send writes one outbound frame to the CP atomically (P1-7). Every frame on the shared connection goes
// through this single exit so the 4-byte length prefix and its payload cannot be interleaved by concurrent
// writers from heartbeatLoop / keyRotationLoop / probeAndReportRtt / reportSessionEnd / messageLoop.
func (c *Client) send(t pb.MessageType, m proto.Message) error {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	return wire.WriteMessage(c.conn, wire.NewEnvelope(t, m))
}

// Run starts the message loop (blocking).
// It starts the heartbeat goroutine and handles inbound messages (PeerIntro/HeartbeatAck).
func (c *Client) Run() error {
	go c.heartbeatLoop()
	go c.keyRotationLoop()
	return c.messageLoop()
}

// Close closes the connection and stops the background loops (heartbeat/key rotation).
func (c *Client) Close() error {
	c.closeOnce.Do(func() { close(c.done) })
	return c.conn.Close()
}

// RequestReRegister drops the current control-plane connection so the reconnect loop registers again with the
// current capability set. Capabilities are advertised only in DEVICE_REGISTER and cached by the CP (then handed to
// clients in LIST_DEVICES), so a runtime switch such as `vialync power on|off` would otherwise stay invisible to
// the phone until the agent is restarted. Closing the CP link is enough: the data channel and P2P listener stay up.
func RequestReRegister() {
	if c := getActiveClient(); c != nil {
		_ = c.Close()
	}
}

// ReportOffline notifies the CP that this device is shutting down, so it removes the device from its online
// registry immediately instead of waiting out the heartbeat-staleness sweep (~5 min). Best-effort: the frame
// is written synchronously to the socket, then a short flush delay lets it leave even if the process is torn
// down right after (the graceful-connection-close path from Close() is the hard fallback regardless).
func (c *Client) ReportOffline() {
	if c == nil {
		return
	}
	if err := c.send(pb.MessageType_DEVICE_OFFLINE, &pb.DeviceOffline{DeviceId: c.deviceID}); err != nil {
		log.Warn("report device offline to control plane failed", zap.Error(err))
		return
	}
	time.Sleep(200 * time.Millisecond)
}

// reportSessionEnd reports session end (phase E audit); the CP records the session duration.
// auditID is the audit session ID issued by the CP in the PeerIntro; kind is the business type of THIS session
// (passed explicitly so concurrent controllers can never report another session's kind — P2-5).
func (c *Client) reportSessionEnd(auditID, mode, kind string) {
	if auditID == "" {
		return
	}
	msg := &pb.SessionEnd{
		SessionId: auditID,
		Mode:      mode,
		Kind:      kind,       // P2-26: report the business type (ssh/sftp/forward) for the CP audit log
		DeviceId:  c.deviceID, // P2-26: report this device's ID so the CP can validate SESSION_END ownership
	}
	if err := c.send(pb.MessageType_SESSION_END, msg); err != nil {
		log.Warn("report session end failed", zap.String("audit_id", auditID), zap.Error(err))
	}
}

// newBusinessSessionID returns a high-entropy ID for one multiplexed business substream. The CP uses it as
// the audit row ID; it is deliberately unguessable so another device cannot address (or end) the row.
func newBusinessSessionID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// rand.Read only fails when the OS entropy source is broken; fall back to a timestamp so one failed
		// substream report does not take the whole forwarding path down.
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// reportChildStart reports that one business substream (ssh/sftp/forward) started on a multiplexed tunnel.
// A send failure is logged and tolerated: the main tunnel audit still exists, only the finer-grained row is lost.
func (c *Client) reportChildStart(childID, parentID, kind, target string) {
	if childID == "" || parentID == "" {
		return
	}
	msg := &pb.SessionChildStart{
		SessionId:       childID,
		ParentSessionId: parentID,
		DeviceId:        c.deviceID,
		Kind:            kind,
		Target:          target,
	}
	if err := c.send(pb.MessageType_SESSION_CHILD_START, msg); err != nil {
		log.Warn("report child session start failed",
			zap.String("session", childID), zap.String("parent", parentID), zap.Error(err))
	}
}

// reportChildEnd reports the end of one business substream with the byte counters observed on the Agent
// side (controller → target as up, target → controller as down).
func (c *Client) reportChildEnd(childID string, bytesUp, bytesDown int64) {
	if childID == "" {
		return
	}
	msg := &pb.SessionChildEnd{
		SessionId: childID,
		DeviceId:  c.deviceID,
		BytesUp:   bytesUp,
		BytesDown: bytesDown,
	}
	if err := c.send(pb.MessageType_SESSION_CHILD_END, msg); err != nil {
		log.Warn("report child session end failed", zap.String("session", childID), zap.Error(err))
	}
}

// Version is the vialync build version this device reports to the Control Plane at registration, so the web
// console can show each device's REAL version. It defaults to the dev placeholder and is set by the CLI entry
// point (cmd/vialync) from main.Version, which the build injects via -ldflags "-X main.Version=...".
var Version = "0.0.1-dev"

// register sends the registration request.
func (c *Client) register() error {
	// Refresh the reflexive address (public address, used later for P2P hole punching).
	// Note: STUN must not be done directly on the tunnel socket – that socket is also
	// used by the quic-go listener, and concurrent SetDeadline/ReadFrom would race with
	// the QUIC read loop, potentially breaking the connection. A separate socket is used
	// for STUN here to obtain the public IP, then combined with the reflexive port cached
	// by the tunnel to produce an address consistent with the tunnel.
	reflexiveAddr := refreshReflexiveAddr()
	log.Info("register reflexive address", zap.String("addr", reflexiveAddr))

	req := &pb.DeviceRegister{
		DeviceId:      c.deviceID,
		DeviceName:    c.name,
		PublicKey:     c.identity.PublicKey(),
		Os:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		Version:       Version,
		TunnelAddr:    c.tunnelAddr,
		ReflexiveAddr: reflexiveAddr,
		RelayRegion:   c.relayRegion,
		SigningPubkey: c.signingPub,
		Capabilities:  Capabilities(),
	}

	if err := c.send(pb.MessageType_DEVICE_REGISTER, req); err != nil {
		return err
	}

	// Wait for the registration acknowledgment
	// P3-81: bound the wait with a read deadline so a CP that never answers cannot leave the agent
	// hanging forever in register() (a silent listener would otherwise block the whole retry loop).
	// The deadline is cleared immediately after the ACK is read, before the shared conn is reused.
	clear := c.conn.SetReadDeadline(registerReplyTimeout)
	var env pb.Envelope
	if err := wire.ReadMessage(c.conn, &env); err != nil {
		clear()
		return err
	}
	clear()

	if env.Type != pb.MessageType_DEVICE_REGISTER_ACK {
		return fmt.Errorf("unexpected response type: %s", env.Type)
	}

	var ack pb.DeviceRegisterAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		return err
	}

	if !ack.Success {
		// A machine whose identity key no longer matches the anchor the CP recorded for its device code (the
		// reinstall / OS-user-switch case) is told here with a structured code. The reconnect loop uses it to
		// auto-bump to a fresh identity instead of silently retrying the same doomed registration forever.
		if ack.ErrorCode == pb.ErrorCode_ERR_IDENTITY_MISMATCH {
			return ErrIdentityMismatch
		}
		// The CP retired this build (--min-agent-version). Keep the message (so it can be shown to the user) and
		// make it matchable with errors.Is, so the reconnect loop does not mistake it for a transient failure.
		if ack.ErrorCode == pb.ErrorCode_ERR_AGENT_TOO_OLD {
			return fmt.Errorf("%w: %s", ErrAgentTooOld, ack.Error)
		}
		return fmt.Errorf("registration failed: %s", ack.Error)
	}

	c.deviceID = ack.AssignedId
	capabilities.observeDeviceAuthVersion(c.deviceID, ack.GetAuthVersion())
	// Cache the CP's authoritative root-authorization state so `vialync status` can display which account
	// this device is authorized to without an extra network query (old CPs leave authz_included=false).
	syncAuthorizationFromAck(ack.AuthorizedAccount, ack.AuthorizedAt, ack.AuthzIncluded)
	// The CP advertises alternate control-plane front-ends (domestic gateway + this CP). Persist them so later
	// agent starts auto-select the fastest control path (agent.go probes these by TCP RTT) — the user never has to
	// configure the gateway by hand. Order is best-effort: the CP lists its own fallback last; we keep that order,
	// and on the next boot PickFastestControlPlane re-probes all of them anyway.
	if len(ack.ControlPlaneCandidates) > 0 {
		persistControlPlaneCandidates(ack.ControlPlaneCandidates)
	}
	return nil
}

// persistControlPlaneCandidates stores the CP-advertised control-plane front-end candidates into the local
// config, so subsequent agent starts use the fastest control path automatically (and the gateway info stays
// current as it is re-pushed on every registration).
func persistControlPlaneCandidates(cands []string) {
	// (P3-82) Read first to decide whether anything actually changed (avoid an unnecessary disk write on
	// every registration), and persist through config.Update's serialized read-modify-write so a concurrent
	// agent write (e.g. key-expiry persisting) is never lost by this overwrite.
	cur, err := config.Load()
	if err != nil {
		return
	}
	changed := len(cur.ControlPlaneCandidates) != len(cands)
	if !changed {
		for i := range cands {
			if i >= len(cur.ControlPlaneCandidates) || cur.ControlPlaneCandidates[i] != cands[i] {
				changed = true
				break
			}
		}
	}
	if !changed {
		return
	}
	cloned := make([]string, len(cands))
	copy(cloned, cands)
	if err := config.Update(func(c *config.Config) error {
		c.ControlPlaneCandidates = cloned
		return nil
	}); err != nil {
		log.Warn("failed to persist control-plane candidates", zap.Strings("candidates", cands), zap.Error(err))
		return
	}
	log.Info("control-plane front-end candidates updated", zap.Strings("candidates", cands))
}

// heartbeatLoop periodically sends heartbeats and carries the latest reflexive address.
// After a network switch (e.g. changing WiFi/hotspot) or a CP restart, the agent recovers
// automatically even without a restart, by detecting a lost connection from missing
// heartbeat ACKs and proactively reconnecting.
// Key point: when a send fails or no ACK arrives for a long time, actively close the
// connection so the messageLoop read returns an error and triggers the upper-layer
// reconnect loop – otherwise messageLoop would block forever on the stale connection and
// the agent would be unreachable with no way to recover.
func (c *Client) heartbeatLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	// Check the Access-Key freshness ONCE on startup, before the first heartbeat tick, so that right
	// after `vialync up` (agent connects to the CP) a due/expired key is rotated immediately and the first
	// `vialync status` already shows the new Key — instead of waiting up to one heartbeat period (~30s).
	// This goroutine is off the messageLoop read path (Run starts it alongside, messageLoop reads on its
	// own goroutine), so reportKey's synchronous requestReply cannot deadlock the wire (P1-C4). It also
	// reruns on every reconnect (a fresh Client gets a fresh heartbeatLoop).
	if c.ensureFreshAccessKey() {
		log.Info("access key rotated on start (heartbeatLoop)")
	}

	for {
		select {
		case <-c.done:
			return
		case <-ticker.C:
		}
		// Read-triggered rotation check: on every heartbeat (30s) check whether the Access Key
		// has reached its persisted expiry and rotate if so. This complements the coarse ticker
		// and is robust against reconnects resetting the in-memory timer.
		if c.ensureFreshAccessKey() {
			log.Info("access key rotated on heartbeat")
		}

		// Liveness monitoring: if no heartbeat ACK was received for over 90 seconds
		// (3 heartbeat periods), the CP connection is stale (typical case: a half-open
		// Agent connection after a CP restart), so close it to trigger a reconnect.
		lastAck := time.Unix(c.lastAck.Load(), 0)
		if time.Since(lastAck) > 90*time.Second {
			log.Warn("control plane unresponsive (no heartbeat ack), reconnecting",
				zap.Duration("since_last_ack", time.Since(lastAck)),
			)
			_ = c.conn.Close()
			return
		}

		hb := &pb.Heartbeat{Timestamp: time.Now().Unix()}

		// Refresh the reflexive address with a separate socket (avoid racing the QUIC-shared socket)
		hb.ReflexiveAddr = refreshReflexiveAddr()

		if err := c.send(pb.MessageType_HEARTBEAT, hb); err != nil {
			log.Warn("heartbeat send failed, closing connection to trigger reconnect", zap.Error(err))
			_ = c.conn.Close() // unblock the messageLoop read to trigger an upper-layer reconnect
			return
		}
	}
}

// refreshReflexiveAddr refreshes and caches the reflexive address.
// It uses a separate socket for STUN to obtain the current public IP (without disturbing
// the tunnel's QUIC socket), and reuses the reflexive port cached at tunnel socket startup
// so the address stays consistent with the tunnel.
// Returns the current reflexive address (empty if it could not be obtained).
func refreshReflexiveAddr() string {
	standalone := ""
	if addr, err := nat.GetReflexiveAddress(context.Background(), nil); err == nil {
		standalone = addr.String()
	}

	// Preferred: public IP from standalone STUN + reflexive port cached by the tunnel (consistent with the tunnel port)
	if standalone != "" {
		if ip, _, err := net.SplitHostPort(standalone); err == nil {
			if _, port, err := net.SplitHostPort(GetTunnelReflexiveAddr()); err == nil && port != "" {
				reflexive := net.JoinHostPort(ip, port)
				SetTunnelReflexiveAddr(reflexive)
				return reflexive
			}
		}
	}

	// Fallback 1: the reflexive address cached at tunnel startup
	if cached := GetTunnelReflexiveAddr(); cached != "" {
		return cached
	}

	// Fallback 2: the raw standalone STUN address (port may not match the tunnel; candidate only)
	if standalone != "" {
		SetTunnelReflexiveAddr(standalone)
		return standalone
	}

	return ""
}

// deliverReplies routes an inbound reply envelope to a registered synchronous RPC waiter, if any.
// Returns true if the envelope was consumed by a waiter (and must not be processed as a normal
// inbound message). messageLoop is the single reader on c.conn, so reply routing happens only here.
func (c *Client) deliverReplies(env *pb.Envelope) bool {
	c.replyMu.Lock()
	ch, ok := c.waiters[env.Type]
	if ok {
		delete(c.waiters, env.Type)
	}
	c.replyMu.Unlock()
	if !ok {
		return false
	}
	ch <- env
	return true
}

// messageLoop handles inbound messages (blocking).
func (c *Client) messageLoop() error {
	for {
		var env pb.Envelope
		if err := wire.ReadMessage(c.conn, &env); err != nil {
			return fmt.Errorf("read message: %w", err)
		}

		// Route synchronous reply envelopes to their registered waiters (e.g. KEY_REPORT_ACK for the
		// key rotation loop). messageLoop is the single reader on c.conn, so replies are only ever
		// consumed here; this is what keeps reportKey/rotateAccessKey from racing the main loop over
		// the wire (either stealing the ACK and never persisting the new Key).
		if c.deliverReplies(&env) {
			continue
		}

		switch env.Type {
		case pb.MessageType_HEARTBEAT_ACK:
			// Update the liveness timestamp: an ACK means the CP connection is healthy
			c.lastAck.Store(time.Now().Unix())
			var hbAck pb.HeartbeatAck
			if err := proto.Unmarshal(env.Payload, &hbAck); err == nil {
				// Keep the local authorization snapshot fresh: a Web-side authorize/unauthorize converges
				// within one heartbeat interval without requiring any account login on this device.
				syncAuthorizationFromAck(hbAck.AuthorizedAccount, hbAck.AuthorizedAt, hbAck.AuthzIncluded)
			}
			if c.OnHeartbeatAck != nil {
				c.OnHeartbeatAck()
			}

		case pb.MessageType_PEER_INTRO:
			// A controller wants to connect. Reading the Access Key triggers the freshness check, so a
			// due key is rotated before admission — the connect path need not reason about rotation.
			// NOTE: this must NOT run inline here. ensureFreshAccessKey→rotateAccessKey→reportKey does a
			// synchronous requestReply and blocks up to replyTimeout (15s) waiting for the KEY_REPORT_ACK.
			// messageLoop is the single reader on c.conn, so the ACK could never be routed to the waiter,
			// deadlocking the entire CP message loop (P1-C4). Dispatch to a goroutine instead.
			go func() {
				if cli := getActiveClient(); cli != nil {
					cli.ensureFreshAccessKey()
				}
			}()
			var intro pb.PeerIntro
			if err := proto.Unmarshal(env.Payload, &intro); err != nil {
				log.Warn("unmarshal PeerIntro", zap.Error(err))
				continue
			}
			log.Info("peer intro received",
				zap.String("peer", intro.PeerDeviceId),
				zap.Bool("relay_mode", intro.RelayMode),
				zap.String("endpoint", intro.PeerEndpoint),
				zap.String("peer_fp", transport.Fingerprint(intro.PeerPublicKey)),
				zap.Strings("candidates", intro.PeerCandidates),
			)

			// Record the expected CLI static public key, verified on P2P data channel Accept (eliminates MITM).
			// Multi-controller set: added on each PeerIntro, supporting multiple controllers connecting in parallel.
			AddExpectedCLIPubKey(intro.PeerPublicKey)
			// AGENT-P1-01: the full authorization only travels over this authenticated control connection. The
			// controller later echoes just the opaque ID after the data-channel Noise handshake.
			//
			// A capability-bearing intro MUST NOT also enter the legacy queue: keeping both paths would let a
			// revoked controller reconnect by simply omitting SESSION_BIND and consuming the stale intro.
			if intro.Capability != nil {
				if !capabilities.record(intro.Capability) {
					log.Warn("peer intro carried an unusable session capability",
						zap.String("session_ref", sessionRef(intro.AuditSessionId)))
				}
			} else {
				// Legacy CP only: no capability protocol available, keep the intro queue.
				recordPeerIntro(&intro)
			}

			if intro.RelayMode {
				// Relay mode: the intro already carries this session's fields; handleRelay uses them directly,
				// so nothing per-controller is left in package-level state.
				go c.handleRelay(&intro)
			} else {
				// P2P mode: the data connection consumes either the queued legacy intro or its SESSION_BIND
				// capability; punch the hole in both cases.
				c.punchHole(&intro)
			}
			if c.OnPeerIntro != nil {
				c.OnPeerIntro(&intro)
			}

		case pb.MessageType_SESSION_RENEW:
			var renew pb.SessionRenew
			if err := proto.Unmarshal(env.Payload, &renew); err != nil {
				log.Warn("unmarshal SessionRenew", zap.Error(err))
				continue
			}
			// Renew-only: it extends an authorization that already exists and can never create a new connection.
			if !capabilities.record(renew.GetCapability()) {
				log.Warn("ignored invalid session renew",
					zap.String("session_ref", sessionRef(renew.GetCapability().GetAuditSessionId())))
				continue
			}
			log.Info("session capability renewed",
				zap.String("session_ref", sessionRef(renew.GetCapability().GetAuditSessionId())))

		case pb.MessageType_SESSION_REVOKE:
			var revoke pb.SessionRevoke
			if err := proto.Unmarshal(env.Payload, &revoke); err != nil {
				log.Warn("unmarshal SessionRevoke", zap.Error(err))
				continue
			}
			closed := 0
			var revokedPeers [][]byte
			if revoke.GetDeviceId() != "" {
				revokedPeers = capabilities.peersForDevice(revoke.GetDeviceId(), revoke.GetAuthVersion())
				closed = capabilities.revokeDevice(revoke.GetDeviceId(), revoke.GetAuthVersion())
				// mux/legacy connections carry no per-connection capability entry, so a device-scoped
				// revocation also closes every live data connection on this agent (unbind/delete/ban).
				CloseActiveConns()
			} else {
				revokedPeers = capabilities.peersForSession(revoke.GetAuditSessionId(), revoke.GetAuthVersion())
				closed = capabilities.revokeSession(revoke.GetAuditSessionId(), revoke.GetAuthVersion())
			}
			// AGENT-P1-01: drop the legacy intro and the expected-key entry for every revoked controller, so a
			// revoked peer cannot reconnect by omitting SESSION_BIND or by reusing the pre-revocation expectation.
			for _, peer := range revokedPeers {
				forgetPeerIntro(peer)
				RemoveExpectedCLIPubKey(peer)
			}
			log.Info("session capability revoked",
				zap.String("session_ref", sessionRef(revoke.GetAuditSessionId())),
				zap.Int("closed_connections", closed))

		case pb.MessageType_KEY_POLICY_PUSH:
			var push pb.KeyPolicyPush
			if err := proto.Unmarshal(env.Payload, &push); err != nil {
				log.Warn("unmarshal KeyPolicyPush", zap.Error(err))
				continue
			}
			log.Info("key policy push received", zap.String("policy", push.Policy))
			// Persist to local config so the policy survives a restart. Serialized via config.Update (P2-19) so a
			// concurrent write to config.yaml (e.g. the rotation path) does not overwrite it and lose key_expires_at.
			if err := config.Update(func(cfg *config.Config) error {
				cfg.KeyPolicy = push.Policy
				return nil
			}); err != nil {
				log.Warn("persist key policy failed", zap.Error(err))
			}
			// Apply the policy: immediately adjust rotation and rotate to a new key
			c.setKeyPolicy(push.Policy)
			ack := &pb.KeyPolicyPushAck{Success: true}
			if err := c.send(pb.MessageType_KEY_POLICY_PUSH_ACK, ack); err != nil {
				log.Warn("send key policy push ack failed", zap.Error(err))
			}

		case pb.MessageType_KEY_DELIVERY_REQUEST:
			// PRIVATE-P1-05 B3: seal the local Access Key for one requester. Run in its own goroutine:
			// the handler takes rotateMu, which a concurrent rotation holds while waiting for its
			// KEY_REPORT_ACK — blocking messageLoop here would deadlock that ACK routing.
			var req pb.KeyDeliveryRequest
			if err := proto.Unmarshal(env.Payload, &req); err != nil {
				log.Warn("unmarshal KeyDeliveryRequest", zap.Error(err))
				continue
			}
			go c.handleKeyDeliveryRequest(&req)

		case pb.MessageType_RELAY_CANDIDATES:
			// Auto-selection (phase R): CP asks us to probe our local RTT to the candidate relays.
			// We measure each reachable candidate and report back; the CP merges both ends' RTTs
			// and picks the relay minimizing cli_rtt + agent_rtt. This never opens a session.
			var cands pb.RelayCandidates
			if err := proto.Unmarshal(env.Payload, &cands); err != nil {
				log.Warn("unmarshal relay candidates", zap.Error(err))
				continue
			}
			go c.probeAndReportRtt(&cands)

		default:
			log.Warn("unknown message type", zap.String("type", env.Type.String()))
		}
	}
}

// probeAndReportRtt probes the RTT from this end to each candidate relay and reports it to the CP
// (automatic route selection, phase R). Results are STREAMED: each reachable candidate is sent as soon as ITS OWN probe
// completes (ch, not waiting for all candidates), so the CP can apply its online lower-bound prune with the fast relays
// immediately instead of being held up by a slow/unreachable peer.
func (c *Client) probeAndReportRtt(cands *pb.RelayCandidates) {
	if cands == nil || len(cands.GetCandidates()) == 0 {
		return
	}
	addrNode := make(map[string]string, len(cands.GetCandidates()))
	pins := make(map[string][]byte, len(cands.GetCandidates()))
	addrs := make([]string, 0, len(cands.GetCandidates()))
	for _, cn := range cands.GetCandidates() {
		if cn.GetAddress() == "" {
			continue
		}
		addrs = append(addrs, cn.GetAddress())
		addrNode[cn.GetAddress()] = cn.GetNodeId()
		if len(cn.GetTlsSpkiPin()) > 0 {
			pins[cn.GetAddress()] = cn.GetTlsSpkiPin()
		}
	}
	if len(addrs) == 0 {
		return
	}
	// A single sender goroutine ranges the streaming probe channel, so wire writes stay serialized on c.conn.
	ch := transport.ProbeRelaysStream(addrs, 900*time.Millisecond, pins)
	for res := range ch {
		nid := addrNode[res.Addr]
		if nid == "" {
			continue
		}
		rep := &pb.RelayRttReport{NodeIds: []string{nid}, RttMs: []int32{int32(res.RTT.Milliseconds())}}
		if err := c.send(pb.MessageType_RELAY_RTT_REPORT, rep); err != nil {
			log.Warn("report relay rtt failed", zap.Error(err))
			return
		}
		log.Info("reported relay rtt", zap.String("node", nid), zap.Duration("rtt", res.RTT))
	}
}

// punchHole uses the tunnel's UDP socket to send hole-punching packets toward the peer's candidate addresses.
// Key point: it uses the same socket the QUIC listener is on, so the NAT port mapping stays consistent.
func (c *Client) punchHole(intro *pb.PeerIntro) {
	conn := GetTunnelConn()
	if conn == nil {
		log.Warn("punch hole: tunnel conn not available")
		return
	}

	// Collect candidate addresses (prefer PeerCandidates, fall back to PeerEndpoint)
	candidates := intro.PeerCandidates
	if len(candidates) == 0 && intro.PeerEndpoint != "" {
		candidates = []string{intro.PeerEndpoint}
	}

	if len(candidates) == 0 {
		log.Warn("punch hole: no candidate addresses")
		return
	}

	transport.PunchHole(conn, candidates)
	log.Info("punch hole sent", zap.Strings("candidates", candidates))
}

// relayDialTarget resolves the address a relayed session forwards to. A port mapping carries an explicit
// target; a plain ssh/sftp session carries none and must fall back to this device's sshd. The relay path
// re-resolves it after a capability bind (the CP-authored forward_target replaces the intro's), so the
// fallback must live here rather than only on the intro value.
func relayDialTarget(forwardTarget, sshdAddr string) string {
	if forwardTarget != "" {
		return forwardTarget
	}
	if sshdAddr != "" {
		return sshdAddr
	}
	return "localhost:22"
}

// handleRelay handles Relay mode: connects to the relay service, does an end-to-end
// Noise XX handshake, and forwards to sshd.
// The relay only forwards the byte stream and does not participate in the Noise handshake;
// data is encrypted end to end.
// intro.PeerPublicKey is the CLI's static public key, verified during the handshake to eliminate MITM.
func (c *Client) handleRelay(intro *pb.PeerIntro) {
	// Phase M3: take the primary-connection reuse flag (consistent with P2P's handleTunnelConn, enters the multiplexed substream entry).
	multiplex := intro.Multiplex

	// Phase F: when port mapping, forward to the CP-issued target address; otherwise forward to the local sshd
	sshdAddr := GetSshdAddr()
	if sshdAddr == "" {
		sshdAddr = "localhost:22"
	}
	target := relayDialTarget(intro.ForwardTarget, sshdAddr)
	// P2-54 boundary must hold on the relay's standalone forwarding path too: a controller that passed
	// admission still may not make this device dial an arbitrary internal address. P2P (ssh_proxy.go) and
	// the multiplexed substream path already enforce the same allowlist.
	if target != sshdAddr && !forwardTargetAllowed(target) {
		log.Warn("relay: forward target denied by controlled-end allowlist", zap.String("target", target))
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Connect to the relay service (raw QUIC, no Noise).
	//    Prefer replacing the relay hostname with the remote IP of the already-connected CP
	//    (CP and relay are co-located), avoiding slow/stale DNS causing connection failures
	//    (e.g. slow systemd-resolved resolvers after switching WiFi).
	//    A self-hosted relay address may be ip:port#token; first split the address and join token with SplitRelayHint.
	relayEndpoint, ticketRelay, joinToken := transport.ResolveRelayHint(intro.RelayEndpoint, c.conn)
	// RELAY-P1-03: pin the hop certificate for QUIC and TCP alike; empty = legacy/self-built relay.
	rawStream, remoteAddr, closeFunc, err := transport.DialRelayWithFallback(ctx, relayEndpoint, transport.ClientTLSConfigWithPin(intro.RelayTlsSpkiPin))
	if err != nil {
		log.Error("relay: dial relay failed",
			zap.String("endpoint", relayEndpoint),
			zap.Error(err),
		)
		return
	}
	// Bound the pre-Noise token/ticket/proof exchange with the same 10s context used for dialing. Disarm before
	// Noise XX so a slow but valid end-to-end handshake and the subsequent tunnel are not closed by this timer.
	stopAuthClose := context.AfterFunc(ctx, func() { _ = rawStream.Close() })
	defer stopAuthClose()

	// 2. If the target relay requires a join token, send a join token frame before the session_id.
	if joinToken != "" {
		if err := sessionid.WriteJoinToken(rawStream, joinToken); err != nil {
			log.Error("relay: write join token failed", zap.Error(err))
			rawStream.Close()
			closeFunc()
			return
		}
	}
	// 3. Send the signed ticket when the CP issued one (RELAY-P1-02: a ticket-mode relay rejects a bare
	// session id), otherwise fall back to the legacy session id for old CPs/self-built relays.
	if len(intro.RelayTicket) > 0 {
		// RELAY-P1-02 peer_key re-check: the ticket (received over the authenticated CP channel) must be bound
		// to this connection's role, session, relay and our own Noise static key before it is presented.
		ticket, derr := relayticket.Decode(intro.RelayTicket)
		if derr != nil {
			log.Error("relay: decode relay ticket failed", zap.Error(derr))
			rawStream.Close()
			closeFunc()
			return
		}
		if berr := ticket.ValidateLocalBinding(relayticket.RoleResponder, intro.RelaySessionId, ticketRelay, c.identity.PublicKey()); berr != nil {
			log.Error("relay: relay ticket does not match this endpoint", zap.Error(berr))
			rawStream.Close()
			closeFunc()
			return
		}
		if err := sessionid.WriteTicket(rawStream, intro.RelayTicket); err != nil {
			log.Error("relay: write relay ticket failed", zap.Error(err))
			rawStream.Close()
			closeFunc()
			return
		}
		ephPub, challenge, perr := sessionid.ReadProofChallenge(rawStream)
		if perr != nil {
			log.Error("relay: read proof challenge failed", zap.Error(perr))
			rawStream.Close()
			closeFunc()
			return
		}
		proof, perr := relayticket.Prove(ticket, intro.RelayTicket, ephPub, challenge, c.identity.Keypair.Private)
		if perr != nil {
			log.Error("relay: compute peer-key proof failed", zap.Error(perr))
			rawStream.Close()
			closeFunc()
			return
		}
		if err := sessionid.WriteProofResponse(rawStream, proof); err != nil {
			log.Error("relay: write proof response failed", zap.Error(err))
			rawStream.Close()
			closeFunc()
			return
		}
	} else if err := sessionid.WriteSessionID(rawStream, intro.RelaySessionId); err != nil {
		log.Error("relay: write session id failed", zap.Error(err))
		rawStream.Close()
		closeFunc()
		return
	}

	stopAuthClose()
	// 4. Do an end-to-end Noise XX handshake (Responder) on the relay-forwarded stream,
	//    verifying the CLI static public key == intro.PeerPublicKey (eliminates MITM)
	conn, err := transport.HandshakeAsResponder(rawStream, remoteAddr, closeFunc, c.identity.Keypair, intro.PeerPublicKey)
	if err != nil {
		log.Error("relay: noise handshake failed", zap.Error(err))
		// P2-18: this failure path previously returned without releasing the relay QUIC stream/socket,
		// leaking the relay connection on each failed handshake (contrast with the join-token/session-id
		// error paths above which close both). Clean up so a burst of failed handshakes cannot exhaust relays.
		rawStream.Close()
		closeFunc()
		return
	}
	defer conn.Close()
	// Track this relay controller connection so a shutdown can close it explicitly (QUIC CONNECTION_CLOSE
	// instead of waiting out the idle timeout) — see CloseActiveConns.
	registerActiveConn(conn)
	defer unregisterActiveConn(conn)

	// Address to display for this controller: prefer the address the CP saw for the CLI, then the CLI's own
	// reported reflexive address. On a relayed data channel the transport peer is the RELAY server, which
	// must never be shown as "the controller" (see PeerIntro.peer_source_addr).
	peerAddr := intro.PeerSourceAddr
	if peerAddr == "" {
		peerAddr = intro.PeerEndpoint
	}

	// AGENT-P1-01: once this controller key has used capabilities, SESSION_BIND is mandatory and CP-authored scope
	// wins (route=relay, so a P2P capability cannot be replayed here). A revoked capability must not fall back to
	// the intro fields.
	auditSession := intro.AuditSessionId
	forwardTarget := intro.ForwardTarget
	sessionKind := intro.SessionKind
	sessionMultiplex := intro.Multiplex
	boundCapabilityID := ""
	if capabilities.requireBind(conn.PeerStatic()) {
		capID, berr := readSessionBind(conn)
		if berr != nil {
			rejectCapability(conn, berr)
			return
		}
		cap, cerr := capabilities.consume(capID, conn.PeerStatic(), "relay")
		if cerr != nil {
			rejectCapability(conn, cerr)
			return
		}
		auditSession = cap.GetAuditSessionId()
		forwardTarget = cap.GetForwardTarget()
		sessionKind = cap.GetSessionKind()
		sessionMultiplex = cap.GetMultiplex()
		boundCapabilityID = capID
		detach := capabilities.attachClose(capID, func() { _ = conn.Close() })
		stop := watchCapability(capID, func() { _ = conn.Close() })
		defer stop()
		defer detach()
		defer capabilities.release(capID)
	}
	// AGENT-P1-01: the bound capability's forward target replaces the intro's, so the SSH default and the
	// controlled-end allowlist must be re-applied to that effective value. A plain ssh session carries an empty
	// forward_target; skipping the default here made every relayed ssh session dial "" and fail.
	target = relayDialTarget(forwardTarget, sshdAddr)
	if target != sshdAddr && !forwardTargetAllowed(target) {
		log.Warn("relay: forward target denied by controlled-end allowlist", zap.String("target", target))
		return
	}
	multiplex = sessionMultiplex

	// Phase M3: primary connection reuse → enter the multiplexed substream entry (Node handshake done).
	if multiplex {
		handleMultiplexedConn(conn, sshdAddr, c, peerAddr, auditSession,
			muxScope{kind: sessionKind, forwardTarget: forwardTarget, capabilityID: boundCapabilityID})
		return
	}

	log.Info("relay: connected, forwarding to target",
		zap.String("target", target),
		zap.String("peer_fp", transport.Fingerprint(conn.PeerStatic())),
	)

	// Determine the business type (same logic as handleTunnelConn): an explicit kind from the client is
	// authoritative — "power"/"file" must never be re-labelled as a forward just because the target is not our
	// sshd. Only an absent kind falls back to the legacy inference (non-sshd target → forward, else ssh).
	kind := sessionKind
	if kind == "" {
		if target != sshdAddr {
			kind = SessionKindForward
		} else {
			kind = SessionKindSSH
		}
	}
	if !supportedSessionKind(kind) {
		rejectUnsupportedSession(conn, kind)
		return
	}
	started := time.Now()
	// File sessions are served by the agent's own inbox handler, never by dialing the local target.
	if kind == SessionKindFile {
		handleFileSession(conn, "relay", auditSession, peerAddr, transport.Fingerprint(conn.PeerStatic()), started)
		return
	}
	// Power sessions (reboot/shutdown) are served by the agent itself, never relayed to a local target.
	if kind == SessionKindPower {
		handlePowerSession(conn, "relay", auditSession, peerAddr, started)
		return
	}

	// Session establishment: record + register the active session + notify the managed endpoint (phase D)
	// Group identity for the tray: the controller's static key fingerprint (RemoteAddr here is the relay's).
	sid := NotifySession("relay", peerAddr, transport.Fingerprint(conn.PeerStatic()), kind)

	// 4. Forward to the target address (SSH session forwards to sshd; port mapping forwards to the target service)
	targetConn, err := net.Dial("tcp", target)
	if err != nil {
		log.Error("relay: dial target failed", zap.String("target", target), zap.Error(err))
		return
	}
	defer targetConn.Close()

	// Register the target connection (for "disconnect by session")
	registerSshdConn(sid, targetConn)
	defer unregisterSshdConn(sid)

	done := make(chan struct{}, 2)
	go func() { io.Copy(targetConn, conn); done <- struct{}{} }()
	go func() { io.Copy(conn, targetConn); done <- struct{}{} }()
	<-done

	log.Info("relay: session closed")
	// Session end: record the duration (phase D)
	EndSession(sid, "relay", peerAddr, kind, started)
	// Session end: report to CP for audit duration (phase E)
	c.reportSessionEnd(intro.AuditSessionId, "relay", kind)
}

// forward.go: per-device loopback forwards — the on-demand/persistent two-lifecycle model.
//
// One forward = a 127.0.0.1:<port> listener for one device. Every accepted local TCP connection
// gets its OWN tunnel to the device (SESSION_REQUEST → P2P or relay → SecureConn), mirroring the
// CLI's standalone `vialync forward -L` path; the multiplexed daemon path is intentionally not
// replicated. State tracking:
//   - on-demand forward: a validation tunnel at StartForward (instant feedback on key/device
//     reachability), then per-connection tunnels; no auto-reconnect — Termius simply reconnects.
//   - persistent forward (user "keep alive" opt-in): additionally a probe loop that revalidates
//     the tunnel every minute (with backoff while failing) so the UI/foreground service can show
//     the real p2p/relay state, and the listener is restored automatically on service start.
package goclient

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"go.uber.org/zap"
)

// autoPortBase is where automatic local-port allocation starts (12022, 12023, ...).
const autoPortBase = 12022

// Per-forward admission limits keep untrusted local clients separate from approved connections.
const (
	maxUnauthenticatedConns = 16
	maxPendingApprovals     = 4
	maxActiveConns          = 8
	maxConcurrentTunnels    = 2

	forwardCredentialTTL = 2 * time.Minute
	forwardAuthTimeout   = 5 * time.Second
	forwardProbeTimeout  = 150 * time.Millisecond
	forwardApprovalLimit = time.Minute
	forwardEstablishRate = 200 * time.Millisecond
	maxForwardAuthLine   = 4096
	forwardProtocol      = "VIALYNC/1"
	forwardPrefix        = forwardProtocol + " "
)

var rawURL = base64.RawURLEncoding

// ForwardAuthorizer approves one raw TCP connection that cannot present a forward credential.
// Implementations must return false when the user does not explicitly approve the connection.
type ForwardAuthorizer interface {
	AuthorizeForward(connectionID, deviceID string, localPort int, peer string) bool
}

// forwardTunnel is the small seam used by per-connection forwarding tests. Production tunnels still
// come from Client.establishTunnel; clientcore itself has no forwarding-specific hooks.
type forwardTunnel struct {
	Conn  io.ReadWriteCloser
	Route string
	close func()
}

func (t *forwardTunnel) Close() {
	if t == nil {
		return
	}
	if t.close != nil {
		t.close()
		return
	}
	if t.Conn != nil {
		_ = t.Conn.Close()
	}
}

// probeInterval / probe backoff for persistent forwards.
const (
	probeInterval   = time.Minute
	probeBackoff0   = 15 * time.Second
	probeBackoffMax = 5 * time.Minute
	// establishBudget bounds one tunnel establishment (openSession → P2P race → relay fallback).
	// directDialBudget is 4s; the relay leg has its own 10s dial. 30s covers the slowest healthy
	// path while still surfacing a dead CP/agent promptly so clients see an error instead of a hang.
	establishBudget = 30 * time.Second
	// stopWaitBudget bounds StopForward's wait for its goroutines. A network read that outlives
	// cancellation (e.g. a CP that never answers a relay grant) must not keep the UI's "busy"
	// state forever: the forward is already detached (map entry removed, listener closed), so we
	// log the stragglers and let them finish on their own. Healthy stops finish in milliseconds.
	stopWaitBudget = 5 * time.Second

	// ANDROID-P2-12: temporary accept failures (EMFILE/ENFILE/ENOBUFS/ENOMEM/EINTR/EAGAIN/timeouts)
	// back off with jitter instead of hot-looping. A permanent error closes the listener, publishes
	// StateError and removes the forward so an explicit StartForward can rebuild it.
	acceptBackoff0   = 50 * time.Millisecond
	acceptBackoffMax = 5 * time.Second
)

// TunnelInfo is the exported snapshot of one forward (for the device list UI).
type TunnelInfo struct {
	DeviceID   string `json:"device_id"`
	LocalPort  int    `json:"local_port"`
	Persistent bool   `json:"persistent"`
	State      string `json:"state"` // listening / connected / reconnecting / error / stopped
	Mode       string `json:"mode"`  // "" (none yet) / p2p / relay / relay-self
	LastError  string `json:"last_error"`
}

// fwd is the internal per-device forward.
type fwd struct {
	client   *Client
	deviceID string

	localPort  int
	persistent atomic.Bool

	listener net.Listener
	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup

	unauthSlots    chan struct{}
	pendingSlots   chan struct{}
	activeSlots    chan struct{}
	establishSlots chan struct{}

	mu      sync.Mutex
	state   string
	mode    string
	lastErr string

	secretMu   sync.Mutex
	sessionID  [16]byte
	forwardKey [32]byte
	replayed   map[string]int64

	connMu  sync.Mutex
	conns   map[net.Conn]struct{}
	stopped bool

	rateMu          sync.Mutex
	nextEstablish   time.Time
	authTimeout     time.Duration
	probeTimeout    time.Duration
	approvalTimeout time.Duration
	establishBudget time.Duration
	establishRate   time.Duration
	now             func() time.Time
	establish       func(context.Context) (*forwardTunnel, error)
	acceptDelay     func(int) time.Duration
}

// setState updates the forward's state and notifies the listener.
func (f *fwd) setState(state, mode, errMsg string) {
	f.mu.Lock()
	f.state = state
	f.mode = mode
	f.lastErr = errMsg
	f.mu.Unlock()
	f.client.emit(f.deviceID, state, mode, errMsg)
}

func (f *fwd) snapshot() TunnelInfo {
	f.mu.Lock()
	defer f.mu.Unlock()
	return TunnelInfo{
		DeviceID:   f.deviceID,
		LocalPort:  f.localPort,
		Persistent: f.persistent.Load(),
		State:      f.state,
		Mode:       f.mode,
		LastError:  f.lastErr,
	}
}

// SetForwardAuthorizer installs the per-connection approval callback for raw TCP clients. A nil
// callback fails closed; credentialed VIALYNC connections do not need a second interactive approval.
func (c *Client) SetForwardAuthorizer(authorizer ForwardAuthorizer) {
	c.mu.Lock()
	c.forwardAuthorizer = authorizer
	c.mu.Unlock()
}

// forwardCredential is issued by the trusted Android binder path and consumed by the loopback peer.
// It is intentionally separate from fwdEntry so neither the session key nor its derivatives are persisted.
type forwardCredential struct {
	Version      int    `json:"version"`
	DeviceID     string `json:"deviceId"`
	LocalPort    int    `json:"localPort"`
	SessionID    string `json:"sessionId"`
	CredentialID string `json:"credentialId"`
	ClientNonce  string `json:"clientNonce"`
	ExpiresAt    int64  `json:"expiresAt"`
	Secret       string `json:"secret"`
}

func newForward(c *Client, deviceID string, localPort int, listener net.Listener) (*fwd, error) {
	f := &fwd{
		client:          c,
		deviceID:        deviceID,
		localPort:       localPort,
		listener:        listener,
		stopCh:          make(chan struct{}),
		unauthSlots:     make(chan struct{}, maxUnauthenticatedConns),
		pendingSlots:    make(chan struct{}, maxPendingApprovals),
		activeSlots:     make(chan struct{}, maxActiveConns),
		establishSlots:  make(chan struct{}, maxConcurrentTunnels),
		replayed:        make(map[string]int64),
		conns:           make(map[net.Conn]struct{}),
		authTimeout:     forwardAuthTimeout,
		probeTimeout:    forwardProbeTimeout,
		approvalTimeout: forwardApprovalLimit,
		establishBudget: establishBudget,
		establishRate:   forwardEstablishRate,
		now:             time.Now,
		acceptDelay:     acceptBackoffDelay,
	}
	if _, err := rand.Read(f.sessionID[:]); err != nil {
		return nil, fmt.Errorf("generate forward session ID: %w", err)
	}
	if _, err := rand.Read(f.forwardKey[:]); err != nil {
		return nil, fmt.Errorf("generate forward session key: %w", err)
	}
	f.establish = f.establishRemote
	return f, nil
}

// IssueForwardCredential returns a two-minute credential bound to this exact in-memory forward.
func (c *Client) IssueForwardCredential(deviceID, clientNonce string) (string, error) {
	nonce, err := decodeRaw(clientNonce)
	if err != nil || len(nonce) < 16 || len(nonce) > 64 {
		return "", fmt.Errorf("clientNonce must be RawURLEncoding of 16-64 bytes")
	}
	c.mu.Lock()
	f := c.forwards[deviceID]
	c.mu.Unlock()
	if f == nil {
		return "", fmt.Errorf("forward is not running for %s", deviceID)
	}

	credentialID, err := randomRaw(16)
	if err != nil {
		return "", fmt.Errorf("generate forward credential ID: %w", err)
	}
	f.secretMu.Lock()
	defer f.secretMu.Unlock()
	select {
	case <-f.stopCh:
		return "", fmt.Errorf("forward is stopped")
	default:
	}
	now := f.now()
	f.pruneReplaysLocked(now.Unix())
	credential := forwardCredential{
		Version:      1,
		DeviceID:     deviceID,
		LocalPort:    f.localPort,
		SessionID:    rawURL.EncodeToString(f.sessionID[:]),
		CredentialID: credentialID,
		ClientNonce:  clientNonce,
		ExpiresAt:    now.Add(forwardCredentialTTL).Unix(),
		Secret:       rawURL.EncodeToString(f.credentialSecretLocked(deviceID, credentialID, clientNonce, now.Add(forwardCredentialTTL).Unix())),
	}
	data, err := json.Marshal(credential)
	if err != nil {
		return "", fmt.Errorf("marshal forward credential: %w", err)
	}
	return string(data), nil
}

// StartForward opens the loopback forward for deviceID. localPort 0 auto-allocates a stable port
// (persisted, so it survives restarts). If the forward already runs, its port is returned.
// A validation tunnel is established immediately so key/device problems surface at toggle time.
func (c *Client) StartForward(deviceID string, localPort int) (int, error) {
	epoch, err := c.accountEpoch()
	if err != nil {
		return 0, err
	}
	c.mu.Lock()
	if f, ok := c.forwards[deviceID]; ok {
		port := f.localPort
		c.mu.Unlock()
		return port, nil
	}
	c.mu.Unlock()

	if localPort == 0 {
		var err error
		localPort, err = c.allocatePort(deviceID)
		if err != nil {
			return 0, err
		}
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", localPort))
	if err != nil {
		return 0, fmt.Errorf("listen on 127.0.0.1:%d: %w", localPort, err)
	}

	f, err := newForward(c, deviceID, localPort, ln)
	if err != nil {
		ln.Close()
		return 0, err
	}
	c.mu.Lock()
	// ANDROID-P1-06: a logout that started while this forward was being prepared invalidates it; the
	// listener must not survive into the next account session.
	if c.loggingOut || c.epoch != epoch {
		c.mu.Unlock()
		ln.Close()
		f.clearSecrets()
		return 0, errAccountChanged
	}
	if existing, ok := c.forwards[deviceID]; ok {
		// Lost a race with a concurrent StartForward: keep the existing one.
		c.mu.Unlock()
		ln.Close()
		f.clearSecrets()
		return existing.localPort, nil
	}
	c.forwards[deviceID] = f
	c.mu.Unlock()
	if err := c.fwdState.setPort(deviceID, localPort); err == nil {
		_ = c.fwdState.save()
	}

	if c.forwardTuning != nil {
		c.forwardTuning(f)
	}
	f.wg.Add(2)
	go f.acceptLoop()
	go f.validate()
	return localPort, nil
}

// validate establishes one throwaway tunnel so start-time feedback is real (key accepted, device
// reachable) instead of deferring every failure to the first SSH client connect. Persistent
// forwards continue with the probe loop afterwards.
func (f *fwd) validate() {
	defer f.wg.Done()
	ctx, cancel := context.WithCancel(f.stopCtx())
	defer cancel()
	f.setState(StateListening, "", "")

	key := f.client.resolveAccessKey(ctx, f.deviceID)
	tc, err := f.client.establishTunnel(ctx, f.deviceID, key, "", "ssh")
	if err != nil {
		f.setState(StateError, "", err.Error())
		if isAccessDenied(err) {
			// Surface the actionable hint through the state message.
			f.setState(StateError, "", err.Error()+"; the Access Key may have rotated")
		}
		return // listener stays: per-connection retries can still succeed later
	}
	route := tc.Route
	tc.Close()
	f.setState(StateConnected, route, "")

	if f.persistent.Load() {
		f.wg.Add(1)
		go f.probeLoop()
	}
}

// stopCtx returns a context cancelled when the forward stops.
func (f *fwd) stopCtx() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		select {
		case <-f.stopCh:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx
}

// acceptLoop accepts local connections; authentication or explicit approval is mandatory before
// serveConn can establish the connection's remote tunnel.
func (f *fwd) acceptLoop() {
	defer f.wg.Done()
	failures := 0
	for {
		conn, err := f.listener.Accept()
		if err != nil {
			select {
			case <-f.stopCh:
				return // stopped
			default:
			}
			if !temporaryAcceptError(err) {
				f.closeAfterPermanentAcceptError(err)
				return
			}
			failures++
			delay := acceptBackoffDelay(failures)
			if f.acceptDelay != nil {
				delay = f.acceptDelay(failures)
			}
			timer := time.NewTimer(delay)
			select {
			case <-f.stopCh:
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		failures = 0
		select {
		case f.unauthSlots <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		if !f.trackConn(conn) {
			<-f.unauthSlots
			continue
		}
		f.wg.Add(1)
		go func(lc net.Conn) {
			defer f.wg.Done()
			defer f.untrackConn(lc)
			f.serveConn(lc)
		}(conn)
	}
}

// temporaryAcceptError classifies only errors that can clear up on their own. Timeouts and the
// fd/memory pressure errnos retry with backoff; anything unknown is permanent (fail closed).
func temporaryAcceptError(err error) bool {
	if err == nil {
		return false
	}
	for _, target := range []error{
		syscall.EINTR, syscall.EAGAIN, syscall.ECONNABORTED,
		syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM,
	} {
		if errors.Is(err, target) {
			return true
		}
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// acceptBackoffDelay grows exponentially with a jittered upper half so concurrent forwards do not
// retry in lockstep. The result never exceeds acceptBackoffMax.
func acceptBackoffDelay(failures int) time.Duration {
	if failures < 1 {
		failures = 1
	}
	d := acceptBackoff0
	for i := 1; i < failures && d < acceptBackoffMax; i++ {
		d *= 2
		if d > acceptBackoffMax {
			d = acceptBackoffMax
		}
	}
	half := d / 2
	if half <= 0 {
		return d
	}
	// #nosec G404 -- retry jitter only: spreads accept-error storms, never used for secrets or identifiers.
	return half + time.Duration(mathrand.Int63n(int64(half)+1))
}

// closeAfterPermanentAcceptError publishes an error state, closes the listener once and removes the
// forward from the client so an explicit StartForward creates a fresh listener generation. It never
// waits for its own WaitGroup from inside the accept goroutine.
func (f *fwd) closeAfterPermanentAcceptError(err error) {
	f.setState(StateError, "", "本地监听已停止")
	logWarn("forward listener failed; closing", zap.String("device", f.deviceID), zap.Error(err))
	f.shutdown()
	c := f.client
	if c == nil {
		return
	}
	c.mu.Lock()
	if cur, ok := c.forwards[f.deviceID]; ok && cur == f {
		delete(c.forwards, f.deviceID)
	}
	c.mu.Unlock()
}

// shutdown closes the stop signal and the listener exactly once (StopForward and a permanent
// accept failure can race).
func (f *fwd) shutdown() {
	f.stopOnce.Do(func() {
		close(f.stopCh)
		_ = f.listener.Close()
	})
}

// establishRemote is the production implementation behind the per-forward test seam.
func (f *fwd) establishRemote(ctx context.Context) (*forwardTunnel, error) {
	key := f.client.resolveAccessKey(ctx, f.deviceID)
	tunnel, err := f.client.establishTunnel(ctx, f.deviceID, key, "", "ssh")
	if err != nil {
		return nil, err
	}
	return &forwardTunnel{Conn: tunnel.Conn, Route: tunnel.Route, close: tunnel.Close}, nil
}

func (f *fwd) trackConn(conn net.Conn) bool {
	f.connMu.Lock()
	defer f.connMu.Unlock()
	if f.stopped {
		_ = conn.Close()
		return false
	}
	f.conns[conn] = struct{}{}
	return true
}

func (f *fwd) untrackConn(conn net.Conn) {
	f.connMu.Lock()
	delete(f.conns, conn)
	f.connMu.Unlock()
}

func (f *fwd) closeTrackedConnections() {
	f.connMu.Lock()
	f.stopped = true
	connections := make([]net.Conn, 0, len(f.conns))
	for conn := range f.conns {
		connections = append(connections, conn)
	}
	f.connMu.Unlock()
	for _, conn := range connections {
		_ = conn.Close()
	}
}

func (f *fwd) clearSecrets() {
	f.secretMu.Lock()
	for i := range f.sessionID {
		f.sessionID[i] = 0
	}
	for i := range f.forwardKey {
		f.forwardKey[i] = 0
	}
	clear(f.replayed)
	f.secretMu.Unlock()
}

func (f *fwd) isStopped() bool {
	select {
	case <-f.stopCh:
		return true
	default:
		return false
	}
}

// serveConn authenticates a VIALYNC peer or obtains raw-TCP approval, then bridges the buffered
// byte stream through a fresh tunnel. The unauthenticated slot moves to pending/active explicitly.
func (f *fwd) serveConn(lc net.Conn) {
	acceptedAt := f.now()
	peer := lc.RemoteAddr().String()
	defer lc.Close()
	logInfo("serveConn accepted", zap.String("device", f.deviceID), zap.String("peer", peer))

	connectionID, err := randomRaw(16)
	if err != nil {
		return
	}
	unauthenticated := true
	defer func() {
		if unauthenticated {
			<-f.unauthSlots
		}
	}()
	active := false
	defer func() {
		if active {
			<-f.activeSlots
		}
	}()

	reader := bufio.NewReaderSize(lc, maxForwardAuthLine)
	authenticated, err := f.classifyConnection(lc, reader, acceptedAt)
	if err != nil {
		return
	}
	if authenticated {
		if err := f.authenticateConnection(lc, reader, acceptedAt); err != nil {
			logWarn("serveConn authentication failed", zap.String("device", f.deviceID), zap.String("peer", peer))
			return
		}
	} else {
		<-f.unauthSlots
		unauthenticated = false
		select {
		case f.pendingSlots <- struct{}{}:
		default:
			return
		}
		approved := f.awaitApproval(lc, connectionID, peer)
		<-f.pendingSlots
		if !approved {
			return
		}
	}

	if unauthenticated {
		<-f.unauthSlots
		unauthenticated = false
	}
	select {
	case f.activeSlots <- struct{}{}:
		active = true
	default:
		return
	}
	if authenticated {
		if err := writeAll(lc, []byte(forwardProtocol+" OK\n")); err != nil {
			return
		}
	}
	_ = lc.SetDeadline(time.Time{})

	// A connection establishment must not block forever: a stalled CP SESSION response or a slow
	// P2P race would otherwise leave the local client spinning on "connecting".
	ctx, cancel := context.WithTimeout(f.stopCtx(), f.establishBudget)
	defer cancel()
	tunnel, err := f.openApprovedTunnel(ctx)
	if err != nil {
		logWarn("serveConn tunnel failed", zap.String("device", f.deviceID), zap.String("peer", peer), zap.Error(err))
		return
	}
	if tunnel == nil || tunnel.Conn == nil {
		tunnel.Close()
		return
	}
	defer tunnel.Close()
	logInfo("serveConn tunnel up", zap.String("device", f.deviceID), zap.String("peer", peer), zap.String("route", tunnel.Route))

	// Reading from the bufio.Reader, rather than lc directly, replays every probed byte unchanged.
	type copyResult struct {
		dir   string
		bytes int64
		err   error
	}
	done := make(chan copyResult, 2)
	go func() {
		n, err := io.Copy(tunnel.Conn, reader)
		done <- copyResult{dir: "local->tunnel", bytes: n, err: err}
	}()
	go func() {
		n, err := io.Copy(lc, tunnel.Conn)
		done <- copyResult{dir: "tunnel->local", bytes: n, err: err}
	}()
	select {
	case r := <-done:
		logInfo("serveConn copy finished",
			zap.String("device", f.deviceID), zap.String("peer", peer),
			zap.String("dir", r.dir), zap.Int64("bytes", r.bytes), zap.Error(r.err))
	case <-f.stopCh:
		logInfo("serveConn closed by stop", zap.String("device", f.deviceID), zap.String("peer", peer))
	}
}

// openApprovedTunnel holds an establishment slot only until the dial completes. Long-lived active
// connections therefore consume activeSlots, not the smaller in-flight establishment budget.
func (f *fwd) openApprovedTunnel(ctx context.Context) (*forwardTunnel, error) {
	select {
	case f.establishSlots <- struct{}{}:
		defer func() { <-f.establishSlots }()
	case <-f.stopCh:
		return nil, context.Canceled
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if !f.waitEstablishRate(ctx) || f.isStopped() {
		return nil, context.Canceled
	}
	tunnel, err := f.establish(ctx)
	if err == nil && (ctx.Err() != nil || f.isStopped()) {
		tunnel.Close()
		return nil, context.Canceled
	}
	return tunnel, err
}

// classifyConnection distinguishes the versioned authentication prefix from arbitrary TCP. A short
// initial probe lets banner-first SSH clients reach approval without sending any bytes.
func (f *fwd) classifyConnection(lc net.Conn, reader *bufio.Reader, acceptedAt time.Time) (bool, error) {
	_ = lc.SetDeadline(time.Now().Add(f.probeTimeout))
	extended := false
	for n := 1; n <= len(forwardPrefix); n++ {
		data, err := reader.Peek(n)
		for i, b := range data {
			if b != forwardPrefix[i] {
				return false, nil
			}
		}
		if len(data) == n {
			if n == len(forwardPrefix) {
				return true, nil
			}
			continue
		}
		if err != nil && isTimeout(err) {
			if n == 1 && len(data) == 0 {
				return false, nil
			}
			if !extended {
				_ = lc.SetDeadline(acceptedAt.Add(f.authTimeout))
				extended = true
				n--
				continue
			}
		}
		if err != nil {
			return false, err
		}
	}
	return false, fmt.Errorf("invalid forward protocol prefix")
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// authenticateConnection performs HELLO → CHALLENGE → RESPONSE under one absolute deadline.
func (f *fwd) authenticateConnection(lc net.Conn, reader *bufio.Reader, acceptedAt time.Time) error {
	_ = lc.SetDeadline(acceptedAt.Add(f.authTimeout))
	hello, err := readForwardLine(reader)
	if err != nil {
		return err
	}
	parts := strings.Fields(hello)
	if len(parts) != 4 || parts[0] != forwardProtocol || parts[1] != "HELLO" {
		return fmt.Errorf("invalid HELLO")
	}
	clientNonceText := parts[3]
	sessionID, sessionErr := decodeRaw(parts[2])
	clientNonce, nonceErr := decodeRaw(clientNonceText)
	if sessionErr != nil || nonceErr != nil || len(sessionID) != 16 || len(clientNonce) < 16 || len(clientNonce) > 64 {
		return fmt.Errorf("invalid HELLO fields")
	}
	f.secretMu.Lock()
	sessionMatches := hmac.Equal(sessionID, f.sessionID[:]) && !f.isStopped()
	f.secretMu.Unlock()
	if !sessionMatches {
		return fmt.Errorf("unknown forward session")
	}

	serverNonce, err := randomRaw(16)
	if err != nil {
		return err
	}
	if err := writeAll(lc, []byte(forwardProtocol+" CHALLENGE "+serverNonce+"\n")); err != nil {
		return err
	}
	response, err := readForwardLine(reader)
	if err != nil {
		return err
	}
	parts = strings.Fields(response)
	if len(parts) != 5 || parts[0] != forwardProtocol || parts[1] != "RESPONSE" {
		return fmt.Errorf("invalid RESPONSE")
	}
	credentialID, err := decodeRaw(parts[2])
	if err != nil || len(credentialID) != 16 {
		return fmt.Errorf("invalid credential ID")
	}
	expiresAt, err := strconv.ParseInt(parts[3], 10, 64)
	if err != nil {
		return fmt.Errorf("invalid credential expiry")
	}
	providedMAC, err := decodeRaw(parts[4])
	if err != nil {
		return fmt.Errorf("invalid response MAC")
	}

	f.secretMu.Lock()
	defer f.secretMu.Unlock()
	if f.isStopped() || f.now().Unix() >= expiresAt {
		return fmt.Errorf("credential expired or forward stopped")
	}
	f.pruneReplaysLocked(f.now().Unix())
	if _, exists := f.replayed[parts[2]]; exists {
		return fmt.Errorf("credential replay")
	}
	secret := f.credentialSecretLocked(f.deviceID, parts[2], clientNonceText, expiresAt)
	expectedMAC := forwardResponseMAC(secret, f.deviceID, f.localPort, rawURL.EncodeToString(f.sessionID[:]), parts[2], clientNonceText, serverNonce, expiresAt)
	for i := range secret {
		secret[i] = 0
	}
	if !hmac.Equal(providedMAC, expectedMAC) {
		return fmt.Errorf("invalid response MAC")
	}
	f.replayed[parts[2]] = expiresAt
	return nil
}

func readForwardLine(reader *bufio.Reader) (string, error) {
	line, err := reader.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) || len(line) > maxForwardAuthLine {
		return "", fmt.Errorf("forward authentication line exceeds %d bytes", maxForwardAuthLine)
	}
	if err != nil {
		return "", err
	}
	if len(line) == 0 || line[len(line)-1] != '\n' {
		return "", fmt.Errorf("unterminated authentication line")
	}
	return string(line[:len(line)-1]), nil
}

func decodeRaw(value string) ([]byte, error) {
	decoded, err := rawURL.DecodeString(value)
	if err != nil || rawURL.EncodeToString(decoded) != value {
		return nil, fmt.Errorf("invalid RawURLEncoding value")
	}
	return decoded, nil
}

func randomRaw(size int) (string, error) {
	value := make([]byte, size)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return rawURL.EncodeToString(value), nil
}

func (f *fwd) credentialSecretLocked(deviceID, credentialID, clientNonce string, expiresAt int64) []byte {
	sessionID := rawURL.EncodeToString(f.sessionID[:])
	mac := hmac.New(sha256.New, f.forwardKey[:])
	_, _ = io.WriteString(mac, "vialync-forward-credential-v1\n"+deviceID+"\n"+strconv.Itoa(f.localPort)+"\n"+sessionID+"\n"+credentialID+"\n"+clientNonce+"\n"+strconv.FormatInt(expiresAt, 10))
	return mac.Sum(nil)
}

func forwardResponseMAC(secret []byte, deviceID string, localPort int, sessionID, credentialID, clientNonce, serverNonce string, expiresAt int64) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = io.WriteString(mac, "vialync-forward-v1\n"+deviceID+"\n"+strconv.Itoa(localPort)+"\n"+sessionID+"\n"+credentialID+"\n"+clientNonce+"\n"+serverNonce+"\n"+strconv.FormatInt(expiresAt, 10))
	return mac.Sum(nil)
}

func (f *fwd) pruneReplaysLocked(now int64) {
	for credentialID, expiresAt := range f.replayed {
		if expiresAt <= now {
			delete(f.replayed, credentialID)
		}
	}
}

// awaitApproval bounds both the callback and the socket lifetime. A callback that outlives its
// timeout cannot approve the closed connection later; its result channel is buffered and detached.
func (f *fwd) awaitApproval(lc net.Conn, connectionID, peer string) bool {
	f.client.mu.Lock()
	authorizer := f.client.forwardAuthorizer
	f.client.mu.Unlock()
	if authorizer == nil || f.isStopped() {
		return false
	}
	_ = lc.SetDeadline(time.Now().Add(f.approvalTimeout))
	result := make(chan bool, 1)
	go func() {
		approved := false
		defer func() {
			_ = recover()
			result <- approved
		}()
		approved = authorizer.AuthorizeForward(connectionID, f.deviceID, f.localPort, peer)
	}()
	timer := time.NewTimer(f.approvalTimeout)
	defer timer.Stop()
	select {
	case approved := <-result:
		return approved && !f.isStopped()
	case <-timer.C:
		return false
	case <-f.stopCh:
		return false
	}
}

func (f *fwd) waitEstablishRate(ctx context.Context) bool {
	f.rateMu.Lock()
	defer f.rateMu.Unlock()
	wait := time.Until(f.nextEstablish)
	if wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return false
		case <-f.stopCh:
			return false
		}
	}
	if f.establishRate > 0 {
		f.nextEstablish = time.Now().Add(f.establishRate)
	}
	return !f.isStopped()
}

func writeAll(writer io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := writer.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

// probeLoop keeps a persistent forward's state honest: revalidate every probeInterval; while the
// device is unreachable retry with exponential backoff (the persistent promise: it reconnects by
// itself and never gives up).
func (f *fwd) probeLoop() {
	defer f.wg.Done()
	// A validation tunnel may start this loop right as the user turns persistence off; never
	// enter a new probe cycle on an already-stopped forward.
	select {
	case <-f.stopCh:
		return
	default:
	}
	backoff := probeBackoff0
	logInfo("probeLoop started", zap.String("device", f.deviceID))
	for {
		var wait time.Duration
		ctx, cancel := context.WithCancel(context.Background())
		type res struct {
			route string
			err   error
		}
		ch := make(chan res, 1)
		f.wg.Add(1)
		go func() {
			defer f.wg.Done()
			key := f.client.resolveAccessKey(ctx, f.deviceID)
			tc, err := f.client.establishTunnel(ctx, f.deviceID, key, "", "ssh")
			if err != nil {
				ch <- res{err: err}
				return
			}
			r := tc.Route
			tc.Close()
			ch <- res{route: r}
		}()

		select {
		case <-f.stopCh:
			cancel()
			return
		case r := <-ch:
			cancel()
			if r.err == nil {
				f.setState(StateConnected, r.route, "")
				backoff = probeBackoff0
				wait = probeInterval
			} else {
				f.setState(StateReconnecting, "", r.err.Error())
				logWarn("probeLoop reconnecting", zap.String("device", f.deviceID), zap.Error(r.err))
				wait = backoff
				backoff *= 2
				if backoff > probeBackoffMax {
					backoff = probeBackoffMax
				}
			}
		}

		select {
		case <-f.stopCh:
			return
		case <-time.After(wait):
		}
	}
}

// RevalidateForward re-runs the one-shot validation tunnel for a forward whose last attempt failed
// (typically the device was offline and has since come back). The listener and port are untouched:
// only the cached state/error is refreshed, so a stale "device offline" card does not survive a
// device-list refresh. Persistent forwards are skipped because their probe loop recovers on its own.
func (c *Client) RevalidateForward(deviceID string) {
	c.mu.Lock()
	f := c.forwards[deviceID]
	c.mu.Unlock()
	if f == nil || f.persistent.Load() {
		return
	}
	select {
	case <-f.stopCh:
		return
	default:
	}
	f.wg.Add(1)
	go f.validate()
}

// StopForward closes the forward's listener and tears down its goroutines. The persisted port
// assignment is kept so a restart reuses the same port; a non-persistent forward is removed from
// the store entirely.
func (c *Client) StopForward(deviceID string) error {
	c.mu.Lock()
	f, ok := c.forwards[deviceID]
	if ok {
		delete(c.forwards, deviceID)
	}
	c.mu.Unlock()
	if !ok {
		return nil
	}
	// Clear the runtime flag before closing so a concurrent validate() cannot start a fresh probe
	// loop on a forward that is already being torn down. The persisted decision below still uses
	// the value captured beforehand: a persistent forward keeps its port assignment across stops.
	wasPersistent := f.persistent.Load()
	f.persistent.Store(false)
	f.shutdown()
	f.closeTrackedConnections()
	f.clearSecrets()

	// Bounded wait: a leaked network read must not pin the caller (and the UI's busy state)
	// forever. The listener and map entry are already gone, so detaching is safe.
	done := make(chan struct{})
	go func() {
		f.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(stopWaitBudget):
		logWarn("StopForward: goroutines still running after budget; detaching",
			zap.String("device", deviceID))
	}
	f.setState(StateStopped, "", "")
	if !wasPersistent {
		_ = c.fwdState.remove(deviceID)
		_ = c.fwdState.save()
	}
	return nil
}

// StopAllForwards stops every running forward (logout / service shutdown).
func (c *Client) StopAllForwards() {
	c.mu.Lock()
	ids := make([]string, 0, len(c.forwards))
	for id := range c.forwards {
		ids = append(ids, id)
	}
	c.mu.Unlock()
	for _, id := range ids {
		_ = c.StopForward(id)
	}
}

// SetPersistent toggles the "keep alive" flag of a device's forward.
// persist=true ensures the forward is running and starts the probe loop; the persistent set is
// persisted so the foreground service restores it on startup.
// persist=false stops the forward and removes it from the persistent set (per the product rule:
// unchecking "persistent" tears the tunnel down and closes the port).
func (c *Client) SetPersistent(deviceID string, persist bool) error {
	if !persist {
		if err := c.StopForward(deviceID); err != nil {
			return err
		}
		if err := c.fwdState.setPersistent(deviceID, false); err != nil {
			return err
		}
		return c.fwdState.save()
	}
	if _, err := c.StartForward(deviceID, 0); err != nil {
		return err
	}
	if err := c.fwdState.setPersistent(deviceID, true); err != nil {
		return err
	}
	if err := c.fwdState.save(); err != nil {
		return err
	}
	c.mu.Lock()
	f := c.forwards[deviceID]
	c.mu.Unlock()
	if f != nil && !f.persistent.Swap(true) {
		f.wg.Add(1)
		go f.probeLoop()
	}
	return nil
}

// ListForwards snapshots all running forwards.
func (c *Client) ListForwards() []*TunnelInfo {
	c.mu.Lock()
	fs := make([]*fwd, 0, len(c.forwards))
	for _, f := range c.forwards {
		fs = append(fs, f)
	}
	c.mu.Unlock()
	out := make([]*TunnelInfo, 0, len(fs))
	for _, f := range fs {
		info := f.snapshot()
		out = append(out, &info)
	}
	return out
}

// ListForwardsJSON is the gomobile-bindable form of ListForwards (JSON array; see ListDevicesJSON).
func (c *Client) ListForwardsJSON() string {
	data, err := json.Marshal(c.ListForwards())
	if err != nil {
		return "[]"
	}
	return string(data)
}

// PersistentDevices returns the persisted persistent-set device IDs (for the foreground service's
// startup restore and notification count).
func (c *Client) PersistentDevices() []string {
	return c.fwdState.persistentIDs()
}

// PersistentDevicesJSON is the gomobile-bindable form of PersistentDevices (JSON array string).
func (c *Client) PersistentDevicesJSON() string {
	ids := c.PersistentDevices()
	if ids == nil {
		// Same as ListDevicesJSON: never emit "null" — Kotlin parses this as a JSON array.
		ids = []string{}
	}
	data, err := json.Marshal(ids)
	if err != nil {
		return "[]"
	}
	return string(data)
}

// RestorePersistent restarts every persisted persistent forward (called when the foreground
// service starts). Returns the number of forwards restored. In safe mode (startup state untrusted) the
// restore is skipped entirely so a boot never opens tunnels the app cannot account for (ANDROID-P1-12).
func (c *Client) RestorePersistent() int {
	c.mu.Lock()
	safe := c.safeMode
	c.mu.Unlock()
	if safe {
		return 0
	}
	n := 0
	for _, id := range c.fwdState.persistentIDs() {
		if _, err := c.StartForward(id, 0); err == nil {
			if err := c.SetPersistent(id, true); err == nil {
				n++
			}
		}
	}
	return n
}

// allocatePort picks a free local port for deviceID, stable across restarts: a previously assigned
// port is reused when it is still free (and not taken by another device in the store).
func (c *Client) allocatePort(deviceID string) (int, error) {
	if p, ok := c.fwdState.portOf(deviceID); ok && p > 0 {
		if c.portFree(p) {
			return p, nil
		}
	}
	used := c.fwdState.usedPorts()
	for p := autoPortBase; p < autoPortBase+1000; p++ {
		if used[p] {
			continue
		}
		if c.portFree(p) {
			return p, nil
		}
	}
	return 0, fmt.Errorf("no free local port in [%d, %d)", autoPortBase, autoPortBase+1000)
}

// portFree reports whether 127.0.0.1:port can be bound right now.
func (c *Client) portFree(port int) bool {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

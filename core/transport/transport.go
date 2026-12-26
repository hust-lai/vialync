// Package transport wraps the QUIC + Noise transport layer.
//
// Architecture layers:
//
//	Application layer → SecureConn.Read/Write (transparent encrypt/decrypt)
//	Encryption layer  → Noise Protocol (end-to-end encryption, undecryptable by the Relay)
//	Transport layer   → QUIC (multiplexing / congestion control / built-in TLS 1.3)
//	Network layer     → UDP
//
// Handshake modes:
//   - Agent ↔ CLI data channels use Noise XX (mutual static-key authentication, eliminates MITM)
//   - Control Plane connections use Noise XX with the server authenticated by a root-signed identity
//     certificate, or (self-hosted fallback) a TOFU pin of its static key; see cpverify.go
//   - Relay connections use Noise NN (the Relay only forwards byte streams; QUIC TLS encrypts the hop)
//
// Usage:
//
//	// Server (Agent data channel, XX mode)
//	ln, _ := transport.Listen(":4242", tlsConf, identity.Keypair)
//	conn, _ := ln.Accept()  // completes the Noise XX handshake automatically
//	conn.Write([]byte("hello"))
//
//	// Client (connects to the Control Plane, XX + certificate/TOFU)
//	conn, _ := transport.Dial(ctx, "addr:4242", tlsConf)
//	conn.Read(buf)
package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/flynn/noise"
	"github.com/quic-go/quic-go"

	"github.com/hust-lai/vialync/core/sessionid"
)

// maxMessageSize caps the maximum length of a single encrypted message (including the 16-byte Noise auth
// tag). 65535 is the maximum of a uint16; frame lengths are represented with 2 bytes.
const maxMessageSize = 65535

// ErrAcceptStream marks a CONNECTION-level failure: a single accepted QUIC connection never opened its first
// stream (peer vanished, stayed idle past the handshake budget, or opened a malformed stream). The underlying
// connection has already been closed by the time this error is returned.
//
// Accept loops MUST treat this as "this one peer failed" and keep serving other peers. Only an error that is not
// (and does not wrap) ErrAcceptStream indicates the listener itself is unhealthy.
var ErrAcceptStream = errors.New("accept stream failed")

// relayPongTimeout is the maximum time to wait for a relay Pong response (P1-F4). If nothing arrives within
// this timeout the peer is judged unreachable/abnormal and fails immediately, so a probe goroutine is never
// blocked forever.
const relayPongTimeout = 3 * time.Second

// quicConfig is the shared QUIC configuration.
// KeepAlivePeriod(10s) < MaxIdleTimeout(5m), so PING frames are sent periodically to keep the NAT UDP
// mapping alive, preventing the connection from being closed by an idle timeout within the heartbeat
// interval (30s).
// HandshakeIdleTimeout is raised from quic-go's 5s default: a P2P handshake towards a LAN candidate has to
// survive lossy Wi-Fi and a peer that is still walking its candidate list. With 5s the client aborted the
// handshake just before the peer answered, which surfaces as "direct failed, falling back to relay".
var quicConfig = &quic.Config{
	KeepAlivePeriod:      10 * time.Second,
	MaxIdleTimeout:       5 * time.Minute,
	HandshakeIdleTimeout: 15 * time.Second,
}

// Listener accepts connections; Accept returns an encrypted connection that has completed the Noise
// handshake.
//
// The handshake mode is decided by localStatic:
//   - localStatic has a private key set → Noise XX mode (mutual identity authentication, for the Agent data channel and the Control Plane)
//   - localStatic is empty → Noise NN mode (no identity authentication, for the Relay)
//
// Accept is CONCURRENCY-HARDENED (AGENT-P1-05): a single QUIC accept loop hands every accepted connection to a
// bounded worker that performs "wait for first stream + Noise handshake" under an absolute budget. A peer that
// connects and then stays silent (or dribbles bytes) therefore occupies only one bounded slot, never the whole
// listener; a legitimate client keeps being accepted while slow handshakes are still in progress.
type Listener struct {
	quicListener *quic.Listener
	localStatic  noise.DHKey // our static keypair (empty means NN mode)
	// payload is attached to our Noise XX handshake message (msg2) so the peer can authenticate us.
	// The Control Plane uses it to present its root-signed identity certificate. Set it before the
	// Accept loop starts (see SetHandshakePayload).
	payload []byte

	// maxHandshakes bounds concurrent in-flight handshakes (global hard cap); perIPHandshakes bounds one
	// source (IPv4 address / IPv6 /64). Over-cap connections are closed immediately instead of queuing.
	maxHandshakes   int
	perIPHandshakes int
	handshakeBudget time.Duration

	startOnce sync.Once
	closeOnce sync.Once
	// lifeMu guards the lifecycle fields below against a Close that races the first Accept (which lazily
	// starts the accept loop).
	lifeMu   sync.Mutex
	closed   bool
	started  bool
	ctx      context.Context
	cancel   context.CancelFunc
	results  chan acceptResult
	loopDone chan struct{}
	wg       sync.WaitGroup
	sem      chan struct{}
	mode     acceptMode

	ipMu    sync.Mutex
	ipSlots map[string]int
}

// Default handshake admission limits (AGENT-P1-05).
const (
	defaultMaxHandshakes   = 256
	defaultPerIPHandshakes = 16
	defaultHandshakeBudget = 20 * time.Second
)

// acceptMode selects what the listener hands to its caller. Mixing modes on one listener is not supported.
type acceptMode int

const (
	// modeSecure performs the Noise handshake before returning (Accept).
	modeSecure acceptMode = iota
	// modeRawStream returns the first stream without a handshake (AcceptRaw; relay sessions).
	modeRawStream
	// modeRawConn returns the connection before the peer opens a stream (AcceptConn; relay admission, P2-08).
	modeRawConn
)

// acceptResult is one completed accept attempt: either a usable stream/connection or a per-connection error
// (which the caller should log and continue past, exactly like the old synchronous Accept).
type acceptResult struct {
	sc        *SecureConn
	stream    io.ReadWriteCloser
	conn      *quic.Conn
	addr      net.Addr
	closeFunc func() error
	err       error
}

// discard closes whatever a result carries; used when the result can no longer be delivered (shutdown).
func (r acceptResult) discard() {
	if r.sc != nil {
		_ = r.sc.Close()
		return
	}
	if r.stream != nil {
		_ = r.stream.Close()
	}
	if r.closeFunc != nil {
		_ = r.closeFunc()
	}
	if r.conn != nil {
		_ = r.conn.CloseWithError(1, "discarded")
	}
}

// SetHandshakePayload sets the payload our XX handshake carries (the Control Plane's identity
// certificate). Call it before Accept starts: the CP sets it during startup, before Run() begins
// accepting connections, so no synchronization is needed. (The accept loop is started lazily by the first
// Accept/AcceptRaw call, so this remains true with the concurrent accept loop.)
func (l *Listener) SetHandshakePayload(p []byte) { l.payload = p }

// Addr returns the listen address.
func (l *Listener) Addr() net.Addr {
	return l.quicListener.Addr()
}

// Close closes the listener. It cancels every in-flight handshake, closes the QUIC listener and waits for the
// accept loop and all handshake workers to return, so no goroutine or connection survives a shutdown.
func (l *Listener) Close() error {
	err := l.quicListener.Close()
	l.closeOnce.Do(func() {
		l.lifeMu.Lock()
		l.closed = true
		cancel := l.cancel
		started := l.started
		l.lifeMu.Unlock()
		if cancel != nil {
			cancel()
		}
		// Only wait when the loop was actually started; lifeMu guarantees its wg.Add(1) already happened.
		if started {
			l.wg.Wait()
		}
	})
	return err
}

// start launches the single accept loop exactly once. mode is that of the first caller (Accept/AcceptRaw/
// AcceptConn); mixing the modes on one listener is not supported.
func (l *Listener) start(mode acceptMode) {
	l.startOnce.Do(func() {
		l.mode = mode
		if l.maxHandshakes <= 0 {
			l.maxHandshakes = defaultMaxHandshakes
		}
		if l.perIPHandshakes <= 0 {
			l.perIPHandshakes = defaultPerIPHandshakes
		}
		if l.handshakeBudget <= 0 {
			l.handshakeBudget = defaultHandshakeBudget
		}
		ctx, cancel := context.WithCancel(context.Background())
		l.results = make(chan acceptResult, l.maxHandshakes)
		l.loopDone = make(chan struct{})
		l.sem = make(chan struct{}, l.maxHandshakes)
		l.ipSlots = make(map[string]int)
		// Publish the lifecycle handles and register the loop under lifeMu, so a Close that races this first
		// Accept either sees started=true (and may safely Wait for the registered loop) or sees closed=true
		// before the loop is registered (and the loop is then not started at all).
		l.lifeMu.Lock()
		l.ctx, l.cancel = ctx, cancel
		alreadyClosed := l.closed
		if !alreadyClosed {
			l.wg.Add(1)
			l.started = true
		}
		l.lifeMu.Unlock()
		if alreadyClosed {
			cancel()
			return
		}
		go l.acceptLoop()
	})
}

// acceptLoop is the SINGLE goroutine that calls the QUIC listener. It never blocks on a peer: each connection
// is admitted against the global/per-source caps and handed to a worker.
//
// The results channel is intentionally NOT closed here: handshake workers may still be delivering results
// when the loop exits, and closing it under them would panic ("send on closed channel"). loopDone tells
// waiters that no NEW results will be produced.
func (l *Listener) acceptLoop() {
	defer l.wg.Done()
	defer close(l.loopDone)
	for {
		qconn, err := l.quicListener.Accept(l.ctx)
		if err != nil {
			// Listener-level failure (or our own Close): report it once and stop accepting new connections.
			select {
			case l.results <- acceptResult{err: fmt.Errorf("quic accept: %w", err)}:
			case <-l.ctx.Done():
			}
			return
		}
		key := handshakeIPKey(qconn.RemoteAddr())
		// P2-08: connection-only mode hands the connection over immediately, so the caller can enforce its own
		// admission (source limits, slots) before the peer opens a stream. No core handshake slot is held: the
		// caller owns the connection lifecycle from here.
		if l.mode == modeRawConn {
			res := acceptResult{
				conn:      qconn,
				addr:      qconn.RemoteAddr(),
				closeFunc: func() error { return qconn.CloseWithError(0, "bye") },
			}
			select {
			case l.results <- res:
			case <-l.ctx.Done():
				res.discard()
			}
			continue
		}
		if !l.acquireSlot(key) {
			// At capacity: reject this connection immediately instead of letting it consume memory/goroutines.
			_ = qconn.CloseWithError(1, "server busy")
			continue
		}
		l.wg.Add(1)
		go func(q *quic.Conn, key string) {
			defer l.wg.Done()
			defer l.releaseSlot(key)
			res := l.establish(q)
			select {
			case l.results <- res:
			case <-l.ctx.Done():
				res.discard()
			}
		}(qconn, key)
	}
}

// acquireSlot reserves one global and one per-source handshake slot. Returns false when either cap is hit.
func (l *Listener) acquireSlot(key string) bool {
	select {
	case l.sem <- struct{}{}:
	default:
		return false
	}
	l.ipMu.Lock()
	n := l.ipSlots[key]
	if n >= l.perIPHandshakes {
		l.ipMu.Unlock()
		<-l.sem
		return false
	}
	l.ipSlots[key] = n + 1
	l.ipMu.Unlock()
	return true
}

// releaseSlot returns a handshake slot; the per-source entry is removed at zero so the map only holds active
// sources (bounded by the global cap).
func (l *Listener) releaseSlot(key string) {
	<-l.sem
	l.ipMu.Lock()
	if n := l.ipSlots[key]; n <= 1 {
		delete(l.ipSlots, key)
	} else {
		l.ipSlots[key] = n - 1
	}
	l.ipMu.Unlock()
}

// establish performs "first stream + Noise handshake" for one QUIC connection under the absolute budget. The
// AfterFunc closes the connection when the budget or shutdown fires, so a peer that never completes cannot pin
// the worker past the budget.
func (l *Listener) establish(qconn *quic.Conn) acceptResult {
	ctx, cancel := context.WithTimeout(l.ctx, l.handshakeBudget)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = qconn.CloseWithError(1, "handshake timeout") })
	defer stop()

	stream, err := qconn.AcceptStream(ctx)
	if err != nil {
		_ = qconn.CloseWithError(1, "accept stream failed")
		return acceptResult{err: fmt.Errorf("%w: %w", ErrAcceptStream, err)}
	}
	closeFunc := func() error {
		return qconn.CloseWithError(0, "bye")
	}
	if l.mode == modeRawStream {
		return acceptResult{
			stream: stream,
			addr:   qconn.RemoteAddr(),
			closeFunc: func() error {
				stream.Close()
				return qconn.CloseWithError(0, "bye")
			},
		}
	}

	var sc *SecureConn
	if hasStaticKey(l.localStatic) {
		// XX mode: Agent data channel / Control Plane listener, provides our static public key (and the
		// CP's identity certificate payload) for the peer to verify.
		sc, err = doHandshakeXX(stream, qconn.RemoteAddr(), closeFunc, false, xxAuth{
			localStatic: l.localStatic,
			sendPayload: l.payload,
		})
	} else {
		// NN mode: Relay, no identity authentication (QUIC TLS on the transport layer still encrypts)
		sc, err = doHandshakeNN(stream, qconn.RemoteAddr(), closeFunc, false)
	}
	if err != nil {
		stream.Close()
		qconn.CloseWithError(1, "handshake failed")
		return acceptResult{err: fmt.Errorf("noise handshake: %w", err)}
	}
	return acceptResult{sc: sc}
}

// next returns the next completed accept attempt. After the listener has stopped it returns net.ErrClosed.
func (l *Listener) next() (acceptResult, error) {
	// Always drain already-completed results first (including the one fatal-error report from the loop).
	select {
	case r := <-l.results:
		return r, nil
	default:
	}
	select {
	case r := <-l.results:
		return r, nil
	case <-l.loopDone:
		// No new results will be produced. Do not spin: wait for shutdown, then report a closed listener.
		<-l.ctx.Done()
		return acceptResult{}, net.ErrClosed
	case <-l.ctx.Done():
		return acceptResult{}, net.ErrClosed
	}
}

// Accept accepts a new QUIC connection and automatically completes the Noise handshake.
// Returns a SecureConn after a successful handshake, or an error on failure.
func (l *Listener) Accept() (*SecureConn, error) {
	l.start(modeSecure)
	for {
		res, err := l.next()
		if err != nil {
			return nil, err
		}
		if res.err != nil {
			return nil, res.err
		}
		if res.sc != nil {
			return res.sc, nil
		}
		// A raw result cannot arrive on a non-raw listener; treat it as a protocol error rather than leaking it.
		res.discard()
		return nil, errors.New("unexpected raw accept result")
	}
}

// AcceptRaw accepts a QUIC connection and returns the raw stream (no Noise handshake).
// Used for the Relay service: the Relay only forwards byte streams and does not participate in the Noise
// handshake.
func (l *Listener) AcceptRaw() (io.ReadWriteCloser, net.Addr, func() error, error) {
	l.start(modeRawStream)
	res, err := l.next()
	if err != nil {
		return nil, nil, nil, err
	}
	if res.err != nil {
		return nil, nil, nil, res.err
	}
	if res.stream == nil {
		res.discard()
		return nil, nil, nil, errors.New("unexpected encrypted accept result")
	}
	return res.stream, res.addr, res.closeFunc, nil
}

// RawConn is an accepted QUIC connection that has not been admitted to a stream yet (P2-08). The caller can
// apply source/slot admission decisions against RemoteAddr before waiting for the first stream, so a peer
// that completes the QUIC handshake but never opens a stream consumes no caller-side goroutine or slot until
// admission (and its first-stream wait is bounded by the ctx passed to AcceptStream).
type RawConn struct {
	qconn     *quic.Conn
	addr      net.Addr
	closeOnce sync.Once
}

// RemoteAddr returns the peer address of the accepted connection.
func (c *RawConn) RemoteAddr() net.Addr { return c.addr }

// Close fully closes the connection (and any accepted stream).
func (c *RawConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		err = c.qconn.CloseWithError(0, "bye")
	})
	return err
}

// AcceptStream waits for the peer's first stream. The wait is bounded by ctx; on timeout/cancellation (or any
// stream-accept failure) the connection is closed, because a relay session without its first frame is
// unusable. The returned closeFunc closes the stream and then the connection.
func (c *RawConn) AcceptStream(ctx context.Context) (io.ReadWriteCloser, net.Addr, func() error, error) {
	stream, err := c.qconn.AcceptStream(ctx)
	if err != nil {
		_ = c.qconn.CloseWithError(1, "accept stream failed")
		return nil, nil, nil, fmt.Errorf("%w: %w", ErrAcceptStream, err)
	}
	closeFunc := func() error {
		stream.Close()
		return c.qconn.CloseWithError(0, "bye")
	}
	return stream, c.addr, closeFunc, nil
}

// AcceptConn accepts a QUIC connection WITHOUT waiting for its first stream (P2-08). Used by the relay to
// apply its own per-IP/global admission before the peer can consume a stream-wait slot.
func (l *Listener) AcceptConn() (*RawConn, error) {
	l.start(modeRawConn)
	for {
		res, err := l.next()
		if err != nil {
			return nil, err
		}
		if res.err != nil {
			return nil, res.err
		}
		if res.conn != nil {
			return &RawConn{qconn: res.conn, addr: res.addr}, nil
		}
		res.discard()
		return nil, errors.New("unexpected accept result")
	}
}

// handshakeIPKey normalizes a peer address for per-source handshake accounting: IPv4 as-is and IPv6 masked to
// its /64, so a host that rotates addresses inside one /64 cannot bypass the per-source budget.
func handshakeIPKey(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return host
	}
	if v4 := ip.To4(); v4 != nil {
		return "v4:" + v4.String()
	}
	return "v6:" + ip.Mask(net.CIDRMask(64, 128)).String()
}

// Listen listens for QUIC connections on the given address.
// tlsConf provides QUIC transport-layer encryption (may be self-signed; end-to-end security is guaranteed
// by Noise). localStatic is our Noise static keypair: setting it uses XX mode (identity authentication);
// leaving it empty (zero value) uses NN mode (no identity authentication, for the Relay).
func Listen(addr string, tlsConf *tls.Config, localStatic noise.DHKey) (*Listener, error) {
	ql, err := quic.ListenAddr(addr, tlsConf, quicConfig)
	if err != nil {
		return nil, fmt.Errorf("quic listen: %w", err)
	}
	return newListener(ql, localStatic), nil
}

// newListener applies the handshake-admission defaults to a freshly created QUIC listener.
func newListener(ql *quic.Listener, localStatic noise.DHKey) *Listener {
	return &Listener{
		quicListener:    ql,
		localStatic:     localStatic,
		maxHandshakes:   defaultMaxHandshakes,
		perIPHandshakes: defaultPerIPHandshakes,
		handshakeBudget: defaultHandshakeBudget,
	}
}

// ListenOnConn listens for QUIC on an existing UDP connection.
// Used for P2P hole punching: the same conn first does STUN, then listens for QUIC, keeping the port
// consistent. localStatic means the same as in Listen.
func ListenOnConn(conn net.PacketConn, tlsConf *tls.Config, localStatic noise.DHKey) (*Listener, net.PacketConn, error) {
	ql, err := quic.Listen(conn, tlsConf, quicConfig)
	if err != nil {
		return nil, nil, fmt.Errorf("quic listen on conn: %w", err)
	}
	return newListener(ql, localStatic), conn, nil
}

// Dial dials the Control Plane, automatically completing a QUIC connection + Noise XX handshake.
// The Control Plane is authenticated to the client by its Noise static key: either a certificate signed
// by a built-in root, or (self-hosted) a TOFU pin; see cpverify.go. The returned SecureConn can
// Read/Write encrypted data directly.
func Dial(ctx context.Context, addr string, tlsConf *tls.Config) (*SecureConn, error) {
	return DialWithIdentity(ctx, addr, tlsConf, controlLocalStatic())
}

// DialWithIdentity is Dial with an explicit Noise static keypair for this side of the handshake.
//
// Callers that must be recognizable by the control plane (an agent registering a device) should pass the same
// identity whose PUBLIC key they report in DEVICE_REGISTER: the CP then verifies that the reported key really
// belongs to the connection that completed the handshake, instead of trusting a self-asserted value.
func DialWithIdentity(ctx context.Context, addr string, tlsConf *tls.Config, localStatic noise.DHKey) (*SecureConn, error) {
	return dialQUICWithPolicy(ctx, addr, tlsConf, localStatic, CPIdentityPolicy{})
}

// DialWithPolicy is DialWithIdentity with an explicit Control Plane identity policy (RELAY-P1-13).
// A call fails before dialing when the policy itself is malformed (e.g. a pin of the wrong length,
// or the insecure break-glass against a non-loopback CP).
func DialWithPolicy(ctx context.Context, addr string, tlsConf *tls.Config, localStatic noise.DHKey, policy CPIdentityPolicy) (*SecureConn, error) {
	if err := policy.Validate(addr); err != nil {
		return nil, err
	}
	return dialQUICWithPolicy(ctx, addr, tlsConf, localStatic, policy)
}

// dialQUICWithPolicy performs the QUIC + Noise XX dial, verifying the responder with policy.
func dialQUICWithPolicy(ctx context.Context, addr string, tlsConf *tls.Config, localStatic noise.DHKey, policy CPIdentityPolicy) (*SecureConn, error) {
	// 1. Establish the QUIC connection. Resolve the host to a literal IP first so a slow-DNS network (A
	// available fast but AAAA hanging) can't stall the dial; the pin key below stays keyed on the ORIGINAL
	// hostname so existing TOFU anchors are unchanged.
	dialAddr, err := resolveHostToDialAddr(ctx, addr)
	if err != nil {
		return nil, err
	}
	qconn, err := quic.DialAddr(ctx, dialAddr, tlsConf, quicConfig)
	if err != nil {
		return nil, fmt.Errorf("quic dial: %w", err)
	}

	// 2. Open a QUIC stream
	stream, err := qconn.OpenStreamSync(ctx)
	if err != nil {
		qconn.CloseWithError(1, "open stream failed")
		return nil, fmt.Errorf("stream open: %w", err)
	}

	closeFunc := func() error {
		return qconn.CloseWithError(0, "bye")
	}

	// 3. Do the Noise XX handshake on the stream (as Initiator), authenticating the server's static key
	// and its root-signed identity certificate. Verification runs before msg3 is sent, so an impostor
	// never gets a completed handshake.
	host := cpHostKey(addr)
	sc, err := doHandshakeXX(stream, qconn.RemoteAddr(), closeFunc, true, xxAuth{
		localStatic: localStatic,
		verifyPeerPayload: func(peerStatic, payload []byte) error {
			return policy.verify(host, peerStatic, payload)
		},
	})
	if err != nil {
		stream.Close()
		qconn.CloseWithError(1, "handshake failed")
		return nil, fmt.Errorf("noise handshake: %w", err)
	}

	return sc, nil
}

// dialTimeout bounds a single Control Plane dial so a black-holed UDP port fails fast instead of hanging (the caller
// may pass its own deadline; only when none is set do we apply this default). Kept short (3s): a genuine TCP
// connect to a reachable front-end completes in well under a second even on lossy international paths, so this
// only ever bites when the path is filtered/black-holed — and there we want to fall through to the next attempt
// QUICKLY, not stall every command for seconds.
const dialTimeout = 3 * time.Second

// DefaultControlDialTimeout exposes the package-level Control Plane dial budget, so callers that drive a
// concurrent race across front-ends can bound the whole race with the same value.
func DefaultControlDialTimeout() time.Duration { return dialTimeout }

// udpDialTimeout bounds the initial UDP(QUIC) dial attempt (control plane and relay) before falling back to
// TCP. A shorter budget than dialTimeout makes a filtered/black-holed UDP path (e.g. networks that clean new
// UDP sessions) drop to TCP quickly instead of stalling every new connection for seconds, while still
// comfortably covering a normal QUIC handshake (~1-2 RTT). Overridable via VIALYNC_UDP_DIAL_TIMEOUT (Go
// duration, e.g. "1.5s").
var udpDialTimeout = func() time.Duration {
	if v := os.Getenv("VIALYNC_UDP_DIAL_TIMEOUT"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return 2 * time.Second
}()

// DialControlPlane dials the Control Plane with an escalating fallback chain, so a single control link survives as many
// network pathologies as possible on mobile-hotspot/corporate/international paths:
//  1. UDP (QUIC) on the configured address — the default; fastest on normal paths, and the QUIC path we originally
//     designed for (control-plane traffic is small/low-rate)
//  2. UDP (QUIC) on the standard port 443 (throttled ad-hoc ports are often fine at 443)
//  3. TCP on the configured address (Noise XX) — kept as a fallback for paths where QUIC/UDP is filtered
//  4. TCP on the standard port 443
//
// Each attempt is bounded by a short timeout so an unreachable port is revealed quickly.
func DialControlPlane(ctx context.Context, addr string, tlsConf *tls.Config) (*SecureConn, error) {
	return DialControlPlaneWithPolicy(ctx, addr, tlsConf, CPIdentityPolicy{})
}

// DialControlPlaneWithPolicy is DialControlPlane with an explicit Control Plane identity policy. It is
// used by the relay reporting link, which must not fall back to trust-on-first-use (RELAY-P1-13).
func DialControlPlaneWithPolicy(ctx context.Context, addr string, tlsConf *tls.Config, policy CPIdentityPolicy) (*SecureConn, error) {
	if err := policy.Validate(addr); err != nil {
		return nil, err
	}
	host, port, perr := net.SplitHostPort(addr)
	if perr != nil {
		return nil, fmt.Errorf("control plane address must include port: %s", addr)
	}
	primary443 := port == "443"

	// 1) UDP (QUIC) tries get a short shared budget (udpDialTimeout) so a filtered/black-holed UDP path falls
	// through to TCP quickly; racing the configured port and 443 means the whole UDP stage costs at most one
	// udpDialTimeout instead of two.
	udpTargets := []string{addr}
	if !primary443 {
		udpTargets = append(udpTargets, net.JoinHostPort(host, "443"))
	}
	// UDP (QUIC) stage MUST be capped at its own short udpDialTimeout REGARDLESS of whether the outer ctx
	// already carries a deadline. If we reused the outer ctx here, a caller that wrapped us in a bounded
	// context (dialControlPlaneWithFallback) would let a black-holed UDP path burn the ENTIRE outer budget inside
	// the QUIC dial, leaving the TCP fallback below zero wall-clock — even when the TCP port is instantly
	// reachable (`nc` succeeds). The 2s cap guarantees a filtered/black-holed UDP path drops to TCP quickly.
	udpCtx, uc := context.WithTimeout(ctx, udpDialTimeout)
	defer uc()
	c, uerr := dialQUICRace(udpCtx, udpTargets, tlsConf, policy)
	if c != nil {
		return c, nil
	}

	// 2) TCP on the configured port (Noise XX) and on 443, raced under a single shared budget. Racing the two
	// (instead of dialing back-to-back) means a network that silently drops SYN — no RST, so the connect blocks
	// until its timeout — fails the TCP stage in ONE dialTimeout instead of two.
	tcpTargets := []string{addr}
	if !primary443 {
		tcpTargets = append(tcpTargets, net.JoinHostPort(host, "443"))
	}
	c, terr := dialTCPControlRace(ctx, tcpTargets, policy)
	if c != nil {
		return c, nil
	}
	// Surface the REAL underlying per-stage errors (UDP QUIC dial vs TCP connect + Noise handshake + TOFU pin),
	// not a flat "unreachable". Without this, a caller that races several front-ends cannot tell whether the
	// path was UDP-black-holed, TCP-filtered, or failed the Noise/pin handshake — the exact distinction a
	// `vialync doctor`/`vialync devices -v` diagnosis needs to tell user action from fixable server state.
	// multiple %w so errors.Is still finds the underlying sentinels (cpcert.ErrUntrusted, ErrExpired, ...) through
	// this aggregate; callers use that to turn "retired root" into an actionable upgrade hint instead of printing
	// the raw per-stage text.
	return nil, fmt.Errorf("all control-plane front-ends unreachable (udp: %w; tcp: %w)", uerr, terr)
}

// controlDialResult is one finished candidate dial in a control-plane front-end race.
type controlDialResult struct {
	sc  *SecureConn
	err error
}

// drainLosingDials closes connections that complete after the race already picked a winner. Race results sit
// in a buffered channel, so an abandoned successful dial would keep its QUIC/TCP connection — and its socket —
// open for the lifetime of the process (the per-reconnect UDP socket leak observed on the relay).
func drainLosingDials(ch <-chan controlDialResult, remaining int) {
	for i := 0; i < remaining; i++ {
		if r := <-ch; r.sc != nil {
			_ = r.sc.Close()
		}
	}
}

// dialQUICRace dials each QUIC Control Plane target concurrently and returns the first connection that completes,
// or the last error if none succeed. Racing (instead of dialing sequentially) bounds the whole stage at a single
// budget instead of multiplying it by the number of targets. The caller passes a ctx that already carries a
// deadline, so an in-flight losing target is cancelled at that deadline; a loser that finished before the
// winner was chosen is closed by drainLosingDials instead of being abandoned in the result channel.
func dialQUICRace(ctx context.Context, targets []string, tlsConf *tls.Config, policy CPIdentityPolicy) (*SecureConn, error) {
	if len(targets) == 1 {
		return dialQUICWithPolicy(ctx, targets[0], tlsConf, controlLocalStatic(), policy)
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, dialTimeout)
		defer cancel()
	}
	ch := make(chan controlDialResult, len(targets))
	for _, t := range targets {
		t := t
		go func() {
			sc, err := dialQUICWithPolicy(ctx, t, tlsConf, controlLocalStatic(), policy)
			ch <- controlDialResult{sc, err}
		}()
	}
	var lastErr error
	for i := 0; i < len(targets); i++ {
		r := <-ch
		if r.sc != nil {
			go drainLosingDials(ch, len(targets)-i-1)
			return r.sc, nil
		}
		if r.err != nil {
			lastErr = r.err
		}
	}
	return nil, lastErr
}

// controlProbeTimeout bounds a single candidate's TCP connect during control-plane front-end probing.
const controlProbeTimeout = 2 * time.Second

// PickFastestControlPlane measures the TCP connect RTT to each candidate Control Plane front-end and
// returns the fastest, so a domestic device can route to a domestic gateway over a short stable path
// instead of a long lossy international one. TCP connect RTT is a good proxy for the QUIC/UDP path the
// actual link will use (both traverse the same network path). Candidates are probed concurrently and the
// one with the smallest connect RTT is chosen; if all fail, the first candidate is returned so the
// caller can fall back to DialControlPlane's own multi-level retry on it. probeTimeout bounds each connect.
func PickFastestControlPlane(ctx context.Context, candidates []string, probeTimeout time.Duration) string {
	if len(candidates) == 0 {
		return ""
	}
	type probe struct {
		addr string
		rtt  time.Duration
		ok   bool
	}
	n := len(candidates)
	ch := make(chan probe, n)
	for _, addr := range candidates {
		addr := addr
		go func() {
			start := time.Now()
			// Resolve to a literal IP first so probing doesn't stall on a hanging AAAA lookup (same slow-DNS
			// resilience as the connection path); on resolve failure the candidate is just skipped.
			probeAddr, rerr := resolveHostToDialAddr(ctx, addr)
			d := &net.Dialer{Timeout: probeTimeout}
			if rerr != nil {
				ch <- probe{addr: addr}
				return
			}
			conn, err := d.DialContext(ctx, "tcp", probeAddr)
			rtt := time.Since(start)
			if err != nil {
				ch <- probe{addr: addr}
				return
			}
			_ = conn.Close()
			ch <- probe{addr: addr, rtt: rtt, ok: true}
		}()
	}
	best := probe{}
	for i := 0; i < n; i++ {
		p := <-ch
		if !p.ok {
			continue
		}
		if !best.ok || p.rtt < best.rtt {
			best = p
		}
	}
	if best.ok {
		return best.addr
	}
	return candidates[0]
}

// DialTCPControl dials the Control Plane over TCP using the same Noise XX handshake as the QUIC path, so a control link
// can work on paths where QUIC/UDP is too lossy (TCP retransmits + congestion control are far more robust there). Bounded
// by dialTimeout when the caller provided no deadline.
func DialTCPControl(ctx context.Context, addr string) (*SecureConn, error) {
	return dialTCPControlWithPolicy(ctx, addr, CPIdentityPolicy{})
}

// dialTCPControlWithPolicy is DialTCPControl with an explicit Control Plane identity policy.
func dialTCPControlWithPolicy(ctx context.Context, addr string, policy CPIdentityPolicy) (*SecureConn, error) {
	if err := policy.Validate(addr); err != nil {
		return nil, err
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, dialTimeout)
		defer cancel()
	}
	// Resolve to a literal IP first so a slow-DNS (hanging AAAA) network can't stall the connect; the pin
	// below stays keyed on the ORIGINAL hostname to keep existing TOFU anchors valid.
	dialAddr, err := resolveHostToDialAddr(ctx, addr)
	if err != nil {
		return nil, err
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", dialAddr)
	if err != nil {
		return nil, err
	}
	// P1-18 / CP certificate: the Control Plane authenticates itself via Noise XX plus either a
	// root-signed identity certificate or (self-hosted fallback) a TOFU pin. Verification happens before
	// msg3, so a rejected server never sees us authenticate.
	host := cpHostKey(addr)
	sc, err := doHandshakeXX(conn, conn.RemoteAddr(), func() error { return conn.Close() }, true, xxAuth{
		localStatic: controlLocalStatic(),
		verifyPeerPayload: func(peerStatic, payload []byte) error {
			return policy.verify(host, peerStatic, payload)
		},
	})
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("tcp noise handshake: %w", err)
	}
	return sc, nil
}

// dialTCPControlRace dials each TCP Control Plane target concurrently and returns the first connection that
// completes the Noise XX handshake, or the last error if none succeed. Racing the candidates (instead of trying
// them sequentially) caps the cost of a path that silently drops SYN at a single dialTimeout; trying them
// one-by-one would multiply that timeout by the number of candidates. An in-flight loser is bounded by the
// shared ctx deadline; a loser that finished first is closed by drainLosingDials.
func dialTCPControlRace(ctx context.Context, targets []string, policy CPIdentityPolicy) (*SecureConn, error) {
	if len(targets) == 1 {
		return dialTCPControlWithPolicy(ctx, targets[0], policy)
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, dialTimeout)
		defer cancel()
	}
	ch := make(chan controlDialResult, len(targets))
	for _, t := range targets {
		t := t
		go func() {
			sc, err := dialTCPControlWithPolicy(ctx, t, policy)
			ch <- controlDialResult{sc, err}
		}()
	}
	var lastErr error
	for i := 0; i < len(targets); i++ {
		r := <-ch
		if r.sc != nil {
			go drainLosingDials(ch, len(targets)-i-1)
			return r.sc, nil
		}
		if r.err != nil {
			lastErr = r.err
		}
	}
	return nil, lastErr
}

// ControlTCPListener accepts Control Plane connections over TCP with the same Noise XX handshake used over
// QUIC (now authenticating the server's static key, P1-18), so a single Control Plane can also be reached
// on a TCP port (a fallback for lossy/QUIC-hostile networks).
type ControlTCPListener struct {
	ln          net.Listener
	localStatic noise.DHKey // the Control Plane's static key (XX mode)
	// payload is the Control Plane's identity certificate, attached to msg2 (see Listener.payload).
	payload []byte
}

// SetHandshakePayload sets the payload the responder handshake message carries. Must be called before
// Accept starts.
func (l *ControlTCPListener) SetHandshakePayload(p []byte) { l.payload = p }

// ListenTCPControl listens for Control Plane connections on addr over TCP (Noise XX mode).
func ListenTCPControl(addr string, localStatic noise.DHKey) (*ControlTCPListener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return &ControlTCPListener{ln: ln, localStatic: localStatic}, nil
}

// Addr returns the listener address.
func (l *ControlTCPListener) Addr() net.Addr { return l.ln.Addr() }

// Close stops the listener.
func (l *ControlTCPListener) Close() error { return l.ln.Close() }

// Accept accepts one TCP connection and runs the Noise XX handshake (responder) on it, returning the encrypted stream.
func (l *ControlTCPListener) Accept() (*SecureConn, error) {
	conn, err := l.ln.Accept()
	if err != nil {
		return nil, err
	}
	sc, err := doHandshakeXX(conn, conn.RemoteAddr(), func() error { return conn.Close() }, false, xxAuth{
		localStatic: l.localStatic,
		sendPayload: l.payload,
	})
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("tcp noise handshake: %w", err)
	}
	return sc, nil
}

// DialP2P initiates a QUIC connection over an existing UDP connection, for the P2P hole-punch scenario.
// conn is the UDP socket used for hole punching (shared with STUN, so the port stays consistent).
// remoteAddr is the peer address (a reflexive or local address). localStatic is the CLI's Noise static
// keypair (XX-mode identity authentication). expectedPeerStatic is the expected Agent static public key
// (obtained from the CP; verified after the handshake to eliminate MITM).
func DialP2P(ctx context.Context, conn net.PacketConn, remoteAddr net.Addr, tlsConf *tls.Config, localStatic noise.DHKey, expectedPeerStatic []byte) (*SecureConn, error) {
	// 1. Initiate the QUIC connection over the existing conn
	qconn, err := quic.Dial(ctx, conn, remoteAddr, tlsConf, quicConfig)
	if err != nil {
		return nil, fmt.Errorf("quic p2p dial: %w", err)
	}

	// 2. Open a QUIC stream
	stream, err := qconn.OpenStreamSync(ctx)
	if err != nil {
		qconn.CloseWithError(1, "open stream failed")
		return nil, fmt.Errorf("stream open: %w", err)
	}

	// 3. Do the Noise XX handshake on the stream (as Initiator), verifying the Agent static public key
	sc, err := doHandshakeXX(stream, qconn.RemoteAddr(), func() error {
		return qconn.CloseWithError(0, "bye")
	}, true, xxAuth{
		localStatic:        localStatic,
		expectedPeerStatic: expectedPeerStatic,
	})
	if err != nil {
		stream.Close()
		qconn.CloseWithError(1, "handshake failed")
		return nil, fmt.Errorf("noise handshake: %w", err)
	}

	return sc, nil
}

// ResolveRelayHint splits a CP-delivered relay hint into the actual dial address, the relay identity bound
// into the signed ticket, and the optional join token. The dial address may replace a co-located DNS name
// with the CP connection's remote IP; ticketRelay deliberately retains the original host:port. V2 tickets
// are issued for that public relay name, and validating them against the IP dial target would reject every
// hostname-based relay after the DNS-acceleration rewrite. Callers must pass ticketRelay, not dialAddr, to
// relayticket.Ticket.ValidateLocalBinding.
func ResolveRelayHint(hint string, cpConn *SecureConn) (dialAddr, ticketRelay, joinToken string) {
	relayAddr, joinToken := sessionid.SplitRelayHint(hint)
	return ReplaceHostWithConnAddr(relayAddr, cpConn), relayAddr, joinToken
}

// ReplaceHostWithConnAddr replaces the host part of addr with the remote IP of the established connection.
//
// Used for the Relay scenario: the CP and Relay are deployed on the same server (the same process), the
// client (CLI/Agent) has already connected to the CP (remote IP known), so when connecting to the Relay we
// can reuse that IP to avoid domain name resolution. This sidesteps connection failures caused by slow or
// dead DNS (e.g. systemd-resolved's slow upstream after a WiFi switch).
//
// addr has the form "host:port" (e.g. "vialync.cn:4243"); only the host is replaced, the port is kept.
// When conn cannot provide a valid IP or addr is invalid, addr is returned unchanged (falling back to DNS).
func ReplaceHostWithConnAddr(addr string, conn *SecureConn) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return addr
	}
	// The host is already an IP literal (e.g. self-hosted relay 203.0.113.10:4243): there is no need and
	// it must not be overwritten with the CP's IP. Because the CP and a self-hosted relay may not be on the
	// same machine, replacing would mispoint the relay at the CP's IP, causing the client to connect to the
	// wrong address / fail to connect (the self-hosted relay side sees no connection logs at all). Only a
	// domain host needs the DNS acceleration.
	if net.ParseIP(host) != nil {
		return addr
	}
	if conn == nil {
		return addr
	}
	remote := conn.RemoteAddr()
	if remote == nil {
		return addr
	}

	var ip string
	switch v := remote.(type) {
	case *net.UDPAddr:
		ip = v.IP.String()
	case *net.TCPAddr:
		ip = v.IP.String()
	default:
		return addr
	}

	// Filter invalid IPs (wildcard/empty), otherwise fall back to domain resolution
	if ip == "" || ip == "0.0.0.0" || ip == "::" {
		return addr
	}
	return net.JoinHostPort(ip, port)
}

// DialRelay dials the Relay server, returning the raw stream (no Noise handshake).
// The caller performs the end-to-end Noise handshake on the returned stream; the Relay only forwards byte
// streams.
func DialRelay(ctx context.Context, addr string, tlsConf *tls.Config) (io.ReadWriteCloser, net.Addr, func() error, error) {
	dialAddr, err := resolveHostToDialAddr(ctx, addr)
	if err != nil {
		return nil, nil, nil, err
	}
	qconn, err := quic.DialAddr(ctx, dialAddr, tlsConf, quicConfig)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("quic dial relay: %w", err)
	}
	stream, err := qconn.OpenStreamSync(ctx)
	if err != nil {
		qconn.CloseWithError(1, "open stream failed")
		return nil, nil, nil, fmt.Errorf("stream open: %w", err)
	}
	closeFunc := func() error {
		stream.Close()
		return qconn.CloseWithError(0, "bye")
	}
	return stream, qconn.RemoteAddr(), closeFunc, nil
}

// DialRelayTCP dials the Relay server over TCP, returning a raw net.Conn (no Noise handshake, same byte
// semantics as the QUIC stream returned by DialRelay). The caller performs the end-to-end Noise handshake
// on it; the Relay only forwards byte streams. No TLS is needed here — end-to-end confidentiality is
// guaranteed by the Noise XX handshake layered on top, and the two-byte frame-length framing of the
// sessionid/noise layers is byte-stream agnostic. Provides a TCP fallback when QUIC/UDP traffic is
// filtered (e.g. "new UDP sessions" being cleaned on some networks), mirroring the control-plane's
// UDP→TCP upgrade.
func DialRelayTCP(ctx context.Context, addr string, tlsConf *tls.Config) (io.ReadWriteCloser, net.Addr, func() error, error) {
	dialAddr, err := resolveHostToDialAddr(ctx, addr)
	if err != nil {
		return nil, nil, nil, err
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", dialAddr)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("tcp dial relay: %w", err)
	}
	// Keep the TCP connection alive across idle gaps (e.g. interactive ssh between keystrokes) so an
	// ISP/operator NAT doesn't drop a silent connection. The relay's own idle-timeout watchdog still
	// bounds the session lifetime independently.
	if tc, ok := conn.(*net.TCPConn); ok {
		tc.SetKeepAlive(true)
		tc.SetKeepAlivePeriod(30 * time.Second)
	}
	// RELAY-P1-03: the TCP fallback is TLS too, sharing the identical SPKI pin as QUIC, so falling back from
	// UDP to TCP never downgrades to plaintext or to an unpinned peer.
	cfg := tlsConf
	if cfg == nil {
		cfg = GenerateClientTLSConfig()
	}
	if cfg.ServerName == "" {
		cfg = cfg.Clone()
		cfg.ServerName = tcpServerName(dialAddr)
	}
	tlsConn := tls.Client(conn, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, nil, nil, fmt.Errorf("tls handshake relay: %w", err)
	}
	return tlsConn, tlsConn.RemoteAddr(), func() error { return tlsConn.Close() }, nil
}

// DialRelayWithFallback dials the Relay server, trying UDP (QUIC) first and upgrading to TCP when the
// QUIC path is unreachable/black-holed. Same return contract as DialRelay. The UDP attempt is bounded by the
// short udpDialTimeout budget so a black-holed QUIC dial can't silently eat the whole outer context budget
// and leave the TCP fallback no time to connect — and so a filtered-UDP path falls to TCP quickly.
func DialRelayWithFallback(ctx context.Context, addr string, tlsConf *tls.Config) (io.ReadWriteCloser, net.Addr, func() error, error) {
	if tlsConf == nil {
		tlsConf = GenerateClientTLSConfig()
	}
	udpCtx, cancel := context.WithTimeout(ctx, udpDialTimeout)
	defer cancel()
	raw, raddr, closeFunc, err := DialRelay(udpCtx, addr, tlsConf)
	if err == nil {
		return raw, raddr, closeFunc, nil
	}
	return DialRelayTCP(ctx, addr, tlsConf)
}

// PingRelay sends a lightweight probe to the relay over UDP (QUIC), measuring the RTT from this end to
// that relay. It reuses DialRelay, writes a Ping frame, and waits for a Pong, using the round-trip time as
// the RTT. The probe is "short-lived and then disconnected": it does not count toward the relay's concurrent
// session quota and does not trigger session matching/reporting. Returns the RTT, or an error if the peer is
// unreachable or times out.
func PingRelay(ctx context.Context, addr string, tlsConf *tls.Config) (time.Duration, error) {
	return pingRelayWithDial(ctx, addr, func(c context.Context, a string) (io.ReadWriteCloser, net.Addr, func() error, error) {
		return DialRelay(c, a, tlsConf)
	})
}

// PingRelayTCP sends a Ping/Pong probe to the relay over TCP (see PingRelay), so RTT routing keeps working
// on paths where QUIC/UDP is filtered. It shares the probe core; only the transport differs.
func PingRelayTCP(ctx context.Context, addr string, tlsConf *tls.Config) (time.Duration, error) {
	return pingRelayWithDial(ctx, addr, func(c context.Context, a string) (io.ReadWriteCloser, net.Addr, func() error, error) {
		return DialRelayTCP(c, a, tlsConf)
	})
}

// pingRelayWithDial is the shared Ping/Pong probe core, parameterized by how the relay is dialed (UDP/QUIC
// or TCP) so a single implementation serves both transports.
func pingRelayWithDial(ctx context.Context, addr string, dial func(context.Context, string) (io.ReadWriteCloser, net.Addr, func() error, error)) (time.Duration, error) {
	rawStream, _, closeFunc, err := dial(ctx, addr)
	if err != nil {
		return 0, err
	}
	defer closeFunc()
	// Watchdog: if the overall probe budget (ctx) fires at any point (during dial, stream open, or pong read),
	// force-close this candidate's connection so its goroutine exits at the budget instead of hanging. This is the
	// hard guarantee that ProbeRelays returns within its deadline even if a particular quic dial never honors ctx.
	stopWatch := context.AfterFunc(ctx, func() { _ = closeFunc() })
	defer stopWatch()

	nonce := fmt.Sprintf("%d", time.Now().UnixNano())
	if err := sessionid.WritePing(rawStream, nonce); err != nil {
		return 0, fmt.Errorf("relay ping write: %w", err)
	}

	start := time.Now()
	// Treat receiving the complete Pong frame as the RTT mark (reconciling the nonce is up to the upper layer;
	// here we only need to confirm arrival). Bound the wait to the earlier of the fixed 3s pong timeout and the
	// remaining overall probe budget (ctx) — otherwise a black-holed/unreachable relay (e.g. an overseas node that
	// accepts the TLS handshake but never returns a Pong over a lossy mobile link) blocks its probe goroutine until
	// relayPongTimeout, and because ProbeRelays wg.Wait()s for ALL candidates, it drags the whole probe to seconds.
	// That makes the Agent's RTT report arrive far past the CP's auto-routing wait window, forcing a degrade to the
	// static relay. Binding to the ctx deadline makes every candidate exit at roughly the probe budget, so the report
	// is emitted within budget and inside the CP's window.
	deadline := time.Now().Add(relayPongTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	clear := setHandshakeDeadline(rawStream, time.Until(deadline))
	_, err = sessionid.ReadPong(rawStream)
	clear()
	if err != nil {
		return 0, fmt.Errorf("relay ping read: %w", err)
	}
	return time.Since(start), nil
}

// ProbeRelays probes the RTT of several candidate relays in parallel, returning a addr → RTT (reachable)
// mapping. addr has the form "ip:port" (pure probing needs no join token). Candidates that fail or time out
// are not included in the result. probeTimeout is the overall probe budget (each candidate shares this
// context).
func ProbeRelays(candidates []string, probeTimeout time.Duration, pins map[string][]byte) map[string]time.Duration {
	result := make(map[string]time.Duration)
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()

	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	for _, addr := range candidates {
		wg.Add(1)
		go func(addr string) {
			defer wg.Done()
			// Try UDP (QUIC) first, then fall back to TCP on the same port so RTT routing still works on
			// QUIC-filtered paths; the first reachable transport reports the candidate's RTT.
			tlsConf := ClientTLSConfigWithPin(pins[addr])
			rtt, err := PingRelay(ctx, addr, tlsConf)
			if err != nil {
				rtt, err = PingRelayTCP(ctx, addr, tlsConf)
			}
			if err == nil {
				mu.Lock()
				result[addr] = rtt
				mu.Unlock()
			}
		}(addr)
	}
	wg.Wait()
	return result
}

// probeRelayResult is one candidate probe outcome delivered by ProbeRelaysStream.
type probeRelayResult struct {
	Addr string
	RTT  time.Duration
}

// ProbeRelaysStream probes the RTT of several candidate relays in parallel, delivering each reachable result on the
// returned channel as soon as ITS OWN probe completes — it does NOT wait for all candidates like ProbeRelays does. This
// lets the caller report a fast candidate's RTT immediately instead of being held up by a slow/unreachable peer.
// The channel is closed once every candidate probe has finished (reachable or not), so the caller can range over it.
// addr has the form "ip:port" (pure probing needs no join token); probeTimeout bounds the WHOLE probe (each candidate
// shares the context and is force-exited at the deadline via the watchdog in PingRelay).
func ProbeRelaysStream(candidates []string, probeTimeout time.Duration, pins map[string][]byte) <-chan probeRelayResult {
	ch := make(chan probeRelayResult, len(candidates)*2)
	if len(candidates) == 0 {
		close(ch)
		return ch
	}
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	go func() {
		defer cancel()
		var wg sync.WaitGroup
		for _, addr := range candidates {
			wg.Add(1)
			go func(addr string) {
				defer wg.Done()
				// UDP (QUIC) first, then TCP fallback on the same port (see ProbeRelays).
				tlsConf := ClientTLSConfigWithPin(pins[addr])
				rtt, err := PingRelay(ctx, addr, tlsConf)
				if err != nil {
					rtt, err = PingRelayTCP(ctx, addr, tlsConf)
				}
				if err == nil {
					ch <- probeRelayResult{Addr: addr, RTT: rtt}
				}
			}(addr)
		}
		wg.Wait()
		close(ch)
	}()
	return ch
}

// HandshakeAsInitiator performs a Noise XX handshake as Initiator on an existing stream.
// Used in Relay mode: the CLI does an end-to-end XX handshake with the Agent over the relay-forwarded
// stream. localStatic is the CLI's static keypair; expectedPeerStatic is the expected Agent public key
// (eliminates MITM).
func HandshakeAsInitiator(stream io.ReadWriteCloser, remoteAddr net.Addr, closeFunc func() error, localStatic noise.DHKey, expectedPeerStatic []byte) (*SecureConn, error) {
	return doHandshakeXX(stream, remoteAddr, closeFunc, true, xxAuth{
		localStatic:        localStatic,
		expectedPeerStatic: expectedPeerStatic,
	})
}

// HandshakeAsResponder performs a Noise XX handshake as Responder on an existing stream.
// Used in Relay mode: the Agent does an end-to-end XX handshake with the CLI over the relay-forwarded
// stream. localStatic is the Agent's static keypair; expectedPeerStatic is the expected CLI public key
// (optional; nil means no verification).
func HandshakeAsResponder(stream io.ReadWriteCloser, remoteAddr net.Addr, closeFunc func() error, localStatic noise.DHKey, expectedPeerStatic []byte) (*SecureConn, error) {
	return doHandshakeXX(stream, remoteAddr, closeFunc, false, xxAuth{
		localStatic:        localStatic,
		expectedPeerStatic: expectedPeerStatic,
	})
}

// PunchHole sends outbound-only UDP hole-punch packets (empty packets) to the candidate addresses, creating
// an outbound mapping on the NAT. It sends over the same conn the QUIC listener uses, keeping the port
// consistent. Each packet is a single byte (not a QUIC frame) that the peer's QUIC Listener drops, but the
// NAT mapping is established.
func PunchHole(conn net.PacketConn, candidates []string) {
	pkt := []byte{0} // single-byte empty packet, not a QUIC frame; the peer drops it
	for _, addr := range candidates {
		udpAddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			continue
		}
		conn.WriteTo(pkt, udpAddr)
	}
}

// LocalAddresses returns all non-loopback IPv4 addresses on this machine (for candidate-address collection).
func LocalAddresses() []string {
	var addrs []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return addrs
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		ipAddrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, ipAddr := range ipAddrs {
			ip := ipFromAddr(ipAddr)
			if ip == nil || ip.IsLoopback() || ip.To4() == nil {
				continue
			}
			addrs = append(addrs, ip.String())
		}
	}
	return addrs
}

// ipFromAddr extracts the IP from a net.Addr.
func ipFromAddr(addr net.Addr) net.IP {
	switch v := addr.(type) {
	case *net.IPNet:
		return v.IP
	case *net.IPAddr:
		return v.IP
	}
	return nil
}

// PrimaryLANIP returns the LAN IPv4 of the machine's default-route interface (for the controlled end to
// report as a "LAN direct-connect candidate").
//
// Principle: make a UDP connect to a public address (no packets actually sent, merely letting the kernel
// choose a route); the kernel-returned local address is the IP of the default outbound interface — which is
// exactly the address a same-subnet CLI can use to reach this machine directly. Returns an empty string when
// there is no external network / no IPv4 (the caller keeps its current behavior and falls back to
// reflexive-address-only hole punching).
func PrimaryLANIP() string {
	conn, err := net.Dial("udp", "8.8.8.8:53")
	if err != nil {
		return ""
	}
	defer conn.Close()
	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || addr.IP.IsLoopback() || addr.IP.To4() == nil {
		return ""
	}
	return addr.IP.String()
}

// doHandshakeXX performs a Noise XX handshake on any stream (mutual identity authentication).
//
// XX mode flow (3 messages):
//
//	Initiator → Responder:  msg1 (e)               initiator's ephemeral public key
//	Responder → Initiator:  msg2 (e, ee, s, es)    responder ephemeral key + DH + responder static public key (encrypted)
//	Initiator → Responder:  msg3 (s, se)           initiator static public key (encrypted) + DH
//
// After the handshake both sides derive a symmetric encryption key (ChaCha20-Poly1305).
// localStatic is our static keypair (required). expectedPeerStatic is the expected peer static public key
// (optional; nil means no verification). After the handshake, the peer's actual public key is verified
// against expectedPeerStatic; a mismatch fails (eliminates MITM risk).
func setHandshakeDeadline(stream io.ReadWriteCloser, d time.Duration) (clear func()) {
	if s, ok := stream.(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = s.SetReadDeadline(time.Now().Add(d))
		return func() { _ = s.SetReadDeadline(time.Time{}) }
	}
	return func() {}
}

// setWriteDeadline is the write-side counterpart of setHandshakeDeadline: a no-op on transports that
// expose no write deadline (e.g. an in-process pipe).
func setWriteDeadline(stream io.ReadWriteCloser, d time.Duration) (clear func()) {
	if s, ok := stream.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = s.SetWriteDeadline(time.Now().Add(d))
		return func() { _ = s.SetWriteDeadline(time.Time{}) }
	}
	return func() {}
}

// xxAuth carries the identity material for a Noise XX handshake. Only the Control Plane uses the
// payload fields; every other caller (Agent data channel, P2P, relay) leaves them zero.
type xxAuth struct {
	// localStatic is our static keypair (required).
	localStatic noise.DHKey
	// expectedPeerStatic, when non-empty, must equal the peer's static public key.
	expectedPeerStatic []byte
	// sendPayload is attached to the responder's msg2 (the first message that authenticates us). The
	// Control Plane puts its root-signed identity certificate here; Noise encrypts it and binds it to
	// the handshake transcript.
	sendPayload []byte
	// verifyPeerPayload, when non-nil, runs on the initiator right after msg2 is read and BEFORE msg3
	// is sent, with the responder's static public key and the payload it presented. Returning an error
	// aborts the handshake before the initiator authenticates itself.
	verifyPeerPayload func(peerStatic, payload []byte) error
}

// doHandshakeXX performs a Noise XX handshake on an existing stream.
func doHandshakeXX(stream io.ReadWriteCloser, remoteAddr net.Addr, closeFunc func() error, initiator bool, auth xxAuth) (*SecureConn, error) {
	// If the peer does not come to the handshake we must not block forever (readFrame would wait
	// indefinitely); give the handshake a read timeout, cleared after it completes.
	clear := setHandshakeDeadline(stream, 20*time.Second)
	defer clear()
	cs := noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)

	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   cs,
		Pattern:       noise.HandshakeXX,
		Initiator:     initiator,
		Random:        rand.Reader,
		StaticKeypair: auth.localStatic,
	})
	if err != nil {
		return nil, fmt.Errorf("init handshake state: %w", err)
	}

	if initiator {
		// === Initiator: send msg1, receive msg2, send msg3 ===
		// msg1: -> e
		msg1, _, _, err := hs.WriteMessage(nil, nil)
		if err != nil {
			return nil, fmt.Errorf("write msg1: %w", err)
		}
		if err := writeFrame(stream, msg1); err != nil {
			return nil, fmt.Errorf("send msg1: %w", err)
		}

		// msg2: <- e, ee, s, es
		msg2, err := readFrame(stream)
		if err != nil {
			return nil, fmt.Errorf("recv msg2: %w", err)
		}
		payload, _, _, err := hs.ReadMessage(nil, msg2)
		if err != nil {
			return nil, fmt.Errorf("read msg2: %w", err)
		}

		// After msg2 the Initiator has the Responder's (Agent's) static public key and can verify it
		if err := verifyPeerStatic(hs.PeerStatic(), auth.expectedPeerStatic, "responder"); err != nil {
			return nil, err
		}
		// Control Plane identity: verify the certificate BEFORE sending msg3, so a rejected server never
		// gets a completed handshake (and never learns our static key).
		if auth.verifyPeerPayload != nil {
			if err := auth.verifyPeerPayload(hs.PeerStatic(), payload); err != nil {
				return nil, fmt.Errorf("peer identity: %w", err)
			}
		}

		// msg3: -> s, se (handshake complete, keys derived)
		msg3, sendCS, recvCS, err := hs.WriteMessage(nil, nil)
		if err != nil {
			return nil, fmt.Errorf("write msg3: %w", err)
		}
		if err := writeFrame(stream, msg3); err != nil {
			return nil, fmt.Errorf("send msg3: %w", err)
		}

		return &SecureConn{
			stream:     stream,
			closeFunc:  closeFunc,
			sendCS:     sendCS,
			recvCS:     recvCS,
			remoteAddr: remoteAddr,
			peerStatic: hs.PeerStatic(),
		}, nil
	}

	// === Responder: receive msg1, send msg2, receive msg3 ===
	// msg1: -> e
	msg1, err := readFrame(stream)
	if err != nil {
		return nil, fmt.Errorf("recv msg1: %w", err)
	}
	if _, _, _, err := hs.ReadMessage(nil, msg1); err != nil {
		return nil, fmt.Errorf("read msg1: %w", err)
	}

	// msg2: <- e, ee, s, es (send our static public key plus the identity payload to the Initiator)
	msg2, _, _, err := hs.WriteMessage(nil, auth.sendPayload)
	if err != nil {
		return nil, fmt.Errorf("write msg2: %w", err)
	}
	if err := writeFrame(stream, msg2); err != nil {
		return nil, fmt.Errorf("send msg2: %w", err)
	}

	// msg3: -> s, se (handshake complete, keys derived)
	msg3, err := readFrame(stream)
	if err != nil {
		return nil, fmt.Errorf("recv msg3: %w", err)
	}
	_, recvCS, sendCS, err := hs.ReadMessage(nil, msg3)
	if err != nil {
		return nil, fmt.Errorf("read msg3: %w", err)
	}

	// After msg3 the Responder has the Initiator's (CLI) static public key and can verify it
	if err := verifyPeerStatic(hs.PeerStatic(), auth.expectedPeerStatic, "initiator"); err != nil {
		return nil, err
	}

	return &SecureConn{
		stream:     stream,
		closeFunc:  closeFunc,
		sendCS:     sendCS,
		recvCS:     recvCS,
		remoteAddr: remoteAddr,
		peerStatic: hs.PeerStatic(),
	}, nil
}

// doHandshakeNN performs a Noise NN handshake on any stream (no identity authentication).
//
// INTENTIONALLY NARROW: this is only for CP (Control Plane) listener-side connections, which are trusted by
// QUIC TLS 1.3 + the CP pin/store rather than by a Noise identity. Agent↔CLI data channels MUST use XX
// (doHandshakeXX) so the peer static key is authenticated — do not add new call sites for this function.
//
// NN mode flow (2 messages):
//
//	Initiator → Responder:  msg1 (e)       initiator's ephemeral public key
//	Responder → Initiator:  msg2 (e, ee)   responder's ephemeral public key + DH key exchange
func doHandshakeNN(stream io.ReadWriteCloser, remoteAddr net.Addr, closeFunc func() error, initiator bool) (*SecureConn, error) {
	// Same as XX: give the handshake a read timeout so an unresponsive peer cannot block forever.
	clear := setHandshakeDeadline(stream, 20*time.Second)
	defer clear()
	cs := noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)

	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: cs,
		Pattern:     noise.HandshakeNN,
		Initiator:   initiator,
		Random:      rand.Reader,
	})
	if err != nil {
		return nil, fmt.Errorf("init handshake state: %w", err)
	}

	if initiator {
		// === Initiator: send msg1, receive msg2 ===
		msg1, _, _, err := hs.WriteMessage(nil, nil)
		if err != nil {
			return nil, fmt.Errorf("write msg1: %w", err)
		}
		if err := writeFrame(stream, msg1); err != nil {
			return nil, fmt.Errorf("send msg1: %w", err)
		}

		msg2, err := readFrame(stream)
		if err != nil {
			return nil, fmt.Errorf("recv msg2: %w", err)
		}
		_, sendCS, recvCS, err := hs.ReadMessage(nil, msg2)
		if err != nil {
			return nil, fmt.Errorf("read msg2: %w", err)
		}

		return &SecureConn{
			stream:     stream,
			closeFunc:  closeFunc,
			sendCS:     sendCS,
			recvCS:     recvCS,
			remoteAddr: remoteAddr,
		}, nil
	}

	// === Responder: receive msg1, send msg2 ===
	msg1, err := readFrame(stream)
	if err != nil {
		return nil, fmt.Errorf("recv msg1: %w", err)
	}
	if _, _, _, err := hs.ReadMessage(nil, msg1); err != nil {
		return nil, fmt.Errorf("read msg1: %w", err)
	}

	msg2, recvCS, sendCS, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("write msg2: %w", err)
	}
	if err := writeFrame(stream, msg2); err != nil {
		return nil, fmt.Errorf("send msg2: %w", err)
	}

	return &SecureConn{
		stream:     stream,
		closeFunc:  closeFunc,
		sendCS:     sendCS,
		recvCS:     recvCS,
		remoteAddr: remoteAddr,
	}, nil
}

// hasStaticKey reports whether the DHKey contains a private key (used to decide between XX and NN mode).
func hasStaticKey(k noise.DHKey) bool {
	return len(k.Private) > 0
}

// verifyPeerStatic verifies that the peer's actual static public key matches the expected value. A nil/empty
// expected skips verification; this is INTENTIONAL (分层设计), not a vulnerability — Noise XX only establishes
// the encrypted channel, and peer identity is enforced by the upper layer (e.g. the agent's ExpectCLIPubKey for
// the data channel, or the CP's connection-level checks). The QUIC/Session accept (doHandshakeXX with nil
// expected) relies on this. Do NOT change empty-expected to fail-closed: it would reject every legitimate agent
// data-channel accept. role is only used for the error message.
func verifyPeerStatic(actual, expected []byte, role string) error {
	if len(expected) == 0 {
		return nil
	}
	if !bytes.Equal(actual, expected) {
		return fmt.Errorf("%s static key mismatch (possible MITM): got %s, want %s",
			role, Fingerprint(actual), Fingerprint(expected))
	}
	return nil
}

// GenerateSelfSignedTLSConfig generates a self-signed TLS config (for the QUIC transport layer).
// End-to-end security is guaranteed by Noise, so a self-signed certificate is fine.
func GenerateSelfSignedTLSConfig() (*tls.Config, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate tls key: %w", err)
	}
	template := x509.Certificate{SerialNumber: big.NewInt(1)}
	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, pub, priv)
	if err != nil {
		return nil, fmt.Errorf("create tls cert: %w", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{certDER},
			PrivateKey:  priv,
		}},
		NextProtos: []string{"vialync"},
	}, nil
}

// GenerateClientTLSConfig generates a client TLS config (skips certificate verification, for the
// self-signed scenario).
// #nosec G402 -- deliberate: the QUIC/TLS layer carries only a throwaway self-signed cert; identity is
// authenticated end-to-end by the Noise XX handshake pinned via TOFU (see cppins.go). Skipping cert
// verification here does not weaken confidentiality/integrity, so gosec's InsecureSkipVerify finding is a
// documented false positive.
func GenerateClientTLSConfig() *tls.Config {
	cfg := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"vialync"},
	}
	// P2-18: optionally pin the CP certificate via VIALYNC_CP_CERT_SHA256 (hex SHA256 of the DER cert). Without
	// it, a relay's first connection to its CP is plain TOFU and a network MITM could capture RelayRegister and
	// impersonate the CP afterwards. The agent/relay operator can set this to anchor the connection.
	if pin := strings.TrimSpace(os.Getenv("VIALYNC_CP_CERT_SHA256")); pin != "" {
		if expected, err := hex.DecodeString(strings.ReplaceAll(pin, ":", "")); err == nil && len(expected) == sha256.Size {
			// G123: a resumed TLS session never calls VerifyPeerCertificate, so a cached ticket would let a
			// later connection skip the pin. Pinned connections therefore disable session tickets; the cost
			// is one full handshake per dial, and the pin is the whole point of this mode.
			cfg.SessionTicketsDisabled = true
			cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return errors.New("no peer certificate")
				}
				sum := sha256.Sum256(rawCerts[0])
				if subtle.ConstantTimeCompare(sum[:], expected) != 1 {
					return errors.New("CP certificate pin mismatch")
				}
				return nil
			}
		}
	}
	return cfg
}

// ErrMessageTooLarge is returned when a message exceeds maxMessageSize.
var ErrMessageTooLarge = errors.New("message exceeds maximum size")

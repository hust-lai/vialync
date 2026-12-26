// ssh_proxy.go Agent data channel + SSH proxy.
//
// The Agent listens on a dedicated QUIC+Noise port (data channel), accepts CLI
// connections, and bidirectionally forwards them to the local sshd.
//
// P2P hole punching: the same UDP socket is used for STUN + QUIC Listen + hole-punch
// sending, so the NAT port mapping stays consistent.
//
// Architecture:
//
//	CLI ──SecureConn──→ Agent(data channel) ──TCP──→ sshd:22
//	     (QUIC+Noise)                      (localhost)

package agent

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/log"
	"github.com/hust-lai/vialync/core/nat"
	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"
)

// Framing protocol constants for the reverse -R bridged tunnel (kept consistent with the CLI side).
const (
	frameOpen   uint8 = 0x01
	frameData   uint8 = 0x02
	frameClose  uint8 = 0x03
	framePing   uint8 = 0x04 // RTT probe: echoed back as-is on receipt (payload = CLI-written timestamp)
	frameHdrLen       = 7    // 1(type) + 2(streamID) + 4(len)
	// maxForwardFrame is the largest accepted single-frame DATA payload; anything larger is treated
	// as invalid so a bad sender cannot blow up memory.
	maxForwardFrame = 4 << 20
)

type forwardFrame struct {
	Kind     uint8
	StreamID uint16
	Data     []byte
}

func readForwardFrame(r io.Reader) (*forwardFrame, error) {
	hdr := make([]byte, frameHdrLen)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	f := &forwardFrame{
		Kind:     hdr[0],
		StreamID: binary.BigEndian.Uint16(hdr[1:3]),
	}
	dataLen := binary.BigEndian.Uint32(hdr[3:7])
	if dataLen > 0 {
		if dataLen > maxForwardFrame {
			return nil, fmt.Errorf("forward frame too large (%d bytes)", dataLen)
		}
		buf := make([]byte, int(dataLen))
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		f.Data = buf
	}
	return f, nil
}

func writeForwardFrame(w io.Writer, f *forwardFrame) error {
	// single Write: header + payload in one buffer so the frame is written contiguously (P1-10)
	buf := make([]byte, frameHdrLen+len(f.Data))
	buf[0] = f.Kind
	binary.BigEndian.PutUint16(buf[1:3], f.StreamID)
	binary.BigEndian.PutUint32(buf[3:7], uint32(len(f.Data)))
	copy(buf[7:], f.Data)
	_, err := w.Write(buf)
	return err
}

// tunnel state (used for hole punching)
var (
	tunnelMu   sync.RWMutex
	tunnelConn net.PacketConn // the UDP socket QUIC listens on, reused for hole punching

	sshdMu   sync.RWMutex
	sshdPort string // sshd address, used for Relay-mode forwarding
)

// peerIntroContext is the per-intro state that must follow the controller's own data connection.
// It replaces the old package-level "expected audit session / forward target / multiplex / kind" singletons
// (P2-5): with several controllers in flight, one controller could consume another's audit-session ID or
// forward target (audit records attributed to the wrong device, or B's session dialing A's port mapping).
type peerIntroContext struct {
	auditSession  string
	forwardTarget string
	sessionKind   string
	multiplex     bool
	at            time.Time
	// capabilityID is set when this connection was authorized by a CP-issued capability. The forwarding path
	// releases it on return and the expiry watchdog closes the connection at the original (renewable) deadline.
	capabilityID string
}

const (
	// introQueueTTL bounds how long a recorded intro waits for its data connection (a controller that never
	// connects must not pin memory forever).
	introQueueTTL = 3 * time.Minute
	// introQueueMax caps the pending-intro ledger.
	introQueueMax = 128
)

var (
	introMu      sync.Mutex
	introPending = map[string][]*peerIntroContext{} // CLI static public key -> pending intros (FIFO)
)

// recordPeerIntro remembers the CP-issued per-session fields for this controller's upcoming data connection.
//
// Non-multiplex intros REPLACE the entry: a controller opens one data connection per session, so a later intro
// for the same key is a reconnect and the latest session must win (a stale entry would misattribute the audit).
// Multiplex intros are QUEUED: one persistent primary connection can carry several sessions, and each session
// needs its own intro — replacing would hand session A the audit/forward fields of session B (P2-5 residual).
func recordPeerIntro(intro *pb.PeerIntro) {
	if intro == nil || len(intro.PeerPublicKey) == 0 {
		return
	}
	ic := &peerIntroContext{
		auditSession:  intro.AuditSessionId,
		forwardTarget: intro.ForwardTarget,
		sessionKind:   intro.SessionKind,
		multiplex:     intro.Multiplex,
		at:            time.Now(),
	}
	key := string(intro.PeerPublicKey)
	introMu.Lock()
	defer introMu.Unlock()
	now := time.Now()
	for k, entries := range introPending {
		kept := entries[:0]
		for _, e := range entries {
			if now.Sub(e.at) <= introQueueTTL {
				kept = append(kept, e)
			}
		}
		if len(kept) == 0 {
			delete(introPending, k)
		} else {
			introPending[k] = kept
		}
	}
	if intro.Multiplex && len(introPending[key]) > 0 {
		queue := introPending[key]
		if len(queue) >= introQueueMax {
			queue = queue[1:] // drop the oldest same-key intro; a new session must still fit
		}
		introPending[key] = append(queue, ic)
		return
	}
	// Backstop against a burst of distinct keys: drop the oldest entry.
	if _, exists := introPending[key]; !exists && len(introPending) >= introQueueMax {
		var oldestKey string
		var oldestAt time.Time
		for k, entries := range introPending {
			if oldestKey == "" || entries[0].at.Before(oldestAt) {
				oldestKey, oldestAt = k, entries[0].at
			}
		}
		delete(introPending, oldestKey)
	}
	introPending[key] = []*peerIntroContext{ic}
}

// takePeerIntro removes and returns the oldest pending intro for this controller key, or nil when none is
// pending (e.g. a retried data connection whose intro was already consumed).
func takePeerIntro(pub []byte) *peerIntroContext {
	if len(pub) == 0 {
		return nil
	}
	key := string(pub)
	introMu.Lock()
	defer introMu.Unlock()
	queue := introPending[key]
	if len(queue) == 0 {
		return nil
	}
	ic := queue[0]
	if len(queue) == 1 {
		delete(introPending, key)
	} else {
		introPending[key] = queue[1:]
	}
	return ic
}

// forgetPeerIntro drops every pending intro for one controller key. Called on revocation so a withdrawn
// authorization cannot be replayed through the legacy queue after its capability was removed.
func forgetPeerIntro(pub []byte) {
	if len(pub) == 0 {
		return
	}
	introMu.Lock()
	delete(introPending, string(pub))
	introMu.Unlock()
}

// icmpResilientConn shields quic-go from the transient read errors the kernel reports after an ICMP
// port/host-unreachable (typical: a hole-punch probe to a candidate that is already closed). quic-go closes the
// whole transport on any PacketConn read error, so these used to kill the listener and black out every client for
// the ~1s the supervisor needs to rebind. The socket is still perfectly usable, so retry those errors.
type icmpResilientConn struct {
	net.PacketConn
}

// maxTransientReadErrors bounds the retry loop so a persistently failing socket still surfaces to quic-go
// (which then lets the supervisor rebind a fresh one) instead of spinning forever here.
const maxTransientReadErrors = 16

func (c *icmpResilientConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for i := 0; ; i++ {
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err == nil || !isTransientUDPReadError(err) || i >= maxTransientReadErrors {
			return n, addr, err
		}
		log.Warn("tunnel socket transient read error (ICMP), keeping listener alive",
			zap.Int("attempt", i+1), zap.Error(err))
		time.Sleep(10 * time.Millisecond)
	}
}

// isTransientUDPReadError reports ICMP-induced errors that must not be treated as a socket failure. Deadlines
// and "use of closed network connection" are deliberately excluded: those are the intended shutdown signals.
func isTransientUDPReadError(err error) bool {
	switch {
	case errors.Is(err, syscall.ECONNREFUSED), // ICMP port unreachable
		errors.Is(err, syscall.EHOSTUNREACH), // ICMP host unreachable
		errors.Is(err, syscall.ENETUNREACH),  // ICMP net unreachable
		errors.Is(err, syscall.ECONNRESET):   // Windows reports ICMP unreachable as reset
		return true
	}
	return false
}

// isPeerConnectionError reports whether err belongs to a single accepted connection (the peer closed or
// aborted its handshake) instead of the listener itself. It must be type-based: quic-go's ApplicationError,
// TransportError, HandshakeTimeoutError, IdleTimeoutError, VersionNegotiationError and StatelessResetError all
// Unwrap to net.ErrClosed, so errors.Is alone cannot tell a rejected peer from a closed listener.
func isPeerConnectionError(err error) bool {
	var (
		appErr   *quic.ApplicationError
		trErr    *quic.TransportError
		hsErr    *quic.HandshakeTimeoutError
		idleErr  *quic.IdleTimeoutError
		verErr   *quic.VersionNegotiationError
		resetErr *quic.StatelessResetError
	)
	return errors.As(err, &appErr) || errors.As(err, &trErr) || errors.As(err, &hsErr) ||
		errors.As(err, &idleErr) || errors.As(err, &verErr) || errors.As(err, &resetErr)
}

// StartTunnel listens on the data channel and forwards accepted connections to the local sshd.
// Blocking call, usually run in a goroutine.
//
// identity is the device's Noise static identity, used in the XX handshake to prove the
// Agent's identity to the CLI.
// Refactor: create a UDP socket → STUN to obtain the reflexive address → QUIC Listen on that socket.
// Returns the reflexive address for the upper layer to report to the CP.
//
// Ownership: the socket created here is closed on EVERY return path (see the defer below), and the package
// global tunnelConn is cleared with it. Callers are expected to call StartTunnel again when it returns — see
// superviseTunnel in cmd/vialync/agent.go. A returned error means the listener never came up (bind failure);
// ("", nil) means an established listener was closed.
func StartTunnel(tunnelAddr, sshdAddr string, identity *transport.Identity) (string, error) {
	// Parse the port
	port := extractPort(tunnelAddr)

	// Publish the sshd address BEFORE touching the socket: relay mode forwards sessions to it, and that
	// fallback must not depend on the P2P listener binding successfully (a busy :8443 used to disable relay
	// as well, leaving the device unreachable from both paths).
	sshdMu.Lock()
	sshdPort = sshdAddr
	sshdMu.Unlock()

	// 1. Create the UDP socket (fixed port, shared later by STUN + QUIC + hole punching)
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: port})
	if err != nil {
		return "", err
	}
	// quic-go treats ANY error from the PacketConn's ReadFrom as fatal for the whole transport: it shuts the
	// listener down and every client handshake fails until the supervisor rebinds (~1s of blackout). A dead
	// hole-punch candidate makes the kernel report the resulting ICMP port/host-unreachable on the next read,
	// so a perfectly healthy socket kept killing its own listener — the "QUIC listener intermittently not
	// responding / listener stopped right after a peer intro" symptom. Swallow only those transient errors.
	pc := &icmpResilientConn{PacketConn: udpConn}

	// Register the tunnel conn early: lets register() refresh the reflexive address on the same socket each registration
	tunnelMu.Lock()
	tunnelConn = pc
	tunnelMu.Unlock()

	// quic-go only closes a PacketConn it created itself (ListenAddr); with a caller-supplied conn (Listen)
	// closing the listener leaves the socket open. Without this defer every return path below keeps
	// 0.0.0.0:<port> bound with nobody reading it: the port still looks "listening", the kernel keeps
	// queueing inbound datagrams, and peers wait forever for a QUIC reply (no reset, no ICMP).
	defer func() {
		tunnelMu.Lock()
		if tunnelConn == pc {
			tunnelConn = nil
		}
		tunnelMu.Unlock()
		_ = pc.Close()
	}()

	// 2. Use the same socket for STUN to obtain the reflexive address
	// Key point: set it immediately after STUN completes, because StartTunnel is a blocking
	// function whose return value normally never reaches the caller (it only returns on error).
	reflexiveAddr := ""
	if addr, err := nat.GetReflexiveAddressWithConn(context.Background(), pc, nil); err == nil {
		reflexiveAddr = addr.String()
		SetTunnelReflexiveAddr(reflexiveAddr) // set immediately for register() to read
		log.Info("tunnel reflexive address", zap.String("addr", reflexiveAddr))
	} else {
		log.Warn("tunnel STUN failed", zap.Error(err))
	}

	// 3. Listen for QUIC on the same socket (XX mode: static key of identity used for authentication)
	tlsConf, err := transport.GenerateSelfSignedTLSConfig()
	if err != nil {
		return "", err
	}
	ln, _, err := transport.ListenOnConn(pc, tlsConf, identity.Keypair)
	if err != nil {
		return "", err
	}
	defer ln.Close()

	log.Info("tunnel listening",
		zap.String("addr", tunnelAddr),
		zap.String("reflexive", reflexiveAddr),
		zap.String("sshd", sshdAddr),
		zap.String("pubkey_fp", identity.Fingerprint()),
	)

	// P3-92: a single bad peer must not tear down the listener, but a socket that is dead (or a read loop
	// that has stopped) fails every Accept almost instantly. Returning after this many failures in a row lets
	// the supervisor close the leaked socket and rebind a fresh listener, instead of staying "online" with a
	// port that nobody answers on.
	const maxConsecutiveAcceptErrors = 10
	acceptErrs := 0
	for {
		conn, err := ln.Accept()
		if err != nil {
			// (P3-90) A closed listener (shutdown) is unrecoverable: retrying would spin forever on the same
			// error, flooding the log. Return benignly (nil error — a closed tunnel is not a tunnel-bind
			// failure, so the caller's killByPort/Fatal path must not trigger).
			// A single-connection handshake/framing error is different: it must NOT terminate the whole data
			// channel listener (otherwise all subsequent P2P connections would fail and only relay would work),
			// so those keep the log-and-retry-and-continue path below — up to maxConsecutiveAcceptErrors, after
			// which the listener is considered dead and the supervisor rebinds a fresh socket.
			// quic-go makes every peer-side connection error satisfy errors.Is(err, net.ErrClosed): its
			// ApplicationError / TransportError / timeout / stateless-reset types all Unwrap to net.ErrClosed.
			// Treating those as a dead listener tore the data channel down whenever a controller aborted a
			// raced or best-effort probe ("Application error 0x0 (remote): bye"), blacking out P2P for the
			// seconds a rebind takes. A per-connection failure must only count towards the retry budget.
			if isPeerConnectionError(err) {
				acceptErrs++
				log.Warn("tunnel accept rejected a peer, continuing",
					zap.Int("consecutive", acceptErrs), zap.Error(err))
				if acceptErrs >= maxConsecutiveAcceptErrors {
					return "", fmt.Errorf("tunnel accept failed %d times in a row: %w", acceptErrs, err)
				}
				time.Sleep(100 * time.Millisecond)
				continue
			}
			if errors.Is(err, net.ErrClosed) {
				// Not a shutdown we initiated: log the wrapped cause (e.g. "quic: transport closed: read udp
				// ...: connection refused") so the supervisor's rebind can be traced to a concrete reason.
				log.Warn("tunnel listener closed unexpectedly, rebinding", zap.Error(err))
				return "", nil
			}
			acceptErrs++
			if acceptErrs >= maxConsecutiveAcceptErrors {
				return "", fmt.Errorf("tunnel accept failed %d times in a row: %w", acceptErrs, err)
			}
			log.Warn("tunnel accept failed, continuing", zap.Error(err))
			time.Sleep(100 * time.Millisecond)
			continue
		}
		acceptErrs = 0

		// Verify the peer CLI static public key (eliminates MITM, prevents unauthorized connections)
		peerPub := conn.PeerStatic()
		if len(peerPub) == 0 {
			log.Warn("reject connection: no peer static key (XX handshake expected)",
				zap.String("remote", conn.RemoteAddr().String()))
			conn.Close()
			continue
		}
		if !ExpectCLIPubKey(peerPub) {
			log.Warn("reject connection: peer static key not expected (possible MITM)",
				zap.String("remote", conn.RemoteAddr().String()),
				zap.String("got_fp", transport.Fingerprint(peerPub)),
			)
			conn.Close()
			continue
		}

		log.Info("tunnel connection accepted",
			zap.String("remote", conn.RemoteAddr().String()),
			zap.String("peer_fp", transport.Fingerprint(peerPub)),
		)
		// Correlate this data connection with its own PeerIntro (P2-5). AGENT-P1-01: when the CP issued a
		// capability for this controller, the post-Noise SESSION_BIND is mandatory and its CP-authored scope
		// wins; a nil/consumed intro is a HARD rejection (never build an empty intro and dial sshd).
		ic, cerr := tunnelIntroForConn(conn, peerPub, "p2p")
		if cerr != nil {
			rejectCapability(conn, cerr)
			conn.Close()
			continue
		}
		if ic == nil {
			rejectMissingAuthorization(conn)
			conn.Close()
			continue
		}
		if ic.capabilityID != "" {
			// Close the data connection at the capability's original expiry (renew can extend it) and release the
			// active slot when forwarding returns so a same-peer reconnect may reuse it without extending the TTL.
			capID := ic.capabilityID
			detach := capabilities.attachClose(capID, func() { _ = conn.Close() })
			go func() {
				stop := watchCapability(capID, func() { _ = conn.Close() })
				defer stop()
				defer detach()
				defer capabilities.release(capID)
				handleTunnelConn(conn, sshdAddr, ic)
			}()
			continue
		}
		go handleTunnelConn(conn, sshdAddr, ic)
	}
}

// authorizedPeerIntro returns the pending CP authorization for this data connection, or nil when there is none
// (nil intro, already consumed, or expired). Callers MUST reject the connection on nil instead of inventing an
// empty context and dialing sshd (AGENT-P1-01).
func authorizedPeerIntro(pub []byte, remote string) *peerIntroContext {
	ic := takePeerIntro(pub)
	if ic == nil {
		log.Warn("reject tunnel connection: no pending CP authorization (nil, consumed or expired intro)",
			zap.String("remote", remote),
			zap.String("peer_fp", transport.Fingerprint(pub)))
	}
	return ic
}

// rejectMissingAuthorization tells the controller in-band why its data connection was refused, then the caller
// closes it. It never falls through to sshd.
func rejectMissingAuthorization(conn *transport.SecureConn) {
	env := wire.NewEnvelope(pb.MessageType_SESSION_REJECT, &pb.SessionReject{
		ErrorCode:    pb.ErrorCode_ERR_ACCESS_DENIED,
		Error:        "session authorization missing, expired or already consumed; request a new session from the control plane",
		Capabilities: Capabilities(),
	})
	if err := wire.WriteMessage(conn, env); err != nil {
		log.Warn("write session reject (missing authorization) failed", zap.Error(err))
	}
}

// supportedSessionKind reports whether this agent build can serve a tunnel session of the given business
// kind. Anything outside this set (e.g. a "file" session sent to an agent that predates the file handler)
// must be refused explicitly — see rejectUnsupportedSession — and never fall through to sshd.
func supportedSessionKind(kind string) bool {
	switch kind {
	case SessionKindSSH, SessionKindSFTP, SessionKindSCP, SessionKindRSync, SessionKindForward, SessionKindFile, SessionKindPower:
		return true
	}
	return false
}

// rejectUnsupportedSession sends a structured SESSION_REJECT over the established tunnel, so a newer client
// learns why the session ended instead of seeing an SSH banner it cannot parse. The connection is closed by
// the caller's defer once this returns.
func rejectUnsupportedSession(conn *transport.SecureConn, kind string) {
	log.Warn("unsupported session kind rejected", zap.String("kind", kind))
	env := wire.NewEnvelope(pb.MessageType_SESSION_REJECT, &pb.SessionReject{
		SessionKind:  kind,
		ErrorCode:    pb.ErrorCode_ERR_UNSUPPORTED_KIND,
		Error:        "agent does not support session kind",
		Capabilities: Capabilities(),
	})
	if err := wire.WriteMessage(conn, env); err != nil {
		log.Warn("write session reject failed", zap.String("kind", kind), zap.Error(err))
	}
}

// handleTunnelConn handles one tunnel connection:
//   - normal SSH / forward -L: bidirectionally forward SecureConn ↔ sshd (or the target TCP address)
//   - reverse -R: the CLI issues forward_target = "R:<bindAddr>#<cliTarget>",
//     this side binds bindAddr, and each accepted TCP connection becomes a "substream" via the framing
//     protocol. Substream data is forwarded over the same bridged tunnel to the CLI, which then dials cliTarget.
func handleTunnelConn(conn *transport.SecureConn, sshdAddr string, ic *peerIntroContext) {
	defer conn.Close()
	// Track this controller connection so a shutdown (systemctl stop/restart, update) can close it
	// explicitly and send a QUIC CONNECTION_CLOSE — see CloseActiveConns.
	registerActiveConn(conn)
	defer unregisterActiveConn(conn)

	started := time.Now()
	remote := conn.RemoteAddr().String()
	// Stable identity of the controlling end (peer static-key fingerprint, verified by the handshake).
	// On a relay session the transport address above is the RELAY's, so the tray groups by this instead.
	peer := transport.Fingerprint(conn.PeerStatic())

	// Primary connection reuse (phase M3): a reusable primary connection established by the CLI-side
	// link daemon, carrying multiple substreams via framing.
	if ic.multiplex {
		handleMultiplexedConn(conn, sshdAddr, getActiveClient(), "", ic.auditSession,
			muxScope{kind: ic.sessionKind, forwardTarget: ic.forwardTarget, capabilityID: ic.capabilityID})
		return
	}

	// Phase F: when port mapping, forward to the CP-issued target address; otherwise forward to the local sshd
	target := ic.forwardTarget
	// Passwordless key install (phase K, standalone single session): the CLI issues a public key via a
	// dedicated tunnel and this machine writes it to authorized_keys.
	if strings.HasPrefix(target, keyinstallPrefix) {
		if err := singleKeyInstall(conn, strings.TrimPrefix(target, keyinstallPrefix)); err != nil {
			log.Warn("keyinstall (standalone) failed", zap.String("user", strings.TrimPrefix(target, keyinstallPrefix)), zap.Error(err))
		}
		return
	}
	if strings.HasPrefix(target, "R:") {
		handleReverseForward(conn, remote, target, sshdAddr, started, ic)
		return
	}
	if target == "" {
		target = sshdAddr
	}
	// Determine the business type (Kind) BEFORE dialing anything:
	//   - an explicit kind from the client is authoritative. It must NOT be re-labelled as a port mapping just
	//     because the CP carried a non-sshd target — that silently turned "power"/"file" sessions into forward
	//     sessions (denied by the allowlist, closed with no reply), so clients saw a bare disconnect instead of
	//     a structured error;
	//   - only when the kind is absent do we infer the legacy behaviour: target != sshdAddr → forward, else ssh.
	// A kind this build cannot serve is refused with a structured error; it must never reach sshd.
	kind := ic.sessionKind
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
	// File sessions never touch sshd: they are served by the agent's own inbox handler.
	if kind == SessionKindFile {
		handleFileSession(conn, "p2p", ic.auditSession, remote, peer, started)
		return
	}
	// Power sessions (reboot/shutdown) are one-shot JSON exchanges served by the agent itself, never sshd.
	if kind == SessionKindPower {
		handlePowerSession(conn, "p2p", ic.auditSession, remote, started)
		return
	}

	// P2-54: a controlling end that passed admission (valid Access Key) must still not make this device
	// dial arbitrary internal addresses. Every remaining kind dials `target`, so a target other than our own
	// sshd is a controller-requested dial and must pass the controlled-end forward allowlist. Normal SSH and
	// reverse -R (handled above) are not restricted.
	if target != sshdAddr && !forwardTargetAllowed(target) {
		log.Warn("forward target denied by controlled-end allowlist", zap.String("target", target))
		return
	}

	sshd, err := net.Dial("tcp", target)
	if err != nil {
		log.Error("dial sshd failed", zap.String("sshd", target), zap.Error(err))
		return
	}
	defer sshd.Close()

	// Register the active session (for tray display + disconnect by session)
	sid := NotifySession("p2p", remote, peer, kind)
	registerSshdConn(sid, sshd)
	defer unregisterSshdConn(sid)

	log.Info("tunnel established",
		zap.String("remote", remote),
		zap.String("target", target),
		zap.String("kind", kind),
	)

	// Bidirectional forwarding; close the connection if either direction closes
	done := make(chan struct{}, 2)
	go func() { io.Copy(sshd, conn); done <- struct{}{} }()
	go func() { io.Copy(conn, sshd); done <- struct{}{} }()
	<-done

	log.Info("tunnel closed", zap.String("remote", remote))
	// Session end: record the duration (phase D)
	EndSession(sid, "p2p", remote, kind, started)
	// Session end: report to CP for audit duration (phase E)
	if c := getActiveClient(); c != nil {
		c.reportSessionEnd(ic.auditSession, "p2p", kind)
	}
}

// handleReverseForward handles reverse -R mode: binds a remote port and cooperates with the CLI via framing.
// Parameter spec = "R:<bindAddr>#<cliTarget>" (cliTarget is not needed on this side, only its format is validated).
func handleReverseForward(conn *transport.SecureConn, remote, spec, sshdAddr string, started time.Time, ic *peerIntroContext) {
	// Stable identity of the controlling end, used to group the tray menu (see ActiveSessionInfo.Peer).
	peer := transport.Fingerprint(conn.PeerStatic())
	rest := strings.TrimPrefix(spec, "R:")
	idx := strings.Index(rest, "#")
	if idx <= 0 || idx == len(rest)-1 {
		log.Error("invalid reverse forward spec", zap.String("spec", spec))
		return
	}
	bindAddr := rest[:idx]
	cliTarget := rest[idx+1:]
	_ = cliTarget // this side only binds; cliTarget is dialed by the CLI side

	// P2-57: refuse to bind a wildcard (0.0.0.0/::/bare-port) on the remote (agent) side. The controlled end
	// should never expose a port to the whole network — that is a silent listening surface rivals could reach if
	// the tunnel were ever mis-routed. Force a specific loopback/interface address instead.
	if err := enforceNonWildcardBind(bindAddr); err != nil {
		log.Error("reverse forward: refusing wildcard bind", zap.String("bind", bindAddr), zap.Error(err))
		return
	}

	ln, err := net.Listen("tcp", bindAddr)
	if err != nil {
		log.Error("reverse forward bind failed", zap.String("bind", bindAddr), zap.Error(err))
		return
	}
	defer ln.Close()

	kind := ic.sessionKind
	if kind == "" {
		kind = SessionKindForward
	}
	sid := NotifySession("p2p", remote, peer, kind)
	defer EndSession(sid, "p2p", remote, kind, started)
	if c := getActiveClient(); c != nil {
		defer c.reportSessionEnd(ic.auditSession, "p2p", kind)
	}

	log.Info("reverse forward listening",
		zap.String("remote", remote),
		zap.String("bind", bindAddr),
	)

	// Substream management: use nextID to allocate new stream IDs
	var (
		mu      sync.Mutex
		nextID  uint16 = 1
		streams        = make(map[uint16]net.Conn)

		// writeMu serializes all frame writes to conn so the concurrent substream / read / accept
		// goroutines cannot interleave their frames (P1-10).
		writeMu sync.Mutex
	)
	// sendFrame writes one frame to conn atomically w.r.t. other writers on this bridge.
	sendFrame := func(f *forwardFrame) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return writeForwardFrame(conn, f)
	}
	addStream := func(id uint16, c net.Conn) {
		mu.Lock()
		streams[id] = c
		mu.Unlock()
	}
	delStream := func(id uint16) net.Conn {
		mu.Lock()
		c, ok := streams[id]
		if ok {
			delete(streams, id)
		}
		mu.Unlock()
		if ok {
			_ = c.Close()
		}
		return c
	}

	// Read frames → dispatch to substreams
	errCh := make(chan error, 1)
	go func() {
		for {
			frame, ferr := readForwardFrame(conn)
			if ferr != nil {
				errCh <- ferr
				return
			}
			switch frame.Kind {
			case frameData:
				mu.Lock()
				s, ok := streams[frame.StreamID]
				mu.Unlock()
				if !ok {
					log.Warn("reverse forward got data for unknown stream", zap.Uint16("stream_id", frame.StreamID))
					continue
				}
				if len(frame.Data) > 0 {
					// close the substream on write failure
					if _, werr := s.Write(frame.Data); werr != nil {
						delStream(frame.StreamID)
						_ = sendFrame(&forwardFrame{Kind: frameClose, StreamID: frame.StreamID})
					}
				}
			case frameClose:
				delStream(frame.StreamID)
			case frameOpen:
				// the CLI side never sends OPEN to the Agent; ignore
			}
		}
	}()

	// accept loop
	acceptDone := make(chan error, 1)
	go func() {
		for {
			tcp, aerr := ln.Accept()
			if aerr != nil {
				acceptDone <- aerr
				return
			}
			// allocate a new stream ID and send an OPEN frame
			mu.Lock()
			id := nextID
			nextID++
			if nextID == 0 {
				nextID = 1
			}
			addStream(id, tcp)
			mu.Unlock()
			log.Debug("reverse forward accept", zap.Uint16("stream_id", id), zap.String("from", tcp.RemoteAddr().String()))
			if werr := sendFrame(&forwardFrame{Kind: frameOpen, StreamID: id}); werr != nil {
				delStream(id)
				acceptDone <- werr
				return
			}
			// substream read goroutine: data read from the remote TCP → DATA frames → CLI side
			go func(id uint16, tcp net.Conn) {
				defer delStream(id)
				defer sendFrame(&forwardFrame{Kind: frameClose, StreamID: id})
				buf := make([]byte, 32*1024)
				for {
					n, rerr := tcp.Read(buf)
					if n > 0 {
						wbuf := make([]byte, n)
						copy(wbuf, buf[:n])
						if werr := sendFrame(&forwardFrame{Kind: frameData, StreamID: id, Data: wbuf}); werr != nil {
							return
						}
					}
					if rerr != nil {
						return
					}
				}
			}(id, tcp)
		}
	}()

	select {
	case err := <-errCh:
		log.Warn("reverse forward bridge read failed", zap.Error(err))
	case err := <-acceptDone:
		log.Warn("reverse forward accept failed", zap.Error(err))
	}

	// P2-56: on exit, close every remaining substream so no accepted TCP connection is left dangling after the
	// bridge tears down (each leaves its read goroutine alive otherwise). The DATA write path already deletes on
	// failure, but connections that never got another frame after tear-down would leak without this sweep.
	var leftover []net.Conn
	mu.Lock()
	for id, s := range streams {
		delete(streams, id)
		leftover = append(leftover, s)
	}
	mu.Unlock()
	for _, s := range leftover {
		_ = s.Close()
	}
}

// enforceNonWildcardBind rejects wildcard bind addresses so a reverse forward never silently listens on all
// interfaces. A "host:port" whose host is empty, "0.0.0.0", or "::" is refused (loopback/specific IPs pass).
func enforceNonWildcardBind(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid bind %q: %v", addr, err)
	}
	host = strings.Trim(host, "[]")
	if host == "" || host == "*" {
		return fmt.Errorf("bind %q exposes all interfaces; use a specific loopback/interface address", addr)
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		return fmt.Errorf("bind %q exposes all interfaces; use 127.0.0.1 or a specific address", addr)
	}
	return nil
}

// forwardTargetAllowed reports whether this (controlled) device may dial target as a forward (-L)
// port-mapping destination on behalf of a controlling end. The policy is the controlled-end allowlist
// (core/config.ForwardAllowlist):
//   - empty = not configured = allow any destination (backward compatible);
//   - otherwise target must match an entry (host:port, normalized) to be dialed.
//
// It is consulted on both the standalone forward tunnel (handleTunnelConn) and the multiplexed forward
// substream (multiplex.go), so the SSRF-like "dial arbitrary internal address" hole (P2-54) is closed
// regardless of how the controller reaches the agent. The allowlist is cached for 2s so an OPEN storm does
// not re-parse config.yaml on every substream; policy edits take effect within that window.
//
// forwardAllowCache holds that short-lived snapshot.
var (
	fwdAllowMu  sync.Mutex
	fwdAllow    []string
	fwdAllowErr error
	fwdAllowExp time.Time
)

func forwardAllowlistCached() ([]string, error) {
	fwdAllowMu.Lock()
	defer fwdAllowMu.Unlock()
	if time.Now().Before(fwdAllowExp) {
		return fwdAllow, fwdAllowErr
	}
	cfg, err := config.Load()
	if err != nil {
		fwdAllow, fwdAllowErr = nil, err
	} else {
		fwdAllow, fwdAllowErr = cfg.ForwardAllowlist, nil
	}
	fwdAllowExp = time.Now().Add(2 * time.Second)
	return fwdAllow, fwdAllowErr
}

func forwardTargetAllowed(target string) bool {
	allow, err := forwardAllowlistCached()
	if err != nil {
		// Fail closed: an unreadable config must not silently reopen the dial-anything policy.
		log.Warn("forward allowlist: config load failed; denying forward", zap.Error(err))
		return false
	}
	if len(allow) == 0 {
		return true // not configured: keep historical behavior
	}
	t := normalizeForwardTarget(target)
	for _, a := range allow {
		if normalizeForwardTarget(a) == t {
			return true
		}
	}
	return false
}

// normalizeForwardTarget normalizes a "host:port" for allowlist comparison: trims surrounding space,
// strips IPv6 brackets, and lowercases a DNS host (IP addresses are left byte-for-byte). A target that
// cannot be split into host+port is returned unchanged so it only matches an identical literal.
func normalizeForwardTarget(s string) string {
	s = strings.TrimSpace(s)
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return s
	}
	host = strings.Trim(host, "[]")
	// IPv6 addresses are case-sensitive hex; lowercasing them could change meaning, so skip ParseIP hits.
	if ip := net.ParseIP(host); ip == nil {
		host = strings.ToLower(host)
	}
	return net.JoinHostPort(host, port)
}

// extractPort extracts the port number from a "host:port" or ":port" string.
// (P3-91) A fallback to the default port is no longer silent: invalid input or an out-of-range/zero
// port is logged so a misconfigured tunnel address is surfaced instead of quietly binding an arbitrary
// default that the operator never asked for. ":port" (empty host, wildcard bind) is valid and not a fallback.
func extractPort(addr string) int {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		log.Warn("tunnel addr has no parsable port; falling back to default", zap.String("addr", addr), zap.Error(err))
		return 8443 // default port
	}
	port, perr := strconv.Atoi(portStr)
	if perr != nil || port < 1 || port > 65535 {
		if perr != nil {
			log.Warn("tunnel port is not numeric; falling back to default", zap.String("port", portStr), zap.Error(perr))
		} else {
			log.Warn("tunnel port out of range; falling back to default", zap.String("port", portStr))
		}
		return 8443
	}
	return port
}

// GetTunnelConn returns the current tunnel UDP connection (for hole punching).
func GetTunnelConn() net.PacketConn {
	tunnelMu.RLock()
	defer tunnelMu.RUnlock()
	return tunnelConn
}

// GetSshdAddr returns the sshd address (for Relay-mode forwarding).
func GetSshdAddr() string {
	sshdMu.RLock()
	defer sshdMu.RUnlock()
	return sshdPort
}

// tunnelReflexiveAddr stores the tunnel's reflexive address (used for CP registration). It is written on
// StartTunnel and read by register(); guard with atomic.Value so concurrent read/write is not a data race
// (P2-55, part of the -race family).
var tunnelReflexiveAddr atomic.Value // string

// SetTunnelReflexiveAddr sets the tunnel's reflexive address.
func SetTunnelReflexiveAddr(addr string) {
	tunnelReflexiveAddr.Store(addr)
}

// GetTunnelReflexiveAddr gets the tunnel's reflexive address.
func GetTunnelReflexiveAddr() string {
	v := tunnelReflexiveAddr.Load()
	if v == nil {
		return ""
	}
	s, _ := v.(string)
	return s
}

// multiplex.go primary-connection multiplexed substream entry (phase M3).
//
// The CLI-side link daemon establishes one "primary connection" (SecureConn, multiplex flag,
// hole-punched/relayed once), on which the framing protocol carries many business substreams
// (ssh/sftp/forward). This file is the Agent-side counterpart: it reads OPEN/DATA/CLOSE frames
// on the primary connection, dials the corresponding target for each substream (local sshd /
// forward target), and does bidirectional byte forwarding. Each substream is an independent session
// (NotifySession/EndSession; audit and tray display per substream); when the primary connection
// closes, all substreams end and the primary-connection audit duration is reported to the CP.
//
// streamID domains: CLI-initiated streams ∈ [0x8000,0xFFFF]; Agent-initiated streams (reverse -R
// reuse) are not supported in phase 2 yet, so a "reverse:" metadata receive replies with CLOSE.
package agent

import (
	"bytes"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/log"
	"github.com/hust-lai/vialync/core/transport"
)

const (
	// Per-main-connection caps (P1-3): an admitted controller must not be able to exhaust the Agent's FDs,
	// memory, goroutines or the local sshd's MaxStartups by opening substreams in a loop.
	maxMuxSubstreams       = 256
	maxMuxReverseListeners = 64
	maxMuxKeyInstalls      = 16
	// muxDialTimeout bounds the synchronous target dial done in the read loop (P2-7): a black-holed target
	// would otherwise block the whole main connection for the OS default (~2 minutes).
	muxDialTimeout = 5 * time.Second
	// muxWriteTimeout bounds a substream write performed in the read loop, preventing one stalled target
	// from head-of-line blocking every other substream.
	muxWriteTimeout = 10 * time.Second
)

// muxSub is an established substream (the remote dialed TCP target connection).
type muxSub struct {
	conn   net.Conn
	closer sync.Once

	// Sub-stream audit: childID is empty when the CP did not issue a parent audit ID (nothing to report).
	childID string
	up      atomic.Int64 // controller → target
	down    atomic.Int64 // target → controller
	ended   sync.Once
}

// finish reports this substream's end once, regardless of which path closed it (read end, CLOSE frame, or
// the parent connection tearing down all substreams).
func (s *muxSub) finish(c *Client) {
	s.ended.Do(func() {
		if c != nil && s.childID != "" {
			c.reportChildEnd(s.childID, s.up.Load(), s.down.Load())
		}
	})
}

// keyInstallCollector is a collecting substream: a keyinstall instruction stream is not forwarded
// to sshd, but instead accumulates public keys and, once complete, the agent writes them locally to
// authorized_keys and replies with an ack (DATA)+CLOSE to the controller.
type keyInstallCollector struct {
	user     string
	streamID uint16
	buf      bytes.Buffer
}

// finish writes the accumulated public key to authorized_keys and replies with an ack (DATA) and
// CLOSE to the controller.
// The receipt must carry this substream's streamID, otherwise the controller matching by streamID
// will not receive it and will time out.
func (ki *keyInstallCollector) finish(write func(*forwardFrame) error) {
	pubkey := strings.TrimSpace(ki.buf.String())
	msg := "OK"
	if err := installAuthorizedKey(ki.user, pubkey); err != nil {
		msg = "ERR: " + err.Error()
		log.Warn("keyinstall failed", zap.String("user", ki.user), zap.Error(err))
	} else {
		log.Info("keyinstall ok", zap.String("user", ki.user))
	}
	_ = write(&forwardFrame{Kind: frameData, StreamID: ki.streamID, Data: []byte(msg)})
	_ = write(&forwardFrame{Kind: frameClose, StreamID: ki.streamID})
}

// reversePrefix marks an Agent-initiated reverse -R rule-install control substream. Format:
//
//	reverse:<token>:<bind>
//
// where <token> is a CLI-generated rule token (hex, echoed in every Agent-initiated OPEN so the
// CLI-side daemon can route the substream back to the right -R) and <bind> is the address the Agent
// must bind on the controlled end (rejecting any wildcard, P2-57).
const reversePrefix = "reverse:"

// newReverseListener installs a reverse -R listener on this main connection. It parses the token and
// bind from the `reverse:<token>:<bind>` spec, validates the bind is non-wildcard (P2-57), binds it, and
// spawns a goroutine that, for each accepted remote TCP connection, opens an Agent-initiated substream
// (stream ID in [0x0000,0x8000), disjoint from the CLI's ≥0x8000 initiations) with DATA=token and relays
// it as DATA/CLOSE frames on the shared main connection. It returns the listener (for teardown) or a
// non-nil error on bind/validation failure (the caller replies CLOSE to the control substream).
//
// The accepted TCP connections are registered into the caller's shared `subs` map keyed by the
// Agent-initiated ID, so the main handleMultiplexed read loop already dispatches inbound DATA/CLOSE to
// them — no extra read loop is needed here.
func newReverseListener(write func(*forwardFrame) error, mu *sync.Mutex, subs map[uint16]*muxSub, controlID uint16, spec, remote, peer string, c *Client, auditSession string) (net.Listener, error) {
	// spec = "<token>:<bind>"; bind may itself contain a colon (host:port), token is colon-free (hex).
	parts := strings.SplitN(spec, ":", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return nil, fmt.Errorf("invalid reverse spec: %q", spec)
	}
	token, bindAddr := parts[0], parts[1]
	if err := enforceNonWildcardBind(bindAddr); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return nil, err
	}

	go func() {
		defer ln.Close()
		var nextID uint16 = 1 // Agent-initiated stream IDs live in [1,0x8000), CLI-owned ≥0x8000
		for {
			tcp, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			// Allocate an unused Agent-initiated stream ID under the shared lock. The P1-3 substream cap is
			// checked in the same critical section so concurrent accepts cannot overshoot it.
			mu.Lock()
			if len(subs) >= maxMuxSubstreams {
				mu.Unlock()
				_ = tcp.Close()
				log.Warn("multiplex: reverse substream quota exceeded; closing accepted connection",
					zap.String("from", tcp.RemoteAddr().String()))
				continue
			}
			var id uint16
			for {
				id = nextID
				nextID++
				if nextID >= 0x8000 {
					nextID = 1
				}
				if _, taken := subs[id]; !taken {
					break
				}
			}
			mu.Unlock()

			if werr := write(&forwardFrame{Kind: frameOpen, StreamID: id, Data: []byte(token)}); werr != nil {
				_ = tcp.Close()
				return // main connection is gone; the outer defer closes this listener
			}
			// P2-8: reverse (-R) substreams are business sessions too; give each its own child audit ID so its
			// bytes/duration are visible in the CP's substream audit instead of vanishing from accounting.
			var childID string
			if c != nil && auditSession != "" {
				childID = newBusinessSessionID()
				c.reportChildStart(childID, auditSession, SessionKindForward, tcp.RemoteAddr().String())
			}
			sub := &muxSub{conn: tcp, childID: childID}
			mu.Lock()
			subs[id] = sub
			mu.Unlock()
			log.Debug("reverse mux accept", zap.Uint16("stream_id", id), zap.String("from", tcp.RemoteAddr().String()))

			started := time.Now()
			sid := NotifySession("mux", remote, peer, SessionKindForward)
			registerSshdConn(sid, tcp)
			go func(id uint16, tcp net.Conn, sid string, sub *muxSub) {
				defer func() {
					mu.Lock()
					delete(subs, id)
					mu.Unlock()
					_ = write(&forwardFrame{Kind: frameClose, StreamID: id})
					_ = tcp.Close()
					unregisterSshdConn(sid)
					sub.finish(c)
					EndSession(sid, "mux", remote, SessionKindForward, started)
				}()
				buf := make([]byte, 32*1024)
				for {
					n, rerr := tcp.Read(buf)
					if n > 0 {
						wbuf := make([]byte, n)
						copy(wbuf, buf[:n])
						if werr := write(&forwardFrame{Kind: frameData, StreamID: id, Data: wbuf}); werr != nil {
							return
						}
						// P2-8: count target→controller bytes too, so reportChildEnd's bytesDown is not 0.
						sub.down.Add(int64(n))
					}
					if rerr != nil {
						return
					}
				}
			}(id, tcp, sid, sub)
		}
	}()

	return ln, nil
}

// muxScope is the CP-authored scope attached to a multiplexed main connection. Each OPEN is re-checked against
// it before dialing a target or writing a key, so a plain SSH authorization cannot silently gain file/power/
// key-install/forward reach (AGENT-P1-01).
type muxScope struct {
	kind          string
	forwardTarget string
	// capabilityID is the multiplex capability this main connection was bound to. When set, every OPEN must
	// carry `cap=<id>:` and the ID must still be unexpired, unrevoked and bound to this controller.
	capabilityID string
}

// muxCapabilityPrefix introduces the capability ID on an OPEN frame: `cap=<id>:<meta>`. The Agent validates the
// ID per OPEN so the substream is never authorized by ambient connection state alone.
const muxCapabilityPrefix = "cap="

// splitOpenMeta separates the optional capability ID from the business metadata of an OPEN frame. ok is false
// when the prefix is present but malformed (missing ID or separator).
func splitOpenMeta(meta string) (capID, rest string, ok bool) {
	if !strings.HasPrefix(meta, muxCapabilityPrefix) {
		return "", meta, true
	}
	body := strings.TrimPrefix(meta, muxCapabilityPrefix)
	i := strings.IndexByte(body, ':')
	if i <= 0 {
		return "", "", false
	}
	return body[:i], body[i+1:], true
}

// allowsMeta reports whether an OPEN metadata string is within the CP-issued scope. An empty kind means an old
// CP that predates the capability/intro scope, where the previous behavior is preserved.
func (s muxScope) allowsMeta(meta string) bool {
	if s.kind == "" {
		return true
	}
	// A key-install authorization is its own kind: it may write a public key and nothing else, and an SSH/file/
	// forward authorization never gains key-install reach (AGENT-P1-01).
	if s.kind == SessionKindKeyInstall {
		return strings.HasPrefix(meta, keyinstallPrefix)
	}
	switch {
	case meta == "ssh" || meta == "sftp":
		return isShellSessionKind(s.kind)
	case strings.HasPrefix(meta, reversePrefix):
		// Reverse forwarding is an SSH-session feature. A forward/file/power authorization must never gain it,
		// even though it is implemented over the same mux connection.
		return isShellSessionKind(s.kind)
	case strings.HasPrefix(meta, "forward:"):
		target := strings.TrimPrefix(meta, "forward:")
		if s.kind == SessionKindForward {
			return s.forwardTarget == "" || target == s.forwardTarget
		}
		// -L is part of an SSH session; the existing controlled-end forward allowlist still applies below.
		return isShellSessionKind(s.kind)
	default:
		return false
	}
}

// isShellSessionKind reports whether kind is an SSH-family session (which may legitimately use ssh/sftp and
// SSH forward/key-install substreams).
func isShellSessionKind(kind string) bool {
	switch kind {
	case SessionKindSSH, SessionKindSFTP, SessionKindSCP, SessionKindRSync:
		return true
	}
	return false
}

// handleMultiplexedConn handles the multiplexed substreams on a primary connection, blocking until
// the primary connection closes.
//
// remoteOverride, when non-empty, is the address to display for this controller instead of the transport
// peer's: relay sessions arrive through the relay, so the transport peer would be the relay itself, and the
// CP hands the CLI's own address over in the intro (see PeerIntro.peer_source_addr).
func handleMultiplexedConn(master *transport.SecureConn, sshdAddr string, c *Client, remoteOverride, auditSession string, scope muxScope) {
	handleMultiplexed(master, sshdAddr, c, auditSession, remoteOverride, scope)
}

func handleMultiplexed(conn *transport.SecureConn, sshdAddr string, c *Client, auditSession, remoteOverride string, scope muxScope) {
	defer conn.Close()

	var writeMu sync.Mutex
	write := func(f *forwardFrame) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return writeForwardFrame(conn, f)
	}

	mu := sync.Mutex{}
	subs := map[uint16]*muxSub{}
	installs := map[uint16]*keyInstallCollector{}
	// reverseListeners maps a CLI control-substream ID → its reverse-`-R` net.Listen.Listener. This is the
	// Agent-initiated reverse -R reuse: the listener accepts remote TCP connections and holds them as this
	// main connection's Agent-initiated substreams (P3-40).
	reverseListeners := map[uint16]net.Listener{}
	// Address to display for this controller's sessions: the caller's override when the connection arrived
	// through a relay (there the transport peer is the relay), otherwise the transport peer itself.
	remote := conn.RemoteAddr().String()
	if remoteOverride != "" {
		remote = remoteOverride
	}
	// Stable identity of the controlling end: every substream on this main connection belongs to the same
	// controller, and on a relay session `remote` is the RELAY's address — so the tray groups by this.
	peer := transport.Fingerprint(conn.PeerStatic())

	// On primary connection close: close all substreams (substream goroutines exit because conn is
	// closed and report their sessions) and every reverse listener.
	defer func() {
		mu.Lock()
		open := make([]*muxSub, 0, len(subs))
		for _, s := range subs {
			s.closer.Do(func() { _ = s.conn.Close() })
			open = append(open, s)
		}
		for _, ln := range reverseListeners {
			_ = ln.Close()
		}
		mu.Unlock()
		for _, s := range open {
			s.finish(c)
		}
		if c != nil && auditSession != "" {
			c.reportSessionEnd(auditSession, "mux", "")
		}
	}()

	for {
		f, err := readForwardFrame(conn)
		if err != nil {
			return
		}
		switch f.Kind {
		case frameOpen:
			// AGENT-P1-01: each OPEN carries the capability it was authorized under. When this main connection was
			// bound to a multiplex capability, the ID must match exactly and still be live; the CP-authored scope is
			// then re-checked before any dial or key write.
			capID, meta, metaOK := splitOpenMeta(string(f.Data))
			if !metaOK {
				log.Warn("multiplex: OPEN with malformed capability prefix", zap.Uint16("stream_id", f.StreamID))
				_ = write(&forwardFrame{Kind: frameClose, StreamID: f.StreamID})
				continue
			}
			if scope.capabilityID != "" {
				if capID != scope.capabilityID {
					log.Warn("multiplex: OPEN not bound to this connection's capability",
						zap.Bool("present", capID != ""), zap.Uint16("stream_id", f.StreamID))
					_ = write(&forwardFrame{Kind: frameClose, StreamID: f.StreamID})
					continue
				}
				if _, cerr := capabilities.authorizeMuxOpen(capID, conn.PeerStatic()); cerr != nil {
					log.Warn("multiplex: OPEN capability rejected",
						zap.String("capability_ref", capabilityRef(capID)), zap.Error(cerr))
					_ = write(&forwardFrame{Kind: frameClose, StreamID: f.StreamID})
					continue
				}
			}
			// AGENT-P1-01: every OPEN re-checks the CP-issued scope before any dial/key write.
			if !scope.allowsMeta(meta) {
				log.Warn("multiplex: substream denied by the session scope",
					zap.String("meta", meta), zap.Uint16("stream_id", f.StreamID))
				_ = write(&forwardFrame{Kind: frameClose, StreamID: f.StreamID})
				continue
			}
			// P2-6: CLI-initiated substream IDs are confined to [0x8000,0xFFFF]; anything else belongs to the
			// Agent-initiated domain and must never be opened by the peer. Rejecting the wrong domain (and
			// duplicate IDs) prevents a repeated OPEN from silently overwriting a live entry and crossing data.
			if f.StreamID < 0x8000 {
				log.Warn("multiplex: OPEN with an Agent-domain stream id rejected", zap.Uint16("stream", f.StreamID))
				_ = write(&forwardFrame{Kind: frameClose, StreamID: f.StreamID})
				continue
			}
			mu.Lock()
			_, dupSub := subs[f.StreamID]
			_, dupInstall := installs[f.StreamID]
			_, dupReverse := reverseListeners[f.StreamID]
			mu.Unlock()
			if dupSub || dupInstall || dupReverse {
				log.Warn("multiplex: duplicate OPEN for an in-use stream id", zap.Uint16("stream", f.StreamID))
				_ = write(&forwardFrame{Kind: frameClose, StreamID: f.StreamID})
				continue
			}
			// reverse:<token>:<bind> → an Agent-initiated reverse -R rule: bind `bind` and, for each accepted
			// remote TCP, open an Agent-initiated substream (<0x8000, data=token) on this same main connection.
			// The CLI side registered the rule via a control substream; this OPEN is the rule-install, not a
			// data substream, so it never dials a target (P3-40).
			if strings.HasPrefix(meta, reversePrefix) {
				mu.Lock()
				overLimit := len(reverseListeners) >= maxMuxReverseListeners
				mu.Unlock()
				if overLimit {
					log.Warn("multiplex: reverse listener quota exceeded", zap.Uint16("stream", f.StreamID))
					_ = write(&forwardFrame{Kind: frameClose, StreamID: f.StreamID})
					continue
				}
				ln, rerr := newReverseListener(write, &mu, subs, f.StreamID, strings.TrimPrefix(meta, reversePrefix), remote, peer, c, auditSession)
				if rerr != nil {
					log.Warn("multiplex: reverse rule install failed", zap.Uint16("stream", f.StreamID), zap.Error(rerr))
					_ = write(&forwardFrame{Kind: frameClose, StreamID: f.StreamID})
					continue
				}
				mu.Lock()
				if _, dup := reverseListeners[f.StreamID]; dup {
					mu.Unlock()
					_ = ln.Close()
					log.Warn("multiplex: duplicate reverse rule install", zap.Uint16("stream", f.StreamID))
					_ = write(&forwardFrame{Kind: frameClose, StreamID: f.StreamID})
				} else {
					reverseListeners[f.StreamID] = ln
					mu.Unlock()
				}
				continue
			}
			// keyinstall:<user> → collecting substream (passwordless key install), does not dial sshd.
			if strings.HasPrefix(meta, keyinstallPrefix) {
				mu.Lock()
				overLimit := len(installs) >= maxMuxKeyInstalls
				mu.Unlock()
				if overLimit {
					log.Warn("multiplex: key-install collector quota exceeded", zap.Uint16("stream", f.StreamID))
					_ = write(&forwardFrame{Kind: frameClose, StreamID: f.StreamID})
					continue
				}
				mu.Lock()
				installs[f.StreamID] = &keyInstallCollector{user: strings.TrimPrefix(meta, keyinstallPrefix), streamID: f.StreamID}
				mu.Unlock()
				continue
			}
			target, kind, ok := parseMuxMeta(meta, sshdAddr)
			if !ok {
				log.Warn("multiplex: unsupported substream meta", zap.String("meta", meta))
				_ = write(&forwardFrame{Kind: frameClose, StreamID: f.StreamID})
				continue
			}
			// P2-54: a controller that passed admission must still not make this device dial arbitrary
			// internal addresses via a forward substream. Gate forward: targets against the controlled-end
			// allowlist before dialing (ssh/sftp dial sshdAddr, which is never gated).
			if kind == "forward" && !forwardTargetAllowed(target) {
				log.Warn("multiplex: forward target denied by controlled-end allowlist",
					zap.String("target", target), zap.Uint16("stream_id", f.StreamID))
				_ = write(&forwardFrame{Kind: frameClose, StreamID: f.StreamID})
				continue
			}
			mu.Lock()
			overLimit := len(subs) >= maxMuxSubstreams
			mu.Unlock()
			if overLimit {
				log.Warn("multiplex: substream quota exceeded", zap.Uint16("stream", f.StreamID))
				_ = write(&forwardFrame{Kind: frameClose, StreamID: f.StreamID})
				continue
			}
			rc, err := net.DialTimeout("tcp", target, muxDialTimeout)
			if err != nil {
				log.Warn("multiplex: dial target failed", zap.String("target", target), zap.Error(err))
				_ = write(&forwardFrame{Kind: frameClose, StreamID: f.StreamID})
				continue
			}
			// Per-substream session registration.
			started := time.Now()
			sid := NotifySession("mux", remote, peer, kind)
			registerSshdConn(sid, rc)
			// Report the business substream to the CP so the console can show it separately from the main
			// tunnel. childID stays empty when there is no parent audit ID (e.g. a CP-less/local session).
			var childID string
			if c != nil && auditSession != "" {
				childID = newBusinessSessionID()
				c.reportChildStart(childID, auditSession, kind, target)
			}
			sub := &muxSub{conn: rc, childID: childID}
			mu.Lock()
			subs[f.StreamID] = sub
			mu.Unlock()

			go func(id uint16, sub *muxSub, sid string) {
				defer unregisterSshdConn(sid)
				buf := make([]byte, 32*1024)
				for {
					n, rerr := rc.Read(buf)
					if n > 0 {
						if werr := write(&forwardFrame{Kind: frameData, StreamID: id, Data: buf[:n]}); werr != nil {
							break
						}
						sub.down.Add(int64(n))
					}
					if rerr != nil {
						break
					}
				}
				mu.Lock()
				delete(subs, id)
				mu.Unlock()
				_ = write(&forwardFrame{Kind: frameClose, StreamID: id})
				_ = rc.Close()
				sub.finish(c)
				EndSession(sid, "mux", remote, kind, started)
			}(f.StreamID, sub, sid)

		case framePing:
			// RTT probe: echo back as-is (payload = CLI-written timestamp) so the controller can
			// measure end-to-end round-trip latency.
			_ = write(&forwardFrame{Kind: framePing, StreamID: f.StreamID, Data: f.Data})

		case frameData:
			mu.Lock()
			ki := installs[f.StreamID]
			sub := subs[f.StreamID]
			mu.Unlock()
			if ki != nil {
				// P2-16: enforce a per-session buffer cap on collected key bytes; on overflow,
				// reject instead of buffering unbounded memory from a flooding peer.
				if ki.buf.Len()+len(f.Data) > capKeyInstallSize {
					mu.Lock()
					delete(installs, f.StreamID)
					mu.Unlock()
					_ = write(&forwardFrame{Kind: frameData, StreamID: ki.streamID, Data: []byte("ERR: public key exceeds size limit")})
					_ = write(&forwardFrame{Kind: frameClose, StreamID: ki.streamID})
					continue
				}
				ki.buf.Write(f.Data)
				// Complete: once a full public key line containing a newline has accumulated,
				// consider it done.
				if bytes.Contains(ki.buf.Bytes(), []byte("\n")) {
					mu.Lock()
					delete(installs, f.StreamID)
					mu.Unlock()
					ki.finish(write)
				}
				continue
			}
			if sub != nil {
				_ = sub.conn.SetWriteDeadline(time.Now().Add(muxWriteTimeout))
				if _, err := sub.conn.Write(f.Data); err != nil {
					sub.closer.Do(func() { _ = sub.conn.Close() })
				} else {
					sub.up.Add(int64(len(f.Data)))
				}
				continue
			}
			// (P3-85) Neither a key install nor an open substream corresponds to this DATA frame — e.g. late
			// bytes arriving on a stream whose key install already completed and was deleted. Log the anomaly
			// instead of silently dropping it, so a peer's protocol misbehavior is visible in the agent log.
			log.Warn("multiplex: dropping DATA frame for unknown stream",
				zap.Uint16("stream", f.StreamID), zap.Int("len", len(f.Data)))

		case frameClose:
			mu.Lock()
			ki := installs[f.StreamID]
			delete(installs, f.StreamID)
			sub := subs[f.StreamID]
			delete(subs, f.StreamID)
			// Closing a reverse control substream releases its reverse listener (P3-40).
			if ln, ok := reverseListeners[f.StreamID]; ok {
				delete(reverseListeners, f.StreamID)
				_ = ln.Close()
			}
			mu.Unlock()
			if ki != nil {
				ki.finish(write)
				continue
			}
			if sub != nil {
				sub.closer.Do(func() { _ = sub.conn.Close() })
				sub.finish(c)
			}
		}
	}
}

// parseMuxMeta parses a substream OPEN metadata → (dial target, business type, supported).
func parseMuxMeta(meta, sshdAddr string) (string, string, bool) {
	if meta == "ssh" || meta == "sftp" {
		if sshdAddr == "" {
			sshdAddr = "localhost:22"
		}
		return sshdAddr, meta, true
	}
	if strings.HasPrefix(meta, "forward:") {
		return strings.TrimPrefix(meta, "forward:"), "forward", true
	}
	// reverse:... reverse -R reuse: not supported in phase 2.
	return "", "unknown", false
}

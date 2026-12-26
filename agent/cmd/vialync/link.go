// link.go `vialync link` connect daemon: local IPC + a reused main connection to each device (stage 2/M3).
//
// Background: every `vialync ssh/sftp/forward` is an independent short-lived process that every time
// re-does "punch hole -> relay". This resident daemon holds a **main connection** to each device
// (established once on the first punch/relay); later CLIs ask the daemon via its local IPC
// (127.0.0.1:<dynamic port> + token) to "open a substream for a device", and the daemon
// multiplexes multiple business substreams (ssh/sftp/forward) over the main connection with a
// framed protocol; the CLI gets an ordinary net.Conn it can read/write freely.
//
// Main-connection substream protocol (daemon <-> Agent): reuses the existing frame constants
// (see main.go readForwardFrame) and the streamID namespace - CLI (daemon) initiated streams are in
// [0x8000,0xFFFF], Agent initiated streams are in [0x0000,0x7FFF].
// OPEN metadata: ssh | sftp | forward:<host:port> | reverse:<bind>#<cliTarget>.
//
// When the daemon is unavailable, CLI commands automatically fall back to the existing standalone
// punch/relay (see each command). This file also provides requestStream as the CLI consumer hook.
package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"
	"go.uber.org/zap"

	"github.com/hust-lai/vialync/agent/clientcore"
	"github.com/hust-lai/vialync/agent/internal/agent"
	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/log"
	"github.com/hust-lai/vialync/core/transport"
)

// Multiplexing constants for the main-connection substream protocol.
const (
	// streamIDCLIBase is the first CLI (daemon)-initiated substream ID; CLI streams live in
	// [0x8000,0xFFFF] and wrap back to the base when exhausted.
	streamIDCLIBase = 0x8000
	// streamIDMax is the highest valid stream ID.
	streamIDMax = 0xFFFF
	// rttProbeTimeout caps how long a batch of RTT echo pings waits before being skipped
	// (echoing agents answer within one RTT; this only burns time on a stale/half-open channel).
	rttProbeTimeout = 1500 * time.Millisecond
	// ipcReadTimeout caps how long the CLI waits for the link daemon's IPC reply before falling
	// back to an independent connection, so a hung daemon/agent never blocks forever.
	ipcReadTimeout = 45 * time.Second
)

// ===== link.info storage =====

type linkInfo struct {
	Port  int    `json:"port"`
	Token string `json:"token,omitempty"` // ONLY for the loopback-TCP fallback; never written for pipe/socket
	Pipe  string `json:"pipe,omitempty"`  // Windows SYSTEM-service mode: named pipe to dial instead of loopback TCP
	// Socket is the Unix-domain socket path used by Linux/macOS system mode. The caller's identity comes from
	// SO_PEERCRED, so no shared token is needed (and link.info holds no credential).
	Socket string `json:"socket,omitempty"`
	// Owner identifies this daemon instance, so a daemon that exits only removes the link.info record it
	// actually published (pipe/socket mode has no token to compare against).
	Owner string `json:"owner,omitempty"`
}

func linkInfoPath() string {
	dir, err := transport.MachineConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "link.info")
}

// daemonEstablishTimeout bounds how long the client-side daemon waits for a reused main-connection establish
// before answering the waiting CLI with a concrete timeout error instead of letting it hit its own longer IPC
// read deadline. It is strictly below the CLI's requestStream read timeout so the CLI sees the real reason (and
// can fall back to standalone immediately) rather than a generic i/o timeout. A stale daemon whose establish
// hangs is allowed to keep finishing in the background (see getMaster).
const daemonEstablishTimeout = 30 * time.Second

func writeLinkInfo(i linkInfo) error {
	p := linkInfoPath()
	if p == "" {
		return fmt.Errorf("无法确定主目录")
	}
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	data, err := json.Marshal(i)
	if err != nil {
		return err
	}
	if err := os.WriteFile(p, data, 0600); err != nil {
		return err
	}
	// A token is a credential, so a link.info carrying one is ALWAYS owner-only. Pipe/socket transports no
	// longer publish a token (the caller is identified by SID / SO_PEERCRED), so their metadata can stay
	// world-readable for non-root CLIs without leaking anything (P3).
	if transport.SystemMachineMode() && i.Token == "" {
		_ = os.Chmod(p, 0644)
	}
	return nil
}

func readLinkInfo() (linkInfo, error) {
	p := linkInfoPath()
	if p == "" {
		return linkInfo{}, fmt.Errorf("无法确定主目录")
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return linkInfo{}, err
	}
	var i linkInfo
	if err := json.Unmarshal(data, &i); err != nil {
		return linkInfo{}, err
	}
	return i, nil
}

// removeLinkInfo unconditionally removes the machine-wide link.info record. Use it only where the record
// has already been proven unreachable (a stale leftover) — a daemon that is exiting must call
// removeOwnLinkInfo instead, or it can delete a record published by a *different* daemon sharing this file.
func removeLinkInfo() {
	if p := linkInfoPath(); p != "" {
		_ = os.Remove(p)
	}
}

// removeOwnLinkInfo removes link.info only when it still describes THIS daemon (same token, pipe and port).
// The file is machine-wide and can be written by more than one daemon — the SYSTEM/root service in pipe
// mode and a per-user fallback in TCP mode — so an unconditional remove on exit lets a daemon delete a
// record it does not own, leaving the surviving daemon undiscoverable. That is exactly the observed
// failure: link.info missing while the vialynclink service reported Running, which then forced every
// `vialync up` onto the UAC path because the daemon-mediated svcstart could no longer find the daemon.
func (d *daemon) removeOwnLinkInfo() {
	p := linkInfoPath()
	if p == "" || (d.published.Owner == "" && d.published.Token == "" && d.published.Socket == "") {
		return // never published a record: nothing of ours to remove
	}
	cur, err := readLinkInfo()
	if err != nil {
		return // already gone
	}
	if d.published.Owner != "" || cur.Owner != "" {
		if cur.Owner != d.published.Owner {
			return // re-published by another daemon: not ours to delete
		}
	} else if cur.Token != d.published.Token || cur.Pipe != d.published.Pipe || cur.Port != d.published.Port || cur.Socket != d.published.Socket {
		return
	}
	_ = os.Remove(p)
}

// ===== Real-time forwarding of connection stages (link daemon -> a waiting CLI) =====
//
// When a main connection is reused, the establishTunnel that builds the tunnel runs inside the
// link daemon process, and its "hints" are printed by default to the daemon's own stderr (the daemon
// is usually detached in the background, invisible on the user terminal). This provides emitStage:
// while the daemon builds a main connection it sets stageSink and forwards the stage hints
// (direct punch-in-progress... / self-hosted relay connecting...) in real time to the IPC client that
// is waiting, so both `vialync ssh` and the system `ssh` (via ProxyCommand) can see on the terminal
// which link is being used in real time. When running independently (not via the daemon) stageSink
// is empty and emitStage degrades to writing directly to stderr.

var (
	stageMu    sync.Mutex
	stageSeq   uint64
	stageSinks = map[uint64]func(string){}
)

// addStageSink registers one stage-forwarding target and returns its release function. Multiple concurrent
// IPC waiters each keep their own sink: a finishing build must not cut off another waiter's progress hints
// (P3 — the old single slot was overwritten/cleared by whichever request finished first).
func addStageSink(fn func(string)) func() {
	if fn == nil {
		return func() {}
	}
	stageMu.Lock()
	stageSeq++
	id := stageSeq
	stageSinks[id] = fn
	stageMu.Unlock()
	return func() {
		stageMu.Lock()
		delete(stageSinks, id)
		stageMu.Unlock()
	}
}

// emitStage outputs a user-visible connection stage hint: forward to every active waiter (inside the daemon)
// if any, otherwise write directly to stderr.
func emitStage(line string) {
	stageMu.Lock()
	sinks := make([]func(string), 0, len(stageSinks))
	for _, f := range stageSinks {
		sinks = append(sinks, f)
	}
	stageMu.Unlock()
	if len(sinks) == 0 {
		statusf("%s", line)
		return
	}
	for _, f := range sinks {
		f(line)
	}
}

// ===== IPC messages =====

type ipcRequest struct {
	T         string `json:"t"` // open | reverse | revfetch | revclose | stop | reload | read | bindinfo | bindcommit | fwupdate | filesupdate | secpwconnect | secpwsession | secpwstream | secpwkeepalive
	Token     string `json:"token,omitempty"`
	Device    string `json:"device,omitempty"` // ID/alias (already resolved)
	Kind      string `json:"kind,omitempty"`   // ssh | sftp | forward | keyinstall
	Fwd       string `json:"fwd,omitempty"`    // forward target (host:port); reverse: "<bind>#<cliTarget>"
	Rule      string `json:"rule,omitempty"`   // CLI-generated reverse rule token (reverse/revfetch/revclose)
	User      string `json:"user,omitempty"`   // target system username for keyinstall
	AccessKey string `json:"access_key,omitempty"`
	Alias     string `json:"alias,omitempty"` // bind: the device's chosen connection name (bindinfo returns default/existing alias)
	// Fixed-password (security-password) session delegation: the interactive CLI derives the one-time proof
	// locally and sends only that here, so the plaintext never reaches the daemon.
	SecPWProof string `json:"sec_pw_proof,omitempty"` // base64 HMAC proof for the nonce handed out by the daemon
	// SCRAM delegation (PRIVATE-P1-05): the CLI completes the exchange and returns these.
	ScramClientFinal string `json:"scram_client_final,omitempty"`
	ScramProof       string `json:"scram_proof,omitempty"`
	ScramServerSig   string `json:"scram_server_sig,omitempty"`
	// SecPWSession is the handle of a long-lived fixed-password connection (secpwsession) that a port forward
	// opens many substreams on after a single password prompt.
	SecPWSession string `json:"sec_pw_session,omitempty"`
	// fwupdate (delegated managed-forward / allowlist write, see forward_managed.go):
	Op   string `json:"op,omitempty"`   // add | rm | allow | deny
	Port int    `json:"port,omitempty"` // managed-forward local port chosen by the CLI (op=add)
	// filesupdate (delegated browse-root authorization, see files.go):
	Path          string `json:"path,omitempty"`           // canonical folder path (op=allow/deny/upload-dir)
	RootID        string `json:"root_id,omitempty"`        // root id (op=deny by id)
	ReadWrite     bool   `json:"read_write,omitempty"`     // op=allow: explicit write grant (default = read-only)
	Enabled       bool   `json:"enabled,omitempty"`        // op=read/write: new permission state
	TrashDisabled bool   `json:"trash_disabled,omitempty"` // op=trash: true = deletes are permanent
	// applyupdate (Windows UAC-free self-update delegation, see handleApplyUpdate):
	Upd *updateRequest `json:"upd,omitempty"`
}

// updateRequest carries one `vialync update` delegation from the CLI to the SYSTEM link daemon (Windows).
// The CLI has already downloaded and SHA256-verified the new binary; the daemon INDEPENDENTLY re-verifies the
// file against the signed release manifest (fail-closed) before swapping its own installed binPath and
// restarting the agent service. This is what lets a non-elevated user self-update WITHOUT a UAC prompt, while
// still rejecting a forged binary a local attacker might try to hand it.
type updateRequest struct {
	Path     string `json:"path"`     // downloaded new binary (temp file) to install
	Filename string `json:"filename"` // release asset name, e.g. vialync-windows-amd64.exe
	Ver      string `json:"ver"`      // target release tag, e.g. v0.0.13
	// Deliberately NO download-source fields: the daemon resolves the source from its OWN machine config, so a
	// caller cannot redirect the checksum lookup to a server it controls (which would let a local user install a
	// forged SYSTEM binary without any UAC). See handleApplyUpdate.
}

type ipcReply struct {
	T    string `json:"t"` // ok | err | msg
	Port int    `json:"port,omitempty"`
	// StreamToken authorizes the CLI to attach to the loopback data port. It is delivered only over the
	// already-authenticated IPC channel, so data ports need no credential published in link.info.
	StreamToken string `json:"stream_token,omitempty"`
	Via         string `json:"via,omitempty"` // actual route of the main connection: direct=direct / self=self-hosted relay / official=official relay
	RTT         int64  `json:"rtt,omitempty"` // measured round-trip latency of the main connection (ms), 0=unknown (no echo from old agent / timeout)
	Msg         string `json:"msg,omitempty"`
	// AuthError classifies a failed account authentication for delegated read queries. Values:
	// "missing" (no token) or "token_rejected" (expired/revoked/invalid token). It avoids matching localized
	// error text in the unprivileged CLI; older daemons leave it empty and the CLI uses a narrow legacy matcher.
	AuthError string `json:"auth_error,omitempty"`
	// bind delegation extras: Alias is the device's existing/default name (from bindinfo); Used is a JSON-encoded
	// set of account-level effective names, so the CLI can validate name uniqueness client-side without a CP round-trip.
	Alias string `json:"alias,omitempty"`
	Used  string `json:"used,omitempty"`
	// read delegation extra: for kind=devices, the account device list proto-marshaled + base64-encoded, so the
	// CLI (running as the invoking user) writes the user-level ~/.ssh/config — the root daemon must not.
	Devices string `json:"devices,omitempty"`
	// Fixed-password handshake: the daemon hands out the one-time nonce and later the session handle.
	Nonce  string `json:"nonce,omitempty"`
	Handle string `json:"handle,omitempty"`
	// SCRAM challenge handed to the CLI (T="scram"): client nonce, salt, iterations and the server nonce.
	ClientNonce string `json:"client_nonce,omitempty"`
	Salt        string `json:"salt,omitempty"`
	Iterations  int64  `json:"iterations,omitempty"`
	ServerNonce string `json:"server_nonce,omitempty"`
	Scheme      string `json:"scheme,omitempty"`
}

// ===== Main connection and substreams =====

// muxStream is a substream: a local loopback connection opened by the daemon for the CLI carries the data.
//
// Key design: the master's readLoop aggregates inbound frames from all substreams, but it must never
// block on a slow consumer's write - otherwise readLoop stalls and every substream on the whole main
// connection (including a normal terminal's data) all stops. So each substream has its own
// [writer goroutine + buffered channel], and readLoop enqueues with a non-blocking enqueue;
// when a consumer is too slow and fills the buffer, the stream is cut off to keep the whole main
// connection healthy.
//
// It also keeps the "registered on OPEN" semantics: before the CLI loopback is connected, early data
// (such as the SSH-2.0 version banner from sshd) goes into the outCh buffer and is written in order
// after the writer starts on connect - ensuring the first batch of data is not lost.
type muxStream struct {
	id    uint16
	mu    sync.Mutex
	conn  net.Conn    // loopback connection; nil=CLI not connected yet
	outCh chan []byte // buffered inbound data; a full buffer means the consumer is too slow
	done  chan struct{}

	closeOnce sync.Once
}

// enqueue hands a frame of main-connection data to this stream to write (non-blocking, for readLoop).
// Returns false when the buffer is full or the stream is closed; the caller then disconnects the
// stream and removes its registration to avoid dragging down the whole main connection.
func (st *muxStream) enqueue(b []byte) bool {
	select {
	case st.outCh <- b:
		return true
	case <-st.done:
		return false
	default:
		return false
	}
}

// startWriter starts this stream's write goroutine: writes outCh data in order to the loopback
// connection until done closes.
func (st *muxStream) startWriter() {
	go func() {
		for {
			select {
			case <-st.done:
				return
			case b := <-st.outCh:
				st.mu.Lock()
				c := st.conn
				st.mu.Unlock()
				if c == nil {
					continue // shouldn't happen: the writer starts only after attach
				}
				if _, err := c.Write(b); err != nil {
					st.closeConn()
					return
				}
			}
		}
	}()
}

// attach hangs the connection on once the CLI connects to the loopback port. Buffered early data is
// written in order by the writer.
func (st *muxStream) attach(conn net.Conn) {
	st.mu.Lock()
	st.conn = conn
	st.mu.Unlock()
}

// closeConn closes the stream: closes done (ends the writer) and closes the loopback connection. Idempotent.
func (st *muxStream) closeConn() {
	st.closeOnce.Do(func() {
		close(st.done)
		st.mu.Lock()
		if st.conn != nil {
			_ = st.conn.Close()
		}
		st.mu.Unlock()
	})
}

// atomicNS stores a time.Duration as nanoseconds, safe for concurrent read/write (P1-5).
type atomicNS struct{ v int64 }

func (a *atomicNS) store(d time.Duration) { atomic.StoreInt64(&a.v, int64(d)) }
func (a *atomicNS) isZero() bool          { return atomic.LoadInt64(&a.v) == 0 }
func (a *atomicNS) ms() int64             { return atomic.LoadInt64(&a.v) / int64(time.Millisecond) }

// master is a main connection to a device, over which multiple substreams are multiplexed with framing.
type master struct {
	daemon *daemon
	device string
	// regKey is the key this master is registered under in daemon.masters. It equals device for the shared
	// SSH-family main connection and differs for a dedicated key-install authorization.
	regKey string
	conn   *transport.SecureConn
	cliUDP net.PacketConn // carries UDP while establishing, kept open
	via    string         // actual route of the main connection: direct/self/official, relayed back to the CLI hint via substream
	// capID is the mux capability this main connection was bound to (empty on an old CP). Every OPEN carries it
	// so the Agent re-checks the authorization per substream.
	capID  string
	rtt    atomicNS           // end-to-end round-trip latency (ns), 0=unknown; atomic to avoid a data race (P1-5)
	pongCh chan time.Duration // RTT probe echo queue (readLoop fills, measureRTT takes)

	writeMu sync.Mutex // frame write lock for the whole main connection

	mu        sync.Mutex
	streams   map[uint16]*muxStream
	nextID    uint16 // allocation for CLI-initiated streams, >=0x8000
	idleTimer *time.Timer

	// transient marks a dedicated, never-cached main connection (a fixed-password session). It must not be
	// detached from the per-device registry or have reverse rules revoked on close — it never joined them.
	transient bool
	// sessionHandle, when non-empty, is the fixed-password forward session that owns this master: its last
	// stream ending does NOT close the connection (the session keepalive/TTL decides), and closing it drops
	// the session entry.
	sessionHandle string
}

func (m *master) allocID() uint16 {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := m.nextID
	m.nextID++
	if m.nextID > streamIDMax {
		m.nextID = streamIDCLIBase
	}
	return id
}

func (m *master) addStream(st *muxStream) {
	m.mu.Lock()
	m.streams[st.id] = st
	m.cancelIdleLocked()
	m.mu.Unlock()
}

func (m *master) cancelIdleLocked() {
	if m.idleTimer != nil {
		m.idleTimer.Stop()
		m.idleTimer = nil
	}
}

func (m *master) removeStream(id uint16) {
	m.mu.Lock()
	_, ok := m.streams[id]
	delete(m.streams, id)
	if len(m.streams) == 0 && m.idleTimer == nil {
		if m.sessionHandle != "" {
			// Session-owned: a port forward may open the next substream minutes later. The session registry
			// (keepalive + TTL) owns the lifetime, so never idle-close this connection.
		} else {
			timeout := m.daemon.idleTimeout
			if m.transient {
				// A one-shot fixed-password connection can never serve another session (its one-time proof is
				// consumed), so release it as soon as its stream ends — even if --idle is 0 (keep forever).
				timeout = 0
			}
			m.idleTimer = time.AfterFunc(timeout, func() { m.closeIfIdle() })
		}
	}
	m.mu.Unlock()
	if !ok {
		return
	}
}

func (m *master) closeIfIdle() {
	m.mu.Lock()
	idle := len(m.streams) == 0
	m.mu.Unlock()
	if idle {
		m.close()
	}
}

func (m *master) writeFrame(f *forwardFrame) error {
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	return writeForwardFrame(m.conn, f)
}

// measureRTT probes the main connection's end-to-end round-trip latency via framePing (echoed by the
// agent), averaging several samples. It fires `samples` pings at once then collects them, with a total
// wait cap of about 1.5s: with a new agent (which echoes) it finishes within about one RTT and is
// barely noticeable; with an old agent (no echo) or an unreachable path it waits at most an extra 1.5s
// before skipping. Returns 0 when it cannot be measured.
func (m *master) measureRTT(samples int) time.Duration {
	if samples <= 0 {
		samples = 3
	}
	var total time.Duration
	var n int
	for i := 0; i < samples; i++ {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(time.Now().UnixNano()))
		if err := m.writeFrame(&forwardFrame{Kind: framePing, Data: b[:]}); err != nil {
			break
		}
	}
	deadline := time.NewTimer(1500 * time.Millisecond)
	defer deadline.Stop()
	for {
		select {
		case r := <-m.pongCh:
			total += r
			n++
			if n >= samples {
				return total / time.Duration(n)
			}
		case <-deadline.C:
			if n == 0 {
				return 0
			}
			return total / time.Duration(n)
		}
	}
}

// isAlive probes whether the cached main connection to the device is still usable before it is reused,
// by sending a framePing and waiting briefly for its echo. It returns false when the write fails or no
// echo comes back, which happens when the far agent restarted/updated and left the reuse channel in a
// half-open state (the local readLoop keeps blocking without an error and would otherwise never tear it
// down, making the next ssh/sftp/forward hang with no message).
//
// Compatibility: the framing ping was introduced alongside echo support, so an old agent does NOT echo
// it — a fresh master to such an agent has m.rtt == 0. We treat "no echo but rtt was already 0 at build"
// as alive (it is an old agent that simply never echoes), and only flag a stale channel when an agent
// that used to echo (rtt > 0) stops answering. Otherwise every reuse of an old-agent channel would
// needlessly tear down and rebuild it, defeating the whole point of connection reuse.
func (m *master) isAlive() bool {
	// Drain leftover RTT echoes so a stale sample can't be mistaken for liveness.
	for {
		select {
		case <-m.pongCh:
		default:
			goto drained
		}
	}
drained:
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(time.Now().UnixNano()))
	if err := m.writeFrame(&forwardFrame{Kind: framePing, Data: b[:]}); err != nil {
		return false
	}
	select {
	case <-m.pongCh:
		return true
	case <-time.After(rttProbeTimeout):
		// Old agent doesn't echo the ping (never had RTT): treat as alive. New agent should echo; silence
		// means the channel is half-open / the far side is down — the caller destroys and rebuilds it.
		return m.rtt.isZero()
	}
}

// readLoop reads frames from the Agent on the main connection and dispatches them to the matching substream.
func (m *master) readLoop() {
	for {
		f, err := readForwardFrame(m.conn)
		if err != nil {
			break
		}
		m.mu.Lock()
		st := m.streams[f.StreamID]
		m.mu.Unlock()
		switch f.Kind {
		case framePing:
			// RTT probe echo: the payload is the nanosecond timestamp written by the sender, used to
			// compute the end-to-end round-trip latency.
			if len(f.Data) == 8 {
				sent := int64(binary.BigEndian.Uint64(f.Data))
				rtt := time.Duration(time.Now().UnixNano() - sent)
				select {
				case m.pongCh <- rtt:
				default:
				}
			}
		case frameData:
			if st != nil {
				if !st.enqueue(f.Data) {
					// The stream consumes too slowly (buffer full) or is already closed: cut it off to
					// keep the whole main connection from being dragged down.
					st.closeConn()
					m.removeStream(f.StreamID)
				}
			}
		case frameClose:
			if st != nil {
				st.closeConn()
				m.removeStream(f.StreamID)
			}
		case frameOpen:
			// A CLI-initiated OPEN (id ≥ 0x8000) never arrives from the Agent on this main connection. An
			// Agent-initiated OPEN (id < 0x8000) is a reverse -R data substream: hand it off to a goroutine
			// (readLoop is the single reader and must not block on dial/accept).
			if f.StreamID >= streamIDCLIBase {
				log.Warn("agent-initiated substream: unexpected CLI stream id", zap.Uint16("stream_id", f.StreamID))
				continue
			}
			go m.daemon.handleAgentReverseOpen(m, f)
		}
	}
	// Main connection dropped: close all substreams and clean up from the daemon registry.
	m.close()
}

// serveStream CLI loopback connection ->(framing)-> main connection (upstream), sends CLOSE after EOF.
func (m *master) serveStream(st *muxStream) {
	buf := make([]byte, 32*1024)
	for {
		n, err := st.conn.Read(buf)
		if n > 0 {
			if ferr := m.writeFrame(&forwardFrame{Kind: frameData, StreamID: st.id, Data: buf[:n]}); ferr != nil {
				break
			}
		}
		if err != nil {
			break
		}
	}
	_ = m.writeFrame(&forwardFrame{Kind: frameClose, StreamID: st.id})
	st.closeConn()
	m.removeStream(st.id)
}

// close closes this master's main connection and cleans it up from the daemon registry.
// cliUDP is only closed when this master still owns it (an upgraded-away draining master hands it over
// to the new direct master and sets its own cliUDP to nil, so we never close a socket the active path uses).
func (m *master) close() {
	if !m.transient {
		m.daemon.detachMaster(m)
	}
	// Reverse rules pinned to this connection can only leak daemon-side state once it is gone (a session
	// master may carry them too, e.g. a fixed-password `-R`), so revoke them regardless of how it was built.
	m.daemon.revokeMasterReverseRules(m)
	// A session-owned master drops its registry entry; a one-shot session has an empty handle (no-op).
	m.daemon.dropSecPWSession(m.sessionHandle)
	_ = m.conn.Close()
	if m.cliUDP != nil {
		_ = m.cliUDP.Close()
	}
	m.mu.Lock()
	for _, st := range m.streams {
		st.closeConn()
	}
	m.mu.Unlock()
}

// ===== Daemon =====

// deviceConns groups, for a single target device, the masters that currently exist simultaneously:
//
//	active:   the preferred path — every *new* substream is opened here (relay first, upgraded to
//	          direct once background hole punching succeeds).
//	draining: a previous path that still carries already-established substreams (e.g. the original relay
//	          connection after the active path upgraded to direct); it rejects new substreams and closes
//	          itself once its remaining streams finish (existing closeIfIdle / idleTimer flow).
//
// It also caches the upgrade context (D4) so the background punch can reuse it without a second handshake.
type deviceConns struct {
	active   *master
	draining map[*master]bool

	// Upgrade context captured from the first SessionResponse; the background punch reuses these so it
	// needs no second handshake.
	candidates []string
	targetEP   string
	targetPub  []byte

	upgrading bool // at most one background upgrade goroutine per device (per-device serialization)
}

// upgradeRetries is how many direct-connect upgrade attempts are made while a device's main connection is
// still on the relay, before giving up for the rest of this session. The first attempt starts right after
// the relay main connection is built; later retries (backing off over ~a dozen seconds) give a punch that
// was slow or briefly failed another chance during the rest of the session — e.g. while the user is still
// typing a password or SSH is exchanging keys — so that subsequent scp/sftp/ssh substreams reuse the now
// direct main connection instead of continuing to ride the rate-limited relay.
const (
	upgradeRetries     = 4
	upgradeBackoffBase = 2 * time.Second
)

type daemon struct {
	cmd      *cobra.Command
	cfg      *config.Config
	identity *transport.Identity
	token    string
	// published is the linkInfo this daemon wrote to the machine-wide link.info. Kept so shutdown can
	// remove the record only when it is still ours (see removeOwnLinkInfo).
	published   linkInfo
	idleTimeout time.Duration

	// viaPipe is true when this daemon listens on the Windows named pipe (SYSTEM-service
	// mode). In that mode handleIPC enforces the caller-SID white-list for machine-write operations.
	viaPipe bool
	// viaSocket is true when this daemon listens on a Unix-domain socket (Linux/macOS system
	// mode). handleIPC then identifies the caller via SO_PEERCRED instead of a shared token.
	viaSocket bool

	mu      sync.Mutex
	masters map[string]*deviceConns

	// reverseRules maps a CLI-generated reverse rule token → active reverse `-R` rule, letting the daemon
	// route Agent-initiated reverse substreams (reverse -R reuse) back to the waiting -R CLI (P3-40).
	reverseRules map[string]*reverseRule

	// secpwSessions maps a one-shot handle → a dedicated fixed-password connection, so a long-lived port
	// forward types the password once and then opens many substreams over the same authenticated tunnel.
	secpwSessions map[string]*secpwSession

	ipcLn net.Listener // the running IPC listener; closed on stop() so run()'s Accept unblocks (P1-4)

	managedFwd *forwardManager // maintainer of persistent ("managed") port forwards
}

// reverseRule is a registered reverse `-R` rule: the Agent binds `bind` (via a control substream) and, for
// each remote TCP it accepts, opens an Agent-initiated substream whose loopback port is enqueued to
// `pending` for the -R CLI to pick up with revfetch.
type reverseRule struct {
	token      string
	bind       string
	cliTarget  string
	controlID  uint16
	master     *master
	pending    chan reverseConn // Agent-initiated reverse substreams awaiting the CLI's revfetch
	lastActive time.Time
	ttlTimer   *time.Timer
}

// reverseConn is one Agent-initiated reverse substream awaiting its CLI: the loopback port plus the one-shot
// token the CLI must echo on that port (delivered in the revfetch reply, never from link.info).
type reverseConn struct {
	port  int
	token string
}

// Reverse -R reuse timing knobs (P3-40).
const (
	// reversePendingCap bounds how many buffered reverse connections await a CLI's revfetch before new ones
	// are dropped (each gets a CLOSE back to the Agent) instead of buffering unboundedly under a burst.
	reversePendingCap = 64
	// reverseFetchWait is how long a single revfetch IPC waits for the next remote connection before
	// replying "timeout". A timeout is the CLI's heartbeat: it refreshes the rule TTL, so a live-but-empty
	// -R listener is kept alive and is only reaped after reverseRuleTTL of total CLI silence.
	reverseFetchWait = 30 * time.Second
	// reverseRuleTTL fires the reaper when the -R CLI has not fetched for this long (crash, lost without
	// revclose), releasing the Agent-side reverse listener that would otherwise stay bound.
	reverseRuleTTL = 90 * time.Second
)

// refreshTTL resets the rule's idle reaper (called on register and on every revfetch, success or timeout).
func (r *reverseRule) refreshTTL(d *daemon) {
	if r.ttlTimer != nil {
		r.ttlTimer.Stop()
	}
	r.lastActive = time.Now()
	r.ttlTimer = time.AfterFunc(reverseRuleTTL, func() { d.revcloseRule(r.token, false) })
}

// getMaster returns the active main connection for the device, building it on first use. With relay-first,
// the connection comes up over the relay in milliseconds; the direct-connection upgrade runs in the
// background (maybeUpgradeMaster), so the first byte never has to wait for hole punching.
// On build failure it returns the real error (e.g. "access denied" when the Access Key is stale) so the IPC
// open handler can relay the true cause to the CLI, letting it prompt-and-retry with a fresh Key instead of
// treating every failure as "daemon unavailable".
func (d *daemon) getMaster(deviceID, accessKey string, stage func(string)) (*master, error) {
	return d.getMasterKind(deviceID, accessKey, stage, agent.SessionKindSSH)
}

// masterRegKey isolates a dedicated authorization kind (key install) from the shared SSH-family main
// connection, so a key-install substream never rides an SSH-authorized connection (AGENT-P1-01).
func masterRegKey(deviceID, sessionKind string) string {
	if sessionKind == agent.SessionKindKeyInstall {
		return deviceID + "\x00" + sessionKind
	}
	return deviceID
}

// getMasterKind is getMaster with an explicit CP session kind: the auth scope of the built main connection is
// that kind, and every OPEN must stay within it.
func (d *daemon) getMasterKind(deviceID, accessKey string, stage func(string), sessionKind string) (*master, error) {
	regKey := masterRegKey(deviceID, sessionKind)
	d.mu.Lock()
	dc := d.masters[regKey]
	d.mu.Unlock()

	if dc != nil && dc.active != nil {
		m := dc.active
		m.mu.Lock()
		m.cancelIdleLocked()
		m.mu.Unlock()
		// The far agent may have updated/restarted after the main connection was built, leaving a
		// half-open reuse channel that stops delivering data. Reusing that stale channel would hang the
		// CLI with no error (and nothing would ever tear it down). Probe liveness before reuse: if the
		// channel is dead, destroy it and rebuild a fresh one below.
		if m.isAlive() {
			return m, nil
		}
		log.Warn("link: cached master connection stale (far agent likely updated/restarted), rebuilding",
			zap.String("device", deviceID))
		m.close()
	}

	// Reload the live config just before building the connection: the link daemon is a long-lived
	// process that caches cfg once at startup, but `vialync relay` (and other local commands) change the
	// on-disk config.yaml at runtime. Re-using the startup snapshot would silently keep the old
	// self-hosted relay (or a stale broken one) for every new connection; refreshing here makes relay
	// changes take effect even if `vialync relay` did not manage to reach a running daemon. Reloading
	// first also makes the cached access-key lookup below see freshly-saved keys.
	d.reloadCfg()

	if accessKey == "" {
		accessKey = d.cfg.DeviceKey(deviceID)
	}
	// On a fresh machine the daemon's config may have no cached key for this device yet. Fetch the current key
	// from the Control Plane (mirroring the CLI's resolveAccessKey) so a newly-logged-in controller can ssh
	// account-bound devices without pasting a key, then cache it locally for the next connect. No-op when the
	// key is already cached or the machine isn't logged in (fetchAccessKeyFromCP returns "").
	if accessKey == "" {
		if fetched := fetchAccessKeyFromCP(d.cmd.Context(), d.cfg, deviceID); fetched != "" {
			accessKey = fetched
			persistAccessKey(d.cfg, deviceID, fetched)
		}
	}
	// Reuse establishTunnel: relay-first establishes the main connection to the device (multiplex=true)
	// via the relay in milliseconds; hole punching proceeds in the background.
	// The stage hints while establishing the connection (self-hosted relay... / official relay...) go via
	// emitStage to the daemon stderr, which is usually detached in the background and invisible; so while
	// building the main connection we point stageSink at the waiting IPC client and forward the stages to
	// the user terminal in real time.
	buildMaster := func(key string) (*tunnelResult, error) {
		release := func() {}
		if stage != nil {
			release = addStageSink(stage)
		}
		log.Info("link: establishing master connection", zap.String("device", deviceID))
		type establishOut struct {
			tr  *tunnelResult
			err error
		}
		estCh := make(chan establishOut, 1)
		go func() {
			tr, err := establishTunnel(d.cmd, d.cfg, deviceID, key, d.identity, "", sessionKind, true, false, true)
			estCh <- establishOut{tr, err}
		}()
		select {
		case r := <-estCh:
			release()
			return r.tr, r.err
		case <-time.After(daemonEstablishTimeout):
			// A long-lived daemon (Windows SYSTEM service) can drift into a state where establish encounters
			// an unbounded CP-session read and hangs silently, which the CLI would only notice after its own 45s read
			// timeout — surfacing a generic "i/o timeout". Bound it here so the daemon answers the CLI with a real
			// reason instead and logs the stuck point. The in-flight goroutine keeps running in the background and,
			// if it eventually succeeds, registers a warm master for the next connect — so this is not a cancellation.
			release()
			log.Warn("link: establish master connection TIMED OUT (daemon possibly stuck); leaving it to finish in background",
				zap.String("device", deviceID), zap.Duration("timeout", daemonEstablishTimeout))
			return nil, fmt.Errorf("连接守护进程为 %s 建立连接超时（若反复出现请重启连接守护进程）", deviceID)
		}
	}

	tr, err := buildMaster(accessKey)
	// A locally cached Access Key can be stale: it rotates every 24h, and this a long-lived daemon whose
	// cache (reloaded from config.yaml) may predate the rotation. The daemon is the only component that can
	// read the login token and reach the Control Plane — a delegated CLI is deliberately blind to both — so
	// pull the CURRENT key from the CP and retry once. Without this a same-account device whose Key rotated
	// since the last connect is stuck prompting the user for a Key their own account already owns.
	if err != nil && isAccessDenied(err) {
		if fresh := fetchAccessKeyFromCP(d.cmd.Context(), d.cfg, deviceID); fresh != "" && fresh != accessKey {
			log.Info("link: cached access key rejected; retrying with the current key from the Control Plane",
				zap.String("device", deviceID))
			accessKey = fresh
			tr, err = buildMaster(accessKey)
		}
	}
	if err != nil {
		log.Warn("link: establish master connection failed",
			zap.String("device", deviceID), zap.String("error", err.Error()))
		return nil, err
	}
	// The connection succeeded with the Key this request carried (e.g. pasted by a non-root controller). Persist
	// it into the daemon's own root config so the next call resolves it from cfg.DeviceKey instead of re-prompting.
	// No-op when accessKey is empty or the device's key is already saved (persistAccessKey guards that).
	if accessKey != "" {
		persistAccessKey(d.cfg, deviceID, accessKey)
	}

	d.mu.Lock()
	// Another (concurrent) builder may have registered active while we were dialing; if so, drop the one
	// we just built and return the existing active path.
	if prev, ok := d.masters[regKey]; ok && prev.active != nil {
		d.mu.Unlock()
		tr.conn.Close()
		if tr.cliUDP != nil {
			tr.cliUDP.Close()
		}
		return prev.active, nil
	}
	m := &master{
		daemon:  d,
		device:  deviceID,
		regKey:  regKey,
		conn:    tr.conn,
		cliUDP:  tr.cliUDP,
		via:     tr.route,
		capID:   tr.capabilityID,
		pongCh:  make(chan time.Duration, 8),
		streams: map[uint16]*muxStream{},
		nextID:  0x8000,
	}
	if dc == nil {
		dc = &deviceConns{draining: map[*master]bool{}}
	}
	dc.active = m
	dc.draining = map[*master]bool{}
	dc.candidates = tr.candidates
	dc.targetEP = tr.targetEP
	dc.targetPub = tr.targetPub
	d.masters[regKey] = dc
	d.mu.Unlock()

	go m.readLoop()
	// Probe the end-to-end RTT once right after the connection is established, so the CLI can judge
	// whether the path being used is fast. Give readLoop a little startup time first, then measure (the
	// RTT itself has a lower bound, so the tiny race is negligible).
	m.rtt.store(m.measureRTT(3))

	// The first byte went over the relay; try to move subsequent substreams onto a direct connection in
	// the background (D2). This never blocks the just-established relay path.
	if tr.route != "direct" {
		d.maybeUpgradeMaster(regKey)
	}
	return m, nil
}

// ===== fixed-password port-forward sessions =====

// secpwSessionIdleTTL reaps a session when its owner stops sending keepalives (process exited / crashed).
// The CLI beats every 60s while the forward runs, so 3 minutes tolerates two missed beats.
const secpwSessionIdleTTL = 3 * time.Minute

// secpwSession is one long-lived fixed-password connection serving many substreams. It is created once per
// `vialync forward -p` run (one challenge, one password prompt) and closed when the owner stops beating.
type secpwSession struct {
	master *master
	device string
	timer  *time.Timer
}

// putSecPWSession registers a freshly built session master under the given handle and arms its reaper.
func (d *daemon) putSecPWSession(handle string, m *master, device string) {
	d.mu.Lock()
	if d.secpwSessions == nil {
		d.secpwSessions = map[string]*secpwSession{}
	}
	d.secpwSessions[handle] = &secpwSession{master: m, device: device}
	d.armSecPWSessionLocked(handle)
	d.mu.Unlock()
}

// armSecPWSessionLocked (re)arms the idle reaper. The caller must hold d.mu.
func (d *daemon) armSecPWSessionLocked(handle string) {
	s := d.secpwSessions[handle]
	if s == nil {
		return
	}
	if s.timer != nil {
		s.timer.Stop()
	}
	s.timer = time.AfterFunc(secpwSessionIdleTTL, func() {
		d.mu.Lock()
		cur := d.secpwSessions[handle]
		if cur == s {
			delete(d.secpwSessions, handle)
		}
		d.mu.Unlock()
		if cur == s {
			s.master.close()
		}
	})
}

// secPWSession returns the master for handle (validating the device when given) and refreshes its TTL.
func (d *daemon) secPWSession(handle, device string) *master {
	if handle == "" {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.secpwSessions[handle]
	if s == nil || (device != "" && s.device != device) {
		return nil
	}
	d.armSecPWSessionLocked(handle)
	return s.master
}

// dropSecPWSession removes a session entry without closing its master (master.close calls this, so the
// remove-then-close paths cannot recurse).
func (d *daemon) dropSecPWSession(handle string) {
	if handle == "" {
		return
	}
	d.mu.Lock()
	if s := d.secpwSessions[handle]; s != nil {
		delete(d.secpwSessions, handle)
		if s.timer != nil {
			s.timer.Stop()
		}
	}
	d.mu.Unlock()
}

// newSecPWMaster builds a DEDICATED main connection authenticated by a fixed-password proof that the
// interactive CLI completed elsewhere. It deliberately never joins the per-device reuse registry: each proof
// is bound to a one-time challenge, so caching the connection would either replay a consumed nonce or bypass
// later challenges (the same reason secpw sessions never reuse the shared main connection).
func (d *daemon) newSecPWMaster(deviceID string, ex *secPWExchangeData, sessionHandle string, stage func(string)) (*master, error) {
	release := func() {}
	if stage != nil {
		release = addStageSink(stage)
	}
	mode := &secPWMode{cpConn: ex.cpConn}
	if ex.scramFinal != "" {
		mode.scramFinal, mode.scramProof, mode.scramServerSig = ex.scramFinal, ex.scramProof, ex.scramServerSig
	} else {
		mode.nonce, mode.proof = ex.nonce, ex.proof
	}
	type establishOut struct {
		tr  *tunnelResult
		err error
	}
	estCh := make(chan establishOut, 1)
	go func() {
		// multiplex=true is required: the Agent enters the multiplexed substream entry only when the flag is
		// set, and this session is served as exactly one substream over this dedicated connection.
		tr, err := establishTunnel(d.cmd, d.cfg, deviceID, "", d.identity, "", "ssh", true, false, true, mode)
		estCh <- establishOut{tr, err}
	}()
	var tr *tunnelResult
	select {
	case r := <-estCh:
		release()
		if r.err != nil {
			log.Warn("link: fixed-password session establish failed",
				zap.String("device", deviceID), zap.String("error", r.err.Error()))
			return nil, r.err
		}
		tr = r.tr
	case <-time.After(daemonEstablishTimeout):
		// Same bounded wait as the reused master: a stuck establish must not hang the CLI until its own read
		// timeout, and the consumed nonce cannot be retried anyway.
		release()
		return nil, fmt.Errorf("连接守护进程为 %s 建立固定密码连接超时（若反复出现请重启连接守护进程）", deviceID)
	}
	m := &master{
		daemon:        d,
		device:        deviceID,
		regKey:        deviceID,
		conn:          tr.conn,
		cliUDP:        tr.cliUDP,
		via:           tr.route,
		capID:         tr.capabilityID,
		pongCh:        make(chan time.Duration, 8),
		streams:       map[uint16]*muxStream{},
		nextID:        0x8000,
		transient:     true,
		sessionHandle: sessionHandle,
	}
	// Register before starting the reader: if the connection drops immediately, readLoop's close() must find
	// (and remove) the entry rather than leaving a dead master registered afterwards.
	if sessionHandle != "" {
		d.putSecPWSession(sessionHandle, m, deviceID)
	}
	go m.readLoop()
	// No RTT probe: a one-shot session has no later substream to place, and measuring would only delay the
	// first byte the user is waiting for (the reply then reports RTT=0 => unknown).
	return m, nil
}

// secPWProofWait bounds how long the daemon waits for the CLI's proof after handing out the nonce. The CP's
// nonce lives 30s, so the proof must come back well inside that window.
const secPWProofWait = 20 * time.Second

// secPWExchangeData is one completed daemon↔CLI fixed-password exchange (legacy HMAC or SCRAM).
type secPWExchangeData struct {
	nonce, proof               []byte
	scramFinal                 string
	scramProof, scramServerSig []byte
	cpConn                     *transport.SecureConn
}

// beginSecPWExchange dials the CP, requests a one-time fixed-password challenge, hands the challenge to the CLI
// and reads the completed proof back over the SAME IPC connection. SCRAM is preferred; a legacy device falls
// back to the mac_key nonce exchange. The returned CP connection MUST be used for the session build: the
// challenge state lives in that CP process, so reusing the connection keeps challenge and admission on one
// instance and a multi-instance CP needs no sticky routing.
func (d *daemon) beginSecPWExchange(c net.Conn, dec *json.Decoder, deviceID string) (*secPWExchangeData, bool) {
	replyErr := func(msg string) { _ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: msg}) }
	ctx, cancel := context.WithTimeout(d.cmd.Context(), 15*time.Second)
	defer cancel()
	cpConn, err := dialControlPlaneWithFallback(ctx, d.cfg, "", nil)
	if err != nil {
		replyErr("连接控制平面失败：" + err.Error())
		return nil, false
	}

	// PRIVATE-P1-05: prefer SCRAM; ok=false means the device still uses the legacy mac_key exchange.
	clientNonce, salt, iterations, serverNonce, scram, serr := clientcore.RequestSecPWScramChallenge(ctx, cpConn, deviceID)
	if serr != nil && !errors.Is(serr, clientcore.ErrNoSecurityPassword) {
		_ = cpConn.Close()
		replyErr(serr.Error())
		return nil, false
	}
	if scram {
		if werr := json.NewEncoder(c).Encode(ipcReply{
			T:           "scram",
			ClientNonce: base64.StdEncoding.EncodeToString(clientNonce),
			Salt:        base64.StdEncoding.EncodeToString(salt),
			Iterations:  iterations,
			ServerNonce: base64.StdEncoding.EncodeToString(serverNonce),
			Scheme:      clientcore.SecPWScramScheme,
		}); werr != nil {
			_ = cpConn.Close()
			return nil, false
		}
		_ = c.SetReadDeadline(time.Now().Add(secPWProofWait))
		var pr ipcRequest
		if derr := dec.Decode(&pr); derr != nil {
			_ = cpConn.Close()
			log.Warn("link: scram proof read failed", zap.Error(derr))
			return nil, false
		}
		_ = c.SetReadDeadline(time.Time{})
		proof, perr := base64.StdEncoding.DecodeString(pr.ScramProof)
		sig, gerr := base64.StdEncoding.DecodeString(pr.ScramServerSig)
		if perr != nil || gerr != nil || len(proof) == 0 || len(sig) == 0 || pr.ScramClientFinal == "" {
			_ = cpConn.Close()
			replyErr("固定密码证明无效")
			return nil, false
		}
		return &secPWExchangeData{
			scramFinal:     pr.ScramClientFinal,
			scramProof:     proof,
			scramServerSig: sig,
			cpConn:         cpConn,
		}, true
	}

	// Legacy mac_key exchange (not yet upgraded device).
	nonce, has, err := clientcore.RequestSecPWChallenge(ctx, cpConn, deviceID)
	if err != nil && !errors.Is(err, clientcore.ErrNoSecurityPassword) {
		_ = cpConn.Close()
		replyErr(err.Error())
		return nil, false
	}
	if !has || len(nonce) == 0 {
		_ = cpConn.Close()
		replyErr("该设备未设置固定密码；请在 Web 控制台设置，或改用临时密码连接")
		return nil, false
	}
	if err := json.NewEncoder(c).Encode(ipcReply{T: "nonce", Nonce: base64.StdEncoding.EncodeToString(nonce)}); err != nil {
		_ = cpConn.Close()
		return nil, false
	}
	// The CLI derives the proof locally (milliseconds after receiving the nonce) and sends it on this connection.
	_ = c.SetReadDeadline(time.Now().Add(secPWProofWait))
	var pr ipcRequest
	if err := dec.Decode(&pr); err != nil {
		_ = cpConn.Close()
		log.Warn("link: fixed-password proof read failed", zap.Error(err))
		return nil, false
	}
	_ = c.SetReadDeadline(time.Time{})
	proof, perr := base64.StdEncoding.DecodeString(pr.SecPWProof)
	if perr != nil || len(proof) == 0 {
		_ = cpConn.Close()
		replyErr("固定密码证明无效")
		return nil, false
	}
	return &secPWExchangeData{nonce: nonce, proof: proof, cpConn: cpConn}, true
}

// handleSecPWConnect serves a one-shot fixed-password session (ssh/sftp/scp): challenge, proof and admission on
// one CP connection, then one substream.
func (d *daemon) handleSecPWConnect(c net.Conn, dec *json.Decoder, req *ipcRequest) {
	d.reloadCfg()
	deviceID, derr := resolveDeviceID(d.cmd, d.cfg, req.Device)
	if derr != nil {
		_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: derr.Error()})
		return
	}
	deviceID = NormalizeDeviceID(deviceID)
	ex, ok := d.beginSecPWExchange(c, dec, deviceID)
	if !ok {
		return
	}
	m, merr := d.newSecPWMaster(deviceID, ex, "", nil)
	if m == nil {
		reason := "固定密码会话建立失败（请检查固定密码 / 设备是否在线）"
		if merr != nil {
			reason = merr.Error()
		}
		_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: reason})
		return
	}
	if req.Kind == "" {
		req.Kind = "ssh"
	}
	d.serveSubstream(c, m, req.Kind, req.Fwd, req.User)
}

// handleSecPWSession creates a long-lived fixed-password session (one prompt) that a port forward reuses.
func (d *daemon) handleSecPWSession(c net.Conn, dec *json.Decoder, req *ipcRequest) {
	d.reloadCfg()
	deviceID, derr := resolveDeviceID(d.cmd, d.cfg, req.Device)
	if derr != nil {
		_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: derr.Error()})
		return
	}
	deviceID = NormalizeDeviceID(deviceID)
	ex, ok := d.beginSecPWExchange(c, dec, deviceID)
	if !ok {
		return
	}
	handle := newDataToken()
	m, merr := d.newSecPWMaster(deviceID, ex, handle, nil)
	if m == nil {
		reason := "固定密码会话建立失败（请检查固定密码 / 设备是否在线）"
		if merr != nil {
			reason = merr.Error()
		}
		_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: reason})
		return
	}
	// The master registered itself under handle while being built (see newSecPWMaster).
	log.Info("link: fixed-password session created", zap.String("device", deviceID))
	_ = json.NewEncoder(c).Encode(ipcReply{T: "ok", Handle: handle, Via: m.via})
}

// handleSecPWStream opens one substream on an existing fixed-password session, refreshing its idle TTL.
func (d *daemon) handleSecPWStream(c net.Conn, req *ipcRequest) {
	if req.SecPWSession == "" {
		_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: "固定密码会话无效"})
		return
	}
	m := d.secPWSession(req.SecPWSession, "")
	if m == nil {
		_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: "固定密码会话已过期，请重新启动端口转发"})
		return
	}
	if req.Kind == "" {
		req.Kind = "forward"
	}
	d.serveSubstream(c, m, req.Kind, req.Fwd, req.User)
}

// handleSecPWKeepalive refreshes a session's idle TTL while its owner (the forward process) is alive.
func (d *daemon) handleSecPWKeepalive(c net.Conn, req *ipcRequest) {
	if d.secPWSession(req.SecPWSession, "") == nil {
		_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: "固定密码会话已过期"})
		return
	}
	_ = json.NewEncoder(c).Encode(ipcReply{T: "ok"})
}

// reloadCfg re-hydrates the daemon's mutable config fields from the on-disk config.yaml, without
// swapping the whole struct (identity/device might otherwise change out from under live connections).
// Called before building a new main connection and on an IPC `reload` request, so that edits made by
// `vialync relay` (or Control Plane) take effect immediately.
func (d *daemon) reloadCfg() {
	nc, e := config.Load()
	if e != nil || nc == nil {
		return
	}
	d.cfg.RelayHint = nc.RelayHint
	d.cfg.ControlPlane = nc.ControlPlane
	// Refresh the login token/email too: the daemon is a long-lived process that may have started before the
	// user logged in, so its startup snapshot has no token and building a reused main connection fails with
	// "auth failed: not logged in". Pulling the latest config here lets a later `vialync login` take effect
	// without a daemon restart — matching how a fresh CLI picks up the token on each run.
	d.cfg.Token = nc.Token
	d.cfg.Email = nc.Email
	// Refresh the alias/ID map and device→Access Key map as well: `vialync ssh` / network key-setup commands
	// persist a device's Key to config.yaml at runtime, and the daemon's startup snapshot would miss it. Without
	// this, managed forwarding to an authorized device whose Key was only just saved re-reads a stale map (empty
	// Key) and has to re-fetch from the Control Plane on every connection. Matching the maps means a just-saved
	// Key is found directly.
	d.cfg.Devices = nc.Devices
	d.cfg.DeviceKeys = nc.DeviceKeys
}

// detachMaster removes a single master from its device's container (active or draining), and drops the
// whole container when it becomes empty. Closing an active master does not affect a draining one and vice
// versa (unlike the old single-master mutual-kick).
func (d *daemon) detachMaster(m *master) {
	regKey := m.regKey
	if regKey == "" {
		regKey = m.device
	}
	d.mu.Lock()
	dc := d.masters[regKey]
	if dc != nil {
		if dc.active == m {
			dc.active = nil
		}
		delete(dc.draining, m)
		if dc.active == nil && len(dc.draining) == 0 {
			delete(d.masters, regKey)
		}
	}
	d.mu.Unlock()
}

// maybeUpgradeMaster schedules a background direct-connection upgrade for the device: it reuses the cached
// upgrade context (candidates + cliUDP) to punch a hole and, on success, promotes the direct connection to
// active and moves the current relay connection into draining. It retries with backoff across the session
// (not just once) so a punch that was slow or briefly failed gets another chance while the user is still
// connecting/typing a password, letting later substreams reuse a direct main connection. at most one
// upgrade goroutine runs per device (upgrading guards against concurrent triggers).
func (d *daemon) maybeUpgradeMaster(regKey string) {
	d.mu.Lock()
	dc := d.masters[regKey]
	if dc == nil || dc.active == nil || dc.active.via == "direct" {
		d.mu.Unlock()
		return
	}
	if dc.upgrading {
		d.mu.Unlock()
		return
	}
	dc.upgrading = true
	upCtx := *dc // snapshot the context; cliUDP is held (and later owned) by dc.active
	d.mu.Unlock()

	go func() {
		defer func() {
			d.mu.Lock()
			if d.masters[regKey] == dc {
				dc.upgrading = false
			}
			d.mu.Unlock()
		}()
		for attempt := 1; attempt <= upgradeRetries; attempt++ {
			// Stop if the relay master is gone or another path already went direct meanwhile.
			d.mu.Lock()
			cur := d.masters[regKey]
			stillRelay := cur == dc && dc.active != nil && dc.active.via != "direct"
			var capID, deviceID string
			if stillRelay {
				capID = dc.active.capID
				deviceID = dc.active.device
			}
			d.mu.Unlock()
			if !stillRelay {
				return
			}
			if attempt > 1 {
				// Back off between retries (2s, 4s, 8s): keep checking during the rest of the session
				// without hammering the network.
				time.Sleep(upgradeBackoffBase << (attempt - 2))
			}
			dconn, derr := dialAgentCandidates(upCtx.candidates, upCtx.targetEP, d.identity, upCtx.active.cliUDP, upCtx.targetPub, directBudget(d.cfg))
			if derr == nil {
				// The upgraded main connection presents the same multiplex capability. Without this the Agent
				// (which issued it over the control channel) would reject the new connection as unbound.
				if berr := clientcore.BindSessionCapability(dconn, capID); berr != nil {
					_ = dconn.Close()
					log.Debug("link: P2P upgrade rejected by capability bind", zap.Error(berr))
					continue
				}
				d.swapToDirect(regKey, dconn, capID)
				return
			}
			log.Debug("link: background P2P upgrade attempt failed, will retry",
				zap.String("device", deviceID), zap.Int("attempt", attempt), zap.Error(derr))
		}
		log.Info("link: giving up P2P upgrade this session (on relay)")
	}()
}

// swapToDirect promotes a newly established direct main connection to the device's active path. The former
// active (relay) master becomes draining: it stops taking new substreams, continues serving its existing
// ones until they finish, then closes itself via the idle timer. cliUDP ownership transfers to the direct
// master (the encrypted direct connection uses that socket; the relay path never did).
func (d *daemon) swapToDirect(regKey string, dconn *transport.SecureConn, capID string) {
	d.mu.Lock()
	dc := d.masters[regKey]
	if dc == nil || dc.active == nil {
		d.mu.Unlock()
		_ = dconn.Close()
		return
	}
	relay := dc.active
	direct := &master{
		daemon:  d,
		device:  relay.device,
		regKey:  regKey,
		conn:    dconn,
		cliUDP:  relay.cliUDP, // ownership transfer
		via:     "direct",
		capID:   capID,
		pongCh:  make(chan time.Duration, 8),
		streams: map[uint16]*muxStream{},
		nextID:  streamIDCLIBase,
	}
	relay.cliUDP = nil // relinquish the socket; a draining close must not double-close it
	dc.active = direct
	if dc.draining == nil {
		dc.draining = map[*master]bool{}
	}
	dc.draining[relay] = true
	d.mu.Unlock()

	log.Info("link: upgraded to P2P direct", zap.String("device", relay.device))

	go direct.readLoop()
	direct.rtt.store(direct.measureRTT(3))
}

// muxCapabilityPrefix introduces the capability ID on an OPEN frame (mirrors the Agent's parser).
const muxCapabilityPrefix = "cap="

// openMeta builds the OPEN metadata for one substream, prefixing the mux capability this main connection is
// bound to. The Agent re-checks that ID (and the CP-authored scope) before dialing or writing a key.
func (m *master) openMeta(kind, fwd, user string) string {
	meta := subStreamMeta(kind, fwd, user)
	if m.capID == "" {
		return meta
	}
	return muxCapabilityPrefix + m.capID + ":" + meta
}

// subStreamMeta generates the OPEN frame metadata.
func subStreamMeta(kind, fwd, user string) string {
	switch kind {
	case "forward":
		return "forward:" + fwd
	case "keyinstall":
		return "keyinstall:" + user
	case "reverse":
		return "reverse:" + fwd // Agent-initiated reverse substream, not yet supported in stage 2
	default:
		return kind // ssh / sftp
	}
}

// linkForwardAcceptTimeout caps how long a forward waits for its single loopback
// client to connect. If the CLI never dials the temporary port, the Accept times out
// and the stream/listener are reaped instead of leaking (P1-R1). Generous enough that
// a CLI that "ok"-replies before dialing the loopback port still succeeds.
const linkForwardAcceptTimeout = 10 * time.Second

// newRootCommandForService returns a minimal cobra root command whose Context() serves the
// reach/control-plane helpers inside the daemon (they call cmd.Context() and read nothing else from
// cmd). A service process has no CLI to bind flags to, so a bare root is sufficient. SetContext is
// required: the command is never Execute()d, so its context would otherwise stay nil and any
// context.WithTimeout/Deadline on d.cmd.Context() inside the daemon would panic while handling a bind
// request (see newBindSession).
func newRootCommandForService() *cobra.Command {
	cmd := &cobra.Command{Use: "vialync-link-service"}
	cmd.SetContext(context.Background())
	return cmd
}

// machineWriteOps lists the IPC operations that change machine-wide state (services, machine config,
// Access Key, self-update). They require an administrator (pipe/socket transports) or the owning account
// of a per-user daemon.
var machineWriteOps = map[string]bool{
	"stop":        true,
	"svcstart":    true,
	"svcstop":     true,
	"svcstoplink": true,
	"applyupdate": true,
	"bindcommit":  true,
	"bindkey":     true,
	"setkey":      true,
	"fwupdate":    true,
	"filesupdate": true,
	"powerupdate": true,
}

// linkDataOps lists operations that use the daemon's ACCOUNT capability or return account/secret data:
// they open sessions to devices, install keys, run fixed-password handshakes, bind devices, or render a
// read that includes the Device ID / Access Key. Reaching the local IPC endpoint must not let any local
// process borrow that capability (P1-03), so these are limited to an administrator or to the account the
// daemon itself runs as (per-user daemon) — never to "any local user".
var linkDataOps = map[string]bool{
	"open":           true,
	"reverse":        true,
	"revfetch":       true,
	"revclose":       true,
	"bindinfo":       true,
	"bindonline":     true,
	"secpwconnect":   true,
	"secpwsession":   true,
	"secpwstream":    true,
	"secpwkeepalive": true,
	"read":           true,
}

// linkOpClass is the caller-authorization class of one IPC operation.
type linkOpClass int

const (
	// linkOpHealth is a liveness probe that returns no account data; any local caller may use it.
	linkOpHealth linkOpClass = iota
	// linkOpData uses the daemon's account capability or returns account/secret data.
	linkOpData
	// linkOpAdmin changes machine-wide state.
	linkOpAdmin
)

// linkOpClassOf classifies an IPC operation, failing closed: an operation that is not explicitly a health
// probe or a data operation requires administrator rights, so a newly added op cannot be exposed to a
// standard local user by omission.
func linkOpClassOf(op string) linkOpClass {
	switch {
	case op == "reload":
		return linkOpHealth
	case machineWriteOps[op]:
		return linkOpAdmin
	case linkDataOps[op]:
		return linkOpData
	default:
		return linkOpAdmin
	}
}

// linkCaller is the identity a local IPC transport proved for one connection.
type linkCaller struct {
	identified bool // the transport proved who the caller is (peer UID/SID, or the per-user token)
	admin      bool // caller is root / an enabled Administrators member (UAC-elevated on Windows)
	self       bool // caller is the same OS account the daemon runs as
	tokenOwner bool // loopback-TCP per-user mode: the owner-only token proved "same user"
}

// canUseData reports whether the caller may run account-bearing operations (open/secpw*/read/...).
//
// TRUST MODEL (same as Tailscale): a local, OS-identified user is treated as the owner of this device, so
// reads and connections work without elevation. This is required, not merely convenient: `vialync ssh` runs
// as an SSH ProxyCommand inside Termius/JuiceSSH/VS Code, where a UAC prompt or a sudo password cannot be
// answered and would break the session. Machine-wide writes stay administrator-only (canAdmin).
//
// On a genuinely shared multi-user host this means another logged-in user can list this account's devices and
// open tunnels through the daemon. That is the accepted trade-off of "local user == device owner"; per-operation
// elevation is not viable for ProxyCommand use.
func (c linkCaller) canUseData() bool { return c.identified }

// canAdmin reports whether the caller may perform machine-wide writes. A per-user daemon's own token
// counts as admin-equivalent because its link.info is owner-only and the daemon runs as that same user;
// a system daemon never publishes a token, so a non-admin AUTHENTICATED user is never admin-equivalent.
func (c linkCaller) canAdmin() bool { return c.identified && (c.admin || c.tokenOwner) }

// isAdminRequiredErr reports whether an IPC failure was the machine-write admin gate, so CLI callers can
// fail fast with an actionable message instead of retrying a fallback that cannot succeed.
func isAdminRequiredErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), "需要管理员权限")
}

// errLinkAdminRequired is the shared message for an IPC call the system daemon refused because the caller is
// not an administrator (P1-03). It must contain "需要管理员权限" so isAdminRequiredErr recognizes it.
const errLinkAdminRequired = "未授权：需要管理员权限（Windows 请以管理员身份运行并确认 UAC；Linux 请使用 sudo）"

// errDaemonUnavailable tags "the link daemon is not reachable" so callers can fall back to a standalone tunnel
// ONLY for that class of failure, never for an authentication/protocol rejection (AGENT-P3-01).
var errDaemonUnavailable = errors.New("连接守护进程未运行")

// daemonUnavailableError keeps the existing user-facing text while carrying the sentinel for errors.Is.
type daemonUnavailableError struct{ err error }

func (e *daemonUnavailableError) Error() string {
	return errDaemonUnavailable.Error() + "：" + e.err.Error()
}
func (e *daemonUnavailableError) Unwrap() error { return e.err }
func (e *daemonUnavailableError) Is(target error) bool {
	return target == errDaemonUnavailable
}

// wrapDaemonUnavailable labels a "daemon not reachable" failure, except when the real cause is the admin gate:
// prefixing that with "未运行" would send the user chasing a service that is running fine.
func wrapDaemonUnavailable(err error) error {
	if isAdminRequiredErr(err) {
		return err
	}
	return &daemonUnavailableError{err: err}
}

// newDataToken returns a one-shot secret for a loopback data port. The CLI receives it over the authenticated
// IPC reply (not via link.info), which keeps local data ports from being hijackable by another local process.
func newDataToken() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// linkIPCFirstRequestTimeout bounds how long a freshly connected IPC client may stay silent before the
// control connection is reaped. Clients send their request immediately after dialing; a connection that
// never sends one (e.g. an aborted reachability probe) must not hold a named-pipe instance forever.
const linkIPCFirstRequestTimeout = 10 * time.Second

// handleIPC handles one CLI IPC connection.
func (d *daemon) handleIPC(c net.Conn) {
	defer c.Close()

	var req ipcRequest
	_ = c.SetReadDeadline(time.Now().Add(linkIPCFirstRequestTimeout))
	dec := json.NewDecoder(c)
	err := dec.Decode(&req)
	_ = c.SetReadDeadline(time.Time{}) // streaming requests reuse this conn after the request is decoded
	if err != nil {
		return
	}
	// Authentication: pipe/socket transports identify the CALLER (SID / SO_PEERCRED), so the shared token is
	// neither needed nor accepted as a credential. Only the loopback-TCP fallback (per-user portable mode,
	// owner-only link.info) still authenticates with the token. An identity that cannot be resolved is
	// rejected outright: there is no "unknown caller = owner" fallback (P1-03).
	var caller linkCaller
	if d.viaPipe || d.viaSocket {
		pc, ok := platformPeerCaller(c)
		if !ok {
			_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: "未授权：无法确认本地调用者身份"})
			return
		}
		caller = pc
	} else {
		if d.token == "" || subtle.ConstantTimeCompare([]byte(req.Token), []byte(d.token)) != 1 {
			_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: "未授权"})
			return
		}
		caller = linkCaller{identified: true, tokenOwner: true}
	}
	// Lightweight liveness probe: `reload` is supported by older daemons too (unlike a new message type), so
	// a freshly updated CLI can still reach a link service that is running the previous binary. It re-reads
	// the on-disk config, which also picks up a newly saved login token. It returns no account data.
	if req.T == "reload" {
		d.reloadCfg()
		_ = json.NewEncoder(c).Encode(ipcReply{T: "ok", Msg: "配置已重新加载"})
		return
	}
	// The device code is not a secret (it appears in the console, web URLs and SSH shortcuts), and the
	// status-account summary returns only masked emails/login-booleans, so any identified local caller may
	// read them: this keeps `vialync status` unelevated on a Linux system-mode host, where config.yaml is
	// root-owned and the CLI cannot read it. Everything that returns key material or full account details
	// stays behind the operation matrix below.
	if req.T == "read" && (req.Kind == "device-id" || req.Kind == "status-account") {
		if !caller.identified {
			_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: "未授权：无法确认本地调用者身份"})
			return
		}
		out, _, rerr := renderRead(req.Kind)
		if rerr != nil {
			_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: rerr.Error()})
			return
		}
		_ = json.NewEncoder(c).Encode(ipcReply{T: "ok", Msg: out})
		return
	}
	// Full operation matrix (P1-03): machine-wide writes are administrator-only, and data-plane/account
	// operations (open/reverse/secpw*/keyinstall/bind*/reads that expose the Device ID or Access Key) are
	// limited to an administrator or the account this daemon runs as. Reaching the local endpoint alone no
	// longer grants the machine's account capability.
	switch linkOpClassOf(req.T) {
	case linkOpAdmin:
		if !caller.canAdmin() {
			_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: "未授权：需要管理员权限（Windows 请以管理员身份运行并确认 UAC；Linux 请使用 sudo）"})
			return
		}
	case linkOpData:
		if !caller.canUseData() {
			_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: "未授权：需要管理员权限（Windows 请以管理员身份运行并确认 UAC；Linux 请使用 sudo）"})
			return
		}
	}
	if req.T == "stop" {
		d.stop()
		return
	}
	// Guardian-mediator ops: `vialync up`/`down` delegate starting/stopping the agent service to this SYSTEM
	// (link daemon) process, so they need no UAC. We run as SYSTEM, so the sc/systemctl start/stop succeeds.
	if req.T == "svcstart" || req.T == "svcstop" {
		out, err := serviceControlAsSystem(req.T[len("svc"):], "vialyncd")
		if err != nil {
			_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: err.Error()})
			return
		}
		_ = json.NewEncoder(c).Encode(ipcReply{T: "ok", Msg: out})
		// On `svcstop` (vialync down), also tear the tray down. The agent service runs as root but the tray is
		// launched as the graphical desktop user (agent root drops directly to that UID/GID), so a non-root
		// `vialync down` cannot signal it (EACCES). This daemon runs with elevation (SYSTEM / root), so it is the right
		// place to stop the tray as one unit. Windows is handled by runAgentStop user-process spawnManagedTray
		// teardown, but doing it here too is harmless and keeps both platforms symmetric.
		if req.T == "svcstop" {
			stopManagedTray()
		}
		// `down` stops only the AGENT service here; the link daemon itself is an Automatic/常驻
		// infrastructure service and is intentionally left RUNNING. If it self-stopped on every `down`,
		// then the next `vialync up` would have no mediator to delegate `sc start` to and would be forced
		// back onto the UAC path (breaking the symmetric, elevation-free up/down we want). The daemon's
		// own idle timeout still reclaims idle master connections, so leaving it resident is fine.
		return
	}

	// svcstoplink: `vialync down` asks this daemon (SYSTEM) to stop the link service ITSELF, so every vialync
	// process (agent + tray + link) is fully down and the binary inode is released for a clean update/uninstall.
	// The user opted into this ("down = stop everything") despite losing the elevation-free `up` mediator until
	// the AUTO_START link service returns on next boot. Reply FIRST, then self-stop, so the CLI gets "ok" before
	// this process is terminated by the SCM.
	if req.T == "svcstoplink" {
		_ = json.NewEncoder(c).Encode(ipcReply{T: "ok", Msg: "连接服务正在停止"})
		stopManagedTray()
		if out, serr := serviceControlAsSystem("stop", linkServiceName); serr != nil {
			log.Warn("link self-stop failed", zap.String("out", out), zap.Error(serr))
		}
		return
	}

	// applyupdate (Windows self-update delegation): `vialync update` hands the already-downloaded binary here
	// so a per-user daemon can replace it without UAC. Two independent gates protect it: the caller-SID check
	// above and handleApplyUpdate re-verifying the file against the SIGNED release manifest with the embedded
	// key (fail-closed). In SYSTEM-service mode the pipe is administrator-only (P1-03), so a non-elevated
	// caller is refused here and the CLI falls back to an elevated (UAC) replace. Windows-only; other
	// platforms return an error from the stub and never reach here.
	if req.T == "applyupdate" {
		msg, uerr := handleApplyUpdate(&req)
		if uerr != nil {
			// "fallback" tells the CLI that the daemon could not verify HERE (no trusted checksum obtainable), so
			// it should fall back to the elevated in-process replace — as opposed to a real verification failure
			// ("err"), which must abort.
			t := "err"
			if isApplyUpdateFallback(uerr) {
				t = "fallback"
			}
			_ = json.NewEncoder(c).Encode(ipcReply{T: t, Msg: uerr.Error()})
			return
		}
		_ = json.NewEncoder(c).Encode(ipcReply{T: "ok", Msg: msg})
		return
	}

	// Access-Key persistence delegation: a non-privileged controller cannot write the SYSTEM-owned machine
	// config (config.yaml) itself, so `persistAccessKey` delegates the save here, where this daemon (SYSTEM)
	// can. Atomic Update so a concurrent config write (e.g. bindcommit) is not clobbered. Mirrors handleBindCommit.
	if req.T == "setkey" {
		if req.Device == "" || req.AccessKey == "" {
			_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: "需要提供设备和临时密码"})
			return
		}
		// P2-11: never persist an opaque, malformed IPC value into the machine config.
		if !validAccessKeyInput(req.AccessKey) {
			_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: "临时密码格式无效"})
			return
		}
		deviceID := NormalizeDeviceID(req.Device)
		if uerr := config.Update(func(c *config.Config) error {
			c.SetDeviceKey(deviceID, req.AccessKey)
			return nil
		}); uerr != nil {
			log.Warn("setkey: daemon failed to persist access key", zap.String("device", deviceID), zap.Error(uerr))
			_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: fmt.Sprintf("保存临时密码失败：%v", uerr)})
			return
		}
		_ = json.NewEncoder(c).Encode(ipcReply{T: "ok", Msg: "临时密码已保存"})
		return
	}

	// Forward-config writes: `vialync forward add/rm/allow/deny` mutate the machine config's managed-forward
	// rules / forward allowlist. A non-root controller in Linux system mode (or a non-elevated one on Windows)
	// cannot write the root/SYSTEM-owned config.yaml, so it delegates the identical mutation here, where this
	// daemon (root/SYSTEM) can. Atomic Update so a concurrent config write is not clobbered.
	if req.T == "fwupdate" {
		if uerr := applyForwardConfigOp(req); uerr != nil {
			log.Warn("fwupdate: forward config write failed", zap.Error(uerr))
			_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: fmt.Sprintf("保存转发配置失败：%v", uerr)})
			return
		}
		_ = json.NewEncoder(c).Encode(ipcReply{T: "ok"})
		return
	}

	// Browse-root authorization writes: `vialync files allow/deny` mutate the machine config's file_roots list.
	// Same ladder as fwupdate — a non-root/non-elevated caller cannot write the root/SYSTEM-owned config.yaml, so
	// it delegates the identical mutation here. applyFilesConfigOp is shared with the CLI, so validation and
	// dedupe are the same on both paths (including for this untrusted payload).
	if req.T == "filesupdate" {
		if uerr := applyFilesConfigOp(req); uerr != nil {
			log.Warn("filesupdate: browse-root write failed", zap.Error(uerr))
			_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: fmt.Sprintf("保存文件授权失败：%v", uerr)})
			return
		}
		_ = json.NewEncoder(c).Encode(ipcReply{T: "ok"})
		return
	}

	// Remote-power switch writes: `vialync power on/off` mutates the machine config's power_control_enabled flag.
	// Same ladder as filesupdate — a non-root/non-elevated caller cannot write the root/SYSTEM-owned config.yaml.
	if req.T == "powerupdate" {
		if uerr := applyPowerConfigOp(req); uerr != nil {
			log.Warn("powerupdate: power switch write failed", zap.Error(uerr))
			_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: fmt.Sprintf("保存电源操作设置失败：%v", uerr)})
			return
		}
		_ = json.NewEncoder(c).Encode(ipcReply{T: "ok"})
		return
	}

	// Read-only queries (devices / info) rendered inside the root daemon (see link_read.go): a non-root CLI on a
	// system-mode host cannot read the root-owned config itself, so the daemon answers and returns the text.
	if req.T == "read" {
		out, devB64, rerr := renderRead(req.Kind)
		if rerr != nil {
			_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: rerr.Error(), AuthError: accountAuthErrorCode(rerr)})
			return
		}
		// Devices carries the base64 device list for kind=devices, so the CLI writes the user-level ~/.ssh/config
		// itself (this daemon runs as root/SYSTEM and must not write another user's ssh config).
		_ = json.NewEncoder(c).Encode(ipcReply{T: "ok", Msg: out, Devices: devB64})
		return
	}

	// Bind delegation (see link_bind.go): a non-root controller on a system-mode host can't read the root-owned
	// config (login token) or write it, so the daemon performs the CP/`bindDevice`/provision and persists alias+key
	// into the root config; the CLI keeps the interactive prompts and the user-level ~/.ssh/config write.
	if req.T == "bindinfo" || req.T == "bindcommit" || req.T == "bindkey" || req.T == "bindonline" {
		switch req.T {
		case "bindinfo":
			d.handleBindInfo(c, &req)
		case "bindcommit":
			d.handleBindCommit(c, &req)
		case "bindkey":
			d.handleBindKey(c, &req)
		case "bindonline":
			d.handleBindOnline(c, &req)
		}
		return
	}

	// Reverse -R reuse (P3-40): register a reverse rule, pull an Agent-initiated reverse substream, or tear a
	// rule down. These keep the daemon in charge of the persistent main connection, so the -R CLI never
	// builds its own bridge tunnel.
	if req.T == "reverse" || req.T == "revfetch" || req.T == "revclose" {
		switch req.T {
		case "reverse":
			d.handleReverseRegister(c, &req)
		case "revfetch":
			d.handleReverseFetch(c, &req)
		case "revclose":
			d.handleReverseClose(c, &req)
		}
		return
	}

	// One-shot fixed-password sessions (ssh/sftp/scp) and long-lived forward sessions both perform the whole
	// challenge → proof → admission handshake inside ONE IPC call and on ONE CP connection, so the challenge
	// state never has to be shared between CP instances.
	switch req.T {
	case "secpwconnect":
		d.handleSecPWConnect(c, dec, &req)
		return
	case "secpwsession":
		d.handleSecPWSession(c, dec, &req)
		return
	case "secpwstream":
		d.handleSecPWStream(c, &req)
		return
	case "secpwkeepalive":
		d.handleSecPWKeepalive(c, &req)
		return
	}

	if req.T != "open" || req.Device == "" {
		_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: "无效请求"})
		return
	}

	// Resolve the (possibly-alias) target to a device ID using the daemon's own root-readable config. A
	// controller in system mode passes the RAW alias/name (it can't read the root config itself), so the daemon
	// resolves alias → device code here; a raw code/ID passes straight through.
	d.reloadCfg()
	deviceID, derr := resolveDeviceID(d.cmd, d.cfg, req.Device)
	if derr != nil {
		_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: derr.Error()})
		return
	}
	deviceID = NormalizeDeviceID(deviceID)
	if req.Kind == "" {
		req.Kind = "ssh"
	}
	// A key-install substream is authorized as its own kind, never by the shared SSH-family main connection.
	masterKind := agent.SessionKindSSH
	if req.Kind == agent.SessionKindKeyInstall {
		masterKind = agent.SessionKindKeyInstall
	}
	// While establishing the main connection, forward establishTunnel's stage hints (direct
	// punch-in-progress... / switch to relay...) to this client so the user terminal sees in real time
	// which link is being used. Prefer a buffered forward (writing to the loopback does not block the main flow).
	stage := func(line string) {
		_ = json.NewEncoder(c).Encode(ipcReply{T: "msg", Msg: line})
	}
	m, merr := d.getMasterKind(deviceID, req.AccessKey, stage, masterKind)
	if m == nil {
		// Surface the real cause so the CLI can tell "Access Key rejected" from "daemon actually unavailable":
		// on a stale Key the establish error contains "access denied", which the CLI detects and prompts to
		// re-enter the latest Key and retry via the daemon (instead of dropping to a one-shot session).
		reason := "主连接建立失败（请检查临时密码 / 设备是否在线）"
		if merr != nil {
			reason = merr.Error()
		}
		_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: reason})
		return
	}

	d.serveSubstream(c, m, req.Kind, req.Fwd, req.User)
}

// serveSubstream opens one substream on m and hands the IPC client a loopback data port to pump bytes through.
// Shared by the Access-Key `open` handler and the fixed-password-session `secpwstream` handler.
func (d *daemon) serveSubstream(c net.Conn, m *master, kind, fwd, user string) {
	// Register the placeholder substream first (OPEN can send/receive data immediately; early data that
	// arrives before the CLI loopback connects goes into the pending buffer), then send OPEN so the Agent
	// dials the target (keyinstall is a collection substream). Order matters: avoid dropping the first batch
	// of data the Agent echoes back (such as sshd's SSH-2.0 version banner) before the CLI loopback connects.
	id := m.allocID()
	st := &muxStream{id: id, outCh: make(chan []byte, 256), done: make(chan struct{})}
	m.addStream(st)
	if err := m.writeFrame(&forwardFrame{Kind: frameOpen, StreamID: id, Data: []byte(m.openMeta(kind, fwd, user))}); err != nil {
		m.removeStream(id)
		_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: "打开子流失败"})
		return
	}

	// Local temporary loopback port: the CLI connects to `port` and uses it as the byte carrier of the substream.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		m.removeStream(id)
		_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: "无本地端口"})
		return
	}
	port := ln.Addr().(*net.TCPAddr).Port
	dataToken := newDataToken()
	if err := json.NewEncoder(c).Encode(ipcReply{T: "ok", Port: port, StreamToken: dataToken, Via: m.via, RTT: m.rtt.ms()}); err != nil {
		m.removeStream(id)
		_ = ln.Close()
		return
	}

	// Guard against a loopback client that never connects: cap the single Accept
	// so the stream/listener can be reaped instead of leaking the goroutine (P1-R1).
	if tcpLn, ok := ln.(*net.TCPListener); ok {
		_ = tcpLn.SetDeadline(time.Now().Add(linkForwardAcceptTimeout))
	}
	cliConn, err := ln.Accept()
	if err != nil {
		m.removeStream(id)
		_ = ln.Close()
		return
	}
	// P2-6: the loopback data port otherwise accepts the first local client with no proof of identity, so any
	// local process racing to connect could hijack the SSH/sftp data flow. Require the client to echo the
	// one-shot token delivered in the IPC reply above (newline-terminated), with a short deadline.
	_ = cliConn.SetReadDeadline(time.Now().Add(linkForwardAcceptTimeout))
	tokenLine := make([]byte, 0, 128)
	buf := make([]byte, 1)
	for {
		if _, err := cliConn.Read(buf); err != nil {
			m.removeStream(id)
			_ = cliConn.Close()
			_ = ln.Close()
			return
		}
		if buf[0] == '\n' {
			break
		}
		if len(tokenLine) >= 128 {
			m.removeStream(id)
			_ = cliConn.Close()
			_ = ln.Close()
			return
		}
		tokenLine = append(tokenLine, buf[0])
	}
	_ = cliConn.SetReadDeadline(time.Time{})
	if subtle.ConstantTimeCompare([]byte(tokenLine), []byte(dataToken)) != 1 {
		m.removeStream(id)
		_ = cliConn.Close()
		_ = ln.Close()
		return
	}
	// Only one loopback client is expected per forward. Close the listener
	// immediately after the connection is attached, otherwise the TCP listener
	// and its file descriptor leak for the life of the daemon (P1-R1).
	_ = ln.Close()
	st.attach(cliConn)
	st.startWriter() // start each stream's write goroutine, writing buffered early data in order to the loopback connection
	go m.serveStream(st)
}

// ===== Reverse -R reuse (P3-40) =====

// reverseMeta builds the Agent-visible reverse rule-install metadata for a control substream:
// "reverse:<token>:<bind>".
func reverseMeta(token, bind string) string { return "reverse:" + token + ":" + bind }

// enforceNonWildcardBind rejects a reverse -R bind that would expose a port to all interfaces, mirroring
// the primary Agent-side check (P2-57): a controlled-end reverse listener must be pinned to a specific
// loopback/interface address, never a wildcard.
func enforceNonWildcardBind(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("无效的绑定 %q：%v", addr, err)
	}
	host = strings.Trim(host, "[]")
	if host == "" || host == "*" {
		return fmt.Errorf("绑定 %q 会暴露所有网卡；请使用特定的回环/网卡地址", addr)
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		return fmt.Errorf("绑定 %q 会暴露所有网卡；请使用 127.0.0.1 或特定地址", addr)
	}
	return nil
}

// handleReverseRegister installs a reverse -R rule on the device's main connection: it allocates a control
// substream whose OPEN metadata instructs the Agent to bind `bind` (rejecting wildcards, mirrored as a
// first-line defense alongside the Agent-side P2-57 check) and to route every accepted remote TCP as an
// Agent-initiated reverse substream back to this rule. The CLI then pulls those with revfetch.
func (d *daemon) handleReverseRegister(c net.Conn, req *ipcRequest) {
	replyErr := func(msg string) { _ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: msg}) }
	idx := strings.Index(req.Fwd, "#")
	if req.Rule == "" || req.Device == "" || idx <= 0 || idx == len(req.Fwd)-1 {
		replyErr("无效的反向请求")
		return
	}
	bind := req.Fwd[:idx]
	if err := enforceNonWildcardBind(bind); err != nil {
		replyErr("反向转发不允许通配绑定：" + bind)
		return
	}
	var m *master
	if req.SecPWSession != "" {
		// A fixed-password `-R` rides the session's dedicated connection; a stale handle must fail loudly
		// rather than silently falling back to a possibly empty Access Key.
		m = d.secPWSession(req.SecPWSession, NormalizeDeviceID(req.Device))
		if m == nil {
			replyErr("固定密码会话已过期，请重新启动端口转发")
			return
		}
	} else {
		var merr error
		m, merr = d.getMaster(NormalizeDeviceID(req.Device), req.AccessKey, nil)
		if m == nil {
			replyErr(fmt.Sprintf("主连接失败：%v", merr))
			return
		}
	}
	d.mu.Lock()
	if _, exists := d.reverseRules[req.Rule]; exists {
		d.mu.Unlock()
		replyErr("反向规则已注册")
		return
	}
	rule := &reverseRule{
		token:     req.Rule,
		bind:      bind,
		cliTarget: req.Fwd[idx+1:],
		controlID: m.allocID(),
		master:    m,
		pending:   make(chan reverseConn, reversePendingCap),
	}
	// Register the control substream so the main connection is kept non-idle while the -R is active.
	m.addStream(&muxStream{id: rule.controlID, outCh: make(chan []byte, 256), done: make(chan struct{})})
	d.reverseRules[req.Rule] = rule
	rule.refreshTTL(d)
	d.mu.Unlock()
	if err := m.writeFrame(&forwardFrame{Kind: frameOpen, StreamID: rule.controlID, Data: []byte(m.openMeta("reverse", rule.token+":"+bind, ""))}); err != nil {
		d.revcloseRule(req.Rule, false)
		replyErr("打开反向控制流失败")
		return
	}
	_ = json.NewEncoder(c).Encode(ipcReply{T: "ok"})
}

// handleReverseFetch pulls the next Agent-initiated reverse substream for a registered rule and hands its
// loopback port to the CLI. A timeout is the CLI's heartbeat: it refreshes the rule TTL (so a live-but-idle
// -R listener is not reaped), and the CLI simply re-issues immediately.
func (d *daemon) handleReverseFetch(c net.Conn, req *ipcRequest) {
	replyErr := func(msg string) { _ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: msg}) }
	d.mu.Lock()
	rule := d.reverseRules[req.Rule]
	d.mu.Unlock()
	if rule == nil {
		replyErr("未知的反向规则")
		return
	}
	var rc reverseConn
	select {
	case p, ok := <-rule.pending:
		if !ok {
			replyErr("反向规则已关闭")
			return
		}
		rc = p
	case <-time.After(reverseFetchWait):
		d.mu.Lock()
		if cur := d.reverseRules[req.Rule]; cur == rule {
			rule.refreshTTL(d)
		}
		d.mu.Unlock()
		replyErr("timeout")
		return
	}
	d.mu.Lock()
	if cur := d.reverseRules[req.Rule]; cur == rule {
		rule.refreshTTL(d)
	}
	d.mu.Unlock()
	_ = json.NewEncoder(c).Encode(ipcReply{T: "ok", Port: rc.port, StreamToken: rc.token})
}

// handleReverseClose tears a reverse rule down (called by the -R CLI on exit).
func (d *daemon) handleReverseClose(c net.Conn, req *ipcRequest) {
	d.revcloseRule(req.Rule, true)
	_ = json.NewEncoder(c).Encode(ipcReply{T: "ok"})
}

// revcloseRule removes a reverse rule: stops its TTL, sends CLOSE on its control substream (so the Agent
// releases the reverse listener) and removes that substream. writeClose=false is used when the master is
// already closing (the control write would fail anyway).
func (d *daemon) revcloseRule(token string, writeClose bool) {
	d.mu.Lock()
	rule := d.reverseRules[token]
	if rule == nil {
		d.mu.Unlock()
		return
	}
	delete(d.reverseRules, token)
	if rule.ttlTimer != nil {
		rule.ttlTimer.Stop()
	}
	m := rule.master
	d.mu.Unlock()
	if m == nil {
		return
	}
	if writeClose {
		_ = m.writeFrame(&forwardFrame{Kind: frameClose, StreamID: rule.controlID})
	}
	m.removeStream(rule.controlID)
}

// revokeMasterReverseRules ends every reverse rule that rides on a closing master (P3-40): when the main
// connection to a device drops, its Agent-side reverse listeners are gone automatically, so the rules can
// only leak daemon-side state — revoke them.
func (d *daemon) revokeMasterReverseRules(m *master) {
	d.mu.Lock()
	var tokens []string
	for t, r := range d.reverseRules {
		if r.master == m {
			tokens = append(tokens, t)
		}
	}
	d.mu.Unlock()
	for _, t := range tokens {
		d.revcloseRule(t, false)
	}
}

// handleAgentReverseOpen services an Agent-initiated reverse substream OPEN on a main connection: it looks
// up the rule by the echoed token, creates a loopback port for the -R CLI to dial, enqueues the port, and
// attaches the accepted loopback half to a muxStream so the substream streams over the main connection.
// It runs in its own goroutine (readLoop is the single reader and must not block on dial/accept).
func (d *daemon) handleAgentReverseOpen(m *master, f *forwardFrame) {
	d.mu.Lock()
	rule := d.reverseRules[string(f.Data)]
	d.mu.Unlock()
	if rule == nil {
		// No matching -R rule: tell the Agent to drop this remote connection.
		_ = m.writeFrame(&forwardFrame{Kind: frameClose, StreamID: f.StreamID})
		return
	}
	id := f.StreamID
	ln, lerr := net.Listen("tcp", "127.0.0.1:0")
	if lerr != nil {
		_ = m.writeFrame(&forwardFrame{Kind: frameClose, StreamID: id})
		return
	}
	port := ln.Addr().(*net.TCPAddr).Port
	dataToken := newDataToken()
	st := &muxStream{id: id, outCh: make(chan []byte, 256), done: make(chan struct{})}
	m.addStream(st)

	select {
	case rule.pending <- reverseConn{port: port, token: dataToken}:
	default:
		// The -R CLI is not pulling fast enough (or is gone): drop the connection.
		m.removeStream(id)
		_ = ln.Close()
		_ = m.writeFrame(&forwardFrame{Kind: frameClose, StreamID: id})
		return
	}

	// Accept the CLI's loopback connection (P2-6 token-backed, like handleIPC) and serve the substream.
	go func() {
		defer ln.Close()
		if tcpLn, ok := ln.(*net.TCPListener); ok {
			_ = tcpLn.SetDeadline(time.Now().Add(linkForwardAcceptTimeout))
		}
		cliConn, aerr := ln.Accept()
		if aerr != nil {
			// Never dialed within the deadline: reap the stream instead of leaking it.
			m.removeStream(id)
			return
		}
		_ = cliConn.SetReadDeadline(time.Now().Add(linkForwardAcceptTimeout))
		tokenLine := make([]byte, 0, 128)
		buf := make([]byte, 1)
		for {
			if _, rerr := cliConn.Read(buf); rerr != nil {
				break
			}
			if buf[0] == '\n' {
				break
			}
			if len(tokenLine) >= 128 {
				break
			}
			tokenLine = append(tokenLine, buf[0])
		}
		_ = cliConn.SetReadDeadline(time.Time{})
		if subtle.ConstantTimeCompare([]byte(tokenLine), []byte(dataToken)) != 1 {
			m.removeStream(id)
			_ = cliConn.Close()
			return
		}
		st.attach(cliConn)
		st.startWriter()
		go m.serveStream(st)
	}()
}

// openStream opens a substream on the device's main connection (reusing the same mux path as an IPC
// "open") and returns a CONNECTED loopback pipe whose bytes are carried to/from the far side. For a
// forward substream, fwd is the target the Agent dials (e.g. "127.0.0.1:22") and kind is "forward".
// Used by the managed-forward maintainer so it rides the same relay-fast main connection as ssh rather
// than opening independent tunnels per connection.
func (d *daemon) openStream(deviceID, accessKey, kind, fwd, user string) (net.Conn, string, error) {
	m, merr := d.getMaster(deviceID, accessKey, nil)
	if m == nil {
		if merr == nil {
			merr = fmt.Errorf("主连接建立失败（请检查临时密码 / 设备是否在线）")
		}
		return nil, "", merr
	}
	id := m.allocID()
	st := &muxStream{id: id, outCh: make(chan []byte, 256), done: make(chan struct{})}
	m.addStream(st)
	if err := m.writeFrame(&forwardFrame{Kind: frameOpen, StreamID: id, Data: []byte(m.openMeta(kind, fwd, user))}); err != nil {
		m.removeStream(id)
		return nil, "", err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		m.removeStream(id)
		return nil, "", err
	}
	if tcpLn, ok := ln.(*net.TCPListener); ok {
		_ = tcpLn.SetDeadline(time.Now().Add(linkForwardAcceptTimeout))
	}
	// Dial ourselves to get the client half of the loopback; the accepted half is attached to the stream.
	clientConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		m.removeStream(id)
		_ = ln.Close()
		return nil, "", err
	}
	serverConn, err := ln.Accept()
	_ = ln.Close()
	if err != nil {
		_ = clientConn.Close()
		m.removeStream(id)
		return nil, "", err
	}
	st.attach(serverConn)
	st.startWriter()
	go m.serveStream(st)
	return clientConn, m.via, nil
}

// stop gracefully stops the daemon: removes link.info and disconnects all main connections.
func (d *daemon) stop() {
	// Close the IPC listener first so run()'s Accept unblocks and the daemon process actually exits
	// — otherwise the run loop stays blocked in accept forever and a `vialync link stop` never terminates (P1-4).
	if d.ipcLn != nil {
		_ = d.ipcLn.Close()
		d.ipcLn = nil
	}
	d.mu.Lock()
	var all []*master
	for _, dc := range d.masters {
		if dc.active != nil {
			all = append(all, dc.active)
		}
		for dm := range dc.draining {
			all = append(all, dm)
		}
	}
	d.masters = map[string]*deviceConns{}
	d.mu.Unlock()
	// close outside the lock: master.close() re-enters the daemon mutex via detachMaster.
	for _, m := range all {
		m.close()
	}
	// Close managed-forward listeners so their local ports are released on daemon stop.
	d.stopManagedForwards()
	if d.published.Socket != "" {
		removeLinkSocket(d.published.Socket)
	}
	d.removeOwnLinkInfo()
}

// linkStackRequestFile triggers an on-demand goroutine dump from the link daemon; linkStackDumpFile is where
// the dump lands. The daemon normally runs as a SYSTEM service: its stdout/stderr go to session 0 and are
// discarded, and a Windows service cannot be sent a console signal, so when it burns CPU or hangs there is
// otherwise NO way to see where it is stuck. Creating the request file (as an administrator — the data dir is
// SYSTEM-owned) makes the daemon snapshot every goroutine's stack.
const (
	linkStackRequestFile = "link-stack.request"
	linkStackDumpFile    = "link-stack.log"
)

// linkDataFilePath returns name inside the machine data dir, or "" when that dir cannot be resolved.
func linkDataFilePath(name string) string {
	dir, err := transport.MachineConfigDir()
	if err != nil || dir == "" {
		return ""
	}
	return filepath.Join(dir, name)
}

// watchLinkStackDumpRequest answers the request file with a full goroutine dump, then removes the request, so
// one file produces exactly one snapshot (re-create it for another). Polling rather than a filesystem watcher
// keeps this dependency-free, and a one-second cadence is ample for an on-demand diagnostic.
func watchLinkStackDumpRequest(stop <-chan struct{}) {
	req := linkDataFilePath(linkStackRequestFile)
	dump := linkDataFilePath(linkStackDumpFile)
	if req == "" || dump == "" {
		return // best-effort: no data dir, no diagnostic
	}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		if _, err := os.Stat(req); err != nil {
			continue
		}
		dumpGoroutines(dump)
		_ = os.Remove(req)
	}
}

// dumpGoroutines writes a timestamped snapshot of every goroutine's stack, retrying once with a larger buffer
// when the first snapshot was truncated (a daemon with many live substreams has more stacks to record).
func dumpGoroutines(path string) {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	if n == len(buf) {
		buf = make([]byte, 4<<20)
		n = runtime.Stack(buf, true)
	}
	header := fmt.Sprintf("=== vialync link daemon goroutine dump ===\ntime: %s\ngoroutines: %d\n\n",
		time.Now().Format(time.RFC3339), runtime.NumGoroutine())
	if err := os.WriteFile(path, append([]byte(header), buf[:n]...), 0600); err != nil {
		log.Warn("link daemon: failed to write goroutine dump", zap.String("path", path), zap.Error(err))
		return
	}
	log.Info("link daemon: goroutine dump written",
		zap.String("path", path), zap.Int("goroutines", runtime.NumGoroutine()))
}

func (d *daemon) run() error {
	var ln net.Listener
	socketPath := ""
	tcpMode := false
	switch {
	case d.viaPipe && runtime.GOOS == "windows":
		pl, err := newPipeListener()
		if err != nil {
			return fmt.Errorf("初始化管道失败：%w", err)
		}
		ln = pl
	case runtime.GOOS != "windows" && transport.SystemMachineMode():
		// Linux/macOS system mode: a Unix-domain socket lets the daemon identify the caller via SO_PEERCRED,
		// so no shared token needs to be published in link.info (P3).
		l, p, serr := newSocketListener()
		if serr != nil {
			return fmt.Errorf("初始化本地 IPC socket 失败：%w", serr)
		}
		ln, socketPath = l, p
		d.viaSocket = true
	default:
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return fmt.Errorf("监听 IPC 失败：%w", err)
		}
		ln = l
		tcpMode = true
	}
	defer ln.Close()
	d.ipcLn = ln

	ownerBuf := make([]byte, 8)
	if _, err := rand.Read(ownerBuf); err != nil {
		return fmt.Errorf("生成守护进程标识失败：%w", err)
	}
	info := linkInfo{Owner: hex.EncodeToString(ownerBuf)}
	if tcpMode {
		buf := make([]byte, 16)
		if _, err := rand.Read(buf); err != nil {
			return fmt.Errorf("生成令牌失败：%w", err)
		}
		d.token = hex.EncodeToString(buf)
		info.Token = d.token
		info.Port = ln.Addr().(*net.TCPAddr).Port
	} else if socketPath != "" {
		info.Socket = socketPath
	} else {
		info.Pipe = linkPipeName
	}
	if err := writeLinkInfo(info); err != nil {
		return fmt.Errorf("写入 link.info 失败：%w", err)
	}
	d.published = info
	switch {
	case info.Pipe != "":
		fmt.Printf("vialync link 守护进程已启动，IPC 管道 %s（信息已写入 %s）\n", info.Pipe, linkInfoPath())
	case info.Socket != "":
		fmt.Printf("vialync link 守护进程已启动，IPC socket %s（信息已写入 %s）\n", info.Socket, linkInfoPath())
	default:
		fmt.Printf("vialync link 守护进程已启动，IPC 127.0.0.1:%d（令牌已写入 %s）\n", info.Port, linkInfoPath())
	}
	fmt.Println("按 Ctrl-C 停止，或运行 `vialync link stop`。")

	// Maintain persistent ("managed") port forwards from forward_rules in the background; the reconcile
	// loop pulls the config on a ticker so `vialync forward add/rm` take effect without a daemon restart.
	d.startManagedForwards()

	// On-demand diagnostics: answer a request file with a goroutine dump, so a runaway or hung daemon (SYSTEM
	// service: no console, no console signal, no debug endpoint) can still be inspected from outside.
	diagStop := make(chan struct{})
	defer close(diagStop)
	go watchLinkStackDumpRequest(diagStop)

	for {
		c, err := ln.Accept()
		if err != nil {
			// A transient accept error (e.g. a loopback connection dropped mid-handshake) must not kill the whole
			// daemon's IPC listener; keep accepting. Only a closed listener (deferred ln.Close on return) stops it.
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				continue
			}
			return err
		}
		go func(c net.Conn) {
			// A panic while handling one IPC connection (e.g. a bind request reaching a bad Control-Plane
			// path) must NOT take down the SYSTEM link service and strand every other caller. Recover here,
			// record the crash, and keep serving. autoReport is best-effort and needs the daemon's own
			// config, so it runs inside the (root) process where config is readable.
			defer func() {
				if r := recover(); r != nil {
					stack := make([]byte, stackBytes)
					n := runtime.Stack(stack, true)
					crashText := fmt.Sprintf("panic in link IPC handler: %v", r)
					log.Warn(crashText, zap.ByteString("stack", stack[:n]))
					autoReport("crash", crashText, string(stack[:n]))
					_ = c.Close()
				}
			}()
			d.handleIPC(c)
		}(c)
	}
}

// ===== New commands =====

func newLinkCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "link",
		Short: "连接复用守护进程（内部命令；请用 `vialync up` / `vialync down` 管理）",
		Long: "常驻进程，为每台设备保持主连接（打洞/中继各一次）；之后的 ssh/sftp/forward\n" +
			"通过本地 IPC 复用同一条主连接开启子流，避免每次都重新打洞→中继。\n\n" +
			"这是内部组件，正常情况下由 `vialync up` / `vialync down` 自动管理（up 会拉起它，down 会停掉它），\n" +
			"不需要手动执行。直接在终端运行 `vialync link` 会自动转入后台并立即返回；若守护进程已在运行，\n" +
			"则不重复启动，只提示已在运行。\n\n" +
			"管理子命令：\n" +
			"  vialync link status      # 查看守护进程是否在运行\n" +
			"  vialync link stop        # 停止守护进程并清理 link.info\n" +
			"  vialync link install     # Windows：注册为 SYSTEM 服务（vialynclink）；其他平台：登录自启动\n" +
			"  vialync link uninstall   # 移除服务 / 登录自启动\n" +
			"  vialync link autostart   # 查询服务 / 登录自启动状态\n\n" +
			"在 Windows 上连接守护进程作为 SYSTEM 服务运行，使每个本地用户的 CLI 都能把\n" +
			"机器级写入操作（bind/login）委托给它而无需 UAC 提示。在 Linux/macOS 上它是用户会话\n" +
			"（systemd --user / 登录自启动 / LaunchAgent）守护进程。",
		// Internal component: keep it out of the help listing so the command surface stays tailscale-like
		// (`vialync up` / `vialync down` own the whole local stack). Still invocable for debugging.
		Hidden: true,
		Run: func(cmd *cobra.Command, args []string) {
			if len(args) > 0 {
				switch args[0] {
				case "status":
					runLinkStatus()
					return
				case "stop":
					runLinkStop()
					return
				case "install":
					if runtime.GOOS == "windows" || (runtime.GOOS == "linux" && transport.SystemMachineMode()) {
						fmt.Println(installLinkService())
						return
					}
					fmt.Println(installLinkAutostart())
					return
				case "uninstall":
					if runtime.GOOS == "windows" || (runtime.GOOS == "linux" && transport.SystemMachineMode()) {
						fmt.Println(removeLinkService())
						return
					}
					fmt.Println(removeLinkAutostart())
					return
				case "autostart":
					if runtime.GOOS == "windows" || (runtime.GOOS == "linux" && transport.SystemMachineMode()) {
						fmt.Println(linkServiceStatus())
						return
					}
					fmt.Println("link 登录自启动: " + linkAutostartStatus())
					return
				default:
					fmt.Printf("未知子命令：%s（支持：status / stop / install / uninstall / autostart）\n", args[0])
					os.Exit(1)
				}
			}
			applyVerbose(cmd)
			// link is a background companion (login autostart / spawn); on Windows hide its console so no
			// stray window appears on user login. Non-Windows is a no-op.
			hideConsoleWindow()

			// Never start a SECOND daemon. Both instances publish into the single machine-wide link.info, so the
			// newcomer overwrites the running daemon's record; and when the user later Ctrl-Cs the newcomer, its
			// exit path removes that record (removeOwnLinkInfo), leaving the legitimate daemon undiscoverable —
			// after which every command cold-starts a new daemon (and `vialync status` starts prompting for a
			// sudo password). Report the existing daemon and return instead.
			if linkDaemonRunning() {
				fmt.Println("连接守护进程已在运行，无需再次启动。")
				return
			}
			// A terminal `vialync link` must not occupy the shell either: start the daemon detached and return,
			// exactly like `vialync up`. The service form (`link --service`) is intercepted in main() before
			// cobra, and the detached child (VIALYNC_LINK_DAEMON=1) runs in the foreground as the daemon.
			if maybeDaemonizeLink() {
				return
			}

			cfg, err := config.Load()
			if err != nil {
				failf("加载配置失败：%v", err)
			}
			identity, err := transport.LoadIdentity()
			if err != nil {
				fmt.Printf("加载本地身份失败：%v\n", err)
				os.Exit(1)
			}
			idle, _ := cmd.Flags().GetDuration("idle")
			d := &daemon{
				cmd:           cmd,
				cfg:           cfg,
				identity:      identity,
				idleTimeout:   idle,
				masters:       map[string]*deviceConns{},
				reverseRules:  map[string]*reverseRule{},
				secpwSessions: map[string]*secpwSession{},
			}
			if err := d.run(); err != nil {
				log.Warn("link daemon exited", zap.String("error", err.Error()))
			}
			d.removeOwnLinkInfo()
		},
	}
	cmd.Flags().String("cp", "", "控制平面地址（默认：从配置文件读取）")
	cmd.Flags().Duration("idle", 60*time.Second, "子流归零后的空闲超时（0 = 永久保持连接）")
	return cmd
}

// ensureLinkDaemonUp pulls the connection-reuse daemon (link) up if it is not running, and waits briefly for
// it to become reachable (link.info present + IPC port listening). It is called at agent startup (runAgent) so a
// controller machine has the daemon warm before the first `vialync ssh` instead of cold-starting it inside
// declareStream's short readiness window (the source of the intermittent "daemon unavailable" flicker on systems
// online without a logged-in desktop user). Best-effort: if it cannot become ready in time, the per-ssh
// ensureLinkDaemon path retries and falls back to a standalone connection as a last resort.
func ensureLinkDaemonUp() {
	if linkDaemonRunning() {
		return
	}
	// Linux system mode, running as the root agent (systemd service): the root link daemon service
	// (vialynclink) is what lets a non-root user do elevation-free `vialync up`/`down` by delegating the
	// systemctl start/stop to it over IPC. If it is not installed yet, register it once automatically so
	// noone needs to run `sudo vialync link install` by hand. Requires root to write /etc/systemd/system,
	// which is exactly the case here (the service unit is running as root).
	if runtime.GOOS == "linux" && !linkDaemonAsService() && isSuperuser() {
		_ = installLinkService()
	}
	// On Windows with the SYSTEM link service installed, prefer starting the service (no user daemon
	// needed) before falling back to the per-user detached spawn. On Linux the same applies once the
	// root link service (vialynclink) is installed.
	if linkDaemonAsService() {
		// The installed service IS the daemon: start it and wait for it to publish link.info. Do NOT also
		// spawn a per-user daemon — both share the single machine-wide link.info, so the per-user one
		// overwrites the service's record and then deletes it on exit (see removeOwnLinkInfo). That
		// combination is what left link.info missing while vialynclink reported Running.
		_ = startServiceNamed(linkServiceName)
	} else {
		spawnLinkBackground()
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		info, err := readLinkInfo()
		if err == nil && linkInfoUsable(info) {
			if probeLinkIPC(info) == nil {
				return
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func runLinkStatus() {
	if !linkDaemonRunning() {
		fmt.Println("状态：守护进程未运行")
		return
	}
	info, _ := readLinkInfo()
	if info.Pipe != "" {
		fmt.Printf("状态：守护进程在线（IPC 管道 %s）\n", info.Pipe)
	} else if info.Socket != "" {
		fmt.Printf("状态：守护进程在线（IPC socket %s）\n", info.Socket)
	} else {
		fmt.Printf("状态：守护进程在线（IPC 127.0.0.1:%d）\n", info.Port)
	}
}

// linkDaemonRunning reports whether the link daemon is running (a valid link.info exists and the IPC transport is reachable).
func linkDaemonRunning() bool {
	info, err := readLinkInfo()
	if err != nil {
		return false
	}
	if !linkInfoUsable(info) {
		return false
	}
	c, err := dialLinkIPC(info)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// spawnLinkBackground starts the link daemon in the background in a detached way (not via a system
// service), so it can be pulled up right after login. Platform-specific: on Windows it must separate
// from the caller (a short-lived `ssh` ProxyCommand) and its SSH data pipes, or the daemon dies with it
// and the reuse is never usable; see link_spawn_windows.go / link_spawn_unix.go.

// linkDaemonNeedsRoot reports whether the link daemon must run as ROOT. In Linux system single-identity
// mode the daemon reads the root-owned /var/lib/vialync identity and writes the machine /var/lib/vialync
// link.info, so a non-root CLI cannot run it itself — a cold-starting CLI must elevate once (via sudo) to
// start it, after which every local user's low-privileged CLI drives the same root daemon. (Windows machine
// mode has its own SCM-service layout and is left unchanged.)
func linkDaemonNeedsRoot() bool {
	return runtime.GOOS == "linux" && transport.SystemMachineMode()
}

// dialerDelegatesToRootDaemon reports whether THIS controller invocation must build every connection through
// the root link daemon because the invoking (non-root) user cannot read the machine identity itself. In that
// situation there is no standalone fallback — the daemon is the ONLY dialer, so the CLI must never try to load
// the root-owned identity (it would fail) nor sudo on the hot path.
func dialerDelegatesToRootDaemon() bool {
	return linkDaemonNeedsRoot() && !isSuperuser()
}

// linkDaemonAsService reports whether the link daemon runs as a persisted system service that can
// serve elevation-free `vialync up`/`down` (guardian-mediator). On Windows this is the SMS
// SYSTEM service (vialynclink); on Linux a root systemd unit (vialynclink.service). When true,
// machine-write commands delegate to the service over IPC instead of prompting for UAC/sudo.
// Non-Linux/Windows (darwin/others) always returns false (no backing service).
func linkDaemonAsService() bool {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		return false
	}
	installed, err := LinkServiceInstalled()
	return err == nil && installed
}

// daemonDelegate caches the dial-delegation decision for the CLI process. A CLI serves exactly one subcommand
// per invocation, so this is a stable, cheap one-time computation used by ssh/sftp/scp/forward to decide whether
// the invoking non-root user must route every dial through the root link daemon. On Windows it extends to the
// SYSTEM link service (vialynclink): when installed, commands delegate machine-write work to it rather than
// elevating via UAC.
var daemonDelegate = dialerDelegatesToRootDaemon() || linkDaemonAsService()

// ensureLinkAutostart registers the link user-level login autostart automatically after a successful
// login, and ensures the daemon is running right now. Idempotent: repeated logins do not re-register;
// if the daemon is already running it is skipped. So most users do not need to run `link install` by hand.
// Returns a short hint for the user (success/failure).
func ensureLinkAutostart() string {
	// 1. On Windows the SYSTEM link service (Automatic) is the autostart mechanism; ensure it is
	// installed/running instead of the old per-user HKCU Run. Elsewhere keep the platform's login
	// autostart (systemd --user / HKCU / LaunchAgent).
	if runtime.GOOS == "windows" {
		if !linkDaemonAsService() {
			installLinkService()
		}
		if !linkDaemonRunning() {
			_ = startServiceNamed(linkServiceName)
		}
		return "已自动将连接复用守护进程（link）配置为随系统启动。"
	}
	// 1. Register the autostart (idempotent). Some platforms (Windows/macOS) only take effect at next login.
	// Ignore its verbose output; only whether it succeeded matters.
	status := linkAutostartStatus()
	if status == "not installed" {
		installLinkAutostart()
	}
	// 2. If the daemon is not running right now, pull it up in the background immediately so that after
	// this machine logs in it can be used as a controller.
	if !linkDaemonRunning() {
		spawnLinkBackground()
	}
	return "已自动将连接复用守护进程（link）配置为登录时启动；重启后也会运行。"
}

func runLinkStop() {
	info, err := readLinkInfo()
	if err != nil {
		fmt.Println("守护进程未运行（无 link.info）")
		return
	}
	c, err := dialLinkIPC(info)
	if err != nil {
		fmt.Println("守护进程 IPC 不可达，正在清理 link.info")
		removeLinkInfo()
		return
	}
	_ = json.NewEncoder(c).Encode(ipcRequest{T: "stop", Token: info.Token})
	_ = c.Close()
	fmt.Println("已通知守护进程停止。")
}

// stopLinkQuiet stops the running link daemon without printing anything. It is used when the agent stops
// (down/uninstall/signal) to release the binary inode the daemon holds, without adding noise to the output.
// No-op when the daemon is not running.
func stopLinkQuiet() {
	info, err := readLinkInfo()
	if err != nil {
		return
	}
	c, err := dialLinkIPC(info)
	if err != nil {
		removeLinkInfo()
		return
	}
	_ = json.NewEncoder(c).Encode(ipcRequest{T: "stop", Token: info.Token})
	_ = c.Close()
}

// linkServiceAction asks the running link daemon to start/stop the agent systemd/SCM service on behalf of
// the caller (IPC types "svcstart"/"svcstop"), returning the service control output. This is what makes
// `vialync up` / `vialync down` symmetric and elevation-free on Windows: instead of the CLI re-elevating,
// the SYSTEM link service (which already has privilege) runs `sc start/stop` for it.
func linkServiceAction(action string) (string, error) {
	info, err := readLinkInfo()
	if err != nil {
		return "", err
	}
	c, err := dialLinkIPC(info)
	if err != nil {
		return "", err
	}
	defer c.Close()
	if err := json.NewEncoder(c).Encode(ipcRequest{T: action, Token: info.Token}); err != nil {
		return "", err
	}
	var rep ipcReply
	if err := json.NewDecoder(c).Decode(&rep); err != nil {
		return "", err
	}
	if rep.T == "ok" {
		return rep.Msg, nil
	}
	return "", fmt.Errorf("%s", strings.TrimSpace(rep.Msg))
}

// linkStopLinkService asks the running SYSTEM link daemon to stop its OWN service (IPC "svcstoplink"), releasing
// the binary the service holds so `vialyc down` leaves every vialync process stopped and the exe unlockable.
// Best-effort: the daemon replies "ok" before it self-stops, so we only err when the daemon is unreachable.
func linkStopLinkService() error {
	info, err := readLinkInfo()
	if err != nil {
		return err
	}
	c, err := dialLinkIPC(info)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := json.NewEncoder(c).Encode(ipcRequest{T: "svcstoplink", Token: info.Token}); err != nil {
		return err
	}
	var rep ipcReply
	if err := json.NewDecoder(c).Decode(&rep); err != nil {
		return err
	}
	if rep.T != "ok" {
		return fmt.Errorf("%s", strings.TrimSpace(rep.Msg))
	}
	return nil
}

// notifyLinkReload asks a running link daemon to re-read the on-disk config (RelayHint / Control Plane),
// so edits made by `vialync relay` take effect without restarting the daemon. No-op (and silent) when the
// daemon is not running; the daemon also self-reloads before building any fresh main connection.
func notifyLinkReload() {
	info, err := readLinkInfo()
	if err != nil {
		return
	}
	c, err := dialLinkIPC(info)
	if err != nil {
		return
	}
	defer c.Close()
	_ = json.NewEncoder(c).Encode(ipcRequest{T: "reload", Token: info.Token})
}

// ===== IPC client (for CLI commands to reuse the main connection to open substreams) =====

// dialLinkIPC opens the control channel to the running link daemon. In Windows SYSTEM-service
// mode the daemon listens on a named pipe (link.info.Pipe set); otherwise it is the legacy
// loopback TCP port. Using a named pipe lets the daemon resolve the caller SID for the
// write-class white-list; the pipe DACL is SYSTEM + Administrators only (P1-03), so a
// non-elevated caller cannot reach it and the CLI must use the elevated path instead.
func dialLinkIPC(info linkInfo) (net.Conn, error) {
	if info.Pipe != "" {
		return dialLinkPipe()
	}
	if info.Socket != "" {
		return dialLinkSocket(info.Socket)
	}
	return net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", info.Port), 2*time.Second)
}

// probeLinkIPC verifies that the daemon is not only listening but actually answering. A plain
// connect-and-close leaves the server blocked reading a request that never arrives (and, on Windows, a
// silent named-pipe connection could occupy an instance); sending a ping + reading the reply makes the
// probe release the connection deterministically.
func probeLinkIPC(info linkInfo) error {
	c, err := dialLinkIPC(info)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if err := json.NewEncoder(c).Encode(ipcRequest{T: "reload", Token: info.Token}); err != nil {
		return err
	}
	var rep ipcReply
	if err := json.NewDecoder(c).Decode(&rep); err != nil {
		return err
	}
	if rep.T != "ok" {
		return fmt.Errorf("%s", strings.TrimSpace(rep.Msg))
	}
	return nil
}

// ensureLinkDaemon makes sure the local link daemon is running and returns its linkInfo.
// If the daemon is not running (or is running but IPC is unreachable), it pulls it up in the background
// automatically and polls until ready (at most about 4s). So link appears automatically when the
// controller actually needs a connection, instead of relying on the registration at the user's login.
func ensureLinkDaemon() (linkInfo, error) {
	for attempt := 0; attempt < 2; attempt++ {
		info, err := readLinkInfo()
		if err == nil && linkInfoUsable(info) {
			// link.info exists, then confirm the daemon process is really reachable (the file may be
			// left over after a crash, or the service may be Running but its pipe is wedged).
			perr := probeLinkIPC(info)
			if perr == nil {
				return info, nil
			}
			// A running system daemon refuses non-administrator callers at the transport (0600 socket /
			// admin-only pipe). Report that precisely instead of "not running" — retrying, spawning or
			// elevating a second instance cannot fix it (P1-03).
			if errors.Is(perr, os.ErrPermission) {
				return linkInfo{}, fmt.Errorf("%s", errLinkAdminRequired)
			}
		}
		// The daemon is absent: pull it up (interactive cold start) and wait for the transport to become ready.
		// Prefer the persisted SYSTEM service when it is installed (vialynclink): this owns the machine
		// link.info under the SYSTEM-owned data root that a non-privileged user cannot write, and it is the same
		// path the agent startup uses (ensureLinkDaemonUp). Spawning a detached per-user daemon here while a
		// service is installed would race it over link.info / the named pipe, producing the flaky
		// "connection daemon unavailable" reuse the user hit. Only fall back to the per-user spawn when the
		// machine has no link service at all (per-user layout: macOS / self-hosted without a service).
		if linkDaemonAsService() {
			_ = startServiceNamed(linkServiceName)
		} else {
			spawnLinkBackgroundInteractive()
		}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			info2, rerr := readLinkInfo()
			if rerr == nil && linkInfoUsable(info2) {
				if perr := probeLinkIPC(info2); perr == nil {
					return info2, nil
				} else if errors.Is(perr, os.ErrPermission) {
					return linkInfo{}, fmt.Errorf("%s", errLinkAdminRequired)
				}
			}
			time.Sleep(150 * time.Millisecond)
		}
		// The wait timed out and it is still not ready: try another round (it will spawn again next time,
		// but the daemon may still be starting).
	}
	return linkInfo{}, fmt.Errorf("连接守护进程启动失败")
}

// linkInfoUsable reports whether a linkInfo carries a usable transport (loopback TCP port, a Unix socket,
// or a named-pipe name).
func linkInfoUsable(info linkInfo) bool {
	return info.Pipe != "" || info.Socket != "" || info.Port > 0
}

// requestStream requests a substream to `device` from the local daemon, returning a net.Conn that can
// be read/written directly as a tunnel, the actual route of the main connection ("direct"/"self"/"official"),
// and the measured round-trip latency (ms, 0=unknown).
// It returns an error when the daemon is not running / link.info is missing / connection fails; the caller
// should fall back to standalone punch/relay.
// The link daemon is essentially a "connection-reuse daemon" and should exist automatically when the
// controller needs it (not only at login); so if the daemon is not running this function pulls it up in
// the background and waits for it, then submits the substream request.
func requestStream(deviceID, kind, fwd, accessKey string) (net.Conn, string, int64, error) {
	return requestStreamIPC(ipcRequest{T: "open", Device: deviceID, Kind: kind, Fwd: fwd, AccessKey: accessKey})
}

// requestStreamSecPW opens a one-shot fixed-password substream (ssh/sftp/scp). The whole challenge → proof →
// admission handshake runs inside one IPC call on one CP connection.
func requestStreamSecPW(deviceID, kind string) (net.Conn, string, int64, error) {
	rep, err := secPWExchange(ipcRequest{T: "secpwconnect", Device: deviceID, Kind: kind})
	if err != nil {
		return nil, "", 0, err
	}
	if rep.T != "ok" {
		return nil, "", 0, fmt.Errorf("连接守护进程：%s", strings.TrimSpace(rep.Msg))
	}
	return attachStream(rep)
}

// secPWExchange asks the user for the fixed password, then performs the combined challenge+proof handshake over
// ONE IPC connection: the daemon fetches the nonce from the CP, this process derives the proof locally (the
// plaintext never leaves it) and sends it back, and the daemon builds the session on the SAME CP connection.
// Because no challenge state has to cross CP instances, a multi-instance CP needs no sticky routing.
func secPWExchange(req ipcRequest) (ipcReply, error) {
	// Prompt BEFORE the daemon requests the nonce: the CP nonce lives 30s, so the human typing time must not
	// sit inside that window.
	pw := secPWPrompt()
	if pw == "" {
		failf("连接已取消（未提供固定密码）。")
	}
	info, err := ensureLinkDaemon()
	if err != nil {
		return ipcReply{}, wrapDaemonUnavailable(err)
	}
	ipcConn, err := dialLinkIPC(info)
	if err != nil {
		return ipcReply{}, fmt.Errorf("连接守护进程不可达：%w", err)
	}
	defer ipcConn.Close()
	req.Token = info.Token
	if err := json.NewEncoder(ipcConn).Encode(req); err != nil {
		return ipcReply{}, err
	}
	dec := json.NewDecoder(ipcConn)
	// 1) Wait for the one-time nonce (the daemon dials the CP first, so allow for connect + handshake).
	_ = ipcConn.SetReadDeadline(time.Now().Add(30 * time.Second))
	var rep ipcReply
	if err := dec.Decode(&rep); err != nil {
		return ipcReply{}, err
	}
	switch rep.T {
	case "scram":
		clientNonce, e1 := base64.StdEncoding.DecodeString(rep.ClientNonce)
		salt, e2 := base64.StdEncoding.DecodeString(rep.Salt)
		serverNonce, e3 := base64.StdEncoding.DecodeString(rep.ServerNonce)
		if e1 != nil || e2 != nil || e3 != nil || len(clientNonce) == 0 || len(salt) == 0 || len(serverNonce) == 0 {
			return ipcReply{}, fmt.Errorf("连接守护进程返回了无效的固定密码挑战")
		}
		final, proof, sig, xerr := clientcore.SecPWSCRAMExchange(pw, salt, rep.Iterations, req.Device, clientNonce, serverNonce)
		if xerr != nil {
			return ipcReply{}, xerr
		}
		if err := json.NewEncoder(ipcConn).Encode(ipcRequest{
			T:                "secpwproof",
			ScramClientFinal: final,
			ScramProof:       base64.StdEncoding.EncodeToString(proof),
			ScramServerSig:   base64.StdEncoding.EncodeToString(sig),
		}); err != nil {
			return ipcReply{}, err
		}
	case "nonce":
		nonce, derr := base64.StdEncoding.DecodeString(rep.Nonce)
		if derr != nil || len(nonce) == 0 {
			return ipcReply{}, fmt.Errorf("连接守护进程返回了无效的固定密码挑战")
		}
		macKey := clientcore.DeriveSecPWKey(pw)
		if macKey == nil {
			return ipcReply{}, fmt.Errorf("派生固定密码验证密钥失败")
		}
		proof := clientcore.SecPWProof(macKey, nonce)
		clear(macKey)
		if err := json.NewEncoder(ipcConn).Encode(ipcRequest{T: "secpwproof", SecPWProof: base64.StdEncoding.EncodeToString(proof)}); err != nil {
			return ipcReply{}, err
		}
	default:
		// "err" carries the daemon's own reason (e.g. the device has no fixed password).
		return rep, nil
	}
	// 2) Wait for the tunnel: stage hints then the terminal ok/err.
	_ = ipcConn.SetReadDeadline(time.Now().Add(45 * time.Second))
	sp := newSpinner("正在通过连接守护进程建立固定密码隧道")
	sp.Start()
	for {
		if err := dec.Decode(&rep); err != nil {
			sp.Stop("")
			return ipcReply{}, err
		}
		if rep.T == "msg" {
			sp.Stop("")
			statusf("%s", rep.Msg)
			continue
		}
		sp.Stop("")
		return rep, nil
	}
}

// requestSecPWSessionOpen creates a long-lived fixed-password session (one prompt) for port forwarding.
func requestSecPWSessionOpen(deviceID string) (string, error) {
	rep, err := secPWExchange(ipcRequest{T: "secpwsession", Device: deviceID})
	if err != nil {
		return "", err
	}
	if rep.T != "ok" {
		return "", fmt.Errorf("连接守护进程：%s", strings.TrimSpace(rep.Msg))
	}
	if rep.Handle == "" {
		return "", fmt.Errorf("连接守护进程未返回固定密码会话句柄")
	}
	return rep.Handle, nil
}

// requestStreamIPC sends one substream request to the daemon and attaches to its loopback data port.
func requestStreamIPC(req ipcRequest) (net.Conn, string, int64, error) {
	rep, err := ipcRequestWithProgress(req, "正在通过连接守护进程建立隧道")
	if err != nil {
		return nil, "", 0, err
	}
	if rep.T != "ok" {
		return nil, "", 0, fmt.Errorf("连接守护进程：%s", strings.TrimSpace(rep.Msg))
	}
	return attachStream(rep)
}

// attachStream dials the daemon's one-shot loopback data port and proves identity with the reply token.
func attachStream(rep ipcReply) (net.Conn, string, int64, error) {
	stream, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", rep.Port), 2*time.Second)
	if err != nil {
		return nil, "", 0, fmt.Errorf("连接子流失败：%w", err)
	}
	// P2-6: prove identity to the daemon's data port by echoing the one-shot token from the IPC reply
	// (newline-terminated); the daemon rejects the connection before streaming data if it is missing/wrong.
	if _, werr := fmt.Fprintf(stream, "%s\n", rep.StreamToken); werr != nil {
		_ = stream.Close()
		return nil, "", 0, fmt.Errorf("子流认证失败：%w", werr)
	}
	return stream, rep.Via, rep.RTT, nil
}

// requestSecPWSessionStream opens one substream on an existing fixed-password session (no new challenge).
func requestSecPWSessionStream(handle, kind, fwd string) (net.Conn, string, int64, error) {
	return requestStreamIPC(ipcRequest{T: "secpwstream", SecPWSession: handle, Kind: kind, Fwd: fwd})
}

// keepSecPWSession beats an idle fixed-password session so the daemon keeps its dedicated tunnel open for the
// lifetime of this process. It runs until the process exits; the daemon reaps the session if beats stop.
func keepSecPWSession(handle string) {
	t := time.NewTicker(60 * time.Second)
	defer t.Stop()
	for range t.C {
		if err := secPWSessionKeepalive(handle); err != nil {
			log.Debug("fixed-password session keepalive failed", zap.Error(err))
		}
	}
}

// secPWSessionKeepalive sends one keepalive beat over IPC (no progress UI: it runs in a background goroutine).
// It deliberately does NOT cold-start the daemon (unlike ensureLinkDaemon): a keepalive must never spawn a
// process as a side effect, it just reports the daemon as unreachable.
func secPWSessionKeepalive(handle string) error {
	info, err := readLinkInfo()
	if err != nil {
		return err
	}
	if !linkInfoUsable(info) {
		return fmt.Errorf("连接守护进程未运行")
	}
	ipcConn, err := dialLinkIPC(info)
	if err != nil {
		return err
	}
	defer ipcConn.Close()
	_ = ipcConn.SetReadDeadline(time.Now().Add(8 * time.Second))
	if err := json.NewEncoder(ipcConn).Encode(ipcRequest{
		T: "secpwkeepalive", Token: info.Token, SecPWSession: handle,
	}); err != nil {
		return err
	}
	var rep ipcReply
	if err := json.NewDecoder(ipcConn).Decode(&rep); err != nil {
		return err
	}
	if rep.T != "ok" {
		return fmt.Errorf("%s", strings.TrimSpace(rep.Msg))
	}
	return nil
}

// ipcRequestWithProgress sends req and waits for the terminal ok/err reply, streaming the daemon's stage hints
// to the user meanwhile (establishing a tunnel can take a few seconds, and silence looks like a hang).
func ipcRequestWithProgress(req ipcRequest, spinnerMsg string) (ipcReply, error) {
	info, err := ensureLinkDaemon()
	if err != nil {
		return ipcReply{}, wrapDaemonUnavailable(err)
	}
	ipcConn, err := dialLinkIPC(info)
	if err != nil {
		return ipcReply{}, fmt.Errorf("连接守护进程不可达：%w", err)
	}
	defer ipcConn.Close()
	req.Token = info.Token
	if err := json.NewEncoder(ipcConn).Encode(req); err != nil {
		return ipcReply{}, err
	}
	// Whole-read timeout fallback: even if the daemon/agent hangs, this does not spin forever.
	_ = ipcConn.SetReadDeadline(time.Now().Add(45 * time.Second))
	sp := newSpinner(spinnerMsg)
	sp.Start()
	for {
		var rep ipcReply
		if err := json.NewDecoder(ipcConn).Decode(&rep); err != nil {
			sp.Stop("")
			return ipcReply{}, err
		}
		switch rep.T {
		case "msg":
			// Real-time stage hints while the daemon builds the connection: stop the generic animation and
			// show them line by line so the user can see which link is being used.
			sp.Stop("")
			statusf("%s", rep.Msg)
		default:
			sp.Stop("")
			return rep, nil
		}
	}
}

// linkPersistAccessKey delegates an Access-Key write to the local link daemon (over IPC "setkey"), which runs as
// SYSTEM and can write the machine config even when the invoking user cannot. Best-effort: returns an error when
// no daemon is reachable or the daemon rejects the write, and the caller keeps its local-fallback warning.
func linkPersistAccessKey(deviceID, accessKey string) error {
	if deviceID == "" || accessKey == "" {
		return fmt.Errorf("需要提供设备和临时密码")
	}
	info, err := ensureLinkDaemon()
	if err != nil {
		return wrapDaemonUnavailable(err)
	}
	ipcConn, err := dialLinkIPC(info)
	if err != nil {
		return fmt.Errorf("连接守护进程不可达：%w", err)
	}
	defer ipcConn.Close()
	_ = ipcConn.SetReadDeadline(time.Now().Add(8 * time.Second))
	if err := json.NewEncoder(ipcConn).Encode(ipcRequest{
		T: "setkey", Token: info.Token, Device: deviceID, AccessKey: accessKey,
	}); err != nil {
		return err
	}
	var rep ipcReply
	if err := json.NewDecoder(ipcConn).Decode(&rep); err != nil {
		return err
	}
	if rep.T != "ok" {
		return fmt.Errorf("连接守护进程：%s", strings.TrimSpace(rep.Msg))
	}
	return nil
}

// requestKeyInstallStream requests a keyinstall substream from the local daemon (keyinstallPrefix:<user>),
// specifically for passwordless public-key push: it returns a direct connection to that substream, on which
// the CLI writes the public-key line and reads the receipt.
// Returns an error when the daemon is unavailable; the caller falls back to establishing a reused main connection itself.
func requestKeyInstallStream(deviceID, systemUser, accessKey string) (net.Conn, error) {
	info, err := ensureLinkDaemon()
	if err != nil {
		return nil, wrapDaemonUnavailable(err)
	}
	ipcConn, err := dialLinkIPC(info)
	if err != nil {
		return nil, fmt.Errorf("连接守护进程不可达：%w", err)
	}
	defer ipcConn.Close()
	if err := json.NewEncoder(ipcConn).Encode(ipcRequest{
		T: "open", Token: info.Token, Device: deviceID, Kind: "keyinstall", User: systemUser, AccessKey: accessKey,
	}); err != nil {
		return nil, err
	}
	// Establishing the main connection to the target device may take a while (punch hole -> relay);
	// show the stage hints line by line in the meantime. Also add a whole-read timeout fallback so a hung
	// daemon/agent does not make the CLI wait forever (after the timeout the caller falls back to a standalone tunnel).
	_ = ipcConn.SetReadDeadline(time.Now().Add(ipcReadTimeout))
	sp := newSpinner("正在通过连接守护进程建立公钥推送隧道")
	sp.Start()
	var rep ipcReply
	for {
		if err := json.NewDecoder(ipcConn).Decode(&rep); err != nil {
			sp.Stop("")
			return nil, fmt.Errorf("等待连接守护进程回复：%w", err)
		}
		switch rep.T {
		case "msg":
			sp.Stop("")
			statusf("%s", rep.Msg)
		case "ok", "err":
			sp.Stop("")
			goto reply
		default:
			sp.Stop("")
			goto reply
		}
	}
reply:
	if rep.T != "ok" {
		return nil, fmt.Errorf("连接守护进程：%s", strings.TrimSpace(rep.Msg))
	}
	// AGENT-P3-01: attach exactly like every other substream, proving identity with the one-shot token from THIS
	// IPC reply (rep.StreamToken). The old code echoed info.Token — the daemon's long-lived IPC credential — which
	// the data port does not accept, and it bypassed the shared attach path.
	c, _, _, err := attachStream(rep)
	if err != nil {
		return nil, err
	}
	return c, nil
}

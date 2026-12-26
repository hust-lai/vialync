// dial.go data-channel establishment: Control-Plane front-end fallback, P2P hole punching, relay fallback.

package clientcore

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"github.com/hust-lai/vialync/core/cpcert"
	"github.com/hust-lai/vialync/core/log"
	"github.com/hust-lai/vialync/core/nat"
	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/relayticket"
	"github.com/hust-lai/vialync/core/sessionid"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"
)

// DialControlPlaneWithFallback dials every front-end CONCURRENTLY and returns the first that connects. Racing
// (instead of serial attempts) keeps a command fast when one candidate is black-holed; the whole race is
// bounded by ControlPlaneFallbackTimeout so a fully unreachable set fails quickly.
func DialControlPlaneWithFallback(ctx context.Context, addrs []string, verbose bool) (*transport.SecureConn, error) {
	addrs = dedupByHost(dedupNonEmpty(addrs))
	if len(addrs) == 0 {
		return nil, fmt.Errorf("未配置控制平面地址")
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		// The escalating UDP→TCP chain burns up to ~2s per UDP stage before falling to TCP, so leave enough
		// wall-clock for a real TCP connect + Noise handshake afterwards.
		ctx, cancel = context.WithTimeout(ctx, ControlPlaneFallbackTimeout)
		defer cancel()
	}

	type result struct {
		addr string
		conn *transport.SecureConn
		err  error
	}
	ch := make(chan result, len(addrs))
	tlsConf := transport.GenerateClientTLSConfig()
	var won atomic.Bool
	for _, addr := range addrs {
		addr := addr
		go func() {
			conn, err := transport.DialControlPlane(ctx, addr, tlsConf)
			if err != nil {
				ch <- result{addr: addr, err: err}
				return
			}
			// ANDROID-P1-11: only the first success is delivered. A candidate that finishes after the race was
			// won used to drop its connection into the buffered channel, where nobody drained it — leaking a
			// live CP connection (and its fd/socket) per lost race. Close it here instead.
			if won.Swap(true) {
				_ = conn.Close()
				return
			}
			ch <- result{addr: addr, conn: conn}
		}()
	}
	var lastErr error
	untrusted := false
	for i := 0; i < len(addrs); i++ {
		r := <-ch
		if r.conn != nil {
			if i > 0 && verbose {
				log.Info("connected to control plane via fallback front-end", zap.String("cp", r.addr))
			}
			return r.conn, nil
		}
		if r.err != nil {
			lastErr = r.err
			if cpcert.IsUntrusted(r.err) {
				untrusted = true
			}
			if verbose {
				log.Info("control-plane front-end unreachable", zap.String("cp", r.addr), zap.Error(r.err))
			}
		}
	}
	if untrusted {
		return nil, controlPlaneUntrustedError(lastErr, verbose)
	}
	return nil, fmt.Errorf("所有控制平面前端均不可达，最后错误：%w", lastErr)
}

// controlPlaneUntrustedError turns "the control plane's certificate is signed by a root this build does not
// trust" into an actionable message. In practice this almost always means the service rotated its root and this
// client predates the rotation, so the fix is to upgrade this machine. The raw transport text
// (`... certificate is not signed by a trusted root: key_id="cp-2026-12" (possible MITM ...)`) reads like the
// service is broken and tells a user nothing to do. It can also be a genuine MITM; the same advice applies (an
// upgraded client still refuses), so the wording stays honest without being alarmist.
func controlPlaneUntrustedError(detail error, verbose bool) error {
	msg := "控制平面证书不受信任：本机版本可能过旧（服务端已轮换根证书）。请先升级到最新版本再试：\n" +
		"  vialync update    （Linux 请用：sudo vialync update）\n" +
		"升级后仍然失败请联系服务方（也可能是网络中间人攻击）。"
	if verbose && detail != nil {
		msg += "\n详情：" + detail.Error()
	}
	return errors.New(msg)
}

// dedupNonEmpty trims and drops empty entries, preserving first-seen order.
func dedupNonEmpty(ss []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range ss {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// dedupByHost keeps only the first entry per host so same-host port variants collapse into one candidate.
func dedupByHost(addrs []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, a := range addrs {
		h := cmpHost(a)
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, a)
	}
	return out
}

// cmpHost returns the host portion of "host:port" as a dedupe key.
func cmpHost(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return h
}

// stunReflexive obtains the public UDP address on the shared socket.
func stunReflexive(ctx context.Context, conn net.PacketConn) (string, error) {
	addr, err := nat.GetReflexiveAddressWithConn(ctx, conn, nil)
	if err != nil {
		return "", err
	}
	return addr.String(), nil
}

// Direct attempts the P2P direct connection, racing every target candidate within the configured budget.
func (s *Session) Direct(ctx context.Context) (*transport.SecureConn, error) {
	if s == nil || s.Resp == nil {
		return nil, errors.New("clientcore: no session")
	}
	budget := s.opts.DirectDialBudget
	if budget <= 0 {
		budget = DefaultDirectDialBudget
	}
	// Apply the configured budget even when the caller's context already has a deadline: otherwise a generous
	// outer timeout (mobile wraps a whole file operation in 15s) silently replaces the dial budget, so a slow
	// session setup eats the time the relay fallback still needs.
	if dl, ok := ctx.Deadline(); ok {
		if remaining := time.Until(dl); remaining < budget {
			budget = remaining
		}
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	conn, err := DialCandidates(ctx, s.Resp.TargetCandidates, s.Resp.TargetEndpoint, s.identity, s.UDP, s.Resp.TargetPublicKey)
	if err != nil {
		return nil, err
	}
	// AGENT-P1-01: the first post-Noise frame binds this connection to the CP-issued capability. An empty ID
	// means an old CP (no capability), where the Agent keeps its legacy intro path.
	if err := bindSessionCapability(conn, s.Resp.GetCapabilityId()); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("绑定会话能力：%w", err)
	}
	return conn, nil
}

// BindSessionCapability sends the opaque capability ID as the first post-Noise frame. Exported for the link
// daemon's background relay→direct upgrade, which rebuilds the main connection without a new CP session.
func BindSessionCapability(conn *transport.SecureConn, id string) error {
	return bindSessionCapability(conn, id)
}

// bindSessionCapability sends the opaque capability ID as the first frame after the Noise handshake. It never
// sends kind/target/scope: those are authored by the CP and delivered to the Agent over the control channel.
func bindSessionCapability(conn *transport.SecureConn, id string) error {
	if id == "" {
		return nil
	}
	clear := conn.SetWriteDeadline(5 * time.Second)
	defer clear()
	return wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_SESSION_BIND, &pb.SessionBind{CapabilityId: id}))
}

// DialCandidates races all candidates concurrently and returns the first successful direct connection.
// Exported so the CLI's link daemon can upgrade a relay main connection in the background.
func DialCandidates(ctx context.Context, candidates []string, targetEP string, identity *transport.Identity, cliUDP net.PacketConn, targetPub []byte) (*transport.SecureConn, error) {
	candidates = append([]string{}, candidates...)
	if len(candidates) == 0 && targetEP != "" {
		candidates = []string{targetEP}
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("无候选地址")
	}
	if identity == nil {
		return nil, errors.New("clientcore: identity is required")
	}

	// LAN candidates first: same-subnet direct connect is instant and NAT-loopback-free, so it should win
	// even when a WAN reflexive candidate is raced concurrently.
	sort.SliceStable(candidates, func(i, j int) bool {
		return isLANIP(candidates[i]) && !isLANIP(candidates[j])
	})

	log.Info("dialing agent", zap.Strings("candidates", candidates))

	type dialResult struct {
		conn *transport.SecureConn
		addr string
		err  error
	}
	results := make(chan dialResult, len(candidates))
	var won atomic.Bool
	var wg sync.WaitGroup
	tlsConf := transport.GenerateClientTLSConfig()
	for _, addr := range candidates {
		addr := addr
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Punch toward this candidate first so the peer's probe can arrive even before the QUIC handshake.
			transport.PunchHole(cliUDP, []string{addr})
			remoteAddr, err := net.ResolveUDPAddr("udp", addr)
			if err != nil {
				results <- dialResult{addr: addr, err: fmt.Errorf("解析 %s：%w", addr, err)}
				return
			}
			conn, err := transport.DialP2P(ctx, cliUDP, remoteAddr, tlsConf, identity.Keypair, targetPub)
			if err != nil {
				results <- dialResult{addr: addr, err: fmt.Errorf("连接 %s：%w", addr, err)}
				return
			}
			if won.Load() {
				_ = conn.Close()
				return
			}
			// Honour cancellation at ENQUEUE time too: a candidate that passed the check just before the
			// ctx.Done branch could otherwise enqueue into a channel nobody drains (connection leak).
			select {
			case results <- dialResult{conn: conn, addr: addr}:
			case <-ctx.Done():
				_ = conn.Close()
			}
		}()
	}
	go func() {
		wg.Wait()
		close(results)
	}()

	// Report the configured budget in timeout errors (time.Until after expiry would be misleading).
	timeoutBudget := time.Duration(0)
	if dl, ok := ctx.Deadline(); ok {
		timeoutBudget = time.Until(dl).Round(time.Millisecond)
	}

	var lastErr error
	for {
		select {
		case r, ok := <-results:
			if !ok {
				if lastErr == nil {
					lastErr = errors.New("未触达任何候选地址")
				}
				return nil, fmt.Errorf("所有候选均失败，最后错误：%w", lastErr)
			}
			if r.conn != nil {
				if !won.Swap(true) {
					log.Info("connected to agent",
						zap.String("addr", r.addr),
						zap.String("peer_fp", transport.Fingerprint(r.conn.PeerStatic())),
					)
					return r.conn, nil
				}
				// A winner was already returned: close this late connection instead of leaking it.
				_ = r.conn.Close()
				lastErr = errors.New("悬空的候选连接已关闭")
				continue
			}
			lastErr = r.err
		case <-ctx.Done():
			// Budget expired: return now. Do NOT wait for potentially deadlocked candidate goroutines; mark
			// the race decided so a late success closes its own connection.
			won.Store(true)
			if lastErr != nil {
				return nil, fmt.Errorf("P2P 直连在 %v 后超时，最后错误：%w：%v", timeoutBudget, lastErr, ctx.Err())
			}
			return nil, fmt.Errorf("P2P 直连在 %v 后超时：%w", timeoutBudget, ctx.Err())
		}
	}
}

// RelayResult reports the outcome of a relay attempt.
type RelayResult struct {
	Conn         *transport.SecureConn
	Route        string // "self" (self-hosted relay) / "official"
	CapabilityId string // opaque ID the data connection was bound to (empty on an old CP)
	SelfRelayErr error  // set when a configured self-hosted relay failed and the official one was used
}

// Relay connects through a relay, preferring the configured self-hosted relay then the official one.
func (s *Session) Relay(ctx context.Context) (*RelayResult, error) {
	if s == nil || s.CP == nil || s.Resp == nil {
		return nil, errors.New("clientcore: no session")
	}
	var selfErr error
	if s.opts.RelayHint != "" {
		conn, capID, err := dialViaRelay(ctx, s.CP, s.opts.DeviceID, s.identity, s.Resp.TargetPublicKey,
			s.opts.ForwardTarget, s.opts.RelayHint, s.opts.SessionKind, s.opts.Multiplex, s.opts.Verbose)
		if err == nil {
			return &RelayResult{Conn: conn, Route: "self", CapabilityId: capID}, nil
		}
		selfErr = err
		// ANDROID-P2-07: raw relay errors may include addresses; keep them out of release WARN logs.
		log.Warn("self-hosted relay failed, falling back to official relay")
		log.Debug("self-hosted relay failure detail", zap.Error(err))
	}
	conn, capID, err := dialViaRelay(ctx, s.CP, s.opts.DeviceID, s.identity, s.Resp.TargetPublicKey,
		s.opts.ForwardTarget, "", s.opts.SessionKind, s.opts.Multiplex, s.opts.Verbose)
	if err != nil {
		if selfErr != nil {
			return nil, fmt.Errorf("%w（自建中继亦不可用：%v）", err, selfErr)
		}
		return nil, err
	}
	return &RelayResult{Conn: conn, Route: "official", CapabilityId: capID, SelfRelayErr: selfErr}, nil
}

// dialViaRelay requests a relay from the CP and dials the agent through it.
func dialViaRelay(ctx context.Context, cpConn *transport.SecureConn, deviceID string, identity *transport.Identity, expectedAgentPubKey []byte, forwardTarget, selfRelay, kind string, multiplex, verbose bool) (*transport.SecureConn, string, error) {
	// With an explicit self-hosted relay, auto-selection is skipped; official relays ask the CP to pick one
	// (the CP may answer with candidates whose RTT we report back).
	wantAutoRelay := selfRelay == ""
	req := &pb.RelayRequest{
		TargetDeviceId: deviceID, ForwardTarget: forwardTarget, RelayAddr: selfRelay,
		Multiplex: multiplex, WantAutoRelay: wantAutoRelay, SessionKind: kind,
	}
	if err := wire.WriteMessage(cpConn, wire.NewEnvelope(pb.MessageType_RELAY_REQUEST, req)); err != nil {
		return nil, "", fmt.Errorf("发送中继请求：%w", err)
	}

	if !wantAutoRelay {
		return dialViaRelayFinish(ctx, cpConn, deviceID, identity, expectedAgentPubKey, multiplex)
	}

	// Auto-selection round: old CPs answer directly with RELAY_GRANTED; new ones may send RELAY_CANDIDATES
	// first. Bound the read so a silent CP cannot hang the connection build.
	var env pb.Envelope
	clear0 := controlReadDeadline(ctx, cpConn)
	if err := wire.ReadMessage(cpConn, &env); err != nil {
		clear0()
		return nil, "", fmt.Errorf("读取中继授权：%w", err)
	}
	clear0()
	if env.Type != pb.MessageType_RELAY_CANDIDATES {
		return dialViaRelayApplyGrant(ctx, cpConn, &env, deviceID, identity, expectedAgentPubKey, multiplex)
	}

	var cands pb.RelayCandidates
	if err := proto.Unmarshal(env.Payload, &cands); err != nil {
		return nil, "", fmt.Errorf("解析中继候选列表：%w", err)
	}
	// Probe candidates and STREAM each RTT to the CP as soon as it completes. The CP may grant before we finish,
	// so the next message read below is the grant. The goroutine stops when dialViaRelay returns (cpConn may be
	// closed by then).
	stopProbe := make(chan struct{})
	defer close(stopProbe)
	go func() {
		addrNode := make(map[string]string, len(cands.GetCandidates()))
		pins := make(map[string][]byte, len(cands.GetCandidates()))
		addrs := make([]string, 0, len(cands.GetCandidates()))
		for _, c := range cands.GetCandidates() {
			if c.GetAddress() == "" {
				continue
			}
			addrs = append(addrs, c.GetAddress())
			addrNode[c.GetAddress()] = c.GetNodeId()
			if len(c.GetTlsSpkiPin()) > 0 {
				pins[c.GetAddress()] = c.GetTlsSpkiPin()
			}
		}
		for res := range transport.ProbeRelaysStream(addrs, 900*time.Millisecond, pins) {
			select {
			case <-stopProbe:
				return
			default:
			}
			nid := addrNode[res.Addr]
			if nid == "" {
				continue
			}
			rep := &pb.RelayRttReport{NodeIds: []string{nid}, RttMs: []int32{int32(res.RTT.Milliseconds())}}
			if err := wire.WriteMessage(cpConn, wire.NewEnvelope(pb.MessageType_RELAY_RTT_REPORT, rep)); err != nil {
				return
			}
			if verbose {
				log.Info("relay probe", zap.String("node", nid), zap.Duration("rtt", res.RTT))
			}
		}
	}()

	clear1 := controlReadDeadline(ctx, cpConn)
	if err := wire.ReadMessage(cpConn, &env); err != nil {
		clear1()
		return nil, "", fmt.Errorf("读取中继授权（自动）：%w", err)
	}
	clear1()
	return dialViaRelayApplyGrant(ctx, cpConn, &env, deviceID, identity, expectedAgentPubKey, multiplex)
}

func dialViaRelayFinish(ctx context.Context, cpConn *transport.SecureConn, deviceID string, identity *transport.Identity, expectedAgentPubKey []byte, multiplex bool) (*transport.SecureConn, string, error) {
	var env pb.Envelope
	clear := controlReadDeadline(ctx, cpConn)
	if err := wire.ReadMessage(cpConn, &env); err != nil {
		clear()
		return nil, "", fmt.Errorf("读取中继授权：%w", err)
	}
	clear()
	return dialViaRelayApplyGrant(ctx, cpConn, &env, deviceID, identity, expectedAgentPubKey, multiplex)
}

func dialViaRelayApplyGrant(ctx context.Context, cpConn *transport.SecureConn, env *pb.Envelope, deviceID string, identity *transport.Identity, expectedAgentPubKey []byte, multiplex bool) (*transport.SecureConn, string, error) {
	var granted pb.RelayGranted
	if err := proto.Unmarshal(env.Payload, &granted); err != nil {
		return nil, "", fmt.Errorf("解析中继授权：%w", err)
	}
	if !granted.Success {
		if granted.Error == "" {
			return nil, "", fmt.Errorf("控制平面拒绝中继且未给出原因 — 可能是免费账号的并行" +
				"中继上限（2 个）被残留会话占满，或中继节点不可达；请运行 `vialync doctor` 并检查 Web 控制台的活动会话")
		}
		return nil, "", NewReject("中继被拒绝："+granted.Error, granted.ErrorCode)
	}

	// Ask for a relay with its own 10s budget; the caller's ctx (a P2P budget, typically 4s) must not cut a
	// relay handshake short. ANDROID-P1-11: derive a cancelable context from the caller instead of
	// context.Background, so caller cancellation still aborts the handshake, and arm the 10s cap separately.
	dlCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	budget := time.AfterFunc(10*time.Second, cancel)
	defer budget.Stop()
	log.Info("relay granted",
		zap.String("endpoint", granted.RelayEndpoint),
		zap.String("session", granted.SessionId),
	)
	relayEndpoint, ticketRelay, joinToken := transport.ResolveRelayHint(granted.RelayEndpoint, cpConn)
	// RELAY-P1-03: the CP-delivered SPKI pin anchors the hop certificate for QUIC and TCP alike; an empty pin
	// is a legacy/self-built relay (permissive), a mismatch fails the handshake before any session metadata.
	relayTLS := transport.ClientTLSConfigWithPin(granted.TlsSpkiPin)
	rawStream, remoteAddr, closeFunc, err := transport.DialRelayWithFallback(dlCtx, relayEndpoint, relayTLS)
	if err != nil {
		return nil, "", fmt.Errorf("连接中继（%s）：%w", relayEndpoint, err)
	}
	// ANDROID-P1-11: the relay stream must die with the caller's context, not linger while metadata is
	// written and the Noise handshake runs on a transport that has no deadline. The watcher is disarmed once
	// the SecureConn owns the stream, so it never closes a tunnel that was successfully returned.
	stopRaw := context.AfterFunc(dlCtx, func() { _ = rawStream.Close() })
	defer stopRaw()

	// Join token first (self-hosted relays may require it), then the signed ticket when the CP issued one
	// (RELAY-P1-02: a ticket-mode relay rejects a bare session id), falling back to the legacy session id.
	if joinToken != "" {
		if err := sessionid.WriteJoinToken(rawStream, joinToken); err != nil {
			rawStream.Close()
			closeFunc()
			return nil, "", fmt.Errorf("写入加入令牌：%w", err)
		}
	}
	if len(granted.RelayToken) > 0 {
		// RELAY-P1-02 peer_key re-check: the ticket (received over the authenticated CP channel) must be bound
		// to this connection's role, session, relay and our own Noise static key before it is presented.
		ticket, derr := relayticket.Decode(granted.RelayToken)
		if derr != nil {
			rawStream.Close()
			closeFunc()
			return nil, "", fmt.Errorf("解析中继票据：%w", derr)
		}
		if berr := ticket.ValidateLocalBinding(relayticket.RoleInitiator, granted.SessionId, ticketRelay, identity.PublicKey()); berr != nil {
			rawStream.Close()
			closeFunc()
			return nil, "", fmt.Errorf("中继票据与本地身份不匹配：%w", berr)
		}
		if err := sessionid.WriteTicket(rawStream, granted.RelayToken); err != nil {
			rawStream.Close()
			closeFunc()
			return nil, "", fmt.Errorf("写入中继票据：%w", err)
		}
		ephPub, challenge, perr := sessionid.ReadProofChallenge(rawStream)
		if perr != nil {
			rawStream.Close()
			closeFunc()
			return nil, "", fmt.Errorf("读取中继持钥挑战：%w", perr)
		}
		proof, perr := relayticket.Prove(ticket, granted.RelayToken, ephPub, challenge, identity.Keypair.Private)
		if perr != nil {
			rawStream.Close()
			closeFunc()
			return nil, "", fmt.Errorf("计算中继持钥证明：%w", perr)
		}
		if err := sessionid.WriteProofResponse(rawStream, proof); err != nil {
			rawStream.Close()
			closeFunc()
			return nil, "", fmt.Errorf("写入中继持钥证明：%w", err)
		}
	} else if err := sessionid.WriteSessionID(rawStream, granted.SessionId); err != nil {
		rawStream.Close()
		closeFunc()
		return nil, "", fmt.Errorf("写入会话 ID：%w", err)
	}

	conn, err := transport.HandshakeAsInitiator(rawStream, remoteAddr, closeFunc, identity.Keypair, expectedAgentPubKey)
	if err != nil {
		rawStream.Close()
		closeFunc()
		return nil, "", fmt.Errorf("经中继的 Noise 握手：%w", err)
	}
	// AGENT-P1-01: bind this relay-path data connection to the capability the CP issued for it. Relay and P2P
	// capabilities are distinct (route), so one can never be replayed on the other path.
	if err := bindSessionCapability(conn, granted.GetCapabilityId()); err != nil {
		_ = conn.Close()
		return nil, "", fmt.Errorf("绑定会话能力：%w", err)
	}
	log.Info("connected to agent via relay",
		zap.String("relay", granted.RelayEndpoint),
		zap.String("peer_fp", transport.Fingerprint(conn.PeerStatic())),
	)
	return conn, granted.GetCapabilityId(), nil
}

// isLANIP reports whether an address is a private/CGNAT candidate (prefer these for the direct race).
func isLANIP(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsPrivate() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		switch {
		case ip4[0] == 10:
			return true
		case ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31:
			return true
		case ip4[0] == 192 && ip4[1] == 168:
			return true
		case ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127:
			return true // CGNAT
		}
	}
	return false
}

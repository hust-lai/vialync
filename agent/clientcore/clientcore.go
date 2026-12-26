// Package clientcore is the shared session layer for every vialync controlling end: the CLI
// (agent/cmd/vialync) and the Android gomobile AAR (agent/mobile).
//
// It owns the parts that must never be duplicated:
//   - Control-Plane dialing with front-end fallback;
//   - account-token authentication and security-password challenge-response;
//   - SESSION_REQUEST / P2P hole punching / relay fallback and the end-to-end Noise XX handshake;
//   - the stage-1 file upload protocol (session_kind="file").
//
// UI concerns (spinners, terminal prompts, Android notifications) stay in the callers. The CLI keeps its
// exact user-visible flow by driving the two-phase API (OpenSession → Direct/Relay) itself; mobile uses the
// same primitives through a gomobile-friendly wrapper.
package clientcore

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"time"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"github.com/hust-lai/vialync/core/log"
	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"
)

// Timing defaults shared by CLI and mobile. Callers may override the direct-dial budget per machine.
const (
	// DefaultDirectDialBudget is the default total time box for the direct P2P attempt (all candidates raced
	// concurrently). Hole punching typically completes in ~0.3–1.5s; the cost is only paid on the first
	// connect of a device that ends up relay-bound.
	DefaultDirectDialBudget = 4 * time.Second
	// ControlPlaneFallbackTimeout bounds the whole front-end race (all candidates dialed concurrently). It must
	// exceed the ~2s UDP black-hole per candidate plus a real TCP connect + Noise handshake.
	ControlPlaneFallbackTimeout = 8 * time.Second
	// ControlReadTimeout bounds any blocking read of a CP control reply (session response, relay grant).
	ControlReadTimeout = 45 * time.Second
)

// ErrNotLoggedIn is returned when the account token is missing and the connection does not use a security
// password. The CLI keeps its user-facing sentinel by aliasing this value.
var ErrNotLoggedIn = errors.New("未登录：请先执行 `vialync login`")

// ErrTokenRejected means a token was present but the Control Plane rejected it (expired, revoked or invalid).
// It is deliberately distinct from ErrNotLoggedIn so the CLI does not tell an existing user to register as if
// no credentials had ever been configured. The CP's reason is retained in the wrapped error.
var ErrTokenRejected = errors.New("登录状态无效")

// ErrNoSecurityPassword reports that the target device has no (or has revoked) security password.
var ErrNoSecurityPassword = errors.New("设备没有固定密码")

// Options configures one session to a target device.
type Options struct {
	// ControlPlaneCandidates is the ordered Control-Plane front-end list. The CLI computes it from config and
	// the measured route cache; mobile passes the configured CP (or the CP-advertised candidates).
	ControlPlaneCandidates []string
	// Token is the account login token used for AUTH_TOKEN. Ignored when SecurityPassword is set.
	Token string
	// DeviceID is the TARGET device (9-digit code).
	DeviceID string
	// AccessKey is the device Access Key. Ignored when SecurityPassword is set.
	AccessKey string
	// Identity is this controlling end's Noise static identity (used for XX mutual authentication).
	Identity *transport.Identity
	// RelayHint is an optional self-hosted relay address ("ip:port#token"); empty = official relay.
	RelayHint string
	// ForwardTarget is non-empty for port mapping; empty for a normal SSH/file session.
	ForwardTarget string
	// SessionKind is the business kind (ssh/sftp/scp/rsync/forward/file).
	SessionKind string
	// Multiplex requests the reusable primary-connection mode (link daemon only).
	Multiplex bool
	// DirectDialBudget is the P2P race budget; zero = DefaultDirectDialBudget. It also caps (never extends) a
	// deadline already present on the caller's context.
	DirectDialBudget time.Duration
	// SecurityPassword switches to the passwordless challenge-response admission. When set, Token/AccessKey are
	// not used. Plain is used by mobile; Prompt is used by the CLI (no-echo terminal prompt).
	SecurityPassword *SecurityPassword
	// CPConn, when non-nil, is an already-dialed Control-Plane connection to use instead of dialing a new one.
	// Ownership transfers to OpenSession: it is closed on every error path and by Session.Close on success.
	// The link daemon uses this to keep the fixed-password challenge and the admission on ONE CP connection
	// (the challenge state lives in the CP process), so a multi-instance CP needs no sticky routing.
	CPConn *transport.SecureConn
	// Verbose enables extra connection diagnostics in the log.
	Verbose bool
}

// SecurityPassword carries the security-password admission mode for one session.
type SecurityPassword struct {
	// Plain is the already-entered password (mobile). Callers should clear their copy afterwards.
	Plain string
	// Prompt collects the password when Plain is empty (CLI). Returning an empty string aborts the connection.
	Prompt func() (string, error)
	// Nonce and Proof let a caller that already completed the challenge supply the result directly. This is how
	// a delegated fixed-password session works: the interactive CLI asks the link daemon for the one-time nonce,
	// derives the proof locally (the plaintext never leaves the CLI) and hands the proof back to the daemon,
	// which passes it here. When Proof is non-empty no challenge is requested and no prompt is shown.
	Nonce []byte
	Proof []byte
	// ScramClientFinal/ScramProof/ScramServerSig carry a completed SCRAM exchange (daemon delegation). When
	// ScramClientFinal is non-empty no challenge is requested and no prompt is shown; the expected
	// ServerSignature is compared against SESSION_RESPONSE.
	ScramClientFinal string
	ScramProof       []byte
	ScramServerSig   []byte
}

// Session is an admitted Control-Plane session to a target device, before the data-channel route is chosen.
// Exactly one of Direct/Relay is normally used; the CLI drives them itself to keep its progress output, while
// Open() does it automatically for mobile.
type Session struct {
	// Resp is the CP's SessionResponse (target endpoint/candidates/public key/audit session).
	Resp *pb.SessionResponse
	// UDP is the CLI's UDP socket, shared by STUN, hole punching and the direct QUIC connection. Keep it alive
	// for as long as the direct tunnel is in use.
	UDP net.PacketConn
	// CP is the still-open Control-Plane connection, used to request a relay after the P2P attempt.
	CP *transport.SecureConn

	identity *transport.Identity
	opts     Options
}

// OpenSession connects to the Control Plane, authenticates, and performs SESSION_REQUEST. The returned
// Session owns CP and UDP; callers must Close it once the data channel is chosen (or on failure).
func OpenSession(ctx context.Context, opts Options) (*Session, error) {
	// failBeforeDial closes an injected CP connection (whose ownership we take immediately) on the early
	// validation paths, so a caller-supplied connection never leaks.
	failBeforeDial := func(err error) (*Session, error) {
		if opts.CPConn != nil {
			_ = opts.CPConn.Close()
		}
		return nil, err
	}
	if opts.Identity == nil {
		return failBeforeDial(errors.New("clientcore: identity is required"))
	}
	if opts.DeviceID == "" {
		return failBeforeDial(errors.New("clientcore: target device id is required"))
	}

	cpConn := opts.CPConn
	if cpConn == nil {
		if len(opts.ControlPlaneCandidates) == 0 {
			return nil, fmt.Errorf("clientcore: 未配置控制平面地址")
		}
		var err error
		cpConn, err = DialControlPlaneWithFallback(ctx, opts.ControlPlaneCandidates, opts.Verbose)
		if err != nil {
			return nil, fmt.Errorf("连接控制平面：%w", err)
		}
	}

	// ANDROID-P1-11: while the session is being established, cancellation must interrupt a blocking control
	// read even on transports that expose no deadline (net.Pipe, in-process links). context.AfterFunc closes
	// the CP connection on cancellation; the watcher is disarmed before the Session is handed back, because
	// the returned tunnel outlives this establishment context.
	stopWatch := context.AfterFunc(ctx, func() { _ = cpConn.Close() })
	defer stopWatch()

	// Establish the session identity. Security-password sessions do not need a login token: the credential is
	// the device's security password, verified challenge-response by the CP.
	var secNonce, secResp []byte
	var scramFinal string
	var scramProof, scramServerSig []byte
	if opts.SecurityPassword != nil {
		if opts.SecurityPassword.ScramClientFinal != "" {
			// Completed SCRAM exchange handed over by a caller (link daemon delegation).
			scramFinal = opts.SecurityPassword.ScramClientFinal
			scramProof = opts.SecurityPassword.ScramProof
			scramServerSig = opts.SecurityPassword.ScramServerSig
		} else if len(opts.SecurityPassword.Proof) > 0 {
			// Proof supplied by a caller that already ran the challenge (link daemon delegation).
			secNonce, secResp = opts.SecurityPassword.Nonce, opts.SecurityPassword.Proof
		} else {
			res, cerr := securityPasswordProof(ctx, cpConn, opts.DeviceID, opts.SecurityPassword)
			if cerr != nil {
				cpConn.Close()
				return nil, cerr
			}
			secNonce, secResp = res.nonce, res.resp
			scramFinal, scramProof, scramServerSig = res.scramFinal, res.scramProof, res.scramServerSig
		}
	} else {
		if _, err := Authenticate(ctx, cpConn, opts.Token); err != nil {
			cpConn.Close()
			return nil, fmt.Errorf("认证失败：%w", err)
		}
	}

	// The CLI's UDP socket is shared by STUN + hole punching + QUIC, so the reflexive port matches the actual
	// hole-punch socket port. Mismatching them makes hole punching fail deterministically.
	cliUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		cpConn.Close()
		return nil, fmt.Errorf("监听 UDP：%w", err)
	}
	cliReflexive := ""
	if addr, serr := stunReflexive(ctx, cliUDP); serr == nil {
		cliReflexive = addr
		if opts.Verbose {
			log.Info("cli reflexive address", zap.String("addr", cliReflexive))
		}
	}

	var cliCandidates []string
	if cliReflexive != "" {
		cliCandidates = append(cliCandidates, cliReflexive)
	}
	for _, ip := range transport.LocalAddresses() {
		cliCandidates = append(cliCandidates, ip+":0") // local address port unknown; the agent punches any port
	}

	req := &pb.SessionRequest{
		TargetDeviceId:      opts.DeviceID,
		InitiatorPublicKey:  opts.Identity.PublicKey(),
		InitiatorEndpoint:   cliReflexive,
		InitiatorCandidates: cliCandidates,
		AccessKey:           opts.AccessKey,
		ForwardTarget:       opts.ForwardTarget,
		SessionKind:         opts.SessionKind,
		Multiplex:           opts.Multiplex,
	}
	if opts.SecurityPassword != nil {
		// The proto selects one of the two credentials via use_security_password; the CP ignores access_key
		// when it sees the flag.
		req.AccessKey = ""
		req.UseSecurityPassword = true
		if scramFinal != "" {
			req.ScramClientFinal = scramFinal
			req.ScramProof = scramProof
		} else {
			req.SecPwNonce = secNonce
			req.SecPwResp = secResp
		}
	}
	if err := wire.WriteMessage(cpConn, wire.NewEnvelope(pb.MessageType_SESSION_REQUEST, req)); err != nil {
		cliUDP.Close()
		cpConn.Close()
		return nil, fmt.Errorf("发送会话请求：%w", err)
	}

	var resp pb.SessionResponse
	if err := readControlReply(ctx, cpConn, pb.MessageType_SESSION_RESPONSE, &resp); err != nil {
		cliUDP.Close()
		cpConn.Close()
		return nil, err
	}
	if !resp.Success {
		cliUDP.Close()
		cpConn.Close()
		return nil, NewReject(fmt.Sprintf("会话失败：%s", resp.Error), resp.ErrorCode)
	}
	if scramFinal != "" && !VerifySecPWSCRAMServerSignature(resp.ScramServerSignature, scramServerSig) {
		cliUDP.Close()
		cpConn.Close()
		return nil, errors.New("服务器安全密码证明校验失败")
	}

	// A session established exactly as the caller cancelled must not be handed back: the ownership of CP/UDP
	// would then outlive the context that was told to stop (ANDROID-P1-11).
	if err := ctx.Err(); err != nil {
		cliUDP.Close()
		cpConn.Close()
		return nil, err
	}

	return &Session{
		Resp:     &resp,
		UDP:      cliUDP,
		CP:       cpConn,
		identity: opts.Identity,
		opts:     opts,
	}, nil
}

// Close releases the Control-Plane connection and the UDP socket. It is safe to call more than once.
func (s *Session) Close() {
	if s == nil {
		return
	}
	if s.UDP != nil {
		_ = s.UDP.Close()
		s.UDP = nil
	}
	if s.CP != nil {
		_ = s.CP.Close()
		s.CP = nil
	}
}

// Open is the convenience path used by mobile: establish the session, try P2P unless skipP2P, then fall back
// to the relay, returning the established tunnel and its route ("direct"/"self"/"official").
func Open(ctx context.Context, opts Options, skipP2P bool) (*Tunnel, error) {
	sess, err := OpenSession(ctx, opts)
	if err != nil {
		return nil, err
	}
	if !skipP2P {
		conn, derr := sess.Direct(ctx)
		if derr == nil {
			// ANDROID-P1-11: do not hand a tunnel back after the caller already gave up; close it now instead
			// of leaving the direct connection and the session sockets to a late cleanup.
			if err := ctx.Err(); err != nil {
				_ = conn.Close()
				sess.Close()
				return nil, err
			}
			sess.CloseCP()
			return &Tunnel{Conn: conn, Route: "direct", Session: sess}, nil
		}
		// ANDROID-P2-07: the raw dial error can contain candidate addresses and backend details. Release builds
		// log only the public outcome; the detail stays at debug level.
		log.Warn("P2P direct failed, falling back to relay")
		log.Debug("P2P direct failure detail", zap.Error(derr))
	}
	res, rerr := sess.Relay(ctx)
	if rerr != nil {
		sess.Close()
		return nil, rerr
	}
	if err := ctx.Err(); err != nil {
		_ = res.Conn.Close()
		sess.Close()
		return nil, err
	}
	sess.CloseCP()
	return &Tunnel{Conn: res.Conn, Route: res.Route, Session: sess}, nil
}

// CloseCP closes only the Control-Plane connection, keeping the UDP socket alive for the direct tunnel.
func (s *Session) CloseCP() {
	if s != nil && s.CP != nil {
		_ = s.CP.Close()
		s.CP = nil
	}
}

// Tunnel is an established data channel plus the bookkeeping needed to release its resources.
type Tunnel struct {
	Conn    *transport.SecureConn
	Route   string // "direct" (P2P), "self" (self-hosted relay), "official" (official relay)
	Session *Session
}

// Close tears down the data channel and the session's remaining sockets.
func (t *Tunnel) Close() {
	if t == nil {
		return
	}
	if t.Conn != nil {
		_ = t.Conn.Close()
		t.Conn = nil
	}
	if t.Session != nil {
		t.Session.Close()
		t.Session = nil
	}
}

// Authenticate establishes the account session identity from a login token. The ack read is bounded by the
// caller's context budget (ANDROID-P1-11), so a CP that accepts the token but never answers cannot pin the
// caller for the full default budget.
func Authenticate(ctx context.Context, conn *transport.SecureConn, token string) (string, error) {
	if token == "" {
		return "", ErrNotLoggedIn
	}
	req := &pb.AuthToken{Token: token}
	if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_AUTH_TOKEN, req)); err != nil {
		return "", fmt.Errorf("发送认证令牌失败：%w", err)
	}
	var env pb.Envelope
	clear := controlReadDeadline(ctx, conn)
	err := wire.ReadMessage(conn, &env)
	clear()
	if err != nil {
		return "", fmt.Errorf("读取认证令牌响应失败：%w", err)
	}
	var ack pb.AuthTokenAck
	if err := unmarshalPayload(&env, &ack); err != nil {
		return "", fmt.Errorf("解析认证令牌响应失败：%w", err)
	}
	if !ack.Success {
		return "", fmt.Errorf("%w：%s（请重新执行 `vialync login`）", ErrTokenRejected, ack.Error)
	}
	return ack.UserId, nil
}

// RejectError is a Control-Plane rejection carrying a structured error code, so callers branch on the stable
// code instead of message wording.
type RejectError struct {
	Msg  string
	Code pb.ErrorCode
}

func (e *RejectError) Error() string { return e.Msg }

// NewReject builds a rejection error, tagging it with the structured code when the CP provided one.
func NewReject(msg string, code pb.ErrorCode) error {
	if code == pb.ErrorCode_ERR_NONE {
		return errors.New(msg)
	}
	return &RejectError{Msg: msg, Code: code}
}

// RejectCode extracts the structured error code carried by a (possibly wrapped) rejection, or ERR_NONE.
func RejectCode(err error) pb.ErrorCode {
	var re *RejectError
	if errors.As(err, &re) {
		return re.Code
	}
	return pb.ErrorCode_ERR_NONE
}

// ===== security password (challenge-response) =====

// RequestSecPWChallenge requests a one-time nonce for device and reports whether it has a security password.
// The reply read is bounded by the caller's context budget (ANDROID-P1-11).
func RequestSecPWChallenge(ctx context.Context, cpConn *transport.SecureConn, deviceID string) ([]byte, bool, error) {
	req := &pb.ChallengeRequest{TargetDeviceId: deviceID}
	if err := wire.WriteMessage(cpConn, wire.NewEnvelope(pb.MessageType_CHALLENGE_REQUEST, req)); err != nil {
		return nil, false, fmt.Errorf("发送挑战请求：%w", err)
	}
	var env pb.Envelope
	clear := controlReadDeadline(ctx, cpConn)
	err := wire.ReadMessage(cpConn, &env)
	clear()
	if err != nil {
		return nil, false, fmt.Errorf("读取挑战响应：%w", err)
	}
	var ack pb.ChallengeResponse
	if err := unmarshalPayload(&env, &ack); err != nil {
		return nil, false, fmt.Errorf("解析挑战响应：%w", err)
	}
	if !ack.Success {
		return nil, false, fmt.Errorf("挑战失败：%s", ack.Error)
	}
	if !ack.HasSecurityPassword || len(ack.Nonce) == 0 {
		return ack.Nonce, false, ErrNoSecurityPassword
	}
	return ack.Nonce, true, nil
}

// secPWProofResult is one completed security-password challenge (legacy HMAC or SCRAM).
type secPWProofResult struct {
	nonce, resp                []byte
	scramFinal                 string
	scramProof, scramServerSig []byte
}

// RequestSecPWScramChallenge requests a SCRAM-SHA-256 challenge. ok=false means the target still uses the legacy
// mac_key exchange (or has no security password), and the caller must fall back.
func RequestSecPWScramChallenge(ctx context.Context, cpConn *transport.SecureConn, deviceID string) (clientNonce, salt []byte, iterations int64, serverNonce []byte, ok bool, err error) {
	clientNonce = make([]byte, 24)
	if _, rerr := rand.Read(clientNonce); rerr != nil {
		return nil, nil, 0, nil, false, fmt.Errorf("生成挑战随机数：%w", rerr)
	}
	req := &pb.ChallengeRequest{TargetDeviceId: deviceID, ClientNonce: clientNonce, Scheme: SecPWScramScheme}
	if werr := wire.WriteMessage(cpConn, wire.NewEnvelope(pb.MessageType_CHALLENGE_REQUEST, req)); werr != nil {
		return nil, nil, 0, nil, false, fmt.Errorf("发送挑战请求：%w", werr)
	}
	var env pb.Envelope
	clear := controlReadDeadline(ctx, cpConn)
	rerr := wire.ReadMessage(cpConn, &env)
	clear()
	if rerr != nil {
		return nil, nil, 0, nil, false, fmt.Errorf("读取挑战响应：%w", rerr)
	}
	var ack pb.ChallengeResponse
	if uerr := unmarshalPayload(&env, &ack); uerr != nil {
		return nil, nil, 0, nil, false, fmt.Errorf("解析挑战响应：%w", uerr)
	}
	if !ack.Success {
		return nil, nil, 0, nil, false, fmt.Errorf("挑战失败：%s", ack.Error)
	}
	if ack.Scheme != SecPWScramScheme {
		return nil, nil, 0, nil, false, nil // legacy row: fall back to mac_key
	}
	if !ack.HasSecurityPassword || len(ack.Salt) == 0 || ack.Iterations <= 0 || len(ack.ServerNonce) == 0 {
		return nil, nil, 0, nil, false, ErrNoSecurityPassword
	}
	return clientNonce, ack.Salt, ack.Iterations, ack.ServerNonce, true, nil
}

// securityPasswordProof runs one full challenge round using the configured password source.
func securityPasswordProof(ctx context.Context, cpConn *transport.SecureConn, deviceID string, sp *SecurityPassword) (*secPWProofResult, error) {
	pw := sp.Plain
	if pw == "" && sp.Prompt != nil {
		var perr error
		pw, perr = sp.Prompt()
		if perr != nil {
			return nil, perr
		}
	}
	if pw == "" {
		return nil, errors.New("固定密码输入已取消")
	}

	clientNonce, salt, iterations, serverNonce, scram, err := RequestSecPWScramChallenge(ctx, cpConn, deviceID)
	if err != nil {
		return nil, err
	}
	if scram {
		final, proof, sig, xerr := SecPWSCRAMExchange(pw, salt, iterations, deviceID, clientNonce, serverNonce)
		if xerr != nil {
			return nil, xerr
		}
		return &secPWProofResult{scramFinal: final, scramProof: proof, scramServerSig: sig}, nil
	}

	nonce, has, err := RequestSecPWChallenge(ctx, cpConn, deviceID)
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, ErrNoSecurityPassword
	}
	macKey := DeriveSecPWKey(pw)
	if macKey == nil {
		return nil, errors.New("派生固定密码验证密钥失败")
	}
	resp := SecPWProof(macKey, nonce)
	clear(macKey)
	return &secPWProofResult{nonce: nonce, resp: resp}, nil
}

// ===== wire helpers =====

// controlReadDeadline bounds one Control-Plane read by ControlReadTimeout and by the caller's remaining
// context budget, whichever is smaller (ANDROID-P1-11). A context without a deadline keeps the 45s default;
// an already-expired context yields an almost-immediate deadline so the read fails fast instead of blocking
// for the full budget. The returned clear function restores the stream deadline.
func controlReadDeadline(ctx context.Context, conn *transport.SecureConn) func() {
	d := ControlReadTimeout
	if ctx != nil {
		if dl, ok := ctx.Deadline(); ok {
			if rem := time.Until(dl); rem < d {
				d = rem
			}
		}
	}
	if d <= 0 {
		d = time.Millisecond
	}
	return conn.SetReadDeadline(d)
}

// readControlReply reads one envelope and verifies its type before unmarshalling.
func readControlReply(ctx context.Context, conn *transport.SecureConn, want pb.MessageType, out proto.Message) error {
	var env pb.Envelope
	clear := controlReadDeadline(ctx, conn)
	err := wire.ReadMessage(conn, &env)
	clear()
	if err != nil {
		return fmt.Errorf("读取控制平面回复：%w", err)
	}
	if env.Type != want {
		return fmt.Errorf("控制平面回复类型异常：%s（期望 %s）", env.Type, want)
	}
	return unmarshalPayload(&env, out)
}

// unmarshalPayload decodes an envelope's payload into msg.
func unmarshalPayload(env *pb.Envelope, msg proto.Message) error {
	return proto.Unmarshal(env.Payload, msg)
}

package main

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/hust-lai/vialync/agent/clientcore"
	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/cperr"
	"github.com/hust-lai/vialync/core/keysig"
	"github.com/hust-lai/vialync/core/keywrap"
	"github.com/hust-lai/vialync/core/log"
	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"
	"github.com/spf13/cobra"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"
	"net"
	"os"
	"strings"
	"time"
	"unicode"
)

// directBudget resolves the direct-connect time box, preferring the per-machine config override.
func directBudget(cfg *config.Config) time.Duration {
	if cfg != nil && cfg.DirectDialBudgetMs > 0 {
		return time.Duration(cfg.DirectDialBudgetMs) * time.Millisecond
	}
	return clientcore.DefaultDirectDialBudget
}

// pickControlPlaneAddr resolves the Control Plane address to connect to:
//   - if explicit is non-empty (e.g. an explicit --cp or self-hosted relay), it is used as-is;
//   - otherwise the first cached measured front-end (when a fresh route cache exists) if it is still in the
//     configured candidate set;
//   - otherwise cfg.ControlPlane unchanged (the legacy single-address behaviour).
//
// It NEVER probes on the command path — probing runs periodically in the agent daemon and is cached on disk
// (config.ReadControlPlaneRoute), so commands stay fast and consistent regardless of when they run.
func pickControlPlaneAddr(ctx context.Context, cfg *config.Config, explicit string) string {
	if explicit != "" {
		return explicit
	}
	if cfg == nil {
		return ""
	}
	base := controlPlaneBaseAddrs(cfg)
	if cached := config.ReadControlPlaneRoute(); len(cached) > 0 {
		if len(base) > 0 {
			for _, a := range cached {
				for _, b := range base {
					if a == b {
						return a
					}
				}
			}
		} else if len(cached) > 0 {
			return cached[0]
		}
	}
	if cfg.ControlPlane != "" {
		return cfg.ControlPlane
	}
	return ""
}

// orderedControlPlaneAddrs returns the Control Plane front-ends to try, in order:
//
//   - explicit (e.g. an explicit --cp) → only that, no fallback (the user chose it explicitly);
//   - otherwise the freshly cached measured order (fastest-first) when available, else the configured
//     candidate order, with cfg.ControlPlane as the final fallback (deduplicated).
//
// dialControlPlaneWithFallback walks this list so a single unreachable front-end never strands the device —
// it keeps trying the next one instead of failing on the first pick. This NEVER probes on the command path;
// the route cache is refreshed periodically by the long-lived agent daemon.
func orderedControlPlaneAddrs(ctx context.Context, cfg *config.Config, explicit string) []string {
	if explicit != "" {
		return []string{explicit}
	}
	if cfg == nil {
		return nil
	}
	base := controlPlaneBaseAddrs(cfg)
	if cached := config.ReadControlPlaneRoute(); len(cached) > 0 {
		return reorderPreserving(base, cached)
	}
	return dedupStrings(base)
}

// controlPlaneBaseAddrs returns the full configured front-end set (candidates + control plane fallback),
// deduplicated. Used both for commands (order) and by the agent daemon's periodic probe (re-measure fastest).
func controlPlaneBaseAddrs(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	base := append([]string{}, cfg.ControlPlaneCandidates...)
	if cfg.ControlPlane != "" {
		base = append(base, cfg.ControlPlane)
	}
	return dedupStrings(base)
}

// dedupStrings removes empties and duplicates, preserving first-seen order.
func dedupStrings(ss []string) []string {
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

// reorderPreserving returns base reordered so that entries present in preferred (which is the cached measured
// order) come first, in preferred order, followed by the remaining base entries. Only entries in base are kept.
func reorderPreserving(base, preferred []string) []string {
	inBase := make(map[string]bool, len(base))
	for _, s := range base {
		if s = strings.TrimSpace(s); s != "" {
			inBase[s] = true
		}
	}
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && inBase[s] && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range preferred {
		add(s)
	}
	for _, s := range base {
		add(s)
	}
	return out
}

// orderWithFirst returns addrs with first moved to the front (used by the agent probe to persist fastest-first).
func orderWithFirst(addrs []string, first string) []string {
	out := []string{first}
	for _, a := range addrs {
		if a != first {
			out = append(out, a)
		}
	}
	return out
}

// dialControlPlaneWithFallback delegates to clientcore, which races every configured front-end concurrently.
// tlsConf is kept in the signature for existing callers; clientcore generates the client TLS config itself.
func dialControlPlaneWithFallback(ctx context.Context, cfg *config.Config, explicit string, tlsConf *tls.Config) (*transport.SecureConn, error) {
	_ = tlsConf
	return clientcore.DialControlPlaneWithFallback(ctx, orderedControlPlaneAddrs(ctx, cfg, explicit), cliVerbose)
}

// probeControlPlaneLatency walks the candidate Control Plane front-ends in order and reports (pickedAddr,
// latency, err) for the FIRST one that completes a QUIC/UDP handshake. It mirrors dialControlPlaneWithFallback,
// so a diagnostic (vialync doctor) doesn't claim "Control Plane unreachable" just because the fastest pick was
// briefly down — the actually-reachable front-end is reported instead.
func probeControlPlaneLatency(ctx context.Context, cfg *config.Config, explicit string, timeout time.Duration) (string, time.Duration, error) {
	addrs := orderedControlPlaneAddrs(ctx, cfg, explicit)
	if len(addrs) == 0 {
		return "", 0, fmt.Errorf("未配置控制平面地址")
	}
	var lastErr error
	for _, addr := range addrs {
		sub, cancel := context.WithTimeout(ctx, timeout)
		start := time.Now()
		conn, err := transport.Dial(sub, addr, transport.GenerateClientTLSConfig())
		cancel()
		if err == nil {
			_ = conn.Close()
			return addr, time.Since(start), nil
		}
		lastErr = err
	}
	return addrs[0], 0, lastErr
}

// openSession performs the CP login + SessionRequest handshake and returns the Agent's P2P info
// (target endpoint / candidates / public key), the CLI's UDP socket (used for hole punching and kept
// alive so the reflexive-address port stays valid), and a still-alive Control-Plane connection (used
// later to request an official/self-hosted relay).
// These steps are shared between the standalone commands (establishTunnel) and the link daemon's main
// connection builder, so the relay-first / background hole-punching upgrade flow applies uniformly.

// openSession builds a clientcore session for the CLI, mapping config/flags/security-password mode into
// clientcore options. The returned session owns both the Control-Plane connection and the CLI UDP socket.
func openSession(cmd *cobra.Command, cfg *config.Config, deviceID, accessKey string, identity *transport.Identity, forwardTarget, sessionKind string, multiplex bool, secPw ...*secPWMode) (*clientcore.Session, error) {
	// Keep the raw --cp flag value: empty means the full candidate list with fallback; set means the user
	// pinned a single front-end.
	cpAddr, _ := cmd.Flags().GetString("cp")
	opts := clientcore.Options{
		ControlPlaneCandidates: orderedControlPlaneAddrs(cmd.Context(), cfg, cpAddr),
		Token:                  cfg.Token,
		DeviceID:               deviceID,
		AccessKey:              accessKey,
		Identity:               identity,
		RelayHint:              cfg.RelayHint,
		ForwardTarget:          forwardTarget,
		SessionKind:            sessionKind,
		Multiplex:              multiplex,
		DirectDialBudget:       directBudget(cfg),
		Verbose:                cliVerbose,
	}
	if len(secPw) > 0 && secPw[0] != nil {
		if secPw[0].scramFinal != "" {
			// SCRAM exchange completed by the CLI and handed back through the daemon.
			opts.SecurityPassword = &clientcore.SecurityPassword{
				ScramClientFinal: secPw[0].scramFinal,
				ScramProof:       secPw[0].scramProof,
				ScramServerSig:   secPw[0].scramServerSig,
			}
			opts.CPConn = secPw[0].cpConn
		} else if len(secPw[0].proof) > 0 {
			// A challenge completed elsewhere (daemon delegation): use it as-is, never prompt. The CP
			// connection is injected too, so the challenge and the admission hit the same CP process.
			opts.SecurityPassword = &clientcore.SecurityPassword{
				Nonce: secPw[0].nonce,
				Proof: secPw[0].proof,
			}
			opts.CPConn = secPw[0].cpConn
		} else {
			opts.SecurityPassword = &clientcore.SecurityPassword{
				Prompt: func() (string, error) {
					prompt := secPw[0].prompt
					if prompt == nil {
						prompt = secPWPrompt
					}
					pw := prompt()
					if pw == "" {
						return "", errors.New("固定密码输入已取消")
					}
					return pw, nil
				},
			}
		}
	}
	return clientcore.OpenSession(cmd.Context(), opts)
}

type tunnelResult struct {
	conn   *transport.SecureConn // the established tunnel
	cliUDP net.PacketConn        // the shared UDP socket (hole punching / QUIC); caller must close it after the tunnel closes
	route  string                // "direct" = P2P direct / "self" = self-hosted relay / "official" = official relay
	// capabilityID is the opaque authorization this data connection was bound to. The link daemon prefixes every
	// mux OPEN with it so the Agent re-checks the capability per substream; empty on an old CP.
	capabilityID string

	// Upgrade context (populated from the SessionResponse); reused by the daemon's background punch, so we
	// don't need a second handshake (D4).
	candidates []string // target hole-punch candidate addresses
	targetEP   string   // TargetEndpoint
	targetPub  []byte   // TargetPublicKey, verified during the direct-connect handshake
}

// establishTunnel establishes an encrypted tunnel to the target device (shared by SSH sessions and port mapping).
// forwardTarget non-empty means port mapping: the Agent forwards the tunnel to that address; empty means an SSH session.
// sessionKind: business type (ssh/sftp/forward), passed through the CP to the Agent, used to distinguish in audits.
// skipP2P: when true, skip P2P hole punching and go straight over the relay (suited for tiny data like public-key push,
// insensitive to latency), avoiding wasting seconds when hole punching would fail anyway.
// relayFirst: when true (used by the link daemon's main-connection builder), connect via the relay immediately
// (sub-second first byte) and let the caller trigger the background hole-punch upgrade; P2P is only attempted as a

func establishTunnel(cmd *cobra.Command, cfg *config.Config, deviceID, accessKey string, identity *transport.Identity, forwardTarget, sessionKind string, multiplex, skipP2P, relayFirst bool, secPw ...*secPWMode) (*tunnelResult, error) {
	// Steps 1–5 (CP dial, authentication, UDP/STUN, SESSION_REQUEST) live in clientcore so the CLI and the
	// Android AAR share one implementation.
	sess, err := openSession(cmd, cfg, deviceID, accessKey, identity, forwardTarget, sessionKind, multiplex, secPw...)
	if err != nil {
		return nil, err
	}
	// The CP connection is only needed until the data route is chosen; the UDP socket must stay alive for the
	// lifetime of a direct tunnel.
	defer sess.CloseCP()
	resp := sess.Resp

	log.Info("session response",
		zap.String("endpoint", resp.TargetEndpoint),
		zap.String("agent_fp", transport.Fingerprint(resp.TargetPublicKey)),
		zap.Strings("candidates", resp.TargetCandidates),
	)

	// Upgrade context shared by both flows below: the daemon reuses these to punch in the background (D4).
	upCtx := &tunnelResult{
		cliUDP:     sess.UDP,
		candidates: resp.TargetCandidates,
		targetEP:   resp.TargetEndpoint,
		targetPub:  resp.TargetPublicKey,
	}

	// P3-31: the direct and relay connect paths below were two closures that mutated shared caller state
	// (upCtx.conn / route / err) and reset err mid-flow. They are now plain helpers that RETURN their result
	// (connectDirect / connectViaRelay), so each flow reads linearly and there is no cross-closure coupling.
	//  - route is lifted from a shared local to the explicit upCtx.route assignment in each success branch;
	//  - the relay error is carried as the helper's error return instead of the shared `err`.

	// 6. Relay-first (link daemon): connect via the relay immediately (sub-second first byte); P2P is only a
	//    last-resort fallback when no relay is reachable.
	if relayFirst {
		// The reuse (link daemon) main connection now prefers a bounded direct connect FIRST (racing all
		// candidates under ~2s). This is what lets destinations that CAN be direct — same-LAN as well as
		// hole-punchable internet clients — connect directly from the start instead of riding the rate-limited
		// relay for the whole session. Only when the direct attempt can't establish within the budget do we
		// fall back to the relay.
		// No optimistic "connecting via P2P..." note here: connectDirect already shows a spinner WHILE trying,
		// and only prints "connected via P2P direct." on success — so when it instead falls back to the relay
		// the user never sees a misleading direct-connection claim. connectViaRelay emits its own truthful note.
		if !skipP2P {
			log.Info("tunnel: relay-first, trying direct connect", zap.String("device", deviceID))
			if conn := connectDirect(sess); conn != nil {
				upCtx.conn = conn
				upCtx.route = "direct"
				upCtx.capabilityID = resp.GetCapabilityId()
				return upCtx, nil
			}
			// Direct (P2P) did not establish within its budget: proceed to the relay. Log the transition so a
			// daemon-side trace can tell whether a hang is in the direct or the relay phase.
			log.Info("tunnel: direct connect failed, dialing relay", zap.String("device", deviceID))
		}
		if conn, via, capID, rerr := connectViaRelay(sess); conn != nil {
			upCtx.conn = conn
			upCtx.route = via
			upCtx.capabilityID = capID
			return upCtx, nil
		} else if rerr != nil {
			// Both failed: surface the relay error (clearer for free-account/relay-down diagnostics).
			sess.UDP.Close()
			return nil, rerr
		}
		sess.UDP.Close()
		return nil, fmt.Errorf("建立隧道：所有直连和中继尝试均失败")
	}

	// 6. (Standalone, P2P-first) P2P connection: use cliUDP for hole punching + direct connect (port matches the reflexive address).
	//    Hole punching can take several seconds (multiple candidates with 5s timeouts each); give the user a dynamic
	//    progress hint during the wait. skipP2P skips hole punching and goes straight over the relay (small-data scenarios).
	if !skipP2P {
		// non-terminal (script/daemon): print a single static "punching hole" hint; the daemon forwards it to the waiting CLI.
		if !isTTY(os.Stderr) {
			emitStage("注意：正在为 P2P 直连打洞……")
		}
		if conn := connectDirect(sess); conn != nil {
			upCtx.conn = conn
			upCtx.route = "direct"
			upCtx.capabilityID = resp.GetCapabilityId()
			return upCtx, nil
		}
	} else if !cliVerbose {
		// skip hole punching: no P2P; fall straight through to the relay flow below.
		emitStage("注意：正在经加密中继推送公钥……")
	}

	// 6b. Relay (after a P2P failure or skipP2P), prefer a self-hosted relay, then the official one.
	if conn, via, capID, rerr := connectViaRelay(sess); conn != nil {
		upCtx.conn = conn
		upCtx.route = via
		upCtx.capabilityID = capID
		return upCtx, nil
	} else {
		sess.UDP.Close()
		if rerr != nil {
			return nil, rerr
		}
		return nil, fmt.Errorf("建立隧道：无可用中继")
	}
}

// connectViaRelay delegates the relay handshake to clientcore and keeps the CLI's user-facing messages.
func connectViaRelay(sess *clientcore.Session) (*transport.SecureConn, string, string, error) {
	res, err := sess.Relay(context.Background())
	if err != nil {
		return nil, "", "", err
	}
	if res.SelfRelayErr != nil {
		// Always surface the real cause (not gated on -v): the inner `vialync ssh <device>` tunnel process
		// that actually dials the relay runs without -v even when the outer command was invoked with -v.
		emitStage("注意：自建中继不可用：" + conciseErr(res.SelfRelayErr))
	}
	if res.Route == "self" {
		statusf("注意：已通过自建中继连接。")
	} else {
		statusf("注意：已通过中继连接。")
	}
	return res.Conn, res.Route, res.CapabilityId, nil
}

// connectDirect attempts P2P hole punching + direct connect, returning nil when the caller should fall back
// to the relay. The race/budget logic lives in clientcore; this wrapper only owns the spinner and messages.
func connectDirect(sess *clientcore.Session) *transport.SecureConn {
	sp := newSpinner("正在通过 P2P 连接")
	sp.Start()
	conn, err := sess.Direct(context.Background())
	if err != nil {
		sp.Stop("")
		log.Warn("P2P failed, falling back to relay", zap.Error(err))
		return nil
	}
	sp.Stop("")
	statusf("注意：已通过 P2P 直连连接。")
	return conn
}

// resolveAccessKey resolves the Access Key: --key flag > --key-stdin > env var VIALYNC_ACCESS_KEY > saved Key
// in local config.
// When none is found locally, it lazily pulls the device's Key from the Control Plane (account-level trust
// cross-device sync):

func resolveAccessKey(cmd *cobra.Command, cfg *config.Config, deviceID string) string {
	accessKey := readKeyFlag(cmd)
	if accessKey == "" {
		accessKey = os.Getenv("VIALYNC_ACCESS_KEY")
	}
	if accessKey == "" {
		// if a Key was saved for this device during bind, reuse it, making `ssh <alias>` Key-free
		accessKey = cfg.DeviceKey(deviceID)
	}
	if accessKey == "" {
		accessKey = fetchAccessKeyFromCP(cmd.Context(), cfg, deviceID)
		if accessKey != "" {
			// cache the CP-returned Key locally (authoritative), so later connections skip the CP round-trip
			persistAccessKey(cfg, deviceID, accessKey)
		}
	}
	return accessKey
}

// readKeyFlag returns the Access Key supplied on the command line: --key wins, otherwise --key-stdin reads a
// single line from stdin so the key never shows up in ps/argv. Empty means "not supplied here".
func readKeyFlag(cmd *cobra.Command) string {
	if k, _ := cmd.Flags().GetString("key"); k != "" {
		return k
	}
	if useStdin, _ := cmd.Flags().GetBool("key-stdin"); useStdin {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			fmt.Fprintf(cmd.ErrOrStderr(), "读取 --key-stdin 失败：%v\n", err)
			return ""
		}
		return strings.TrimSpace(line)
	}
	return ""
}

// accountLoggedIn reports whether this machine holds a login token, i.e. it can reach the CP as a logged-in
// account. That matters for the "authorized account connects with no credential" admission: a device whose root
// AUTHORIZED this account is admitted by the CP even with an empty Access Key (see handleSessionRequest), so a
// missing local Key must NOT stop a logged-in account from trying. Without a token there is no authorization to
// lean on, so the interactive Key prompt is still the only way in.
func accountLoggedIn(cfg *config.Config) bool {
	return cfg != nil && cfg.Token != ""
}

// cpReject builds a Control-Plane rejection error, tagging it with the structured code when the CP provided one.
func cpReject(msg string, code pb.ErrorCode) error { return clientcore.NewReject(msg, code) }

// rejectCode extracts the structured error code carried by a (possibly wrapped) rejection error, or ERR_NONE.
func rejectCode(err error) pb.ErrorCode { return clientcore.RejectCode(err) }

func isAccessDenied(err error) bool {
	if err == nil {
		return false
	}
	// P3-61: prefer the structured error code, then the cperr prefix token, then legacy wording (older CPs).
	if rejectCode(err) == pb.ErrorCode_ERR_ACCESS_DENIED {
		return true
	}
	if cperr.Is(err, cperr.AccessDenied) {
		return true
	}
	return strings.Contains(err.Error(), "access denied")
}

// credTempDisabled reports whether the target device disabled its temporary password (Access Key) and now
// accepts only the fixed password. Re-entering or re-fetching an Access Key can never succeed, so the CLI
// switches to the fixed-password challenge-response instead of the Access-Key retry loop.
func credTempDisabled(err error) bool {
	return err != nil && cperr.Is(err, cperr.CredTempDisabled)
}

// refreshAccessKeyFromCP tries to pull the latest Access Key for a same-account device from the Control
// Plane when the locally cached one was rejected (e.g. after the 24h auto-rotation). It returns the new
// Key, or "" when no fresher Key could be obtained (not logged in / CP unreachable / CP holds the same
// key). Rejected keys are never cached: the local cache is only overwritten once a fresher Key is pulled.
func refreshAccessKeyFromCP(ctx context.Context, cfg *config.Config, deviceID, current string) string {
	if current == "" {
		return "" // nothing to refresh against; the plain lookup path already handles the empty case
	}
	newKey := fetchAccessKeyFromCP(ctx, cfg, deviceID)
	if newKey == "" || newKey == current {
		return "" // CP has nothing newer than what we already have
	}
	persistAccessKey(cfg, deviceID, newKey)
	return newKey
}

// establishTunnelWithAuth establishes the tunnel like establishTunnel, but transparently retries once
// through the connection daemon key-refresh path when the locally cached Access Key is rejected (e.g. after
// the 24h auto-rotation). The Access Key lives behind a pointer so a successful refresh updates the caller's
// copy (and is then persisted by persistAccessKey). Same-account ssh/forward should behave identically here —
// this is what prevents `vialync forward` from failing where `ssh` recovers automatically.
func establishTunnelWithAuth(cmd *cobra.Command, cfg *config.Config, deviceID string, accessKey *string, identity *transport.Identity, forwardTarget, sessionKind string, multiplex, skipP2P, relayFirst bool, secPw ...*secPWMode) (*tunnelResult, error) {
	tr, err := establishTunnel(cmd, cfg, deviceID, *accessKey, identity, forwardTarget, sessionKind, multiplex, skipP2P, relayFirst, secPw...)
	if err == nil || !isAccessDenied(err) {
		return tr, err
	}
	if newKey := refreshAccessKeyFromCP(cmd.Context(), cfg, deviceID, *accessKey); newKey != "" {
		*accessKey = newKey
		return establishTunnel(cmd, cfg, deviceID, *accessKey, identity, forwardTarget, sessionKind, multiplex, skipP2P, relayFirst, secPw...)
	}
	return tr, err
}

// fetchAccessKeyFromCP lazily pulls the device's Access Key from the Control Plane (account-level trust
// cross-device sync).
// Returns "" when the local machine is not logged in, the device is not on this account, or the device did not

func fetchAccessKeyFromCP(ctx context.Context, cfg *config.Config, deviceID string) string {
	if cfg == nil || cfg.Token == "" {
		return "" // not logged in; cross-device sync requires an account identity
	}
	if deviceID == "" {
		return ""
	}
	// PRIVATE-P1-05 B3: ask for an HPKE-sealed delivery to a single-use recipient key. The CP never sees
	// the plaintext on this path; if the target is an old agent or the CP is older, the ACK may still carry
	// the legacy plaintext key, which is accepted only as an explicit transition fallback.
	priv, recipientPub, err := keywrap.GenerateKeypair()
	if err != nil {
		return ""
	}
	requestID, err := keywrap.NewRequestID()
	if err != nil {
		return ""
	}
	cpConn, err := transport.Dial(ctx, pickControlPlaneAddr(ctx, cfg, ""), transport.GenerateClientTLSConfig())
	if err != nil {
		return ""
	}
	defer cpConn.Close()

	if _, err := authenticate(cpConn, cfg); err != nil {
		return ""
	}
	fetch := &pb.KeyFetch{DeviceId: deviceID, RecipientPub: recipientPub, RequestId: requestID}
	if err := wire.WriteMessage(cpConn, wire.NewEnvelope(pb.MessageType_KEY_FETCH, fetch)); err != nil {
		return ""
	}
	var env pb.Envelope
	if err := wire.ReadMessage(cpConn, &env); err != nil {
		return ""
	}
	var ack pb.KeyFetchAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		return ""
	}
	if !ack.Success {
		return ""
	}
	if len(ack.Ciphertext) > 0 {
		return openDeliveredKey(deviceID, requestID, recipientPub, priv, &ack)
	}
	if ack.Key == "" {
		return ""
	}
	return ack.Key
}

// openDeliveredKey verifies and opens one HPKE-sealed Access Key delivery. It fails closed on any
// mismatch: wrong request id, bad device signature, or a ciphertext that does not open.
func openDeliveredKey(deviceID, requestID string, recipientPub []byte, priv *ecdh.PrivateKey, ack *pb.KeyFetchAck) string {
	if ack.RequestId != requestID || len(ack.SigningPubkey) != ed25519.PublicKeySize || len(ack.DeviceSignature) == 0 {
		return ""
	}
	ctHash := sha256.Sum256(ack.Ciphertext)
	input := []byte(keysig.KeyDeliveryInput(deviceID, requestID, hex.EncodeToString(recipientPub), "", hex.EncodeToString(ctHash[:])))
	if !ed25519.Verify(ack.SigningPubkey, input, ack.DeviceSignature) {
		log.Warn("key delivery signature verification failed", zap.String("device", deviceID))
		return ""
	}
	info := keywrap.Info(deviceID, requestID, recipientPub, "", ack.Policy, ack.ExpiresAt)
	pt, err := keywrap.Open(priv, info, ack.Ciphertext)
	if err != nil {
		log.Warn("open delivered access key failed", zap.String("device", deviceID), zap.Error(err))
		return ""
	}
	return string(pt)
}

// Access-Key provisioning at bind time is now done on the shared bind session
// (bindSession.provisionKey), so no standalone dialing helper is needed (P3-51).

func isLikelyDeviceCode(s string) bool {
	if s == "" {
		return true
	}
	for _, r := range s {
		if !unicode.IsDigit(r) && r != '-' {
			return false
		}
	}
	return true
}

// syncDevicesFromCP syncs the account's device names into the local alias map (~/.vialync/config.yaml)
// and as ~/.ssh/config Host entries (best-effort), so `ssh user@<deviceName>` works from any machine of

func syncDevicesFromCP(cmd *cobra.Command, cfg *config.Config) *pb.DeviceList {
	if cfg == nil || cfg.Token == "" {
		return nil // device-name resolution requires an account identity
	}
	conn, err := dialControlPlaneWithFallback(cmd.Context(), cfg, "", transport.GenerateClientTLSConfig())
	if err != nil {
		return nil
	}
	defer conn.Close()
	if _, err := authenticate(conn, cfg); err != nil {
		return nil
	}
	list, _ := fetchAndSyncDeviceList(cmd.Context(), conn, cfg, true)
	return list
}

// fetchAndSyncDeviceList sends a LIST_DEVICES request on an already-authenticated connection, reconciles the
// local config and ~/.ssh/config against the authoritative device-id list, and returns it. It surfaces the
// concrete wire error so callers (including the link daemon, whose stderr is detached) can show the real cause
// instead of a generic "failed to fetch". writeSSH=false suppresses the ~/.ssh/config write (the root link
// daemon must not write the invoking user's ssh config; its caller writes it from the returned list instead).
func fetchAndSyncDeviceList(ctx context.Context, conn *transport.SecureConn, cfg *config.Config, writeSSH bool) (*pb.DeviceList, error) {
	if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_LIST_DEVICES, &pb.ListDevicesRequest{})); err != nil {
		return nil, fmt.Errorf("发送设备列表请求：%w", err)
	}
	var env pb.Envelope
	if err := wire.ReadMessage(conn, &env); err != nil {
		// The Control Plane can log "device list sent" yet this still fail if the response is malformed/partial;
		return nil, fmt.Errorf("读取设备列表回复（类型 %s）：%w", env.Type, err)
	}
	var list pb.DeviceList
	if err := proto.Unmarshal(env.Payload, &list); err != nil {
		return nil, fmt.Errorf("解析设备列表回复（类型 %d，%d 字节）：%w", int(env.Type), len(env.Payload), err)
	}
	reconcileDeviceList(&list, cfg, writeSSH)
	return &list, nil
}

// reconcileDeviceList aligns the local config to the Control Plane's authoritative device list. The list is keyed
// by device ID (识别码), NOT the display name: names can be duplicated or renamed, but the identity code is unique
// and stable. A reinstall on the controlled end changes its device ID, leaving a stale name→old-id entry here;
// such an entry must be replaced (same name → new id) or dropped (id no longer on the account), so neither an old
// code nor an old name ever resolves to a dead device. The same pruning drops forward rules (and cached
// keys/key-states) for devices that are no longer on the account. It also rewrites the ~/.ssh/config Host entries
// when writeSSH is true. Returns whether the local config changed (so the caller can persist it).
//
// writeSSH must be false when this runs INSIDE the root link daemon (delegate mode): the daemon would resolve
// ~/.ssh/config to its own /root and silently no-op for the invoking user. In that case the daemon returns the
// device list over IPC and the CLI side calls syncSSHConfigFromDevices as the real user instead.
func reconcileDeviceList(list *pb.DeviceList, cfg *config.Config, writeSSH bool) bool {
	if list == nil || cfg == nil {
		return false
	}
	authIDs := make(map[string]bool, len(list.Devices))
	authCanon := make(map[string]string, len(list.Devices))
	nameCount := make(map[string]int)
	for _, d := range list.Devices {
		if d.DeviceId == "" {
			continue
		}
		authIDs[d.DeviceId] = true
		if c := deviceCanonicalName(d.Alias, d.DeviceName); c != "" {
			authCanon[d.DeviceId] = c
			nameCount[c]++
		}
	}
	// A name that maps to MORE THAN ONE device is ambiguous: `ssh user@<name>` cannot tell which device is
	// meant, and writing two `Host <name>` blocks would silently shadow each other. Such names are excluded
	// from the local name→id map and from the ssh config alias, but each colliding device remains reachable
	// by its unique identity code (always written). collideNames collects them.
	collideNames := make(map[string]bool)
	for name, n := range nameCount {
		if n > 1 {
			collideNames[name] = true
		}
	}
	// name → authoritative id (the canonical name of each account device; first id wins on a name collision,
	// which is ambiguous anyway since names may duplicate).
	desired := make(map[string]string, len(authCanon))
	for id, name := range authCanon {
		if collideNames[name] {
			continue // ambiguous name; keep it out of the resolvable alias map
		}
		if _, ok := desired[name]; !ok {
			desired[name] = id
		}
	}

	changed := false
	if cfg.Devices == nil {
		cfg.Devices = make(map[string]string)
	}
	// 1) point each canonical name at the authoritative device id (fixes stale name→old-id, and adds new devices)
	for name, id := range desired {
		if cfg.Devices[name] != id {
			cfg.Devices[name] = id
			changed = true
		}
	}
	// 1b) drop a device's SUPERSEDED name(s). When a device is renamed on the account, `desired` above carries only
	// the NEW canonical name, but the previous name→id entry is still valid (its id stays on the account) and so is
	// NOT removed by step 2 below. Left in place, one device resolves under two names at once, and `forward list`
	// (which picks a name per device id from this map) then shows an arbitrary, run-to-run flipping name — disagreeing
	// with `vialync devices`, which renders the canonical name straight from the CP list. Any name pointing at a device
	// we now have a canonical name for, but that is not that name, is stale: drop it. (A name shared by two devices is
	// excluded from `desired` via collideNames, so it never reaches this map and is left untouched.)
	canonByID := make(map[string]string, len(desired))
	for name, id := range desired {
		canonByID[id] = name
	}
	for name, id := range cfg.Devices {
		if canon, ok := canonByID[id]; ok && name != canon {
			delete(cfg.Devices, name)
			changed = true
		}
	}
	// 2) drop local aliases that point to a device id no longer on the account
	for alias, id := range cfg.Devices {
		if !authIDs[id] {
			delete(cfg.Devices, alias)
			changed = true
		}
	}
	// 3) drop Keys / KeyStates cached for stale device ids as well (the device id is authoritative, not the name)
	if cfg.DeviceKeys != nil {
		for id := range cfg.DeviceKeys {
			if !authIDs[id] {
				delete(cfg.DeviceKeys, id)
				changed = true
			}
		}
	}
	if cfg.KeyStates != nil {
		for id := range cfg.KeyStates {
			if !authIDs[id] {
				delete(cfg.KeyStates, id)
				changed = true
			}
		}
	}
	// 4) drop forward rules whose device is no longer on the account. Otherwise a device that was unbound/removed
	// keeps a managed listener that forwards to a device the user no longer has, and `vialync forward list` keeps
	// showing it (the same staleness the name/key maps are pruned for above).
	if kept, dropped := pruneStaleForwardRules(cfg.ForwardRules, authIDs); dropped {
		cfg.ForwardRules = kept
		changed = true
	}

	// Rewrite the local ssh config: prune stale vialync Host blocks, then (re)write every device's name +
	// identity-code entries, so each device stays reachable by name and by its code. Skipped inside the root
	// daemon (writeSSH=false) — see syncSSHConfigFromDevices for why.
	if writeSSH {
		if failures := syncSSHConfigFromDevices(list.Devices); failures > 0 {
			// One concise, user-facing note instead of a WARN per device: the ssh aliases are a convenience, and a
			// long list of raw log lines just reads as a bug. Usual cause: a ~/.ssh/config owned by root (created by
			// an earlier elevated run) that the current user cannot read/write.
			statusf("注意：无法更新 ~/.ssh/config（ssh 快捷方式可能不完整）；请使其对你的用户可写，例如 `sudo chown -R $(id -u):$(id -g) ~/.ssh`")
		}
	}

	if changed {
		if err := cfg.Save(); err != nil {
			// Surface this to the user as well, not only via log.Warn: at the default (quiet) log level WARN is
			// suppressed, so a failed persist silently discards the prune above and leaves stale aliases /
			// forward rules in place with no visible sign that anything went wrong. Usual cause: config.yaml is
			// root-owned (Linux system single-identity mode) while this sync ran as the ordinary user.
			log.Warn("failed to save synced device aliases", zap.Error(err))
			statusf("注意：设备/转发信息的同步结果未能写入配置（%v）；该机器配置可能属于 root，请重启连接守护进程或以管理员身份重试。", err)
		}
	}
	return changed
}

// pruneStaleForwardRules drops forward rules whose device is not in ids (the account's authoritative device set),
// keeping the rest in order. Returns the kept rules and whether anything was dropped.
func pruneStaleForwardRules(rules []config.ForwardRule, ids map[string]bool) ([]config.ForwardRule, bool) {
	if len(rules) == 0 {
		return rules, false
	}
	kept := rules[:0]
	dropped := false
	for _, r := range rules {
		if ids[r.Device] {
			kept = append(kept, r)
		} else {
			dropped = true
		}
	}
	return kept, dropped
}

func deviceCanonicalName(alias, deviceName string) string {
	if alias != "" && validSSHAlias(alias) {
		return alias
	}
	if deviceName != "" && validSSHAlias(deviceName) {
		return deviceName
	}
	return ""
}

// accountEffectiveNames returns the account-level effective name (alias || hostname) of each device keyed by
// device ID, plus a count of how many devices use each name. Name uniqueness in the account is judged on this
// effective name, matching how ssh Host entries and name-based resolution are built (deviceCanonicalName).
func accountEffectiveNames(list *pb.DeviceList) (byID map[string]string, usedCount map[string]int) {
	byID = make(map[string]string, len(list.Devices))
	usedCount = make(map[string]int)
	for _, d := range list.Devices {
		if d.DeviceId == "" {
			continue
		}
		if c := deviceCanonicalName(d.Alias, d.DeviceName); c != "" {
			byID[d.DeviceId] = c
			usedCount[c]++
		}
	}
	return byID, usedCount
}

// nextUniqueName returns name, name-2, name-3, ... — the first value not present in used. The first suffix
// attempt is "-2" (the base name itself is taken by the caller), matching the ubuntu-server → ubuntu-server-2
// convention.
func nextUniqueName(name string, used map[string]bool) string {
	for n := 2; ; n++ {
		candidate := fmt.Sprintf("%s-%d", name, n)
		if !used[candidate] {
			return candidate
		}
	}
}

// resolveDeviceID resolves a target specifier to a deviceID, in order:
//  1. a local alias (cfg.Devices)
//  2. a one-shot sync from the CP by device NAME (account-level trust cross-device sync): makes `vialync ssh|sftp|forward|unbind`

func resolveDeviceID(cmd *cobra.Command, cfg *config.Config, target string) (string, error) {
	if id := cfg.Devices[target]; id != "" {
		return NormalizeDeviceID(id), nil
	}
	if isLikelyDeviceCode(target) {
		return NormalizeDeviceID(target), nil // digits/hyphens: skip the CP query
	}
	if cfg == nil || cfg.Token == "" {
		return NormalizeDeviceID(target), nil // not logged in: keep the old behavior
	}
	// Account-level cross-device name resolution: fetch the authoritative device list and reconcile the
	// local config in one connection. Also detect name collisions — a name shared by two devices cannot be
	// resolved to a unique device and must not be silently treated as (or bound to) a device code.
	conn, err := dialControlPlaneWithFallback(cmd.Context(), cfg, "", transport.GenerateClientTLSConfig())
	if err == nil {
		if _, aerr := authenticate(conn, cfg); aerr == nil {
			if full, _ := fetchAndSyncDeviceList(cmd.Context(), conn, cfg, true); full != nil && collidedNameIn(full, target) {
				conn.Close()
				return "", fmt.Errorf("设备名 %q 在你的账号中被多台设备共用；请用唯一的身份识别码来指定目标", target)
			}
		}
		conn.Close()
	}
	if id := cfg.Devices[target]; id != "" {
		return NormalizeDeviceID(id), nil
	}
	return NormalizeDeviceID(target), nil
}

// collidedNameIn reports whether the given name is shared by more than one device in the list (and is
// therefore excluded from name-based resolution — only the unique identity code can target it).
func collidedNameIn(list *pb.DeviceList, name string) bool {
	if list == nil {
		return false
	}
	count := 0
	for _, d := range list.Devices {
		if deviceCanonicalName(d.Alias, d.DeviceName) == name {
			count++
		}
	}
	return count > 1
}

// persistAccessKey stores the Access Key actually used on first successful connection into the local config.
func persistAccessKey(cfg *config.Config, deviceID, accessKey string) {
	if accessKey == "" || cfg.DeviceKey(deviceID) == accessKey {
		return
	}
	cfg.SetDeviceKey(deviceID, accessKey)
	if err := cfg.Save(); err != nil {
		// A non-privileged user on a system-mode host (Windows %ProgramData%\Vialync / Linux /var/lib/vialync
		// config is SYSTEM/root-owned and not writable) cannot save the config itself. Fall back to delegating
		// the write to the link daemon (runs as SYSTEM): this is what makes a saved Access Key actually persist
		// so the next `vialync ssh <alias>` skips re-entering it.
		log.Warn("failed to directly save the Access Key to "+machineDataLabel()+"/config.yaml; delegating to the link daemon",
			zap.Error(err))
		if derr := linkPersistAccessKey(deviceID, accessKey); derr != nil {
			log.Warn("failed to persist the Access Key via the link daemon", zap.Error(derr))
		}
	}
}

// dialAgentCandidates is the background-upgrade entry point used by the link daemon: it races the cached
// candidates with a bounded budget through clientcore, so the daemon and the CLI cannot drift apart.
func dialAgentCandidates(candidates []string, targetEP string, identity *transport.Identity, cliUDP net.PacketConn, targetPub []byte, budget time.Duration) (*transport.SecureConn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	return clientcore.DialCandidates(ctx, candidates, targetEP, identity, cliUDP, targetPub)
}

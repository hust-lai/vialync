// power.go: remote power control (reboot / shutdown) served inside an authenticated tunnel.
//
// Contract with the Android client:
//
//	SESSION_REQUEST.session_kind = "power"
//	request  (client → agent): {"version":1,"action":"reboot","delay_sec":2}
//	reply    (agent → client): {"version":1,"ok":true,"action":"reboot","delay_sec":2,"scheduled_at":...}
//	         {"version":1,"ok":false,"action":"reboot","error_code":3,"error":"power control disabled"}
//
// Frames use the same 4-byte big-endian length prefix as core/wire, capped at 4 KB (one request, one reply).
//
// The reply is written BEFORE the command runs: a reboot tears the link down immediately, so a client that only
// heard the ACK after execution would always see a dropped connection instead of a success. A failure during
// execution (permissions, a refused system call) can therefore only be logged — the client already got "ok".
//
// The feature is OFF by default (`power_control_enabled: false`): a remote reboot is destructive, so it must be
// explicitly enabled on the machine (CLI `vialync power on` or the tray menu).
package agent

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/log"
	"github.com/hust-lai/vialync/core/transport"
)

const (
	// SessionKindPower is the business kind of one remote power action (reboot/shutdown).
	SessionKindPower = "power"

	// CapabilityPowerReboot / CapabilityPowerShutdown are advertised only when the switch is on AND this build's
	// platform can actually perform the action, so clients hide the entries otherwise.
	CapabilityPowerReboot   = "power.reboot"
	CapabilityPowerShutdown = "power.shutdown"

	powerActionReboot   = "reboot"
	powerActionShutdown = "shutdown"

	powerProtocolVersion = 1
	// powerRequestTimeout bounds how long the agent waits for the one request frame.
	powerRequestTimeout = 5 * time.Second
	// powerMaxFrame is the frame cap from the contract (single JSON frame ≤ 4 KB).
	powerMaxFrame = 4096
	// powerMinDelaySec / powerMaxDelaySec clamp the client-provided delay.
	powerMinDelaySec = 1
	powerMaxDelaySec = 60
	// powerMinInterval rate-limits accepted actions: at most one per 60s on this device.
	powerMinInterval = 60 * time.Second

	// Error codes, mapped to Chinese strings by the Android client.
	powerErrUnsupported = 2 // unsupported action / platform
	powerErrDisabled    = 3 // `power_control_enabled` is off
	powerErrDenied      = 4 // system refused (insufficient privileges)
	powerErrInternal    = 5 // malformed request / rate limited / internal error
)

// powerRequest is the single inbound frame.
type powerRequest struct {
	Version  int    `json:"version"`
	Action   string `json:"action"`
	DelaySec int    `json:"delay_sec"`
}

// powerReply is the single outbound frame.
type powerReply struct {
	Version     int    `json:"version"`
	Ok          bool   `json:"ok"`
	Action      string `json:"action,omitempty"`
	DelaySec    int    `json:"delay_sec,omitempty"`
	ScheduledAt int64  `json:"scheduled_at,omitempty"`
	ErrorCode   int    `json:"error_code,omitempty"`
	Error       string `json:"error,omitempty"`
}

var (
	powerControlEnabled atomic.Bool
	// lastPowerAction is the unix-nano time of the last ACCEPTED action (rate limit).
	lastPowerAction atomic.Int64
	// runPowerAction is the platform executor, kept as a variable so tests never reboot the host.
	runPowerAction = executePowerAction
)

// SetPowerControlEnabled applies the `power_control_enabled` switch (agent startup and config watcher).
func SetPowerControlEnabled(on bool) { powerControlEnabled.Store(on) }

// PowerControlEnabled reports whether remote power actions are currently allowed on this device.
func PowerControlEnabled() bool { return powerControlEnabled.Load() }

// PowerPlatformSupported reports whether this build can perform a power action at all. Exposed so the CLI can
// tell the user "this platform is not supported" instead of silently advertising nothing.
func PowerPlatformSupported() bool { return powerSupported() }

// powerCaps returns the capabilities to advertise for the current switch/platform state.
func powerCaps() []string {
	if !PowerControlEnabled() || !powerSupported() {
		return nil
	}
	return []string{CapabilityPowerReboot, CapabilityPowerShutdown}
}

// handlePowerSession serves one power session: one JSON request in, one JSON reply out, then (after the
// acknowledged delay) the system reboot/shutdown. It never touches sshd.
func handlePowerSession(conn *transport.SecureConn, source, auditSessionID, peerAddr string, started time.Time) {
	peer := transport.Fingerprint(conn.PeerStatic())

	clearDeadline := conn.SetReadDeadline(powerRequestTimeout)
	payload, rerr := readPowerFrame(conn)
	clearDeadline()
	if rerr != nil {
		log.Warn("power session: read request failed", zap.String("source", source), zap.Error(rerr))
		return
	}

	var req powerRequest
	if uerr := json.Unmarshal(payload, &req); uerr != nil {
		rejectPower(conn, source, peer, "", powerErrInternal, "invalid request frame")
		return
	}
	if req.Version != powerProtocolVersion {
		rejectPower(conn, source, peer, req.Action, powerErrInternal, fmt.Sprintf("unsupported protocol version %d", req.Version))
		return
	}
	if req.Action != powerActionReboot && req.Action != powerActionShutdown {
		rejectPower(conn, source, peer, req.Action, powerErrUnsupported, "unsupported action")
		return
	}
	if !powerSupported() {
		rejectPower(conn, source, peer, req.Action, powerErrUnsupported, "power control is not supported on this platform")
		return
	}
	if !PowerControlEnabled() {
		rejectPower(conn, source, peer, req.Action, powerErrDisabled, "power control disabled")
		return
	}
	// Optional pre-check (Windows token privilege): without it an insufficient-privilege failure could only be
	// logged AFTER the ACK. A failure here is reported as code 4 instead.
	if perr := powerPrecheck(); perr != nil {
		rejectPower(conn, source, peer, req.Action, powerErrDenied, "system refused: insufficient privileges")
		log.Warn("power precheck failed", zap.String("action", req.Action), zap.Error(perr))
		return
	}
	delay := clampPowerDelay(req.DelaySec)
	now := time.Now()
	if !reservePowerAction(now) {
		rejectPower(conn, source, peer, req.Action, powerErrInternal, "rate limited: one power action per 60s")
		return
	}

	// ACK first — the command may drop the connection (and, on a reboot, the whole process) immediately.
	if werr := writePowerFrame(conn, powerReply{
		Version:     powerProtocolVersion,
		Ok:          true,
		Action:      req.Action,
		DelaySec:    delay,
		ScheduledAt: now.Add(time.Duration(delay) * time.Second).Unix(),
	}); werr != nil {
		log.Warn("power session: write reply failed", zap.String("action", req.Action), zap.Error(werr))
		return
	}

	// Audit trail (fingerprint, action, source, time): same bookkeeping as any other session (active-session list +
	// sessions.log entry on EndSession), plus a second, explicit desktop prompt — the generic "有新设备正在连接"
	// from NotifySession does not say what is about to happen to this machine.
	sid := NotifySession(source, peerAddr, peer, SessionKindPower)
	verb := "重启"
	if req.Action == powerActionShutdown {
		verb = "关机"
	}
	logAndNotify("vialync：远程电源操作",
		fmt.Sprintf("动作：%s | 模式：%s | 来源：%s | %d 秒后执行", verb, source, peerAddr, delay))
	log.Info("power action scheduled",
		zap.String("action", req.Action),
		zap.String("source", source),
		zap.String("peer", peerAddr),
		zap.String("peer_fp", peer),
		zap.Int("delay_sec", delay),
	)

	time.Sleep(time.Duration(delay) * time.Second)
	if err := runPowerAction(req.Action); err != nil {
		// Too late to tell the client (it already has the ACK); the audit log is the only record.
		log.Error("power action failed", zap.String("action", req.Action), zap.Error(err))
	} else {
		log.Info("power action executed", zap.String("action", req.Action))
	}

	EndSession(sid, source, peerAddr, SessionKindPower, started)
	if c := getActiveClient(); c != nil {
		c.reportSessionEnd(auditSessionID, source, SessionKindPower)
	}
}

// rejectPower writes a failure reply and records why the request was refused.
func rejectPower(conn *transport.SecureConn, source, peer, action string, code int, msg string) {
	log.Warn("power action rejected",
		zap.String("action", action), zap.String("source", source), zap.String("peer_fp", peer),
		zap.Int("error_code", code), zap.String("reason", msg))
	if err := writePowerFrame(conn, powerReply{
		Version:   powerProtocolVersion,
		Ok:        false,
		Action:    action,
		ErrorCode: code,
		Error:     msg,
	}); err != nil {
		log.Warn("power session: write reply failed", zap.String("action", action), zap.Error(err))
		return
	}
	lingerForPowerReply(conn)
}

// powerReplyLinger bounds how long a refused one-shot session keeps the tunnel open after writing its reply.
// Closing a QUIC connection discards stream bytes that have not reached the peer yet, and handleTunnelConn
// closes the connection as soon as the handler returns — an immediate return made clients observe a bare
// "Application error 0x0 (remote): bye" instead of the JSON frame that explains the refusal. Waiting for the
// peer's close (bounded) guarantees the reply is delivered without holding the session open indefinitely.
const powerReplyLinger = 1500 * time.Millisecond

func lingerForPowerReply(conn *transport.SecureConn) {
	if conn == nil {
		return
	}
	clearDeadline := conn.SetReadDeadline(powerReplyLinger)
	defer clearDeadline()
	_, _ = io.Copy(io.Discard, conn) // returns when the client closes, or at the deadline
}

// clampPowerDelay clamps the client's delay_sec into [1,60].
func clampPowerDelay(sec int) int {
	if sec < powerMinDelaySec {
		return powerMinDelaySec
	}
	if sec > powerMaxDelaySec {
		return powerMaxDelaySec
	}
	return sec
}

// reservePowerAction claims the device-wide 60s slot. It returns false when an action was accepted too recently.
func reservePowerAction(now time.Time) bool {
	for {
		last := lastPowerAction.Load()
		if last != 0 && now.Sub(time.Unix(0, last)) < powerMinInterval {
			return false
		}
		if lastPowerAction.CompareAndSwap(last, now.UnixNano()) {
			return true
		}
	}
}

// readPowerFrame reads one length-prefixed frame (4-byte big-endian length + payload).
func readPowerFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("read frame length: %w", err)
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > powerMaxFrame {
		return nil, fmt.Errorf("frame length %d out of range (max %d)", n, powerMaxFrame)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, fmt.Errorf("read frame body: %w", err)
	}
	return buf, nil
}

// writePowerFrame writes one length-prefixed JSON frame as a single Write, so the header and body can never be
// interleaved with another writer's frame.
func writePowerFrame(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	if len(data) > powerMaxFrame {
		return fmt.Errorf("frame too large: %d bytes (max %d)", len(data), powerMaxFrame)
	}
	buf := make([]byte, 4+len(data))
	binary.BigEndian.PutUint32(buf[:4], uint32(len(data)))
	copy(buf[4:], data)
	n, werr := w.Write(buf)
	if werr != nil {
		return fmt.Errorf("write: %w", werr)
	}
	if n != len(buf) {
		return fmt.Errorf("write: %w", io.ErrShortWrite)
	}
	return nil
}

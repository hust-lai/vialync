// power.go: "power" sessions (reboot / shutdown) — the Android half of the power-control contract.
//
// One request = one throwaway tunnel with session_kind="power": the client writes exactly one JSON frame and
// reads exactly one JSON reply. Keeping the payload JSON (instead of adding proto messages) means an agent
// that predates the feature answers with its existing SESSION_REJECT envelope, which we translate into a
// readable "need to upgrade" error instead of a protocol failure.
package goclient

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"github.com/hust-lai/vialync/agent/clientcore"
	pb "github.com/hust-lai/vialync/core/proto"
)

const (
	// PowerReboot / PowerShutdown are the wire values accepted by PowerActionJSON.
	PowerReboot   = "reboot"
	PowerShutdown = "shutdown"

	// powerSessionKind is the business kind the agent must serve for these requests.
	powerSessionKind = "power"
	// powerDelaySec is the grace period between the agent's ACK and the real OS call, so the reply reaches
	// the phone before the machine goes down.
	powerDelaySec = 2
	// powerReplyTimeout bounds the wait for the ACK once the tunnel is up.
	powerReplyTimeout = 10 * time.Second
	// powerMaxFrame caps a reply frame; the contract is ≤ 4 KB, with headroom for future fields.
	powerMaxFrame = 8 * 1024
)

// writePowerFrame writes one length-prefixed message, mirroring core/wire.WriteMessage:
// 4-byte big-endian payload length followed by the payload (header and body in ONE write).
func writePowerFrame(w io.Writer, payload []byte) error {
	buf := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(buf[:4], uint32(len(payload)))
	copy(buf[4:], payload)
	n, err := w.Write(buf)
	if err != nil {
		return err
	}
	if n != len(buf) {
		return io.ErrShortWrite
	}
	return nil
}

// readPowerFrame reads one length-prefixed message. io.ReadFull is used (not a single Read) because the
// peer may hand the length and the body to the transport in separate writes.
func readPowerFrame(r io.Reader, max int) ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(lenBuf[:])
	if length == 0 || int(length) > max {
		return nil, fmt.Errorf("invalid frame length %d", length)
	}
	data := make([]byte, length)
	if _, err := io.ReadFull(r, data); err != nil {
		return nil, err
	}
	return data, nil
}

type powerRequest struct {
	Version   int    `json:"version"`
	Action    string `json:"action"`
	DelaySec  int    `json:"delay_sec"`
	RequestID string `json:"request_id,omitempty"`
}

type powerReply struct {
	Version   int    `json:"version"`
	OK        bool   `json:"ok"`
	Action    string `json:"action"`
	DelaySec  int    `json:"delay_sec"`
	ErrorCode int32  `json:"error_code"`
	Error     string `json:"error"`
}

// PowerActionJSON asks deviceID to reboot or shut down and returns the agent's JSON reply on success
// ({"version":1,"ok":true,"action":"reboot","delay_sec":2}). It may perform a CP round-trip for the Access
// Key, so call it from a background thread.
//
// A rotated Access Key is retried once, mirroring the upload path. Errors carry a user-facing Chinese
// message because gomobile only maps them to an Exception message.
func (c *Client) PowerActionJSON(deviceID, action string) (string, error) {
	action = strings.ToLower(strings.TrimSpace(action))
	if action != PowerReboot && action != PowerShutdown {
		return "", fmt.Errorf("不支持的操作：%s", action)
	}
	c.mu.Lock()
	controlPlane := c.cfg.ControlPlane
	token := c.cfg.Token
	c.mu.Unlock()
	if controlPlane == "" || token == "" {
		return "", errors.New("尚未登录")
	}

	keyCtx, keyCancel := context.WithTimeout(context.Background(), dialTimeout)
	accessKey := c.resolveAccessKey(keyCtx, deviceID)
	keyCancel()

	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()

	out, err := c.powerOnce(ctx, controlPlane, token, deviceID, accessKey, action)
	if err == nil || !isAccessDenied(err) {
		return out, err
	}
	// The agent rotates its Access Key while the CP holds the current one; refresh and retry once.
	logWarn("power action access denied, refreshing key", zap.String("device", deviceID))
	refreshed := c.RefreshAccessKey(deviceID)
	if refreshed == "" || refreshed == accessKey {
		return "", err
	}
	retryCtx, retryCancel := context.WithTimeout(context.Background(), dialTimeout)
	defer retryCancel()
	return c.powerOnce(retryCtx, controlPlane, token, deviceID, refreshed, action)
}

// powerOnce opens one "power" tunnel, sends the request frame and reads the reply frame.
func (c *Client) powerOnce(
	ctx context.Context,
	controlPlane, token, deviceID, accessKey, action string,
) (string, error) {
	c.mu.Lock()
	identity := c.identity
	safe := c.safeMode
	c.mu.Unlock()
	// ANDROID-P1-12: a startup fault (identity unusable / read-only safe mode) must not open a tunnel.
	if safe || identity == nil {
		return "", errIdentityUnavailable
	}
	tunnel, err := clientcore.Open(ctx, clientcore.Options{
		ControlPlaneCandidates: []string{controlPlane},
		Token:                  token,
		DeviceID:               deviceID,
		AccessKey:              accessKey,
		Identity:               identity,
		SessionKind:            powerSessionKind,
		DirectDialBudget:       time.Duration(directDialBudgetMs) * time.Millisecond,
	}, false)
	if err != nil {
		return "", normalizeClientError(err)
	}
	defer tunnel.Close()

	payload, err := json.Marshal(powerRequest{Version: 1, Action: action, DelaySec: powerDelaySec})
	if err != nil {
		return "", err
	}
	// Same framing as core/wire: 4-byte big-endian length + payload, so the agent can use its usual
	// length-prefixed reader (a bare JSON frame would make it read `{"ve` as a multi-GB length).
	if err := writePowerFrame(tunnel.Conn, payload); err != nil {
		return "", fmt.Errorf("发送电源指令失败：%w", err)
	}

	clear := tunnel.Conn.SetReadDeadline(powerReplyTimeout)
	defer clear()
	frame, err := readPowerFrame(tunnel.Conn, powerMaxFrame)
	if err != nil {
		// An agent that predates the feature may close the channel without delivering its
		// SESSION_REJECT frame, so this covers both "not supported" and "connection dropped"
		// instead of surfacing a raw QUIC error.
		return "", errors.New("电脑端未响应重启/关机请求（可能不支持该功能，请升级电脑端 Agent）")
	}

	// JSON = the agent understood the request; anything else is most likely the SESSION_REJECT envelope
	// an older agent sends for an unknown business kind.
	if len(frame) > 0 && frame[0] == '{' {
		var reply powerReply
		if err := json.Unmarshal(frame, &reply); err != nil {
			return "", fmt.Errorf("解析电脑端回执失败：%w", err)
		}
		if !reply.OK {
			return "", powerErrorText(reply)
		}
		logInfo("power action accepted",
			zap.String("device", deviceID), zap.String("action", action), zap.Int("delay_sec", reply.DelaySec))
		return string(frame), nil
	}
	var env pb.Envelope
	if err := proto.Unmarshal(frame, &env); err == nil && env.Type == pb.MessageType_SESSION_REJECT {
		return "", errors.New("电脑端不支持重启/关机，请升级电脑端 Agent")
	}
	return "", errors.New("电脑端返回了无法识别的回执")
}

// powerErrorText maps the agent's structured refusal into the text the phone shows.
func powerErrorText(reply powerReply) error {
	switch reply.ErrorCode {
	case 2:
		return fmt.Errorf("电脑端不支持该操作：%s", reply.Error)
	case 3:
		return errors.New("电脑端未开启远程电源功能，请在托盘里打开")
	case 4:
		return errors.New("电脑端拒绝执行（权限不足）")
	}
	if reply.Error != "" {
		return errors.New(reply.Error)
	}
	return errors.New("电脑端拒绝了该操作")
}

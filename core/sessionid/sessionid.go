// Package sessionid provides a framed read/write protocol for the Relay session ID.
//
// Session ID frame format: [1-byte type][4-byte big-endian length][payload]
//
// The type tag means "whether the first frame is a join token or a session_id" no longer has to be
// guessed between the client and the relay from config; the relay reads a frame and adaptively parses by
// the actual type, so mismatches like "relay has no auth enabled but the client carries a token" still
// connect correctly (otherwise a token frame would be mistaken for a session_id, causing multiplexed
// connections to cross-talk and the relay to fail to connect).
//
// This is the shared protocol used by the Relay-mode client (CLI/Agent) and the server (Relay Server); it
// lives in the shared core module so the client does not depend on the closed-source relay module.
package sessionid

import (
	"encoding/binary"
	"fmt"
	"io"
	"strings"
)

// Frame type tags.
const (
	FrameSession        byte = 0x01 // session_id frame
	FrameToken          byte = 0x02 // relay access key (join token) frame
	FramePing           byte = 0x03 // relay probe frame (client→relay, for RTT measurement; does not enter session matching)
	FramePong           byte = 0x04 // relay probe reply frame (relay→client, echoes the ping payload)
	FrameTicket         byte = 0x05 // signed, single-use relay admission ticket (RELAY-P1-02)
	FrameProofChallenge byte = 0x06 // relay→client: 32-byte ephemeral X25519 public key + 32-byte challenge
	FrameProofResponse  byte = 0x07 // client→relay: 32-byte HMAC-SHA256 possession proof
)

// maxFramePayload is the per-frame payload cap for the small control frames; exceeding it errors early on
// the write side so a frame the reader would necessarily reject is never sent.
const maxFramePayload = 256

// maxTicketPayload bounds a signed relay ticket frame. Tickets carry a JSON payload plus an Ed25519
// signature; 4KiB is far above the real size while keeping the pre-handshake read bounded.
const maxTicketPayload = 4096

const (
	proofEphemeralSize = 32
	proofChallengeSize = 32
	proofResponseSize  = 32
	proofPayloadSize   = proofEphemeralSize + proofChallengeSize
)

// frameLimit returns the maximum payload accepted for a frame type. Proof frames have exact-size limits;
// their typed readers additionally reject short payloads.
func frameLimit(typ byte) int {
	switch typ {
	case FrameTicket:
		return maxTicketPayload
	case FrameProofChallenge:
		return proofPayloadSize
	case FrameProofResponse:
		return proofResponseSize
	default:
		return maxFramePayload
	}
}

// writeFull handles writers that accept only part of a buffer without returning an error.
func writeFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

// writeFrame writes a frame: [1-byte type][4-byte length][payload].
func writeFrame(w io.Writer, typ byte, payload string) error {
	header := make([]byte, 5)
	if limit := frameLimit(typ); len(payload) > limit {
		return fmt.Errorf("sessionid frame payload too large: %d bytes (max %d)", len(payload), limit)
	}
	header[0] = typ
	binary.BigEndian.PutUint32(header[1:5], uint32(len(payload)))
	if err := writeFull(w, header); err != nil {
		return fmt.Errorf("write frame header: %w", err)
	}
	if len(payload) > 0 {
		if err := writeFull(w, []byte(payload)); err != nil {
			return fmt.Errorf("write frame body: %w", err)
		}
	}
	return nil
}

// readFrame reads one frame, returning (type, payload).
func readFrame(r io.Reader) (byte, string, error) {
	header := make([]byte, 5)
	if _, err := io.ReadFull(r, header); err != nil {
		return 0, "", fmt.Errorf("read frame header: %w", err)
	}
	typ := header[0]
	length := binary.BigEndian.Uint32(header[1:5])
	if limit := frameLimit(typ); int64(length) > int64(limit) {
		return 0, "", fmt.Errorf("invalid frame length: %d", length)
	}
	buf := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(r, buf); err != nil {
			return 0, "", fmt.Errorf("read frame body: %w", err)
		}
	}
	return typ, string(buf), nil
}

// WriteSessionID writes a session_id to the stream.
// Used by the CLI and Agent clients.
func WriteSessionID(w io.Writer, sessionID string) error {
	if sessionID == "" {
		return fmt.Errorf("session id is empty")
	}
	return writeFrame(w, FrameSession, sessionID)
}

// ReadFirstFrame reads the first frame, returning the frame type and payload, without assuming whether it
// is a token or a session. Used by the Relay Server to adaptively parse the first frame when "whether
// access auth is enabled" is unknown.
func ReadFirstFrame(r io.Reader) (typ byte, payload string, err error) {
	return readFrame(r)
}

// ReadSessionID reads a frame that must be a session_id (strict). Used by the Relay Server to read the
// real session_id after confirming the first frame is a token.
func ReadSessionID(r io.Reader) (string, error) {
	typ, payload, err := readFrame(r)
	if err != nil {
		return "", err
	}
	if typ != FrameSession {
		return "", fmt.Errorf("expected session id frame, got type %d", typ)
	}
	if payload == "" {
		return "", fmt.Errorf("empty session id")
	}
	return payload, nil
}

// WriteTicket writes a signed, single-use relay admission ticket frame (RELAY-P1-02). The ticket bytes are
// opaque to this package; the relay verifies them before consuming the nonce.
func WriteTicket(w io.Writer, ticket []byte) error {
	if len(ticket) == 0 {
		return fmt.Errorf("relay ticket is empty")
	}
	return writeFrame(w, FrameTicket, string(ticket))
}

// ReadTicket reads a frame that must be a ticket (strict). Used by tests and by strict relay paths.
func ReadTicket(r io.Reader) ([]byte, error) {
	typ, payload, err := readFrame(r)
	if err != nil {
		return nil, err
	}
	if typ != FrameTicket {
		return nil, fmt.Errorf("expected ticket frame, got type %d", typ)
	}
	return []byte(payload), nil
}

// WriteProofChallenge sends the relay's ephemeral X25519 public key and fresh 32-byte challenge.
func WriteProofChallenge(w io.Writer, ephemeralPublic, challenge []byte) error {
	if len(ephemeralPublic) != proofEphemeralSize || len(challenge) != proofChallengeSize {
		return fmt.Errorf("proof challenge requires %d-byte ephemeral key and %d-byte challenge", proofEphemeralSize, proofChallengeSize)
	}
	payload := make([]byte, 0, proofPayloadSize)
	payload = append(payload, ephemeralPublic...)
	payload = append(payload, challenge...)
	return writeFrame(w, FrameProofChallenge, string(payload))
}

// ReadProofChallenge strictly reads and splits a challenge frame.
func ReadProofChallenge(r io.Reader) (ephemeralPublic, challenge []byte, err error) {
	typ, payload, err := readFrame(r)
	if err != nil {
		return nil, nil, err
	}
	if typ != FrameProofChallenge {
		return nil, nil, fmt.Errorf("expected proof challenge frame, got type %d", typ)
	}
	if len(payload) != proofPayloadSize {
		return nil, nil, fmt.Errorf("invalid proof challenge length %d", len(payload))
	}
	return []byte(payload[:proofEphemeralSize]), []byte(payload[proofEphemeralSize:]), nil
}

// WriteProofResponse sends the 32-byte HMAC-SHA256 proof.
func WriteProofResponse(w io.Writer, proof []byte) error {
	if len(proof) != proofResponseSize {
		return fmt.Errorf("proof response length %d must be %d", len(proof), proofResponseSize)
	}
	return writeFrame(w, FrameProofResponse, string(proof))
}

// ReadProofResponse strictly reads one exact-size proof frame.
func ReadProofResponse(r io.Reader) ([]byte, error) {
	typ, payload, err := readFrame(r)
	if err != nil {
		return nil, err
	}
	if typ != FrameProofResponse {
		return nil, fmt.Errorf("expected proof response frame, got type %d", typ)
	}
	if len(payload) != proofResponseSize {
		return nil, fmt.Errorf("invalid proof response length %d", len(payload))
	}
	return []byte(payload), nil
}

// WriteJoinToken writes a relay access key (join token) frame to the stream.
//
// It is only written when the self-hosted relay hint the client uses carries a #token; it is harmless if
// the relay has no auth enabled — the relay reads frames by type, so a token frame is not mistaken for a
// session_id.
func WriteJoinToken(w io.Writer, token string) error {
	return writeFrame(w, FrameToken, token)
}

// WritePing writes a relay probe frame to the stream. The payload is a probe random/sequence value that
// the relay does not need to parse — it is only for reconciliation; reaching the relay is answered with a
// Pong, used to measure this end's RTT to that relay.
func WritePing(w io.Writer, payload string) error {
	return writeFrame(w, FramePing, payload)
}

// WritePong writes a relay probe reply frame, echoing the ping's payload. Used by the Relay Server after
// receiving a probe frame; the connection may then be closed.
func WritePong(w io.Writer, payload string) error {
	return writeFrame(w, FramePong, payload)
}

// ReadPingOrFirst reads the first frame; returns true if the type is Ping, otherwise false plus the frame's
// real type and payload (so the upper layer continues as token/session). Used by the Relay Server at the
// very start of handleClient to tell "probe connection" from a normal session connection.
func ReadPingOrFirst(r io.Reader) (isPing bool, typ byte, payload string, err error) {
	typ, payload, err = readFrame(r)
	if err != nil {
		return false, typ, payload, err
	}
	return typ == FramePing, typ, payload, nil
}

// ReadPong reads a frame that must be a probe reply (strict). Used by the client to confirm a Pong.
func ReadPong(r io.Reader) (string, error) {
	typ, payload, err := readFrame(r)
	if err != nil {
		return "", err
	}
	if typ != FramePong {
		return "", fmt.Errorf("expected pong frame, got type %d", typ)
	}
	return payload, nil
}

// SplitRelayHint parses a self-hosted relay address.
// Address format ip:port#token, where everything after '#' is the access key (optional, e.g. a pure
// official relay or an already-configured address). Returns (s, "") when there is no '#'.
func SplitRelayHint(hint string) (addr, token string) {
	hint = strings.TrimSpace(hint)
	if hint == "" {
		return "", ""
	}
	if i := strings.IndexByte(hint, '#'); i >= 0 {
		return strings.TrimSpace(hint[:i]), strings.TrimSpace(hint[i+1:])
	}
	return hint, ""
}

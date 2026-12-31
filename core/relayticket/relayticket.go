// Package relayticket implements the offline-signed, single-use relay admission ticket (RELAY-P1-02).
//
// A relay session must no longer be authorized by a bare, guessable session id: the Control Plane issues
// two tickets for the same session (one per role) that bind session, relay, role, nonce and validity, and
// signs them with a dedicated online ticket key. The relay verifies the signature locally with the
// corresponding public key and atomically consumes the nonce before matching the pair.
//
// Wire format (bounded, versioned):
//
//	"VLT2" | uint32be payload length | JSON payload | Ed25519 signature (64 bytes)
//
// The signature covers the domain-separation prefix plus the exact payload bytes, so a ticket cannot be
// replayed in another protocol (device registration, session capability, relay event) even with the same key.
// V2 additionally requires the endpoint's X25519 static public key and a live proof of possession before the
// relay consumes the ticket nonce.
package relayticket

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// Version is the ticket format version. Only V2 is accepted; V1 has no peer-key proof.
	Version = 2
	// MaxSize bounds a single encoded ticket (magic+length+payload+signature). The relay frame cap is larger.
	MaxSize = 4096
	// MaxTTL bounds how far in the future a ticket may claim to be valid.
	MaxTTL = 5 * time.Minute
	// ClockSkew tolerates small clock differences for iat (issued-at) checks.
	ClockSkew = 30 * time.Second

	magic         = "VLT2"
	domain        = "vialync-relay-ticket-v2\x00"
	proofDomain   = "vialync-relay-peer-key-proof-v2\x00"
	peerKeyLen    = 32
	ChallengeSize = 32
	EphemeralSize = 32
	ProofSize     = sha256.Size
	minNonce      = 16
	maxNonce      = 32
	headerLen     = len(magic) + 4
	sigLen        = ed25519.SignatureSize
	minSize       = headerLen + sigLen
)

// Role is the relay pairing role a ticket was issued for. Only complementary roles may pair.
type Role string

const (
	RoleInitiator Role = "initiator" // CLI / control end
	RoleResponder Role = "responder" // Agent / controlled end
)

// Ticket is the signed payload. Session and Relay identify the exact session and relay node; Nonce makes
// each ticket single-use; PeerKey is the endpoint's X25519/Noise static public key and must be proven live.
type Ticket struct {
	Version   int    `json:"v"`
	KeyID     string `json:"kid"`
	Session   string `json:"sid"`
	Relay     string `json:"rel"`
	Role      Role   `json:"role"`
	Nonce     []byte `json:"nonce"`
	PeerKey   []byte `json:"pk"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
}

// Options constrains verification for one deployment.
type Options struct {
	// KeyID, when non-empty, must match the ticket's key id (key rotation / multi-key fleets).
	KeyID string
	// Relay, when non-empty, must match the ticket's relay binding (the relay's own public address).
	Relay string
}

// Sign validates t, sets its version, and returns the bounded encoded ticket.
func Sign(priv ed25519.PrivateKey, t Ticket, keyID string) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("relayticket: invalid private key length %d", len(priv))
	}
	if strings.TrimSpace(keyID) == "" {
		return nil, errors.New("relayticket: key id is required")
	}
	t.Version = Version
	t.KeyID = keyID
	if err := validateFields(t, time.Now(), Options{}); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(t)
	if err != nil {
		return nil, fmt.Errorf("relayticket: marshal: %w", err)
	}
	if headerLen+len(payload)+sigLen > MaxSize {
		return nil, fmt.Errorf("relayticket: encoded ticket too large (%d bytes)", headerLen+len(payload)+sigLen)
	}
	sig := ed25519.Sign(priv, append([]byte(domain), payload...))
	out := make([]byte, 0, headerLen+len(payload)+sigLen)
	out = append(out, magic...)
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(payload)))
	out = append(out, l[:]...)
	out = append(out, payload...)
	out = append(out, sig...)
	return out, nil
}

// decodePayload performs the framing checks and splits a raw ticket into payload and signature.
func decodePayload(raw []byte) (payload, sig []byte, err error) {
	if len(raw) < minSize {
		return nil, nil, fmt.Errorf("relayticket: ticket too short (%d bytes)", len(raw))
	}
	if len(raw) > MaxSize {
		return nil, nil, fmt.Errorf("relayticket: ticket too large (%d bytes)", len(raw))
	}
	if string(raw[:len(magic)]) != magic {
		return nil, nil, errors.New("relayticket: bad magic")
	}
	payloadLen := int(binary.BigEndian.Uint32(raw[len(magic):headerLen]))
	if payloadLen <= 0 || headerLen+payloadLen+sigLen != len(raw) {
		return nil, nil, errors.New("relayticket: inconsistent length")
	}
	return raw[headerLen : headerLen+payloadLen], raw[headerLen+payloadLen:], nil
}

// Verify checks the framing, signature, version, key id, relay binding and validity window, and returns the
// parsed ticket. Any error means the ticket MUST NOT be used.
func Verify(pub ed25519.PublicKey, raw []byte, now time.Time, opts Options) (Ticket, error) {
	var t Ticket
	if len(pub) != ed25519.PublicKeySize {
		return t, fmt.Errorf("relayticket: invalid public key length %d", len(pub))
	}
	payload, sig, err := decodePayload(raw)
	if err != nil {
		return t, err
	}
	if !ed25519.Verify(pub, append([]byte(domain), payload...), sig) {
		return t, errors.New("relayticket: signature mismatch")
	}
	if err := json.Unmarshal(payload, &t); err != nil {
		return t, fmt.Errorf("relayticket: decode: %w", err)
	}
	if opts.KeyID != "" && t.KeyID != opts.KeyID {
		return t, fmt.Errorf("relayticket: key id %q is not accepted", t.KeyID)
	}
	return t, validateFields(t, now, opts)
}

// Decode parses a ticket WITHOUT verifying its signature. It is only for a party that already received the
// raw ticket over an authenticated channel (an endpoint gets it from the CP over Noise, which is trusted), and
// only to check that the ticket was issued for THIS endpoint. Use Verify for any admission decision.
//
// Decode deliberately does NOT compare iat/exp against the endpoint's local wall clock. Some endpoint devices
// run with a deliberately rolled-back clock (and clocks that jump between epochs); their local "now" says
// nothing about when the CP issued the ticket. The authoritative validity window is enforced by the relay's
// Verify using the relay server's clock, so an expired ticket still cannot be admitted anywhere.
func Decode(raw []byte) (Ticket, error) {
	var t Ticket
	payload, _, err := decodePayload(raw)
	if err != nil {
		return t, err
	}
	if err := json.Unmarshal(payload, &t); err != nil {
		return t, fmt.Errorf("relayticket: decode: %w", err)
	}
	if err := validateStructure(t, Options{}); err != nil {
		return t, err
	}
	return t, nil
}

// ValidateLocalBinding checks that a decoded ticket was issued for this exact endpoint: same role, session
// and relay, and a peer key equal to this endpoint's own Noise static public key. A ticket swapped between the
// two ends, or between sessions/relays, fails closed before the endpoint dials anything.
func (t Ticket) ValidateLocalBinding(role Role, session, relay string, peerKey []byte) error {
	if t.Role != role {
		return fmt.Errorf("relayticket: role %q, want %q", t.Role, role)
	}
	if t.Session != session {
		return errors.New("relayticket: session does not match this connection")
	}
	if relay == "" || t.Relay != NormalizeRelay(relay) {
		return errors.New("relayticket: relay does not match this connection")
	}
	if len(peerKey) != peerKeyLen || !bytes.Equal(t.PeerKey, peerKey) {
		return errors.New("relayticket: peer key does not match this endpoint")
	}
	return nil
}

// validateFields enforces the structural and temporal contract shared by Sign and Verify (both run on
// server-side clocks: the CP issuer and the relay verifier).
func validateFields(t Ticket, now time.Time, opts Options) error {
	if err := validateStructure(t, opts); err != nil {
		return err
	}
	iat := time.Unix(t.IssuedAt, 0)
	exp := time.Unix(t.ExpiresAt, 0)
	if iat.After(now.Add(ClockSkew)) {
		return errors.New("relayticket: issued in the future")
	}
	if !exp.After(now) {
		return errors.New("relayticket: expired")
	}
	return nil
}

// validateStructure enforces the wall-clock-independent contract shared by Sign, Verify and Decode.
func validateStructure(t Ticket, opts Options) error {
	if t.Version != Version {
		return fmt.Errorf("relayticket: unsupported version %d", t.Version)
	}
	if strings.TrimSpace(t.KeyID) == "" {
		return errors.New("relayticket: missing key id")
	}
	if strings.TrimSpace(t.Session) == "" || len(t.Session) > 64 {
		return errors.New("relayticket: invalid session")
	}
	if strings.TrimSpace(t.Relay) == "" {
		return errors.New("relayticket: missing relay binding")
	}
	if opts.Relay != "" && t.Relay != opts.Relay {
		return fmt.Errorf("relayticket: relay binding %q does not match this relay", t.Relay)
	}
	if t.Role != RoleInitiator && t.Role != RoleResponder {
		return fmt.Errorf("relayticket: invalid role %q", t.Role)
	}
	if len(t.Nonce) < minNonce || len(t.Nonce) > maxNonce {
		return fmt.Errorf("relayticket: nonce length %d out of range", len(t.Nonce))
	}
	// V2 has no anonymous mode: every ticket names the raw X25519/Noise static key that must answer the
	// relay's live possession challenge. Missing, short and long keys all fail closed.
	if len(t.PeerKey) != peerKeyLen {
		return fmt.Errorf("relayticket: peer key length %d must be 32", len(t.PeerKey))
	}
	if t.IssuedAt <= 0 || t.ExpiresAt <= 0 {
		return errors.New("relayticket: missing validity window")
	}
	iat := time.Unix(t.IssuedAt, 0)
	exp := time.Unix(t.ExpiresAt, 0)
	if !exp.After(iat) {
		return errors.New("relayticket: expiry not after issue time")
	}
	if exp.Sub(iat) > MaxTTL {
		return fmt.Errorf("relayticket: ttl %s exceeds maximum %s", exp.Sub(iat), MaxTTL)
	}
	return nil
}

// proofMAC computes the V2 possession response. The raw ticket digest binds the exact signed bytes, and
// explicit length-prefixed session/role/relay fields bind the parsed authorization context as well. The
// ephemeral public key and fresh relay challenge make every response connection-specific and non-replayable.
func proofMAC(t Ticket, sharedSecret, ticketRaw, ephemeralPublic, challenge []byte) []byte {
	mac := hmac.New(sha256.New, sharedSecret)
	mac.Write([]byte(proofDomain))
	digest := sha256.Sum256(ticketRaw)
	mac.Write(digest[:])
	var l [4]byte
	for _, field := range []string{t.Session, string(t.Role), t.Relay} {
		binary.BigEndian.PutUint32(l[:], uint32(len(field)))
		mac.Write(l[:])
		mac.Write([]byte(field))
	}
	mac.Write(ephemeralPublic)
	mac.Write(challenge)
	return mac.Sum(nil)
}

func x25519Private(raw []byte) (*ecdh.PrivateKey, error) {
	if len(raw) != peerKeyLen {
		return nil, fmt.Errorf("relayticket: X25519 private key length %d must be 32", len(raw))
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("relayticket: invalid X25519 private key: %w", err)
	}
	return priv, nil
}

func x25519Public(raw []byte) (*ecdh.PublicKey, error) {
	if len(raw) != peerKeyLen {
		return nil, fmt.Errorf("relayticket: X25519 public key length %d must be 32", len(raw))
	}
	pub, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("relayticket: invalid X25519 public key: %w", err)
	}
	return pub, nil
}

// Prove creates the FrameProofResponse value after receiving the relay's ephemeral public key and challenge.
// t is the already Decode'd ticket; staticPrivate is the endpoint's existing Noise X25519 static private key.
// No static signature or private key is sent.
func Prove(t Ticket, ticketRaw, ephemeralPublic, challenge, staticPrivate []byte) ([]byte, error) {
	if len(t.PeerKey) != peerKeyLen {
		return nil, fmt.Errorf("relayticket: peer key length %d must be 32", len(t.PeerKey))
	}
	if t.Session == "" || t.Role == "" || t.Relay == "" {
		return nil, errors.New("relayticket: proof context is incomplete")
	}
	if len(ticketRaw) == 0 || len(ticketRaw) > MaxSize {
		return nil, fmt.Errorf("relayticket: raw ticket length %d out of range", len(ticketRaw))
	}
	if len(challenge) != ChallengeSize {
		return nil, fmt.Errorf("relayticket: challenge length %d must be 32", len(challenge))
	}
	priv, err := x25519Private(staticPrivate)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(priv.PublicKey().Bytes(), t.PeerKey) {
		return nil, errors.New("relayticket: static private key does not match ticket PeerKey")
	}
	ephPub, err := x25519Public(ephemeralPublic)
	if err != nil {
		return nil, err
	}
	shared, err := priv.ECDH(ephPub)
	if err != nil {
		return nil, fmt.Errorf("relayticket: X25519 proof exchange failed: %w", err)
	}
	return proofMAC(t, shared, ticketRaw, ephemeralPublic, challenge), nil
}

// VerifyProof checks a client's response using the relay's ephemeral private key and the PeerKey from the
// already signature-verified ticket. It performs constant-time HMAC comparison and returns an error on any
// malformed key/challenge/proof or X25519 low-order point. Callers must consume the ticket nonce only after
// this function succeeds.
func VerifyProof(t Ticket, ticketRaw, ephemeralPublic, challenge, proof, ephemeralPrivate []byte) error {
	if len(t.PeerKey) != peerKeyLen {
		return fmt.Errorf("relayticket: peer key length %d must be 32", len(t.PeerKey))
	}
	if len(ticketRaw) == 0 || len(ticketRaw) > MaxSize {
		return fmt.Errorf("relayticket: raw ticket length %d out of range", len(ticketRaw))
	}
	if len(ephemeralPublic) != EphemeralSize {
		return fmt.Errorf("relayticket: ephemeral public key length %d must be 32", len(ephemeralPublic))
	}
	if len(challenge) != ChallengeSize {
		return fmt.Errorf("relayticket: challenge length %d must be 32", len(challenge))
	}
	if len(proof) != ProofSize {
		return fmt.Errorf("relayticket: proof length %d must be 32", len(proof))
	}
	priv, err := x25519Private(ephemeralPrivate)
	if err != nil {
		return err
	}
	peerPub, err := x25519Public(t.PeerKey)
	if err != nil {
		return err
	}
	shared, err := priv.ECDH(peerPub)
	if err != nil {
		return fmt.Errorf("relayticket: X25519 proof exchange failed: %w", err)
	}
	want := proofMAC(t, shared, ticketRaw, ephemeralPublic, challenge)
	if !hmac.Equal(proof, want) {
		return errors.New("relayticket: peer-key proof mismatch")
	}
	return nil
}

// NormalizeRelay canonicalizes a relay binding for comparison. It trims surrounding space, drops a
// self-hosted join-token fragment ("host:port#token"), and lowercases the host part (DNS is case-insensitive;
// ports and IPv6 brackets are unaffected). Both the CP and the relay must apply this before comparing.
func NormalizeRelay(addr string) string {
	addr = strings.TrimSpace(addr)
	if i := strings.IndexByte(addr, '#'); i >= 0 {
		addr = strings.TrimSpace(addr[:i])
	}
	return strings.ToLower(addr)
}

// ParsePrivateKey decodes a base64 Ed25519 private key (64-byte form or 32-byte seed).
func ParsePrivateKey(b64 string) (ed25519.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, fmt.Errorf("relayticket: private key is not valid base64: %w", err)
	}
	switch len(raw) {
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(raw), nil
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	default:
		return nil, fmt.Errorf("relayticket: private key length %d is invalid", len(raw))
	}
}

// ParsePublicKey decodes a base64 Ed25519 public key.
func ParsePublicKey(b64 string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, fmt.Errorf("relayticket: public key is not valid base64: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("relayticket: public key length %d is invalid", len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

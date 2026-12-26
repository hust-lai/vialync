// Package cpcert defines the Control Plane's signed identity certificate: a short-lived Ed25519
// signature by an offline long-term root key over a Control Plane's Noise static public key.
//
// Why this exists: the Control Plane used to be authenticated only by TOFU (the client pins the
// server's Noise static key on first contact). That made a legitimate static-key rotation a manual,
// user-facing operation (`vialync trust reset <cp>`) and gave first contact no protection at all.
// With a root-signed certificate the client only needs the root PUBLIC key baked into the binary:
// the CP may rotate its static key freely (the operator re-signs and restarts), and clients accept
// the new key with no user action.
//
// The certificate binds only the static public key plus a validity window. It deliberately does not
// bind a hostname: every official front-end lives in the same trust domain, and the Noise XX handshake
// already proves the server POSSESSES the certified static private key (an attacker replaying a real
// certificate cannot complete msg3), so host binding would add no security while forcing a re-sign
// whenever a new front-end hostname appears.
//
// This package is shared by the signer (`vialync-cp cert ...`) and the verifier (core/transport) so
// both sides produce byte-identical signing input; never re-implement SigningInput elsewhere.
package cpcert

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// Version is the only certificate format version this code accepts.
	Version = 1
	// MaxCertSize caps one certificate payload; a real certificate is ~300 bytes. Anything larger is
	// rejected before JSON parsing so a hostile peer cannot make us allocate arbitrarily.
	MaxCertSize = 4096
	// ClockSkew tolerates clock drift between the CP and the client at the expiry boundary. The certificate only
	// bounds connectivity by its notAfter (notBefore is advisory, see Verify), so a stale CMOS battery or a
	// misconfigured VM clock must not be mistaken for an attack at the exact boundary.
	ClockSkew = 5 * time.Minute
	// DefaultValidityDays is the recommended certificate lifetime.
	DefaultValidityDays = 90
	// MinValidityDays / MaxValidityDays bound what the signer will issue.
	MinValidityDays = 1
	MaxValidityDays = 365
)

// Sentinel errors let callers distinguish the failure classes (the transport layer adds a
// "check this machine's clock" hint for the expiry error).
var (
	ErrStaticKeyMismatch = errors.New("control plane certificate does not match the handshake key")
	// ErrNotYetValid is kept for API compatibility (older clients and callers may reference it); Verify no longer
	// returns it because notBefore is advisory — see Verify.
	ErrNotYetValid = errors.New("control plane certificate is not yet valid")
	ErrExpired     = errors.New("control plane certificate has expired")
	ErrNoRoots     = errors.New("no trusted control-plane root is configured")
	ErrUntrusted   = errors.New("control plane certificate is not signed by a trusted root")
)

// Cert is the JSON payload carried in the Noise XX responder message (msg2).
type Cert struct {
	// Version is the certificate format version (must be Version).
	Version int `json:"v"`
	// KeyID is an operator-chosen label (e.g. "cp-2026-11") used for audit and rotation tracking.
	// It is signed but intentionally not matched against anything at verification time.
	KeyID string `json:"key_id"`
	// StaticPub is the Curve25519 static public key used by the CP in the Noise XX handshake.
	StaticPub []byte `json:"static_pub"`
	// NotBefore / NotAfter are Unix seconds.
	NotBefore int64 `json:"not_before"`
	NotAfter  int64 `json:"not_after"`
	// Sig is the Ed25519 signature over SigningInput(c).
	Sig []byte `json:"sig"`
}

// esc makes a field unambiguous inside the "|"-delimited signing domain, mirroring core/keysig.
func esc(s string) string { return strings.ReplaceAll(s, "|", "%7C") }

// SigningInput returns the exact bytes the root key signs (UTF-8, "|" delimited).
//
// Domain separation ("cp_cert|") prevents a signature produced for another message type from being
// replayed as a certificate. The field order and encoding are part of the wire contract and are also
// implemented by the mobile client.
func SigningInput(c *Cert) string {
	return fmt.Sprintf("cp_cert|%d|%s|%s|%d|%d",
		c.Version,
		esc(c.KeyID),
		base64.StdEncoding.EncodeToString(c.StaticPub),
		c.NotBefore,
		c.NotAfter,
	)
}

// Parse decodes and structurally validates a certificate payload. It does not verify the signature
// (call Verify for that), so a caller may parse a certificate for display.
func Parse(payload []byte) (*Cert, error) {
	if len(payload) == 0 {
		return nil, errors.New("empty control plane certificate")
	}
	if len(payload) > MaxCertSize {
		return nil, fmt.Errorf("control plane certificate too large: %d bytes (max %d)", len(payload), MaxCertSize)
	}
	var c Cert
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, fmt.Errorf("malformed control plane certificate: %w", err)
	}
	if c.Version != Version {
		return nil, fmt.Errorf("unsupported control plane certificate version %d (want %d)", c.Version, Version)
	}
	if len(c.StaticPub) != 32 {
		return nil, fmt.Errorf("control plane certificate static_pub must be 32 bytes, got %d", len(c.StaticPub))
	}
	if len(c.Sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("control plane certificate signature must be %d bytes, got %d", ed25519.SignatureSize, len(c.Sig))
	}
	if c.NotAfter <= c.NotBefore {
		return nil, fmt.Errorf("control plane certificate validity window is empty (not_before=%d, not_after=%d)", c.NotBefore, c.NotAfter)
	}
	return &c, nil
}

// Sign fills Sig with an Ed25519 signature over SigningInput by the offline root private key.
func (c *Cert) Sign(priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid root private key size %d (want %d)", len(priv), ed25519.PrivateKeySize)
	}
	c.Version = Version
	c.Sig = ed25519.Sign(priv, []byte(SigningInput(c)))
	return nil
}

// Verify checks, in order: the certificate binds the key the handshake actually used, the expiry bound (with
// ClockSkew), and the signature against any of roots.
//
// notBefore is deliberately NOT enforced. A client whose clock has been rolled back (some devices are kept in the
// past on purpose, and a slow/failed RTC has the same effect) would otherwise reject every freshly signed
// certificate as "not yet valid" and could never reconnect — while a client can never learn a trustworthy "now"
// from the network, so there is nothing better to compare against. The security value of notBefore is low: it only
// keeps a pre-issued certificate from being used before its window, and the device's owner can rewrite the clock
// at will anyway. notAfter plus the revocation list are what bound the exposure window of a leaked CP static key,
// and both stay strict.
func (c *Cert) Verify(roots []ed25519.PublicKey, now time.Time, peerStatic []byte) error {
	if !bytes.Equal(c.StaticPub, peerStatic) {
		return fmt.Errorf("%w: handshake key %s, certificate binds %s",
			ErrStaticKeyMismatch, fingerprint(peerStatic), fingerprint(c.StaticPub))
	}
	notAfter := time.Unix(c.NotAfter, 0).UTC()
	if now.Add(-ClockSkew).After(notAfter) {
		return fmt.Errorf("%w: expired at %s, current time is %s; ask the operator to renew it (check this machine's clock first)",
			ErrExpired, notAfter.Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	if len(roots) == 0 {
		return ErrNoRoots
	}
	input := []byte(SigningInput(c))
	for _, root := range roots {
		if len(root) == ed25519.PublicKeySize && ed25519.Verify(root, input, c.Sig) {
			return nil
		}
	}
	return fmt.Errorf("%w: key_id=%q (possible MITM or a control plane signed by a retired root)", ErrUntrusted, c.KeyID)
}

// IsUntrusted reports whether err means "the control plane certificate is not signed by any root this build
// trusts" — typically the operator rotated the root and retired the old one, so this client is older than the
// rotation. Wrappers that aggregate several transport errors must preserve the error chain (multiple %w) for this
// to match.
func IsUntrusted(err error) bool { return errors.Is(err, ErrUntrusted) }

// fingerprint is the short, non-reversible key identifier used in error messages (first 8 bytes of
// SHA-256). Kept local so this package does not depend on core/transport.
func fingerprint(pub []byte) string {
	if len(pub) == 0 {
		return "<empty>"
	}
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

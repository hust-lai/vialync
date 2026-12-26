// Package keywrap implements the end-to-end Access Key wrapping used by PRIVATE-P1-05 B3.
//
// The target device publishes an X25519 delivery public key on KEY_REPORT; a requester generates a
// single-use X25519 keypair per fetch and the Control Plane only relays the request/response (it never
// sees the plaintext Access Key). The payload is sealed with RFC 9180 HPKE (DHKEM(X25519, HKDF-SHA256),
// HKDF-SHA256, AES-256-GCM) from the standard library — no custom KDF/XOR construction.
package keywrap

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"encoding/hex"
	"fmt"
)

// InfoPrefix is the domain tag of the HPKE info string. It is shared by the device (sealer) and the
// requester (opener); any divergence makes Open fail, which is the desired fail-closed behavior.
const InfoPrefix = "vialync-key|"

// GenerateKeypair creates a fresh X25519 keypair. The returned private key stays in memory only; the
// public key is the 32-byte value that travels on the wire.
func GenerateKeypair() (*ecdh.PrivateKey, []byte, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate X25519 keypair: %w", err)
	}
	return priv, priv.PublicKey().Bytes(), nil
}

// PublicBytes returns the 32-byte public key of priv.
func PublicBytes(priv *ecdh.PrivateKey) []byte {
	return priv.PublicKey().Bytes()
}

// Info builds the HPKE info value bound to this delivery:
//
//	"vialync-key|" + device_id + "|" + request_id + "|" + hex(recipient_pub) + "|" +
//	expected_hash + "|" + policy + "|" + expires_at
func Info(deviceID, requestID string, recipientPub []byte, expectedHash, policy string, expiresAt int64) []byte {
	return []byte(InfoPrefix + deviceID + "|" + requestID + "|" + hex.EncodeToString(recipientPub) + "|" +
		expectedHash + "|" + policy + "|" + fmt.Sprintf("%d", expiresAt))
}

// Seal encrypts plaintext to the recipient's X25519 public key. The output is enc||ciphertext, exactly
// what hpke.Open expects.
func Seal(recipientPub, info, plaintext []byte) ([]byte, error) {
	pub, err := ecdh.X25519().NewPublicKey(recipientPub)
	if err != nil {
		return nil, fmt.Errorf("invalid recipient public key: %w", err)
	}
	hpkePub, err := hpke.NewDHKEMPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("hpke public key: %w", err)
	}
	ct, err := hpke.Seal(hpkePub, hpke.HKDFSHA256(), hpke.AES256GCM(), info, plaintext)
	if err != nil {
		return nil, fmt.Errorf("hpke seal: %w", err)
	}
	return ct, nil
}

// Open decrypts a ciphertext produced by Seal with the matching private key.
func Open(priv *ecdh.PrivateKey, info, ciphertext []byte) ([]byte, error) {
	hpkePriv, err := hpke.NewDHKEMPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("hpke private key: %w", err)
	}
	pt, err := hpke.Open(hpkePriv, hpke.HKDFSHA256(), hpke.AES256GCM(), info, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("hpke open: %w", err)
	}
	return pt, nil
}

// NewRequestID returns a random 128-bit request identifier (hex). It is single-use: the CP and the
// target device both reject a replay within their dedupe window.
func NewRequestID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate request id: %w", err)
	}
	return hex.EncodeToString(b), nil
}

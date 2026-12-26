// relayspki.go implements the relay hop TLS anchor (RELAY-P1-03): a stable relay certificate, its
// SubjectPublicKeyInfo (SPKI) SHA-256 pin, and a client TLS config that fails closed unless the peer presents
// exactly that key. The pin is independent of the dialed hostname, so it survives DNS changes, host
// substitution and UDP→TCP fallback; a certificate renewal that keeps the same key keeps the same pin.

package transport

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// SPKIPin returns the SHA-256 of a certificate's RawSubjectPublicKeyInfo. Pinning the key (not the whole
// certificate) lets the relay renew its certificate without invalidating deployed pins, while a private-key
// rotation correctly changes the pin.
func SPKIPin(cert *x509.Certificate) []byte {
	if cert == nil {
		return nil
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return sum[:]
}

// SPKIPinForCertificate computes the pin for a parsed tls.Certificate (its leaf must be present or parseable).
func SPKIPinForCertificate(cert tls.Certificate) ([]byte, error) {
	if len(cert.Certificate) == 0 {
		return nil, errors.New("transport: certificate chain is empty")
	}
	leaf := cert.Leaf
	if leaf == nil {
		parsed, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("transport: parse certificate: %w", err)
		}
		leaf = parsed
	}
	return SPKIPin(leaf), nil
}

// FormatSPKIPin encodes a pin for protobuf/CLI transport (standard base64).
func FormatSPKIPin(pin []byte) string {
	if len(pin) == 0 {
		return ""
	}
	return base64.StdEncoding.EncodeToString(pin)
}

// ParseSPKIPin accepts standard/raw base64 or hex (colons allowed) and requires exactly 32 bytes.
func ParseSPKIPin(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == sha256.Size {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil && len(b) == sha256.Size {
		return b, nil
	}
	if b, err := hex.DecodeString(strings.ReplaceAll(s, ":", "")); err == nil && len(b) == sha256.Size {
		return b, nil
	}
	return nil, errors.New("transport: invalid SPKI pin (want 32-byte base64 or hex)")
}

// ClientTLSConfigWithPin returns a client TLS config that only accepts a peer whose SPKI SHA-256 equals pin.
// An empty pin keeps the historical permissive behavior (legacy/self-built relays); callers that require
// pinning must reject an empty pin before dialing instead of relying on this fallback.
func ClientTLSConfigWithPin(pin []byte) *tls.Config {
	if len(pin) == 0 {
		return GenerateClientTLSConfig()
	}
	expected := append([]byte(nil), pin...)
	return &tls.Config{
		// #nosec G402 -- the chain is self-signed by design; identity is anchored by the SPKI pin below.
		InsecureSkipVerify: true,
		NextProtos:         []string{"vialync"},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("relay: peer presented no TLS certificate")
			}
			got := SPKIPin(cs.PeerCertificates[0])
			if subtle.ConstantTimeCompare(got, expected) != 1 {
				return fmt.Errorf("relay: TLS SPKI pin mismatch (got %s)", FormatSPKIPin(got))
			}
			return nil
		},
	}
}

// LoadOrCreateTLSKeyPair loads certPath/keyPath, generating a persisted self-signed ECDSA certificate when
// both files are absent. Partial presence (one file missing) is an error: silently regenerating would change
// the pin without operator intent.
func LoadOrCreateTLSKeyPair(certPath, keyPath string) (tls.Certificate, error) {
	if certPath == "" || keyPath == "" {
		return tls.Certificate{}, errors.New("transport: both certificate and key paths are required")
	}
	certExists := fileExists(certPath)
	keyExists := fileExists(keyPath)
	switch {
	case certExists && keyExists:
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("transport: load TLS key pair: %w", err)
		}
		return cert, nil
	case certExists != keyExists:
		return tls.Certificate{}, fmt.Errorf("transport: incomplete TLS key pair (cert exists=%v, key exists=%v)", certExists, keyExists)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("transport: generate TLS key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("transport: generate serial: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "vialync-relay"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("transport: create TLS certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("transport: marshal TLS key: %w", err)
	}

	if dir := filepath.Dir(certPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return tls.Certificate{}, fmt.Errorf("transport: create TLS directory: %w", err)
		}
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return tls.Certificate{}, fmt.Errorf("transport: write TLS key: %w", err)
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return tls.Certificate{}, fmt.Errorf("transport: write TLS certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("transport: parse generated certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, nil
}

// TLSConfigFromCertificate builds the relay's server-side TLS config (QUIC and TCP share it).
func TLSConfigFromCertificate(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"vialync"},
		MinVersion:   tls.VersionTLS12,
	}
}

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

// tcpServerName returns the host part for SNI; empty when the address has no host.
func tcpServerName(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	return host
}

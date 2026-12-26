package transport

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestLoadOrCreateTLSKeyPairStable pins RELAY-P1-03: a generated relay certificate is persisted, reloads to
// the same key and therefore the same SPKI pin; a half-present pair is an error instead of silent rotation.
func TestLoadOrCreateTLSKeyPairStable(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "relay.crt")
	keyPath := filepath.Join(dir, "relay.key")

	cert1, err := LoadOrCreateTLSKeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	pin1, err := SPKIPinForCertificate(cert1)
	if err != nil || len(pin1) != 32 {
		t.Fatalf("pin1 = %d bytes, err=%v", len(pin1), err)
	}

	cert2, err := LoadOrCreateTLSKeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	pin2, err := SPKIPinForCertificate(cert2)
	if err != nil || !bytes.Equal(pin1, pin2) {
		t.Fatalf("pin changed across reload: %x vs %x (err=%v)", pin1, pin2, err)
	}

	// Regenerating from a fresh directory yields a different key/pin.
	cert3, err := LoadOrCreateTLSKeyPair(filepath.Join(dir, "b.crt"), filepath.Join(dir, "b.key"))
	if err != nil {
		t.Fatal(err)
	}
	pin3, _ := SPKIPinForCertificate(cert3)
	if bytes.Equal(pin1, pin3) {
		t.Fatal("distinct keys must produce distinct pins")
	}
}

func TestLoadOrCreateTLSKeyPairRejectsPartialPair(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "relay.crt")
	keyPath := filepath.Join(dir, "relay.key")
	if _, err := LoadOrCreateTLSKeyPair(certPath, keyPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateTLSKeyPair(certPath, keyPath); err == nil {
		t.Fatal("a certificate without its key must fail instead of regenerating")
	}
}

// TestSPKIPinFormatParseRoundTrip covers the proto/CLI encoding.
func TestSPKIPinFormatParseRoundTrip(t *testing.T) {
	pin := bytes.Repeat([]byte{0x5a}, 32)
	s := FormatSPKIPin(pin)
	got, err := ParseSPKIPin(s)
	if err != nil || !bytes.Equal(got, pin) {
		t.Fatalf("base64 round trip: %x err=%v", got, err)
	}
	if got, err := ParseSPKIPin(hex.EncodeToString(pin)); err != nil || !bytes.Equal(got, pin) {
		t.Fatalf("hex round trip: %x err=%v", got, err)
	}
	if _, err := ParseSPKIPin("short"); err == nil {
		t.Fatal("short pin must be rejected")
	}
	if got, err := ParseSPKIPin(""); err != nil || got != nil {
		t.Fatalf("empty pin should mean legacy: got=%x err=%v", got, err)
	}
}

// TestClientTLSConfigPin covers the client handshake policy: matching pin succeeds, a wrong pin fails, and an
// empty pin keeps the legacy permissive behavior.
func TestClientTLSConfigPin(t *testing.T) {
	dir := t.TempDir()
	cert, err := LoadOrCreateTLSKeyPair(filepath.Join(dir, "relay.crt"), filepath.Join(dir, "relay.key"))
	if err != nil {
		t.Fatal(err)
	}
	pin, err := SPKIPinForCertificate(cert)
	if err != nil {
		t.Fatal(err)
	}
	serverCfg := TLSConfigFromCertificate(cert)

	handshake := func(t *testing.T, clientCfg *tls.Config) error {
		t.Helper()
		srv, cli := net.Pipe()
		defer srv.Close()
		defer cli.Close()
		errCh := make(chan error, 1)
		go func() {
			errCh <- tls.Server(srv, serverCfg).Handshake()
		}()
		_ = cli.SetDeadline(time.Now().Add(3 * time.Second))
		cerr := tls.Client(cli, clientCfg).Handshake()
		// Close both ends before waiting: a failed client handshake leaves the server blocked writing into the
		// unbuffered pipe, which would otherwise hang the test.
		_ = cli.Close()
		_ = srv.Close()
		<-errCh
		return cerr
	}

	if err := handshake(t, ClientTLSConfigWithPin(pin)); err != nil {
		t.Fatalf("matching pin rejected: %v", err)
	}
	wrong := make([]byte, 32)
	_, _ = rand.Read(wrong)
	if err := handshake(t, ClientTLSConfigWithPin(wrong)); err == nil {
		t.Fatal("wrong pin must fail the handshake")
	}
	if err := handshake(t, ClientTLSConfigWithPin(nil)); err != nil {
		t.Fatalf("legacy empty pin should stay permissive: %v", err)
	}
}

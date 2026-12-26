package transport

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/flynn/noise"

	"github.com/hust-lai/vialync/core/cpcert"
)

// setTestEnv sets key for the test and restores the previous value on cleanup.
func setTestEnv(t *testing.T, key, value string) {
	t.Helper()
	old, had := os.LookupEnv(key)
	if err := os.Setenv(key, value); err != nil {
		t.Fatalf("setenv %s: %v", key, err)
	}
	t.Cleanup(func() {
		if had {
			_ = os.Setenv(key, old)
		} else {
			_ = os.Unsetenv(key)
		}
	})
}

func testNoiseKeypair(t *testing.T) noise.DHKey {
	t.Helper()
	cs := noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)
	kp, err := cs.GenerateKeypair(rand.Reader)
	if err != nil {
		t.Fatalf("noise keypair: %v", err)
	}
	return kp
}

func testRoot(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 key: %v", err)
	}
	return pub, priv
}

func testCertPayload(t *testing.T, rootPriv ed25519.PrivateKey, staticPub []byte, notBefore, notAfter time.Time) []byte {
	t.Helper()
	c := &cpcert.Cert{
		Version:   cpcert.Version,
		KeyID:     "cp-test",
		StaticPub: append([]byte(nil), staticPub...),
		NotBefore: notBefore.Unix(),
		NotAfter:  notAfter.Unix(),
	}
	if err := c.Sign(rootPriv); err != nil {
		t.Fatalf("sign cert: %v", err)
	}
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("marshal cert: %v", err)
	}
	return data
}

// trustedEnv wires a test root and marks host as requiring a signed certificate.
func trustedEnv(t *testing.T, rootPub ed25519.PublicKey, host string) {
	t.Helper()
	setTestEnv(t, "VIALYNC_CP_ROOT", base64.StdEncoding.EncodeToString(rootPub))
	setTestEnv(t, "VIALYNC_CP_REQUIRED_HOSTS", host)
}

func TestVerifyCPIdentityRequiredHostNeedsCertificate(t *testing.T) {
	withPinPath(t, func(_ string) {
		rootPub, _ := testRoot(t)
		static := testNoiseKeypair(t)
		trustedEnv(t, rootPub, "official.test")

		err := verifyCPIdentity("official.test", static.Public, nil)
		if err == nil || !strings.Contains(err.Error(), "must present one") {
			t.Fatalf("want missing-certificate error, got %v", err)
		}
	})
}

func TestVerifyCPIdentityAcceptsValidCertificate(t *testing.T) {
	withPinPath(t, func(_ string) {
		rootPub, rootPriv := testRoot(t)
		static := testNoiseKeypair(t)
		trustedEnv(t, rootPub, "official.test")

		payload := testCertPayload(t, rootPriv, static.Public, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
		if err := verifyCPIdentity("official.test", static.Public, payload); err != nil {
			t.Fatalf("valid certificate should pass: %v", err)
		}
		anchor, ok, err := loadCPAnchor("official.test")
		if err != nil || !ok || anchor.Mode != anchorModeCert {
			t.Fatalf("expected a cert-mode anchor, got %+v ok=%v err=%v", anchor, ok, err)
		}
	})
}

func TestVerifyCPIdentityCertificateMustMatchHandshakeKey(t *testing.T) {
	withPinPath(t, func(_ string) {
		rootPub, rootPriv := testRoot(t)
		static := testNoiseKeypair(t)
		other := testNoiseKeypair(t)
		trustedEnv(t, rootPub, "official.test")

		payload := testCertPayload(t, rootPriv, other.Public, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
		err := verifyCPIdentity("official.test", static.Public, payload)
		if err == nil || !strings.Contains(err.Error(), "does not match the handshake key") {
			t.Fatalf("want static-key mismatch, got %v", err)
		}
	})
}

func TestVerifyCPIdentityRejectsExpired(t *testing.T) {
	withPinPath(t, func(_ string) {
		rootPub, rootPriv := testRoot(t)
		static := testNoiseKeypair(t)
		trustedEnv(t, rootPub, "official.test")

		payload := testCertPayload(t, rootPriv, static.Public, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
		err := verifyCPIdentity("official.test", static.Public, payload)
		if err == nil || !strings.Contains(err.Error(), "has expired") {
			t.Fatalf("want expiry error, got %v", err)
		}
	})
}

func TestVerifyCPIdentityRejectsUntrustedRoot(t *testing.T) {
	withPinPath(t, func(_ string) {
		rootPub, _ := testRoot(t)
		_, otherRootPriv := testRoot(t)
		static := testNoiseKeypair(t)
		trustedEnv(t, rootPub, "official.test")

		payload := testCertPayload(t, otherRootPriv, static.Public, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
		err := verifyCPIdentity("official.test", static.Public, payload)
		if err == nil || !strings.Contains(err.Error(), "not signed by a trusted root") {
			t.Fatalf("want untrusted-root error, got %v", err)
		}
	})
}

func TestVerifyCPIdentityNoRootsConfigured(t *testing.T) {
	withPinPath(t, func(_ string) {
		_, rootPriv := testRoot(t)
		static := testNoiseKeypair(t)
		// Simulate a build with no built-in root (e.g. before the official root was generated).
		oldBuiltIn := cpcert.RootKeysB64
		cpcert.RootKeysB64 = ""
		t.Cleanup(func() { cpcert.RootKeysB64 = oldBuiltIn })
		setTestEnv(t, "VIALYNC_CP_ROOT", "")
		setTestEnv(t, "VIALYNC_CP_REQUIRED_HOSTS", "official.test")

		// No trusted root at all, so even a well-formed certificate cannot be verified.
		payload := testCertPayload(t, rootPriv, static.Public, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
		err := verifyCPIdentity("official.test", static.Public, payload)
		if err == nil || !strings.Contains(err.Error(), "VIALYNC_CP_ROOT") {
			t.Fatalf("want no-roots error mentioning VIALYNC_CP_ROOT, got %v", err)
		}
	})
}

func TestVerifyCPIdentityNonOfficialFallsBackToTOFU(t *testing.T) {
	withPinPath(t, func(_ string) {
		rootPub, _ := testRoot(t)
		static := testNoiseKeypair(t)
		trustedEnv(t, rootPub, "official.test")

		if err := verifyCPIdentity("self.hosted", static.Public, nil); err != nil {
			t.Fatalf("first TOFU use should pass: %v", err)
		}
		anchor, ok, err := loadCPAnchor("self.hosted")
		if err != nil || !ok || anchor.Mode != anchorModeTOFU || !bytes.Equal(anchor.Pub, static.Public) {
			t.Fatalf("expected a tofu anchor, got %+v ok=%v err=%v", anchor, ok, err)
		}
		// Same key again passes; a different key fails.
		if err := verifyCPIdentity("self.hosted", static.Public, nil); err != nil {
			t.Fatalf("matching pin should pass: %v", err)
		}
		other := testNoiseKeypair(t)
		if err := verifyCPIdentity("self.hosted", other.Public, nil); err == nil {
			t.Fatal("mismatched TOFU key must fail")
		}
	})
}

func TestVerifyCPIdentityCertHostRefusesDowngrade(t *testing.T) {
	withPinPath(t, func(_ string) {
		rootPub, rootPriv := testRoot(t)
		static := testNoiseKeypair(t)
		trustedEnv(t, rootPub, "official.test")

		payload := testCertPayload(t, rootPriv, static.Public, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
		if err := verifyCPIdentity("self.hosted", static.Public, payload); err != nil {
			t.Fatalf("self-hosted certificate should be accepted: %v", err)
		}
		err := verifyCPIdentity("self.hosted", static.Public, nil)
		if err == nil || !strings.Contains(err.Error(), "possible downgrade") {
			t.Fatalf("want downgrade refusal, got %v", err)
		}
	})
}

func TestVerifyCPIdentityMalformedCertificateDoesNotFallBack(t *testing.T) {
	withPinPath(t, func(_ string) {
		rootPub, _ := testRoot(t)
		static := testNoiseKeypair(t)
		trustedEnv(t, rootPub, "official.test")

		if err := verifyCPIdentity("self.hosted", static.Public, []byte("{not-json")); err == nil {
			t.Fatal("a malformed certificate must fail closed, not fall back to TOFU")
		}
		if _, ok, err := loadCPAnchor("self.hosted"); ok || err != nil {
			t.Fatal("a malformed certificate must not create an anchor")
		}
	})
}

func TestVerifyCPIdentityInsecureBreakGlass(t *testing.T) {
	withPinPath(t, func(_ string) {
		rootPub, _ := testRoot(t)
		static := testNoiseKeypair(t)
		trustedEnv(t, rootPub, "127.0.0.1")
		setTestEnv(t, "VIALYNC_INSECURE_CP", "1")

		if err := verifyCPIdentity("127.0.0.1", static.Public, nil); err != nil {
			t.Fatalf("break-glass must bypass verification for loopback: %v", err)
		}
		if _, ok, err := loadCPAnchor("127.0.0.1"); ok || err != nil {
			t.Fatal("break-glass must not write an anchor")
		}
	})
}

// TestVerifyCPIdentityInsecureRejectsRemoteCP guards RELAY-P1-13: the break-glass is dev-only and must
// never disable identity verification for a remote Control Plane.
func TestVerifyCPIdentityInsecureRejectsRemoteCP(t *testing.T) {
	withPinPath(t, func(_ string) {
		rootPub, _ := testRoot(t)
		static := testNoiseKeypair(t)
		trustedEnv(t, rootPub, "official.test")
		setTestEnv(t, "VIALYNC_INSECURE_CP", "1")

		err := verifyCPIdentity("official.test", static.Public, nil)
		if err == nil || !strings.Contains(err.Error(), "loopback") {
			t.Fatalf("want loopback-only refusal, got %v", err)
		}
		if err := verifyOrStorePin("official.test", static.Public); err == nil || !strings.Contains(err.Error(), "loopback") {
			t.Fatalf("TOFU path must also refuse a remote CP under the break-glass, got %v", err)
		}
	})
}

// TestHandshakePayloadReachesInitiator proves the certificate actually rides in msg2 and is delivered
// to the verify callback.
func TestHandshakePayloadReachesInitiator(t *testing.T) {
	clientKP := testNoiseKeypair(t)
	serverKP := testNoiseKeypair(t)
	payload := []byte(`{"v":1,"key_id":"test"}`)

	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	defer serverSide.Close()

	serverErr := make(chan error, 1)
	go func() {
		_, err := doHandshakeXX(serverSide, serverSide.RemoteAddr(), func() error { return serverSide.Close() }, false, xxAuth{
			localStatic: serverKP,
			sendPayload: payload,
		})
		serverErr <- err
	}()

	var received []byte
	_, err := doHandshakeXX(clientSide, clientSide.RemoteAddr(), func() error { return clientSide.Close() }, true, xxAuth{
		localStatic: clientKP,
		verifyPeerPayload: func(peerStatic, got []byte) error {
			received = append([]byte(nil), got...)
			if !bytes.Equal(peerStatic, serverKP.Public) {
				return fmt.Errorf("peer static mismatch")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("handshake failed: %v", err)
	}
	if !bytes.Equal(received, payload) {
		t.Fatalf("payload mismatch: got %q want %q", received, payload)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server handshake failed: %v", err)
	}
}

// TestHandshakeRejectedBeforeMsg3 proves a failed identity check aborts the initiator before msg3, so
// the responder never completes the handshake either.
func TestHandshakeRejectedBeforeMsg3(t *testing.T) {
	clientKP := testNoiseKeypair(t)
	serverKP := testNoiseKeypair(t)

	clientSide, serverSide := net.Pipe()

	serverErr := make(chan error, 1)
	go func() {
		_, err := doHandshakeXX(serverSide, serverSide.RemoteAddr(), func() error { return serverSide.Close() }, false, xxAuth{
			localStatic: serverKP,
			sendPayload: []byte("cert"),
		})
		serverErr <- err
	}()

	_, err := doHandshakeXX(clientSide, clientSide.RemoteAddr(), func() error { return clientSide.Close() }, true, xxAuth{
		localStatic: clientKP,
		verifyPeerPayload: func(_, _ []byte) error {
			return fmt.Errorf("certificate rejected")
		},
	})
	if err == nil || !strings.Contains(err.Error(), "peer identity") {
		t.Fatalf("want peer identity error, got %v", err)
	}
	// Closing the initiator side releases the responder, which must also fail (msg3 never arrives).
	_ = clientSide.Close()
	select {
	case err := <-serverErr:
		if err == nil {
			t.Fatal("responder must not complete the handshake when the initiator rejects it")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("responder did not return after the initiator aborted")
	}
}

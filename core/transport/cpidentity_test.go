package transport

import (
	"bytes"
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

// TestCPIdentityPolicyValidate pins the fail-closed configuration checks (RELAY-P1-13).
func TestCPIdentityPolicyValidate(t *testing.T) {
	cases := []struct {
		name    string
		policy  CPIdentityPolicy
		addr    string
		wantErr string
	}{
		{"short pin", CPIdentityPolicy{StaticPin: bytes.Repeat([]byte{1}, 16)}, "cp.example.com:4242", "32 bytes"},
		{"insecure remote", CPIdentityPolicy{Insecure: true}, "cp.example.com:4242", "loopback"},
		{"insecure ipv4 loopback", CPIdentityPolicy{Insecure: true}, "127.0.0.1:4242", ""},
		{"insecure ipv6 loopback", CPIdentityPolicy{Insecure: true}, "[::1]:4242", ""},
		{"insecure localhost", CPIdentityPolicy{Insecure: true}, "localhost:4242", ""},
		{"valid pin", CPIdentityPolicy{StaticPin: bytes.Repeat([]byte{1}, cpStaticPinLen)}, "cp.example.com:4242", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.policy.Validate(tc.addr)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("want no error, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

// TestCPIdentityPolicyRequireExplicitAnchorRejectsTOFU proves the relay path never creates a
// first-use trust anchor when the CP presents no certificate and no pin is configured.
func TestCPIdentityPolicyRequireExplicitAnchorRejectsTOFU(t *testing.T) {
	withPinPath(t, func(_ string) {
		static := testNoiseKeypair(t)
		policy := CPIdentityPolicy{RequireExplicitAnchor: true}

		err := policy.verify("self.hosted", static.Public, nil)
		if err == nil || !strings.Contains(err.Error(), "explicit trust anchor") {
			t.Fatalf("want explicit-anchor error, got %v", err)
		}
		if _, ok, aerr := loadCPAnchor("self.hosted"); ok || aerr != nil {
			t.Fatalf("a rejected TOFU attempt must not create an anchor (ok=%v err=%v)", ok, aerr)
		}
	})
}

// TestCPIdentityPolicyRequireExplicitAnchorAcceptsCertificate keeps the official/self-hosted
// root-signed certificate path working under the no-TOFU policy.
func TestCPIdentityPolicyRequireExplicitAnchorAcceptsCertificate(t *testing.T) {
	withPinPath(t, func(_ string) {
		rootPub, rootPriv := testRoot(t)
		static := testNoiseKeypair(t)
		trustedEnv(t, rootPub, "self.hosted")
		payload := testCertPayload(t, rootPriv, static.Public, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))

		policy := CPIdentityPolicy{RequireExplicitAnchor: true}
		if err := policy.verify("self.hosted", static.Public, payload); err != nil {
			t.Fatalf("a root-signed certificate must satisfy the explicit anchor: %v", err)
		}
	})
}

// TestCPIdentityPolicyStaticPinRejectsMismatchBeforeAppData proves a wrong pin aborts the Noise XX
// handshake before msg3, so the CP never receives any application bytes (RelayRegister, token,
// register key all ride only after a completed handshake).
func TestCPIdentityPolicyStaticPinRejectsMismatchBeforeAppData(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	serverKP := testNoiseKeypair(t)
	appBytes := make(chan int, 1)
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, herr := doHandshakeXX(conn, conn.RemoteAddr(), func() error { return conn.Close() }, false, xxAuth{
			localStatic: serverKP,
		}); herr != nil {
			appBytes <- 0
			return
		}
		buf := make([]byte, 64)
		n, _ := conn.Read(buf)
		appBytes <- n
	}()

	wrong := testNoiseKeypair(t)
	policy := CPIdentityPolicy{StaticPin: wrong.Public, RequireExplicitAnchor: true}
	if _, derr := dialTCPControlWithPolicy(context.Background(), ln.Addr().String(), policy); derr == nil {
		t.Fatal("a mismatched static pin must abort the handshake")
	}
	select {
	case n := <-appBytes:
		if n != 0 {
			t.Fatalf("control plane received %d application bytes after a rejected handshake", n)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("fake control plane did not finish")
	}
}

// TestCPIdentityPolicyStaticPinMatchCompletesHandshake proves the positive path: a matching pin lets
// the handshake finish and application data flow.
func TestCPIdentityPolicyStaticPinMatchCompletesHandshake(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	serverKP := testNoiseKeypair(t)
	appBytes := make(chan int, 1)
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, herr := doHandshakeXX(conn, conn.RemoteAddr(), func() error { return conn.Close() }, false, xxAuth{
			localStatic: serverKP,
		}); herr != nil {
			appBytes <- -1
			return
		}
		buf := make([]byte, 64)
		n, _ := conn.Read(buf)
		appBytes <- n
	}()

	policy := CPIdentityPolicy{StaticPin: append([]byte(nil), serverKP.Public...), RequireExplicitAnchor: true}
	sc, derr := dialTCPControlWithPolicy(context.Background(), ln.Addr().String(), policy)
	if derr != nil {
		t.Fatalf("matching pin must complete the handshake: %v", derr)
	}
	defer sc.Close()
	if _, werr := sc.Write([]byte("register")); werr != nil {
		t.Fatalf("write after a pinned handshake: %v", werr)
	}
	select {
	case n := <-appBytes:
		if n <= 0 {
			t.Fatalf("control plane did not receive application data (n=%d)", n)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("fake control plane did not receive application data")
	}
}

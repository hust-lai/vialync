package cpcert

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func newRoot(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate root key: %v", err)
	}
	return pub, priv
}

func newCert(t *testing.T, priv ed25519.PrivateKey, staticPub []byte, now time.Time) *Cert {
	t.Helper()
	c := &Cert{
		Version:   Version,
		KeyID:     "cp-test",
		StaticPub: append([]byte(nil), staticPub...),
		NotBefore: now.Add(-time.Hour).Unix(),
		NotAfter:  now.Add(24 * time.Hour).Unix(),
	}
	if err := c.Sign(priv); err != nil {
		t.Fatalf("sign: %v", err)
	}
	return c
}

func TestSignVerifyRoundTrip(t *testing.T) {
	pub, priv := newRoot(t)
	staticPub := bytes.Repeat([]byte{0x11}, 32)
	now := time.Now()
	c := newCert(t, priv, staticPub, now)

	encoded, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	parsed, err := Parse(encoded)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := parsed.Verify([]ed25519.PublicKey{pub}, now, staticPub); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestSigningInputIsStable(t *testing.T) {
	c := &Cert{Version: Version, KeyID: "a|b", StaticPub: []byte{1, 2, 3}, NotBefore: 10, NotAfter: 20}
	want := "cp_cert|1|a%7Cb|" + base64.StdEncoding.EncodeToString([]byte{1, 2, 3}) + "|10|20"
	if got := SigningInput(c); got != want {
		t.Fatalf("SigningInput mismatch: got %q want %q", got, want)
	}
}

func TestVerifyStaticKeyMismatch(t *testing.T) {
	pub, priv := newRoot(t)
	staticPub := bytes.Repeat([]byte{0x22}, 32)
	now := time.Now()
	c := newCert(t, priv, staticPub, now)

	other := bytes.Repeat([]byte{0x33}, 32)
	err := c.Verify([]ed25519.PublicKey{pub}, now, other)
	if !errors.Is(err, ErrStaticKeyMismatch) {
		t.Fatalf("want ErrStaticKeyMismatch, got %v", err)
	}
}

func TestVerifyTamperedFieldsFail(t *testing.T) {
	pub, priv := newRoot(t)
	staticPub := bytes.Repeat([]byte{0x44}, 32)
	now := time.Now()
	c := newCert(t, priv, staticPub, now)

	tampered := *c
	tampered.KeyID = "cp-evil"
	if err := tampered.Verify([]ed25519.PublicKey{pub}, now, staticPub); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("tampered key_id: want ErrUntrusted, got %v", err)
	}

	tampered = *c
	tampered.NotAfter = c.NotAfter + 3600
	if err := tampered.Verify([]ed25519.PublicKey{pub}, now, staticPub); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("tampered not_after: want ErrUntrusted, got %v", err)
	}
}

func TestVerifyValidityWindow(t *testing.T) {
	pub, priv := newRoot(t)
	staticPub := bytes.Repeat([]byte{0x55}, 32)
	now := time.Now()
	c := newCert(t, priv, staticPub, now)

	// A clock BEHIND not_before must still verify: devices whose clock is deliberately rolled back (or whose RTC
	// failed) would otherwise reject every freshly signed certificate and never reconnect. notBefore is advisory.
	if err := c.Verify([]ed25519.PublicKey{pub}, now.Add(-48*time.Hour), staticPub); err != nil {
		t.Fatalf("before not_before must still verify (notBefore is advisory), got %v", err)
	}
	if err := c.Verify([]ed25519.PublicKey{pub}, now.Add(48*time.Hour), staticPub); !errors.Is(err, ErrExpired) {
		t.Fatalf("after not_after: want ErrExpired, got %v", err)
	}
	// Inside the skew window at the boundary must still pass.
	if err := c.Verify([]ed25519.PublicKey{pub}, time.Unix(c.NotAfter, 0).Add(ClockSkew/2), staticPub); err != nil {
		t.Fatalf("within clock skew after not_after should pass, got %v", err)
	}
}

func TestVerifyUnknownRoot(t *testing.T) {
	_, priv := newRoot(t)
	unknownRoot, _ := newRoot(t)
	staticPub := bytes.Repeat([]byte{0x66}, 32)
	now := time.Now()
	c := newCert(t, priv, staticPub, now)

	if err := c.Verify([]ed25519.PublicKey{unknownRoot}, now, staticPub); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("want ErrUntrusted, got %v", err)
	}
}

func TestVerifyNoRoots(t *testing.T) {
	_, priv := newRoot(t)
	staticPub := bytes.Repeat([]byte{0x77}, 32)
	now := time.Now()
	c := newCert(t, priv, staticPub, now)

	if err := c.Verify(nil, now, staticPub); !errors.Is(err, ErrNoRoots) {
		t.Fatalf("want ErrNoRoots, got %v", err)
	}
}

func TestParseRejectsMalformed(t *testing.T) {
	_, priv := newRoot(t)
	staticPub := bytes.Repeat([]byte{0x88}, 32)
	c := newCert(t, priv, staticPub, time.Now())
	valid, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	cases := map[string][]byte{
		"empty":        nil,
		"oversized":    bytes.Repeat([]byte{'x'}, MaxCertSize+1),
		"bad json":     []byte("{"),
		"wrong pub":    mustJSON(t, &Cert{Version: Version, StaticPub: []byte{1}, Sig: make([]byte, ed25519.SignatureSize)}),
		"wrong sig":    mustJSON(t, &Cert{Version: Version, StaticPub: staticPub, Sig: []byte{1}}),
		"empty window": mustJSON(t, &Cert{Version: Version, StaticPub: staticPub, Sig: make([]byte, ed25519.SignatureSize), NotBefore: 20, NotAfter: 20}),
	}
	for name, payload := range cases {
		if _, err := Parse(payload); err == nil {
			t.Errorf("%s: expected parse error", name)
		}
	}

	// Version check must reject a structurally valid certificate from another format version.
	c.Version = 2
	if _, err := Parse(mustJSON(t, c)); err == nil || !strings.Contains(err.Error(), "version") {
		t.Fatalf("wrong version: got %v", err)
	}
	if _, err := Parse(valid); err != nil {
		t.Fatalf("valid certificate should parse: %v", err)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return data
}

func TestRequiresSignedCert(t *testing.T) {
	oldRequired, hadRequired := os.LookupEnv("VIALYNC_CP_REQUIRED_HOSTS")
	defer func() {
		if hadRequired {
			_ = os.Setenv("VIALYNC_CP_REQUIRED_HOSTS", oldRequired)
		} else {
			_ = os.Unsetenv("VIALYNC_CP_REQUIRED_HOSTS")
		}
	}()
	_ = os.Unsetenv("VIALYNC_CP_REQUIRED_HOSTS")

	for _, host := range []string{"vialync.cn", "VIALYNC.CN", " vialync.cn ", "vialync.com"} {
		if !RequiresSignedCert(host) {
			t.Errorf("%q should require a signed certificate", host)
		}
	}
	for _, host := range []string{"127.0.0.1", "example.com", "", "notvialync.cn"} {
		if RequiresSignedCert(host) {
			t.Errorf("%q should not require a signed certificate", host)
		}
	}

	_ = os.Setenv("VIALYNC_CP_REQUIRED_HOSTS", "127.0.0.1, gw.example.com")
	if !RequiresSignedCert("127.0.0.1") || !RequiresSignedCert("GW.EXAMPLE.COM") {
		t.Fatal("env override should replace the required host list")
	}
	if RequiresSignedCert("vialync.cn") {
		t.Fatal("env override should replace, not append")
	}
}

func TestRootsFromEnv(t *testing.T) {
	pub, _ := newRoot(t)
	enc := base64.StdEncoding.EncodeToString(pub)

	oldBuiltIn := RootKeysB64
	RootKeysB64 = enc
	defer func() { RootKeysB64 = oldBuiltIn }()

	oldEnv, hadEnv := os.LookupEnv("VIALYNC_CP_ROOT")
	defer func() {
		if hadEnv {
			_ = os.Setenv("VIALYNC_CP_ROOT", oldEnv)
		} else {
			_ = os.Unsetenv("VIALYNC_CP_ROOT")
		}
	}()
	_ = os.Setenv("VIALYNC_CP_ROOT", "not-valid-base64, "+enc)

	roots := Roots()
	if len(roots) != 1 {
		t.Fatalf("want 1 deduplicated valid root, got %d", len(roots))
	}
	if !bytes.Equal(roots[0], pub) {
		t.Fatal("root public key mismatch")
	}
}

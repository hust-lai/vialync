package cpcert

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func testRoot(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate root: %v", err)
	}
	return pub, priv
}

func testStatic(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("generate static key: %v", err)
	}
	return b
}

func TestRevocationSignVerifyAndMatch(t *testing.T) {
	rootPub, rootPriv := testRoot(t)
	revoked := testStatic(t)
	other := testStatic(t)

	list := &RevocationList{
		Serial:        7,
		NotAfter:      time.Now().Add(time.Hour).Unix(),
		RevokedSHA256: []string{StaticKeySHA256(revoked)},
	}
	if err := list.Sign(rootPriv); err != nil {
		t.Fatalf("sign: %v", err)
	}
	payload, err := json.Marshal(list)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	parsed, err := ParseRevocations(payload)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := parsed.Verify([]ed25519.PublicKey{rootPub}, time.Now()); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !parsed.Revoked(revoked) {
		t.Fatal("revoked key must match")
	}
	if parsed.Revoked(other) {
		t.Fatal("an unrelated key must not match")
	}
}

func TestRevocationCanonicalOrder(t *testing.T) {
	rootPub, rootPriv := testRoot(t)
	a, b := testStatic(t), testStatic(t)
	list := &RevocationList{
		Serial:        1,
		NotAfter:      time.Now().Add(time.Hour).Unix(),
		RevokedSHA256: []string{StaticKeySHA256(a), StaticKeySHA256(b)},
	}
	if err := list.Sign(rootPriv); err != nil {
		t.Fatalf("sign: %v", err)
	}
	// Same entries in reverse order must still verify: the signed input is canonical.
	list.RevokedSHA256 = []string{StaticKeySHA256(b), StaticKeySHA256(a)}
	if err := list.Verify([]ed25519.PublicKey{rootPub}, time.Now()); err != nil {
		t.Fatalf("verify with reordered entries: %v", err)
	}
}

func TestRevocationRejectsTamperExpiredAndUntrusted(t *testing.T) {
	rootPub, rootPriv := testRoot(t)
	list := &RevocationList{
		Serial:        2,
		NotAfter:      time.Now().Add(time.Hour).Unix(),
		RevokedSHA256: []string{StaticKeySHA256(testStatic(t))},
	}
	if err := list.Sign(rootPriv); err != nil {
		t.Fatalf("sign: %v", err)
	}

	tampered := *list
	tampered.Serial = 3
	if err := tampered.Verify([]ed25519.PublicKey{rootPub}, time.Now()); !errors.Is(err, ErrRevocationUntrusted) {
		t.Fatalf("tampered list: got %v, want ErrRevocationUntrusted", err)
	}

	// A different root must not authenticate the list.
	otherPub, _ := testRoot(t)
	if err := list.Verify([]ed25519.PublicKey{otherPub}, time.Now()); !errors.Is(err, ErrRevocationUntrusted) {
		t.Fatalf("foreign root: got %v, want ErrRevocationUntrusted", err)
	}

	expired := &RevocationList{
		Serial:        4,
		NotAfter:      time.Now().Add(-2 * ClockSkew).Unix(),
		RevokedSHA256: []string{StaticKeySHA256(testStatic(t))},
	}
	if err := expired.Sign(rootPriv); err != nil {
		t.Fatalf("sign expired: %v", err)
	}
	if err := expired.Verify([]ed25519.PublicKey{rootPub}, time.Now()); !errors.Is(err, ErrRevocationExpired) {
		t.Fatalf("expired list: got %v, want ErrRevocationExpired", err)
	}
}

func TestParseRevocationsRejectsMalformed(t *testing.T) {
	_, rootPriv := testRoot(t)
	valid := func() *RevocationList {
		l := &RevocationList{Serial: 1, NotAfter: time.Now().Add(time.Hour).Unix()}
		if err := l.Sign(rootPriv); err != nil {
			t.Fatalf("sign: %v", err)
		}
		return l
	}

	cases := map[string]func(*RevocationList){
		"version":     func(l *RevocationList) { l.Version = 2 },
		"zero serial": func(l *RevocationList) { l.Serial = 0 },
		"no expiry":   func(l *RevocationList) { l.NotAfter = 0 },
		"short hash":  func(l *RevocationList) { l.RevokedSHA256 = []string{"abcd"} },
		"bad hex":     func(l *RevocationList) { l.RevokedSHA256 = []string{string(make([]byte, 64))} },
		"short sig":   func(l *RevocationList) { l.Sig = l.Sig[:10] },
	}
	for name, mutate := range cases {
		l := valid()
		mutate(l)
		payload, err := json.Marshal(l)
		if err != nil {
			t.Fatalf("%s: marshal: %v", name, err)
		}
		if _, err := ParseRevocations(payload); err == nil {
			t.Errorf("%s: ParseRevocations accepted a malformed list", name)
		}
	}

	if _, err := ParseRevocations(nil); err == nil {
		t.Error("empty payload must be rejected")
	}
	if _, err := ParseRevocations(make([]byte, MaxRevocationSize+1)); err == nil {
		t.Error("oversized payload must be rejected")
	}
}

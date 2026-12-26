package keywrap

import (
	"bytes"
	"testing"
)

// TestSealOpenRoundTrip covers the happy path used by the agent (Seal) and the requester (Open).
func TestSealOpenRoundTrip(t *testing.T) {
	priv, pub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if len(pub) != 32 {
		t.Fatalf("X25519 public key length = %d, want 32", len(pub))
	}
	info := Info("device-1", "req-1", pub, "hash-1", "rotate_24h", 100)
	ct, err := Seal(pub, info, []byte("abcdefgh"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := Open(priv, info, ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, []byte("abcdefgh")) {
		t.Fatalf("plaintext = %q", pt)
	}
}

// TestOpenWrongRecipient fails closed when someone else's key tries to open the ciphertext.
func TestOpenWrongRecipient(t *testing.T) {
	_, pub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	otherPriv, _, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	info := Info("device-1", "req-1", pub, "", "rotate_24h", 0)
	ct, err := Seal(pub, info, []byte("abcdefgh"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(otherPriv, info, ct); err == nil {
		t.Fatal("a different recipient private key must not open the ciphertext")
	}
}

// TestOpenTamperedCiphertextAndInfo rejects any modification of the ciphertext or the bound info.
func TestOpenTamperedCiphertextAndInfo(t *testing.T) {
	priv, pub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	info := Info("device-1", "req-1", pub, "h", "rotate_24h", 7)
	ct, err := Seal(pub, info, []byte("abcdefgh"))
	if err != nil {
		t.Fatal(err)
	}
	bad := append([]byte(nil), ct...)
	bad[len(bad)-1] ^= 0xff
	if _, err := Open(priv, info, bad); err == nil {
		t.Fatal("tampered ciphertext must not open")
	}
	otherInfo := Info("device-1", "req-2", pub, "h", "rotate_24h", 7)
	if _, err := Open(priv, otherInfo, ct); err == nil {
		t.Fatal("ciphertext sealed for another request must not open")
	}
}

// TestInfoBindsAllFields makes sure every field participates in the HPKE info, so a mismatch fails Open.
func TestInfoBindsAllFields(t *testing.T) {
	pub := bytes.Repeat([]byte{1}, 32)
	base := string(Info("d", "r", pub, "h", "rotate_24h", 1))
	cases := []string{
		string(Info("d2", "r", pub, "h", "rotate_24h", 1)),
		string(Info("d", "r2", pub, "h", "rotate_24h", 1)),
		string(Info("d", "r", bytes.Repeat([]byte{2}, 32), "h", "rotate_24h", 1)),
		string(Info("d", "r", pub, "h2", "rotate_24h", 1)),
		string(Info("d", "r", pub, "h", "one_time", 1)),
		string(Info("d", "r", pub, "h", "rotate_24h", 2)),
	}
	for _, c := range cases {
		if c == base {
			t.Fatalf("info does not bind a field: %q", c)
		}
	}
}

// TestRequestIDUnique checks the request id is hex and not constant.
func TestRequestIDUnique(t *testing.T) {
	a, err := NewRequestID()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewRequestID()
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 32 || a == b {
		t.Fatalf("request ids = %q/%q", a, b)
	}
}

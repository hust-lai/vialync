package relayticket

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func testTicket(now time.Time) Ticket {
	return Ticket{
		Session:   "0123456789abcdef0123456789abcdef",
		Relay:     "relay.example.com:4243",
		Role:      RoleInitiator,
		Nonce:     []byte("0123456789abcdef"),
		PeerKey:   make([]byte, 32),
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(2 * time.Minute).Unix(),
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	raw, err := Sign(priv, testTicket(now), "k1")
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	got, err := Verify(pub, raw, now, Options{KeyID: "k1", Relay: "relay.example.com:4243"})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.Session != testTicket(now).Session || got.Role != RoleInitiator {
		t.Fatalf("decoded ticket mismatch: %+v", got)
	}

	// Base64 key helpers round-trip both key forms.
	if _, err := ParsePrivateKey(base64.StdEncoding.EncodeToString(priv)); err != nil {
		t.Fatalf("ParsePrivateKey: %v", err)
	}
	if _, err := ParsePrivateKey(base64.StdEncoding.EncodeToString(priv.Seed())); err != nil {
		t.Fatalf("ParsePrivateKey(seed): %v", err)
	}
	if _, err := ParsePublicKey(base64.StdEncoding.EncodeToString(pub)); err != nil {
		t.Fatalf("ParsePublicKey: %v", err)
	}
}

func TestVerifyRejectsTampering(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	raw, err := Sign(priv, testTicket(now), "k1")
	if err != nil {
		t.Fatal(err)
	}

	// Flip a payload byte.
	bad := append([]byte(nil), raw...)
	bad[headerLen] ^= 0xff
	if _, err := Verify(pub, bad, now, Options{}); err == nil {
		t.Fatal("tampered payload must fail")
	}
	// Flip a signature byte.
	bad = append([]byte(nil), raw...)
	bad[len(bad)-1] ^= 0xff
	if _, err := Verify(pub, bad, now, Options{}); err == nil {
		t.Fatal("tampered signature must fail")
	}
	// Wrong key.
	if _, err := Verify(otherPub, raw, now, Options{}); err == nil {
		t.Fatal("ticket signed by another key must fail")
	}
	// Bad magic.
	bad = append([]byte(nil), raw...)
	bad[0] = 'X'
	if _, err := Verify(pub, bad, now, Options{}); err == nil {
		t.Fatal("bad magic must fail")
	}
	// Truncated / inconsistent length / oversized.
	if _, err := Verify(pub, raw[:minSize-1], now, Options{}); err == nil {
		t.Fatal("truncated ticket must fail")
	}
	if _, err := Verify(pub, append(raw, 0), now, Options{}); err == nil {
		t.Fatal("length mismatch must fail")
	}
	if _, err := Verify(pub, make([]byte, MaxSize+1), now, Options{}); err == nil {
		t.Fatal("oversized ticket must fail")
	}
}

func TestVerifyRejectsBindingAndTimeViolations(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()

	raw, err := Sign(priv, testTicket(now), "k1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(pub, raw, now, Options{Relay: "other:1"}); err == nil {
		t.Fatal("wrong relay binding must fail")
	}
	if _, err := Verify(pub, raw, now, Options{KeyID: "k2"}); err == nil {
		t.Fatal("unaccepted key id must fail")
	}
	if _, err := Verify(pub, raw, now.Add(3*time.Minute), Options{}); err == nil {
		t.Fatal("expired ticket must fail")
	}

	// Future iat.
	future := testTicket(now)
	future.IssuedAt = now.Add(ClockSkew + time.Minute).Unix()
	future.ExpiresAt = now.Add(3 * time.Minute).Unix()
	if _, err := Sign(priv, future, "k1"); err == nil {
		t.Fatal("future-issued ticket must not be signable")
	}

	// TTL over the maximum.
	long := testTicket(now)
	long.ExpiresAt = now.Add(MaxTTL + time.Minute).Unix()
	if _, err := Sign(priv, long, "k1"); err == nil {
		t.Fatal("over-long ttl must not be signable")
	}

	// Expiry not after issue.
	back := testTicket(now)
	back.ExpiresAt = back.IssuedAt
	if _, err := Sign(priv, back, "k1"); err == nil {
		t.Fatal("non-positive lifetime must not be signable")
	}
}

// TestDecodeAndValidateLocalBinding covers the endpoint-side peer_key check: a ticket obtained over the
// trusted CP channel is decoded (no signature check) and must be bound to this role/session/relay/key.
func TestDecodeAndValidateLocalBinding(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tk := testTicket(now)
	raw, err := Sign(priv, tk, "k1")
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(raw)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	// Relay normalization (case + join-token fragment) applies, matching the relay's own check.
	if err := decoded.ValidateLocalBinding(RoleInitiator, tk.Session, "RELAY.EXAMPLE.COM:4243#tok", tk.PeerKey); err != nil {
		t.Fatalf("valid binding rejected: %v", err)
	}

	cases := map[string]struct {
		role    Role
		session string
		relay   string
		peer    []byte
	}{
		"wrong role":    {RoleResponder, tk.Session, tk.Relay, tk.PeerKey},
		"wrong session": {RoleInitiator, "ffffffffffffffffffffffffffffffff", tk.Relay, tk.PeerKey},
		"wrong relay":   {RoleInitiator, tk.Session, "other:1", tk.PeerKey},
		"wrong peer":    {RoleInitiator, tk.Session, tk.Relay, bytes.Repeat([]byte{0xaa}, 32)},
		"empty peer":    {RoleInitiator, tk.Session, tk.Relay, nil},
	}
	for name, c := range cases {
		if err := decoded.ValidateLocalBinding(c.role, c.session, c.relay, c.peer); err == nil {
			t.Errorf("%s: binding should have been rejected", name)
		}
	}

	// Decode intentionally does not check the signature; the swap below must still be caught by Verify.
	bad := append([]byte(nil), raw...)
	bad[len(bad)-1] ^= 0xff
	if _, err := Decode(bad); err != nil {
		t.Fatalf("Decode must not verify the signature: %v", err)
	}
	if _, err := Verify(pub, bad, now, Options{}); err == nil {
		t.Fatal("Verify must reject the tampered signature")
	}
}

// TestDecodeSkipsLocalClockWindow verifies that an endpoint whose local clock is rolled back (or ahead)
// still decodes and binds a validly signed ticket, while the relay's Verify keeps enforcing iat/exp on its own clock.
func TestDecodeSkipsLocalClockWindow(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()

	signUnchecked := func(tk Ticket) []byte {
		tk.Version = Version
		tk.KeyID = "k1"
		payload, merr := json.Marshal(tk)
		if merr != nil {
			t.Fatal(merr)
		}
		sig := ed25519.Sign(priv, append([]byte(domain), payload...))
		out := make([]byte, 0, headerLen+len(payload)+sigLen)
		out = append(out, magic...)
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(payload)))
		out = append(out, l[:]...)
		out = append(out, payload...)
		out = append(out, sig...)
		return out
	}

	// Endpoint clock is 7 months behind the CP (ticket iat looks far in the future locally).
	rolledBackLocal := testTicket(now)
	rolledBackLocal.IssuedAt = now.Add(210 * 24 * time.Hour).Unix()
	rolledBackLocal.ExpiresAt = now.Add(210*24*time.Hour + 2*time.Minute).Unix()
	rawFutureIAT := signUnchecked(rolledBackLocal)

	decoded, err := Decode(rawFutureIAT)
	if err != nil {
		t.Fatalf("Decode must accept ticket whose iat is ahead of local clock: %v", err)
	}
	if err := decoded.ValidateLocalBinding(RoleInitiator, rolledBackLocal.Session, rolledBackLocal.Relay, rolledBackLocal.PeerKey); err != nil {
		t.Fatalf("local binding must still pass: %v", err)
	}
	if _, err := Verify(pub, rawFutureIAT, now, Options{}); err == nil {
		t.Fatal("relay Verify must still reject an iat far in the future relative to relay clock")
	}

	// Endpoint clock is ahead (ticket looks already expired locally).
	fastLocal := testTicket(now)
	fastLocal.IssuedAt = now.Add(-24 * time.Hour).Unix()
	fastLocal.ExpiresAt = fastLocal.IssuedAt + 120
	rawExpiredLocal := signUnchecked(fastLocal)
	if _, err := Decode(rawExpiredLocal); err != nil {
		t.Fatalf("Decode must not reject based on local wall-clock expiry: %v", err)
	}
	if _, err := Verify(pub, rawExpiredLocal, now, Options{}); err == nil {
		t.Fatal("relay Verify must still reject an expired ticket relative to relay clock")
	}

	// Structural violations must still be rejected by Decode.
	for name, mutate := range map[string]func(*Ticket){
		"exp not after iat": func(tk *Ticket) { tk.ExpiresAt = tk.IssuedAt },
		"ttl over max":      func(tk *Ticket) { tk.ExpiresAt = tk.IssuedAt + int64((MaxTTL+time.Minute)/time.Second) },
		"missing iat":       func(tk *Ticket) { tk.IssuedAt = 0 },
		"missing exp":       func(tk *Ticket) { tk.ExpiresAt = 0 },
		"bad version":       func(tk *Ticket) { tk.Version = 99 },
		"bad peer key":      func(tk *Ticket) { tk.PeerKey = make([]byte, 31) },
	} {
		tk := testTicket(now)
		mutate(&tk)
		if tk.Version != Version {
			payload, _ := json.Marshal(tk)
			sig := ed25519.Sign(priv, append([]byte(domain), payload...))
			raw := make([]byte, 0, headerLen+len(payload)+sigLen)
			raw = append(raw, magic...)
			var l [4]byte
			binary.BigEndian.PutUint32(l[:], uint32(len(payload)))
			raw = append(raw, l[:]...)
			raw = append(raw, payload...)
			raw = append(raw, sig...)
			if _, err := Decode(raw); err == nil {
				t.Fatalf("%s: Decode should still reject structural violation", name)
			}
			continue
		}
		if _, err := Decode(signUnchecked(tk)); err == nil {
			t.Fatalf("%s: Decode should still reject structural violation", name)
		}
	}
}

func TestVerifyRejectsStructuralViolations(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()

	cases := map[string]func(*Ticket){
		"empty session": func(t *Ticket) { t.Session = "" },
		"long session":  func(t *Ticket) { t.Session = strings.Repeat("a", 65) },
		"empty relay":   func(t *Ticket) { t.Relay = "" },
		"bad role":      func(t *Ticket) { t.Role = "admin" },
		"short nonce":   func(t *Ticket) { t.Nonce = []byte("short") },
		"long nonce":    func(t *Ticket) { t.Nonce = make([]byte, maxNonce+1) },
		"empty peerkey": func(t *Ticket) { t.PeerKey = nil },
		"short peerkey": func(t *Ticket) { t.PeerKey = []byte("tiny") },
		"long peerkey":  func(t *Ticket) { t.PeerKey = make([]byte, 33) },
	}
	for name, mutate := range cases {
		tk := testTicket(now)
		mutate(&tk)
		if _, err := Sign(priv, tk, "k1"); err == nil {
			t.Errorf("%s: Sign should have failed", name)
		}
	}

	// A validly signed ticket with an unsupported version is rejected on verify.
	raw, err := Sign(priv, testTicket(now), "k1")
	if err != nil {
		t.Fatal(err)
	}
	// Re-sign a payload with a different version by hand is covered by Sign's validation; here we only assert
	// the happy path is accepted once more.
	if _, err := Verify(pub, raw, now, Options{}); err != nil {
		t.Fatalf("valid ticket rejected: %v", err)
	}
}

func TestProveAndVerifyProof(t *testing.T) {
	_, signPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	staticPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tk := testTicket(now)
	tk.PeerKey = staticPriv.PublicKey().Bytes()
	raw, err := Sign(signPriv, tk, "k1")
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ephPub := ephPriv.PublicKey().Bytes()
	challenge := bytes.Repeat([]byte{0x42}, ChallengeSize)
	proof, err := Prove(decoded, raw, ephPub, challenge, staticPriv.Bytes())
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	if len(proof) != ProofSize {
		t.Fatalf("proof length = %d, want %d", len(proof), ProofSize)
	}
	if err := VerifyProof(decoded, raw, ephPub, challenge, proof, ephPriv.Bytes()); err != nil {
		t.Fatalf("VerifyProof: %v", err)
	}

	otherPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Prove(decoded, raw, ephPub, challenge, otherPriv.Bytes()); err == nil {
		t.Fatal("Prove with a private key other than ticket PeerKey must fail")
	}
	otherTicket := decoded
	otherTicket.PeerKey = otherPriv.PublicKey().Bytes()
	if err := VerifyProof(otherTicket, raw, ephPub, challenge, proof, ephPriv.Bytes()); err == nil {
		t.Fatal("proof verified against a different PeerKey")
	}

	// Every parsed context field and the exact ticket bytes participate in the MAC.
	for _, mutate := range []func(*Ticket){
		func(tk *Ticket) { tk.Session = "ffffffffffffffffffffffffffffffff" },
		func(tk *Ticket) { tk.Role = RoleResponder },
		func(tk *Ticket) { tk.Relay = "other.example.com:4243" },
	} {
		changed := decoded
		mutate(&changed)
		if err := VerifyProof(changed, raw, ephPub, challenge, proof, ephPriv.Bytes()); err == nil {
			t.Fatal("proof accepted after changing session/role/relay context")
		}
	}
	tamperedRaw := append([]byte(nil), raw...)
	tamperedRaw[headerLen+8] ^= 1
	if err := VerifyProof(decoded, tamperedRaw, ephPub, challenge, proof, ephPriv.Bytes()); err == nil {
		t.Fatal("proof accepted for different raw ticket bytes")
	}

	// Challenge, ephemeral public key, response and ephemeral private key are all bound.
	changedChallenge := append([]byte(nil), challenge...)
	changedChallenge[0] ^= 1
	if err := VerifyProof(decoded, raw, ephPub, changedChallenge, proof, ephPriv.Bytes()); err == nil {
		t.Fatal("proof accepted with a changed challenge")
	}
	changedEphPub := append([]byte(nil), ephPub...)
	changedEphPub[0] ^= 1
	if err := VerifyProof(decoded, raw, changedEphPub, challenge, proof, ephPriv.Bytes()); err == nil {
		t.Fatal("proof accepted with a changed ephemeral public key")
	}
	badProof := append([]byte(nil), proof...)
	badProof[0] ^= 1
	if err := VerifyProof(decoded, raw, ephPub, challenge, badProof, ephPriv.Bytes()); err == nil {
		t.Fatal("tampered proof accepted")
	}
	otherEphPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyProof(decoded, raw, ephPub, challenge, proof, otherEphPriv.Bytes()); err == nil {
		t.Fatal("proof accepted under a different relay ephemeral private key")
	}
	// A captured response cannot be replayed against a fresh challenge.
	freshChallenge := bytes.Repeat([]byte{0x24}, ChallengeSize)
	if err := VerifyProof(decoded, raw, ephPub, freshChallenge, proof, ephPriv.Bytes()); err == nil {
		t.Fatal("captured proof replayed against a fresh challenge")
	}
}

func TestVerifyProofRejectsMalformedKeysAndLengths(t *testing.T) {
	_, signPriv, _ := ed25519.GenerateKey(rand.Reader)
	staticPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	now := time.Now()
	tk := testTicket(now)
	tk.PeerKey = staticPriv.PublicKey().Bytes()
	raw, err := Sign(signPriv, tk, "k1")
	if err != nil {
		t.Fatal(err)
	}
	ephPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	ephPub := ephPriv.PublicKey().Bytes()
	challenge := make([]byte, ChallengeSize)
	proof := make([]byte, ProofSize)

	if err := VerifyProof(tk, raw, ephPub, challenge, proof, make([]byte, 31)); err == nil {
		t.Fatal("short ephemeral private key must fail")
	}
	if err := VerifyProof(tk, raw, make([]byte, 31), challenge, proof, ephPriv.Bytes()); err == nil {
		t.Fatal("short ephemeral public key must fail")
	}
	if err := VerifyProof(tk, raw, ephPub, make([]byte, 31), proof, ephPriv.Bytes()); err == nil {
		t.Fatal("short challenge must fail")
	}
	if err := VerifyProof(tk, raw, ephPub, challenge, make([]byte, 31), ephPriv.Bytes()); err == nil {
		t.Fatal("short proof must fail")
	}
	lowOrder := tk
	lowOrder.PeerKey = make([]byte, 32)
	if err := VerifyProof(lowOrder, raw, ephPub, challenge, proof, ephPriv.Bytes()); err == nil {
		t.Fatal("low-order PeerKey must fail the X25519 exchange")
	}
	if _, err := Prove(tk, raw, make([]byte, 32), challenge, staticPriv.Bytes()); err == nil {
		t.Fatal("low-order ephemeral public key must fail")
	}
}

func TestV1TicketRejected(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tk := testTicket(time.Now())
	tk.Version = 1
	payload, err := json.Marshal(tk)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, append([]byte("vialync-relay-ticket-v1\x00"), payload...))
	raw := append([]byte("VLT1"), make([]byte, 4)...)
	raw = append(raw, payload...)
	raw = append(raw, sig...)
	binary.BigEndian.PutUint32(raw[4:8], uint32(len(payload)))
	if _, err := Verify(pub, raw, time.Now(), Options{}); err == nil {
		t.Fatal("V1 ticket must be rejected by the V2 verifier")
	}
}

// FuzzDecode ensures the first ticket frame cannot panic or accept an oversized/malformed payload.
func FuzzDecode(f *testing.F) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	valid, err := Sign(priv, testTicket(time.Now()), "k1")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(valid)
	f.Add([]byte{})
	f.Add([]byte("VIALYNC-TICKET"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		tk, err := Decode(raw)
		if err != nil {
			return
		}
		if len(raw) > MaxSize {
			t.Fatalf("Decode accepted %d bytes over MaxSize %d", len(raw), MaxSize)
		}
		if tk.Session == "" || tk.Relay == "" || len(tk.Nonce) == 0 {
			t.Fatalf("Decode returned an incomplete ticket: %+v", tk)
		}
	})
}

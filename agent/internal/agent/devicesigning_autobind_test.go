package agent

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/hust-lai/vialync/core/keysig"
)

func TestSignAutoBindProof(t *testing.T) {
	t.Setenv("VIALYNC_DATA_DIR", t.TempDir())
	ResetDeviceSigningKeyCache()
	t.Cleanup(ResetDeviceSigningKeyCache)
	pub, signedAt, sig, err := SignAutoBindProof("123456789", " User@Example.com ")
	if err != nil {
		t.Fatalf("SignAutoBindProof: %v", err)
	}
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		t.Fatalf("unexpected proof sizes: pub=%d sig=%d", len(pub), len(sig))
	}
	if d := time.Since(time.Unix(signedAt, 0)); d < 0 || d > time.Minute {
		t.Fatalf("signed_at too far from now: %v", d)
	}
	input := []byte(keysig.DeviceAutoBindInput("123456789", "user@example.com", signedAt))
	if !ed25519.Verify(pub, input, sig) {
		t.Fatal("signature does not verify against canonical auto-bind input")
	}
	if _, _, _, err := SignAutoBindProof("123456789", " "); err == nil {
		t.Fatal("empty account email must be rejected")
	}
}

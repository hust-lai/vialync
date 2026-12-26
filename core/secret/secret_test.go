package secret

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// fakeProtector XORs with a key and binds the purpose into the envelope.
type fakeProtector struct{ key byte }

func (f fakeProtector) Seal(plain []byte, purpose string) ([]byte, error) {
	out := make([]byte, 0, len(purpose)+1+len(plain))
	out = append(out, []byte(purpose)...)
	out = append(out, 0)
	for _, b := range plain {
		out = append(out, b^f.key)
	}
	return out, nil
}

func (f fakeProtector) Open(env []byte, purpose string) ([]byte, error) {
	prefix := append([]byte(purpose), 0)
	if !bytes.HasPrefix(env, prefix) {
		return nil, errors.New("purpose mismatch")
	}
	body := env[len(prefix):]
	out := make([]byte, len(body))
	for i, b := range body {
		out[i] = b ^ f.key
	}
	return out, nil
}

func TestSealOpenRoundTripAndPurposeBinding(t *testing.T) {
	SetProtector(fakeProtector{key: 0x5a})
	defer SetProtector(nil)

	sealed, err := Seal([]byte("top-secret"), PurposeSecrets)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if !IsSealed(sealed) || strings.Contains(string(sealed), "top-secret") {
		t.Fatalf("sealed envelope must not contain plaintext: %q", sealed)
	}
	plain, err := Open(sealed, PurposeSecrets)
	if err != nil || string(plain) != "top-secret" {
		t.Fatalf("open: %q err=%v", plain, err)
	}
	if _, err := Open(sealed, PurposeIdentity); !errors.Is(err, ErrSealedCorrupt) {
		t.Fatalf("cross-purpose open must fail corrupt, got %v", err)
	}
}

func TestSealedWithoutProtectorFailsClosed(t *testing.T) {
	SetProtector(fakeProtector{key: 1})
	sealed, _ := Seal([]byte("x"), PurposeIdentity)
	SetProtector(nil)
	if _, err := Open(sealed, PurposeIdentity); !errors.Is(err, ErrSealedUnavailable) {
		t.Fatalf("want ErrSealedUnavailable, got %v", err)
	}
	plain, err := Open([]byte("legacy"), PurposeIdentity)
	if err != nil || string(plain) != "legacy" {
		t.Fatalf("legacy plaintext must pass through: %q err=%v", plain, err)
	}
}

func TestTamperedEnvelopeIsCorrupt(t *testing.T) {
	SetProtector(fakeProtector{key: 3})
	defer SetProtector(nil)
	sealed, _ := Seal([]byte("payload"), PurposeSecrets)
	sealed[len(sealed)-1] ^= 0xff
	if _, err := Open(sealed, PurposeSecrets); !errors.Is(err, ErrSealedCorrupt) {
		t.Fatalf("tampered envelope must be corrupt, got %v", err)
	}
}

// Package secret provides optional at-rest sealing for high-value state.
//
// Core stays platform-independent: the desktop build never installs a protector and keeps the
// existing plaintext formats. gomobile injects an Android Keystore-backed protector, which turns
// new writes into a versioned envelope and migrates legacy plaintext on the next load.
package secret

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"sync/atomic"
)

// Protector seals and opens one payload. Implementations must bind the purpose as AAD so an
// envelope from one file cannot be replayed as another.
type Protector interface {
	Seal(plaintext []byte, purpose string) ([]byte, error)
	Open(envelope []byte, purpose string) ([]byte, error)
}

const prefix = "VIALYNC-SEALED-1:"

const (
	PurposeSecrets      = "secrets.yaml"
	PurposeIdentity     = "identity"
	PurposeIdentitySeed = "identity_seed"
)

var (
	// ErrSealedUnavailable means the file is sealed but no protector is installed (e.g. the Keystore
	// alias is missing). Callers must fail closed, never treat it as plaintext.
	ErrSealedUnavailable = errors.New("sealed state but no secret protector is available")
	// ErrSealedCorrupt means decryption failed (tampered ciphertext or a different key).
	ErrSealedCorrupt = errors.New("sealed state cannot be opened")
)

// protectorBox wraps the interface so atomic.Value never sees a nil interface.
type protectorBox struct{ p Protector }

var current atomic.Value // protectorBox

// SetProtector installs (or clears, with nil) the process-wide protector.
func SetProtector(p Protector) {
	current.Store(protectorBox{p: p})
}

func protector() Protector {
	v, _ := current.Load().(protectorBox)
	return v.p
}

// Enabled reports whether new writes should be sealed.
func Enabled() bool { return protector() != nil }

// IsSealed reports whether data carries the versioned envelope marker.
func IsSealed(data []byte) bool { return bytes.HasPrefix(data, []byte(prefix)) }

// Seal returns plaintext unchanged when no protector is installed.
func Seal(plaintext []byte, purpose string) ([]byte, error) {
	p := protector()
	if p == nil {
		return plaintext, nil
	}
	env, err := p.Seal(plaintext, purpose)
	if err != nil {
		return nil, fmt.Errorf("seal %s: %w", purpose, err)
	}
	return []byte(prefix + base64.StdEncoding.EncodeToString(env)), nil
}

// Open returns plaintext unchanged for a legacy/plain file. A sealed file without a protector is
// ErrSealedUnavailable; decryption failures are ErrSealedCorrupt.
func Open(data []byte, purpose string) ([]byte, error) {
	if !IsSealed(data) {
		return data, nil
	}
	p := protector()
	if p == nil {
		return nil, ErrSealedUnavailable
	}
	raw, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(data[len(prefix):])))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSealedCorrupt, err)
	}
	plain, err := p.Open(raw, purpose)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSealedCorrupt, err)
	}
	return plain, nil
}

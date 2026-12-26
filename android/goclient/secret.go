// secret.go: injects the platform protector (Android Keystore via gomobile) into core/secret.
//
// Core never imports Android; Kotlin implements this interface and installs it once before the
// client opens any state file. A missing protector leaves desktop plaintext formats unchanged.
package goclient

import (
	"github.com/hust-lai/vialync/core/secret"
)

// SecretProtector seals/opens one payload. Android binds it to an AES/GCM Keystore key and uses
// the purpose string as AAD; errors must fail closed (never return a zero plaintext).
type SecretProtector interface {
	Seal(plaintext []byte, purpose string) ([]byte, error)
	Open(envelope []byte, purpose string) ([]byte, error)
}

type secretProtectorAdapter struct{ inner SecretProtector }

func (a secretProtectorAdapter) Seal(plaintext []byte, purpose string) ([]byte, error) {
	return a.inner.Seal(plaintext, purpose)
}

func (a secretProtectorAdapter) Open(envelope []byte, purpose string) ([]byte, error) {
	return a.inner.Open(envelope, purpose)
}

// SetSecretProtector installs the Kotlin protector. nil clears it (tests only).
func SetSecretProtector(p SecretProtector) {
	if p == nil {
		secret.SetProtector(nil)
		return
	}
	secret.SetProtector(secretProtectorAdapter{inner: p})
}

// SecretProtectionEnabled reports whether new writes are sealed.
func SecretProtectionEnabled() bool { return secret.Enabled() }

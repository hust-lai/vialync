// devicesigning.go device-level Ed25519 signing key (approach B).
//
// Purpose: on the agent's first registration, its signing public key is registered as the CP-side signing
// anchor; afterward every Access Key report (KEY_REPORT) signs the normalized content with this private
// key, and the CP verifies it against the anchor public key, guaranteeing that "a request that overwrites
// a Key truly comes from that device itself" — thereby also closing the "hijack a device_id → overwrite
// its Access Key" attack even while the device is offline.
//
// This is independent of the Noise static identity: identity is used for the transport-layer / hole-punch
// XX handshake identity; this key is used to sign Key reports in the authorization layer. Both private
// keys are stored only on this machine (0600).
package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/hust-lai/vialync/core/keysig"
	"github.com/hust-lai/vialync/core/transport"
)

// deviceSigningKeyFile is the persisted filename for the device signing private key (relative to the
// purge-surviving identity directory).
const deviceSigningKeyFile = "device_signing_key"

// legacyDeviceSigningKeyPath returns the old ~/.vialync/device_signing_key path.
func legacyDeviceSigningKeyPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".vialync", deviceSigningKeyFile)
}

// deviceSigningKeyPath returns the absolute path of the device signing private key file in the
// purge-surviving identity directory (so a reinstall keeps the same signing key → the CP signing anchor
// still matches).
func deviceSigningKeyPath() string {
	dir, err := transport.DataHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, deviceSigningKeyFile)
}

// migrateLegacySigningKey copies a pre-existing ~/.vialync/device_signing_key into the purge-surviving
// store the first time a legacy install is upgraded (copy, never move). No-op when the legacy file is
// absent or a signing key already exists in the new store.
func migrateLegacySigningKey() {
	src := legacyDeviceSigningKeyPath()
	if src == "" {
		return
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return
	}
	dir, err := transport.DataHomeDir()
	if err != nil {
		return
	}
	dest := filepath.Join(dir, deviceSigningKeyFile)
	if _, err := os.Stat(dest); err == nil {
		return
	}
	_ = os.MkdirAll(dir, 0700)
	_ = os.WriteFile(dest, data, 0600)
	// 0600 is a no-op on Windows; the migrated copy must not inherit the parent's BU-readable DACL (P2-16).
	transport.ProtectPrivateFile(dest)
}

var (
	// deviceSigningMu guards the cached signing key below. Unlike a sync.Once it permits a safe reset
	// (P3-83): after an identity bump the cache is cleared and the next load re-derives the key; a mutex
	// makes the clear immune to racing a concurrent LoadOrCreateDeviceSigningKey from a connection goroutine.
	deviceSigningMu   sync.Mutex
	deviceSigningPriv ed25519.PrivateKey
	deviceSigningPub  ed25519.PublicKey
	deviceSigningErr  error
)

// LoadOrCreateDeviceSigningKey loads (or generates on first use) the device Ed25519 signing key pair and
// keeps it resident in memory for later use. The private key is written as an ed25519.PrivateKey
// (64 bytes) to the purge-surviving identity directory with mode 0600. The device identity must be stable,
// so it is only generated when the file is missing; the returned public key is used for registration
// reporting.
func LoadOrCreateDeviceSigningKey() (ed25519.PrivateKey, ed25519.PublicKey, error) {
	deviceSigningMu.Lock()
	defer deviceSigningMu.Unlock()
	if deviceSigningErr != nil {
		return deviceSigningPriv, deviceSigningPub, deviceSigningErr
	}
	if deviceSigningPriv != nil {
		return deviceSigningPriv, deviceSigningPub, nil
	}

	priv, pub, err := loadOrCreateDeviceSigningKeyUnlocked()
	deviceSigningPriv = priv
	deviceSigningPub = pub
	deviceSigningErr = err
	return priv, pub, err
}

// loadOrCreateDeviceSigningKeyUnlocked performs the actual load-or-generate (must hold deviceSigningMu).
func loadOrCreateDeviceSigningKeyUnlocked() (ed25519.PrivateKey, ed25519.PublicKey, error) {
	migrateLegacySigningKey()
	p := deviceSigningKeyPath()
	if p == "" {
		return nil, nil, fmt.Errorf("unable to resolve home directory for signing key")
	}
	if data, err := os.ReadFile(p); err == nil && len(data) == ed25519.PrivateKeySize {
		priv := ed25519.PrivateKey(data)
		pub := append(ed25519.PublicKey(nil), priv.Public().(ed25519.PublicKey)...)
		// note: the pub type assertion is guaranteed because ed25519.PrivateKey.Public() returns an
		// ed25519.PublicKey; copied into a fresh slice so the caller cannot alias the cached priv.
		return priv, pub, nil
	}
	// The file is missing (or corrupted): derive a deterministic signing key from the OS install id +
	// identity generation (falling back to a random key when no OS id is available), so deleting the
	// store reproduces the same key (CP signing anchor still matches). It must be persisted to disk
	// before returning, otherwise the signing key drift on reconnects would not match the anchor.
	priv, err := deterministicSigningKey()
	if err != nil {
		return nil, nil, fmt.Errorf("generate device signing key: %w", err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return nil, nil, fmt.Errorf("prepare signing key dir: %w", err)
	}
	if err := os.WriteFile(p, priv, 0600); err != nil {
		return nil, nil, fmt.Errorf("persist device signing key: %w", err)
	}
	transport.ProtectPrivateFile(p)
	return priv, append(ed25519.PublicKey(nil), pub...), nil
}

// SignAutoBindProof signs the account-bound auto-bind statement with this device's Ed25519 signing key.
// The CP verifies it against the signing anchor registered by this device, so auto-bind no longer needs to
// rely on the shared Temporary Access Key or on the bind arriving over the agent's registered control link.
func SignAutoBindProof(deviceID, accountEmail string) (pub []byte, signedAt int64, sig []byte, err error) {
	email := strings.ToLower(strings.TrimSpace(accountEmail))
	if email == "" {
		return nil, 0, nil, fmt.Errorf("account email is required for signed auto-bind")
	}
	priv, pub, err := LoadOrCreateDeviceSigningKey()
	if err != nil {
		return nil, 0, nil, err
	}
	signedAt = time.Now().Unix()
	input := []byte(keysig.DeviceAutoBindInput(strings.TrimSpace(deviceID), email, signedAt))
	return append([]byte(nil), pub...), signedAt, ed25519.Sign(priv, input), nil
}

// ResetDeviceSigningKeyCache clears the in-memory signing key so the next LoadOrCreateDeviceSigningKey
// re-reads/re-derives it. Used after an identity bump (auto conflict split), where the signing key must be
// re-derived to align with the new identity generation (the old cached key would otherwise mismatch the
// Control Plane's signing anchor after the file is recreated).
func ResetDeviceSigningKeyCache() {
	deviceSigningMu.Lock()
	defer deviceSigningMu.Unlock()
	deviceSigningPriv = nil
	deviceSigningPub = nil
	deviceSigningErr = nil
}

// deterministicSigningKey derives the device Ed25519 signing key from the OS install id + identity
// generation, falling back to a random key when no OS id is readable (mirrors the Noise identity path).
func deterministicSigningKey() (ed25519.PrivateKey, error) {
	_, signingSeed, err := transport.DerivedSeeds(transport.IdentityGeneration())
	if err == nil && signingSeed != [32]byte{} {
		return ed25519.NewKeyFromSeed(signingSeed[:]), nil
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	return priv, err
}

// identity.go manages the Noise static keypair (Curve25519), used for XX handshake identity.
//
// The keypair is persisted to the purge-surviving identity store (32-byte private key + 32-byte public
// key, binary), so it survives `vialync uninstall --purge` and a reinstall keeps the same identity code.
// Auto-generated and saved on first run, then reused, keeping the device identity stable.
//
// Security model:
//   - the private key never leaves this machine (file mode 0600)
//   - the public key can be freely distributed (reported to the CP as the device fingerprint)
//   - the public-key fingerprint (first 8 bytes of SHA256) is shown in logs for manual verification

package transport

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/flynn/noise"

	"github.com/hust-lai/vialync/core/secret"
)

// IdentityFile is the persisted filename for the static keypair inside the purge-surviving identity store.
const IdentityFile = "identity"

// generationFile is the persisted "identity generation" counter inside the identity store. It is the knob
// that lets `vialync identity reset` yield a NEW identity even though everything else is a deterministic
// function of the machine id: reset bumps it, so the derived code + keys change; deleting the store without
// reset brings the generation back to its default, which reproduces the ORIGINAL identity (surviving data loss).
const generationFile = "generation"

// generationPath returns the identity-generation counter path.
func generationPath() (string, error) {
	dir, err := DataHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, generationFile), nil
}

// IdentityGeneration returns the current identity generation (0 when unset/absent).
func IdentityGeneration() uint64 {
	p, err := generationPath()
	if err != nil {
		return 0
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return n
}

// WriteGeneration persists the identity generation counter.
func WriteGeneration(gen uint64) error {
	p, err := generationPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	if err := os.WriteFile(p, []byte(strconv.FormatUint(gen, 10)), 0600); err != nil {
		return err
	}
	ProtectPrivateFile(p)
	return nil
}

// BumpIdentity advances the identity generation by one and wipes the current derived identity files, so the
// next LoadIdentity produces a fresh deterministic identity (new device code + new keypairs). It is used for
// `identity reset` and, automatically, when the Control Plane reports a device-code conflict (cloned VM).
// Because the identity is a deterministic function of (machine id, generation), a store wipe WITHOUT a bump
// still reproduces the original identity; only an explicit bump yields a genuinely new one.
//
// It removes ONLY the identity-scoped files, never the whole data home. Both live in the SAME directory, and the
// data home also holds config/config.yaml — the login token, the device aliases, the cached Access Keys, the
// persistent forward rules and the forward allowlist. Removing the directory wholesale (as this used to) threw
// all of that away on every automatic identity recovery. Worse, it could not even succeed: the running link
// daemon keeps log/link-daemon.log open, so RemoveAll fails partway — after it had already deleted the config.
// The partial wipe left the machine with no login and no forward rules, yet the generation was never bumped, so
// the recovery retried and wiped again instead of completing.
func BumpIdentity() (newGen uint64, err error) {
	newGen = IdentityGeneration() + 1
	if dir, derr := DataHomeDir(); derr == nil {
		// The persisted keypair must go: LoadIdentity reuses an existing file, so the keypair only changes once
		// it is gone. The pre-deterministic legacy copy too, or migrateLegacyIdentity resurrects the old one.
		_ = os.Remove(filepath.Join(dir, IdentityFile))
		if legacy, lerr := legacyIdentityPath(); lerr == nil && legacy != "" {
			_ = os.Remove(legacy)
		}
	}
	if err = WriteGeneration(newGen); err != nil {
		return 0, err
	}
	return newGen, nil
}

// identityKeySize is the size of a Curve25519 key in bytes (private + public).
const identityKeySize = 64

// Identity is the device's Noise static identity (keypair).
type Identity struct {
	Keypair noise.DHKey
}

// Typed identity-store failures (ANDROID-P1-12): a corrupt or unreadable identity must never be replaced by
// a freshly generated one — that would silently change this device's Noise identity and break every existing
// pairing. Callers show a fault state instead.
var (
	ErrIdentityCorrupt    = errors.New("identity corrupt")
	ErrIdentityUnreadable = errors.New("identity unreadable")
)

// LoadIdentity loads the static keypair from the purge-surviving identity store.
// It auto-generates and saves a new keypair if the file does not exist, and first migrates a pre-existing
// legacy keypair (~/.vialync/identity) into the new store so an upgrade keeps the same identity.
func LoadIdentity() (*Identity, error) {
	// P2-02: an unusable store (uncreatable data root, failed legacy migration) must surface as
	// ErrIdentityUnreadable so callers fail closed on a structural check instead of inspecting os messages.
	if err := migrateLegacyIdentity(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrIdentityUnreadable, err)
	}
	path, err := identityPath()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrIdentityUnreadable, err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %v", ErrIdentityUnreadable, err)
		}
		// The file does not exist; generate a new keypair.
		return generateAndSaveIdentity(path)
	}

	// ANDROID-P3-01: a sealed identity is opened with the Keystore protector; legacy plaintext is
	// migrated in place before use. A sealed file without a protector must never be regenerated.
	plain, derr := secret.Open(data, secret.PurposeIdentity)
	if derr != nil {
		return nil, fmt.Errorf("%w: %v", ErrIdentityCorrupt, derr)
	}
	if len(plain) != identityKeySize {
		return nil, fmt.Errorf("%w: invalid identity file size: %d (expected %d)", ErrIdentityCorrupt, len(plain), identityKeySize)
	}
	if secret.Enabled() && !secret.IsSealed(data) {
		if merr := writeIdentityFile(path, secret.PurposeIdentity, plain); merr != nil {
			return nil, fmt.Errorf("%w: migrate identity: %v", ErrIdentityUnreadable, merr)
		}
	}

	return &Identity{
		Keypair: noise.DHKey{
			Private: plain[:32],
			Public:  plain[32:],
		},
	}, nil
}

// generateAndSaveIdentity generates a keypair and saves it to path.
//
// The keypair is derived from the private random secret seed (see DerivedSeeds), never from public machine
// information. Losing the identity store therefore yields a NEW identity that must be paired again; the
// public 9-digit device code remains stable because it is derived separately from the OS install id (P1-5).
func generateAndSaveIdentity(path string) (*Identity, error) {
	kp, err := deterministicKeypair()
	if err != nil {
		return nil, err
	}
	if err := persistIdentity(path, kp); err != nil {
		return nil, err
	}
	return &Identity{Keypair: kp}, nil
}

// deterministicKeypair returns the device's Noise static keypair derived from the persisted random seed and the
// current identity generation. A seed that EXISTS but cannot be read/decrypted is fatal: falling back to a random
// keypair would silently replace the device identity (ANDROID-P3-01). Only a genuinely empty seed falls back.
func deterministicKeypair() (noise.DHKey, error) {
	gen := IdentityGeneration()
	noiseSeed, _, err := DerivedSeeds(gen)
	if err != nil {
		return noise.DHKey{}, fmt.Errorf("%w: derive identity seed: %v", ErrIdentityUnreadable, err)
	}
	if noiseSeed == [32]byte{} {
		// No usable OS identity at all: fall back to a random keypair (best-effort consistency only).
		return randomKeypair()
	}
	cs := noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)
	kp, err := cs.GenerateKeypair(bytes.NewReader(noiseSeed[:]))
	if err != nil {
		return noise.DHKey{}, fmt.Errorf("derive keypair: %w", err)
	}
	return kp, nil
}

// randomKeypair generates a random Noise static keypair (used only when no OS identity is readable).
func randomKeypair() (noise.DHKey, error) {
	cs := noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)
	return cs.GenerateKeypair(rand.Reader)
}

// persistIdentity writes the keypair file ([32-byte private][32-byte public], 0600), sealed when a
// protector is installed.
func persistIdentity(path string, kp noise.DHKey) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create identity dir: %w", err)
	}
	data := make([]byte, identityKeySize)
	copy(data[:32], kp.Private)
	copy(data[32:], kp.Public)
	return writeIdentityFile(path, secret.PurposeIdentity, data)
}

// writeIdentityFile seals (when enabled), writes through a synced same-directory temp file, renames,
// then reads back and opens the result before considering the write successful.
func writeIdentityFile(path, purpose string, plain []byte) error {
	data, err := secret.Seal(plain, purpose)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create identity dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".identity-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	if secret.Enabled() {
		readBack, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		opened, err := secret.Open(readBack, purpose)
		if err != nil || !bytes.Equal(opened, plain) {
			return fmt.Errorf("sealed state read-back mismatch")
		}
	}
	// 0600 is a no-op on Windows; enforce a SYSTEM/Administrators-only DACL (P2-16).
	ProtectPrivateFile(path)
	return nil
}

// PublicKey returns the static public key.
func (i *Identity) PublicKey() []byte {
	return i.Keypair.Public
}

// Fingerprint returns the public-key fingerprint (hex of the first 8 bytes of SHA256), for log display.
func (i *Identity) Fingerprint() string {
	return Fingerprint(i.Keypair.Public)
}

// identityPath returns the purge-surviving identity path.
func identityPath() (string, error) {
	dir, err := DataHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, IdentityFile), nil
}

// legacyIdentityPath returns the old ~/.vialync/identity path (pre-deterministic-identity installs).
func legacyIdentityPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".vialync", IdentityFile), nil
}

// migrateLegacyIdentity copies a pre-existing ~/.vialync/identity into the purge-surviving store the first
// time a legacy install is upgraded. It copies (never moves) so an accidental failure cannot destroy the
// original; the new store becomes the source of truth thereafter. No-op when the legacy file is absent or
// the store already has an identity.
func migrateLegacyIdentity() error {
	dest, err := identityPath()
	if err != nil {
		return err
	}
	if _, err := os.Stat(dest); err == nil {
		return nil // new store already has an identity
	}
	src, err := legacyIdentityPath()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return nil // no legacy keypair to migrate
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
		return err
	}
	if err := os.WriteFile(dest, data, 0600); err != nil {
		return fmt.Errorf("migrate legacy identity: %w", err)
	}
	// 0600 is a no-op on Windows; the copied file would otherwise inherit the parent's BU-readable DACL (P2-16).
	ProtectPrivateFile(dest)
	return nil
}

// IsLegacyDeterministicIdentity reports whether the persisted Noise static keypair can be reconstructed from
// public machine information (the pre-P1-5 scheme: HKDF over /etc/machine-id or the Windows MachineGuid).
// Such an identity is no longer secret against a local user, so the operator should rotate it with
// `vialync identity reset` (the device code changes and the device must be re-bound). Returns false when the
// identity is missing or already random-seed based.
func IsLegacyDeterministicIdentity() bool {
	path, err := identityPath()
	if err != nil {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) != identityKeySize {
		return false
	}
	machine, err := MachineID()
	if err != nil || machine == "" {
		return false
	}
	seed := identitySeed(machine, IdentityGeneration())
	cs := noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)
	kp, err := cs.GenerateKeypair(bytes.NewReader(seed[:32]))
	if err != nil {
		return false
	}
	return bytes.Equal(data[32:], kp.Public)
}

// Fingerprint returns the fingerprint of a public key (hex of the first 8 bytes of SHA256).
// Used for log display and manual verification; it cannot be reversed to recover the key itself.
func Fingerprint(pubKey []byte) string {
	if len(pubKey) == 0 {
		return "<empty>"
	}
	h := sha256.Sum256(pubKey)
	return hex.EncodeToString(h[:8])
}

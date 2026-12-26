// machineid.go provides a stable per-machine identity seed that survives app uninstall/reinstall.
//
// The MachineID is the OS installation identifier (Linux /etc/machine-id, the Windows MachineGuid, or the
// macOS IOPlatformUUID). It is used together with the device's public key to derive a deterministic,
// stable device code, so the same physical machine keeps the same identity code after an uninstall/
// reinstall (and even after `vialync uninstall --purge`, which removes only ~/.vialync, not the machine
// identity store). When no OS identity is available, we fall back to a random id persisted once in the
// purge-surviving identity directory so stability is still preserved.
package transport

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"golang.org/x/crypto/hkdf"

	"github.com/hust-lai/vialync/core/secret"
)

// machineIDFile is the fallback machine-id file inside the purge-surviving identity directory, used only
// when the OS does not expose a stable installation identifier.
const machineIDFile = "machine_id"

// MachineID returns a stable identifier for this OS installation, best-effort:
//   - Linux:      content of /etc/machine-id
//   - Windows:    HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid
//   - macOS:      IOPlatformUUID reported by ioreg
//
// If nothing can be read, a random id is generated once and persisted in the purge-surviving identity
// directory, so the value stays stable across reinstalls. The result is lowercase, trimmed, and non-empty.
func MachineID() (string, error) {
	var id string
	switch {
	case runtime.GOOS == "windows":
		id = windowsMachineID()
	case runtime.GOOS == "darwin":
		id = darwinMachineID()
	default:
		id = linuxMachineID()
	}
	if id != "" {
		return id, nil
	}
	return fallbackMachineID()
}

func linuxMachineID() string {
	b, err := os.ReadFile("/etc/machine-id")
	if err != nil {
		return ""
	}
	s := strings.TrimSpace(string(b))
	if s == "" || s == "uninitialized" {
		return ""
	}
	return strings.ToLower(s)
}

func darwinMachineID() string {
	out, err := exec.Command("ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
	if err != nil {
		return ""
	}
	// The output contains a line like: "IOPlatformUUID" = "XXXX-XXXX-XXXX"
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "\"IOPlatformUUID\"") {
			continue
		}
		if i := strings.IndexByte(line, '='); i >= 0 {
			v := strings.TrimSpace(line[i+1:])
			v = strings.Trim(v, `"`)
			if v != "" {
				return v
			}
		}
	}
	return ""
}

// fallbackMachineID persists a once-only random id in the purge-surviving identity directory and reuses it.
func fallbackMachineID() (string, error) {
	dir, err := DataHomeDir()
	if err != nil {
		return "", err
	}
	path := dir + string(os.PathSeparator) + machineIDFile
	if b, err := os.ReadFile(path); err == nil {
		if s := strings.TrimSpace(string(b)); s != "" {
			return s, nil
		}
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	id := hex.EncodeToString(buf)
	if err := os.WriteFile(path, []byte(id), 0600); err != nil {
		return "", err
	}
	ProtectPrivateFile(path)
	return id, nil
}

// identitySchemeVersion is a domain-separation prefix for the deterministic identity derivation, so the
// seed/keys can never collide with bytes derived for any other purpose.
const identitySchemeVersion = "vialync-identity-v2"

// DeviceCodeConflict is the sentinel error returned by the Control Plane to an agent whose derived device
// code is already being <actively> held by another live machine (e.g. a cloned VM). On receiving it, the
// agent auto-derives a distinct identity (BumpIdentity) and re-registers, so both machines become
// separately reachable without any user action.
const DeviceCodeConflict = "device_code_conflict_bump_generation"

// identitySeed expands (machine id, generation) deterministically into a 64-byte seed via HKDF. It is used ONLY
// for the public 9-digit device code locator (DeriveDeviceID), never for private key material (P1-5).
func identitySeed(machine string, generation uint64) [64]byte {
	info := make([]byte, 8)
	binary.BigEndian.PutUint64(info, generation)
	r := hkdf.New(sha256.New, []byte(identitySchemeVersion+":"+machine), nil, info)
	var out [64]byte
	_, _ = io.ReadFull(r, out[:])
	return out
}

// secretSeedFile is a 64-byte random secret persisted inside the identity directory (0600). Identity and
// signing keys are derived from THIS, never from the OS install id: /etc/machine-id and the Windows
// MachineGuid are world-readable, so deriving a private key from them let any local user rebuild the
// device keypair and impersonate the device (P1-5).
const secretSeedFile = "identity_seed"

// DerivedSeeds returns the two 32-byte seeds (Noise static key seed, signing key seed) for the given identity
// generation, derived from the private random secret seed. The generation remains the "reset" knob: bumping it
// yields a new keypair. Unlike the old scheme, the seed is NOT reproducible from public machine information —
// if the identity directory (and therefore the seed) is lost, a new identity must be paired again.
func DerivedSeeds(generation uint64) (noiseSeed, signingSeed [32]byte, err error) {
	secret, serr := secretSeed()
	if serr != nil {
		return [32]byte{}, [32]byte{}, serr
	}
	info := make([]byte, 8)
	binary.BigEndian.PutUint64(info, generation)
	r := hkdf.New(sha256.New, secret[:], nil, info)
	var out [64]byte
	if _, rerr := io.ReadFull(r, out[:]); rerr != nil {
		return [32]byte{}, [32]byte{}, rerr
	}
	copy(noiseSeed[:], out[:32])
	copy(signingSeed[:], out[32:])
	return noiseSeed, signingSeed, nil
}

// secretSeed loads the persisted random identity secret, generating it once if absent. It lives in the
// purge-surviving identity directory with owner-only permissions.
func secretSeed() ([64]byte, error) {
	var out [64]byte
	dir, err := DataHomeDir()
	if err != nil {
		return out, err
	}
	path := dir + string(os.PathSeparator) + secretSeedFile
	if b, rerr := os.ReadFile(path); rerr == nil {
		plain, oerr := secret.Open(b, secret.PurposeIdentitySeed)
		if oerr != nil {
			// ANDROID-P3-01: never regenerate over a sealed-but-unreadable seed — that would silently
			// change the device identity. The caller surfaces a safe/fault state instead.
			return out, fmt.Errorf("%w: %v", ErrIdentityCorrupt, oerr)
		}
		if len(plain) != len(out) {
			return out, fmt.Errorf("%w: invalid identity seed size %d", ErrIdentityCorrupt, len(plain))
		}
		copy(out[:], plain)
		if secret.Enabled() && !secret.IsSealed(b) {
			if werr := writeIdentityFile(path, secret.PurposeIdentitySeed, plain); werr != nil {
				return out, fmt.Errorf("%w: migrate identity seed: %v", ErrIdentityUnreadable, werr)
			}
		}
		return out, nil
	} else if !errors.Is(rerr, os.ErrNotExist) {
		return out, fmt.Errorf("%w: %v", ErrIdentityUnreadable, rerr)
	}
	if _, rerr := rand.Read(out[:]); rerr != nil {
		return out, rerr
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return out, err
	}
	if err := writeIdentityFile(path, secret.PurposeIdentitySeed, out[:]); err != nil {
		return out, err
	}
	return out, nil
}

// EnsureIdentitySeedSealed loads (or creates) the identity seed, migrating legacy plaintext to the
// injected protector. Callers surface an error as a safe-mode startup issue.
func EnsureIdentitySeedSealed() error {
	_, err := secretSeed()
	return err
}

// DeriveDeviceID deterministically derives a 9-digit device identity code for the given generation, as a
// pure function of the OS install id. Same machine + same generation ⇒ same code, independent of any stored
// key — so the device code survives an uninstall/reinstall and even manual deletion of the identity store.
// The device code is only a locator (no login/Security-critical secret) and matches the existing format
// (9 pure digits, easy to speak/type).
func DeriveDeviceID(generation uint64) string {
	machine, _ := MachineID()
	seed := identitySeed(machine, generation)
	n := binary.BigEndian.Uint64(seed[:8]) % 1000000000
	return fmt.Sprintf("%09d", n)
}

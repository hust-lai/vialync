// deliverykey.go device X25519 HPKE delivery key (PRIVATE-P1-05 B3).
//
// The target device publishes this public key on KEY_REPORT so a requester can seal an Access Key delivery
// to it. The private key never leaves this machine and is stored owner-only in the purge-surviving identity
// directory, next to the device signing key.

package agent

import (
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/hust-lai/vialync/core/transport"
)

const deviceDeliveryKeyFile = "device_delivery_key"

// deliveryKeyPath returns the absolute path of the X25519 delivery private key file.
func deliveryKeyPath() string {
	dir, err := transport.DataHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, deviceDeliveryKeyFile)
}

// protectDeliveryKeyFile is a test seam for ACL enforcement failures. Production always uses the checked
// platform implementation; tests can simulate a Windows ACL failure without changing real DACLs.
var protectDeliveryKeyFile = transport.ProtectPrivateFileChecked

var (
	deliveryKeyMu   sync.Mutex
	deliveryKeyPriv *ecdh.PrivateKey
	deliveryKeyErr  error
)

// LoadOrCreateDeliveryKey loads (or generates on first use) the device X25519 delivery keypair and keeps it
// resident in memory. The private key is persisted as 32 raw bytes with owner-only permissions.
func LoadOrCreateDeliveryKey() (*ecdh.PrivateKey, []byte, error) {
	deliveryKeyMu.Lock()
	defer deliveryKeyMu.Unlock()
	if deliveryKeyErr != nil {
		return nil, nil, deliveryKeyErr
	}
	if deliveryKeyPriv != nil {
		return deliveryKeyPriv, deliveryKeyPriv.PublicKey().Bytes(), nil
	}

	priv, err := loadOrCreateDeliveryKeyUnlocked()
	if err != nil {
		deliveryKeyErr = err
		return nil, nil, err
	}
	deliveryKeyPriv = priv
	return priv, priv.PublicKey().Bytes(), nil
}

// loadOrCreateDeliveryKeyUnlocked performs the actual load-or-generate (must hold deliveryKeyMu).
func loadOrCreateDeliveryKeyUnlocked() (*ecdh.PrivateKey, error) {
	p := deliveryKeyPath()
	if p == "" {
		return nil, fmt.Errorf("unable to resolve home directory for delivery key")
	}
	if data, err := os.ReadFile(p); err == nil && len(data) == 32 {
		priv, perr := ecdh.X25519().NewPrivateKey(data)
		if perr == nil {
			// Converge a legacy weak ACL on load: the key decrypts delivered Access Keys, so the file must be
			// owner/SYSTEM-only before we trust it. A failure is fatal for this call (report hash only).
			if err := protectDeliveryKeyFile(p); err != nil {
				return nil, fmt.Errorf("restrict existing delivery key ACL: %w", err)
			}
			return priv, nil
		}
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate delivery key: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return nil, fmt.Errorf("prepare delivery key dir: %w", err)
	}
	if err := os.WriteFile(p, priv.Bytes(), 0600); err != nil {
		return nil, fmt.Errorf("persist delivery key: %w", err)
	}
	if err := protectDeliveryKeyFile(p); err != nil {
		// Do not keep a key that other local users may be able to read.
		_ = os.Remove(p)
		return nil, fmt.Errorf("restrict delivery key ACL: %w", err)
	}
	return priv, nil
}

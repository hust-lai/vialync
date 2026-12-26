package transport

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hust-lai/vialync/core/cpcert"
)

// writeRevocationList signs a list and writes it to a temp file, returning its path.
func writeRevocationList(t *testing.T, priv ed25519.PrivateKey, serial uint64, notAfter time.Time, hashes ...string) string {
	t.Helper()
	list := &cpcert.RevocationList{Serial: serial, NotAfter: notAfter.Unix(), RevokedSHA256: hashes}
	if err := list.Sign(priv); err != nil {
		t.Fatalf("sign revocation list: %v", err)
	}
	data, err := json.Marshal(list)
	if err != nil {
		t.Fatalf("marshal revocation list: %v", err)
	}
	path := filepath.Join(t.TempDir(), "revocations.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatalf("write revocation list: %v", err)
	}
	return path
}

func revocationEnv(t *testing.T, listPath string) {
	t.Helper()
	setTestEnv(t, "VIALYNC_CP_REVOCATIONS", listPath)
	setTestEnv(t, "VIALYNC_CP_REVOCATIONS_SERIAL", filepath.Join(t.TempDir(), "serial"))
}

func TestVerifyCPIdentityRejectsRevokedStaticKey(t *testing.T) {
	withPinPath(t, func(_ string) {
		rootPub, rootPriv := testRoot(t)
		static := testNoiseKeypair(t)
		trustedEnv(t, rootPub, "official.test")
		revocationEnv(t, writeRevocationList(t, rootPriv, 1, time.Now().Add(time.Hour),
			cpcert.StaticKeySHA256(static.Public)))

		payload := testCertPayload(t, rootPriv, static.Public,
			time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
		err := verifyCPIdentity("official.test", static.Public, payload)
		if !errors.Is(err, cpcert.ErrRevoked) {
			t.Fatalf("want ErrRevoked, got %v", err)
		}
	})
}

func TestVerifyCPIdentityAllowsUnrelatedKeyWithRevocationList(t *testing.T) {
	withPinPath(t, func(_ string) {
		rootPub, rootPriv := testRoot(t)
		static := testNoiseKeypair(t)
		other := testNoiseKeypair(t)
		trustedEnv(t, rootPub, "official.test")
		revocationEnv(t, writeRevocationList(t, rootPriv, 1, time.Now().Add(time.Hour),
			cpcert.StaticKeySHA256(other.Public)))

		payload := testCertPayload(t, rootPriv, static.Public,
			time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
		if err := verifyCPIdentity("official.test", static.Public, payload); err != nil {
			t.Fatalf("unrelated key must not be revoked: %v", err)
		}
	})
}

func TestLoadCPRevocationsRejectsRollbackAndExpiry(t *testing.T) {
	withPinPath(t, func(_ string) {
		rootPub, rootPriv := testRoot(t)
		trustedEnv(t, rootPub, "official.test")
		serialPath := filepath.Join(t.TempDir(), "serial")
		setTestEnv(t, "VIALYNC_CP_REVOCATIONS_SERIAL", serialPath)

		newer := writeRevocationList(t, rootPriv, 5, time.Now().Add(time.Hour))
		setTestEnv(t, "VIALYNC_CP_REVOCATIONS", newer)
		if _, err := loadCPRevocations(); err != nil {
			t.Fatalf("newer list: %v", err)
		}

		older := writeRevocationList(t, rootPriv, 4, time.Now().Add(time.Hour))
		setTestEnv(t, "VIALYNC_CP_REVOCATIONS", older)
		if _, err := loadCPRevocations(); !errors.Is(err, cpcert.ErrRevocationRollback) {
			t.Fatalf("older serial: got %v, want ErrRevocationRollback", err)
		}

		expired := writeRevocationList(t, rootPriv, 6, time.Now().Add(-2*cpcert.ClockSkew))
		setTestEnv(t, "VIALYNC_CP_REVOCATIONS", expired)
		if _, err := loadCPRevocations(); !errors.Is(err, cpcert.ErrRevocationExpired) {
			t.Fatalf("expired list: got %v, want ErrRevocationExpired", err)
		}
	})
}

func TestLoadCPRevocationsToleratesCorruptSerial(t *testing.T) {
	withPinPath(t, func(_ string) {
		rootPub, rootPriv := testRoot(t)
		trustedEnv(t, rootPub, "official.test")
		serialPath := filepath.Join(t.TempDir(), "serial")
		if err := os.WriteFile(serialPath, []byte("not-a-number"), 0600); err != nil {
			t.Fatalf("write serial: %v", err)
		}
		setTestEnv(t, "VIALYNC_CP_REVOCATIONS_SERIAL", serialPath)
		setTestEnv(t, "VIALYNC_CP_REVOCATIONS", writeRevocationList(t, rootPriv, 1, time.Now().Add(time.Hour)))

		if _, err := loadCPRevocations(); err == nil {
			t.Fatal("a corrupt serial file must fail closed")
		}
	})
}

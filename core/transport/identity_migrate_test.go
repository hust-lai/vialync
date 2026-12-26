package transport

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// P2-02 (legacy identity/config migration): the purge-surviving identity store must absorb a pre-existing
// ~/.vialync/identity on upgrade, never overwrite an identity it already holds, and fail closed instead of
// silently running on an unreadable store. These tests pin that contract with isolated temp trees so the real
// machine identity is never touched.

// isolateIdentityDirs points the identity store (VIALYNC_DATA_DIR) and the legacy home (~/.vialync) at two
// temporary trees.
func isolateIdentityDirs(t *testing.T) (newDir, legacyHome string) {
	t.Helper()
	newDir = t.TempDir()
	legacyHome = t.TempDir()
	t.Setenv("VIALYNC_DATA_DIR", newDir)
	t.Setenv("HOME", legacyHome)
	t.Setenv("USERPROFILE", legacyHome) // os.UserHomeDir on Windows
	return newDir, legacyHome
}

// writeLegacyIdentity seeds a pre-upgrade keypair at <legacyHome>/.vialync/identity.
func writeLegacyIdentity(t *testing.T, legacyHome string, data []byte) string {
	t.Helper()
	dir := filepath.Join(legacyHome, ".vialync")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatalf("create legacy dir: %v", err)
	}
	path := filepath.Join(dir, IdentityFile)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatalf("write legacy identity: %v", err)
	}
	return path
}

// identityBytes builds a deterministic 64-byte keypair body ([32]private|[32]public).
func identityBytes(seed byte) []byte {
	b := make([]byte, identityKeySize)
	for i := range b {
		b[i] = seed + byte(i)
	}
	return b
}

func TestMigrateLegacyIdentityCopiesIntoNewStore(t *testing.T) {
	newDir, legacyHome := isolateIdentityDirs(t)
	want := identityBytes(1)
	legacyPath := writeLegacyIdentity(t, legacyHome, want)

	got, err := LoadIdentity()
	if err != nil {
		t.Fatalf("LoadIdentity: %v", err)
	}
	if !bytes.Equal(got.Keypair.Private, want[:32]) || !bytes.Equal(got.Keypair.Public, want[32:]) {
		t.Fatal("migrated identity does not match the legacy keypair")
	}

	dest := filepath.Join(newDir, IdentityFile)
	raw, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("read migrated identity: %v", err)
	}
	if !bytes.Equal(raw, want) {
		t.Fatal("migrated file content differs from the legacy file")
	}
	// The migration copies rather than moves, so a failed upgrade cannot destroy the original.
	if _, err := os.Stat(legacyPath); err != nil {
		t.Fatalf("legacy identity must be preserved: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(dest)
		if err != nil {
			t.Fatalf("stat migrated identity: %v", err)
		}
		if perm := fi.Mode().Perm(); perm != 0600 {
			t.Fatalf("migrated identity perm = %04o, want 0600", perm)
		}
	}
}

func TestMigrateLegacyIdentityDoesNotOverwriteExisting(t *testing.T) {
	newDir, legacyHome := isolateIdentityDirs(t)
	existing := identityBytes(2)
	if err := os.WriteFile(filepath.Join(newDir, IdentityFile), existing, 0600); err != nil {
		t.Fatalf("seed store identity: %v", err)
	}
	writeLegacyIdentity(t, legacyHome, identityBytes(9))

	got, err := LoadIdentity()
	if err != nil {
		t.Fatalf("LoadIdentity: %v", err)
	}
	if !bytes.Equal(got.Keypair.Private, existing[:32]) {
		t.Fatal("existing store identity was overwritten by the legacy one")
	}
}

func TestMigrateLegacyIdentityWithoutLegacyFileIsNoop(t *testing.T) {
	newDir, _ := isolateIdentityDirs(t)
	if err := migrateLegacyIdentity(); err != nil {
		t.Fatalf("migrateLegacyIdentity with no legacy file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(newDir, IdentityFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no identity should exist yet, stat err = %v", err)
	}
}

func TestLoadIdentityFailsClosedWhenStoreIsUnusable(t *testing.T) {
	home := t.TempDir()
	blocker := filepath.Join(home, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatalf("create blocker file: %v", err)
	}
	// The data root is a regular file, so nothing beneath it (the identity path) can be read or created.
	t.Setenv("VIALYNC_DATA_DIR", blocker)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())

	if _, err := LoadIdentity(); !errors.Is(err, ErrIdentityUnreadable) {
		t.Fatalf("LoadIdentity error = %v, want ErrIdentityUnreadable", err)
	}
}

func TestLoadIdentityRejectsCorruptMigratedIdentity(t *testing.T) {
	_, legacyHome := isolateIdentityDirs(t)
	writeLegacyIdentity(t, legacyHome, []byte("short"))

	if _, err := LoadIdentity(); !errors.Is(err, ErrIdentityCorrupt) {
		t.Fatalf("LoadIdentity error = %v, want ErrIdentityCorrupt", err)
	}
}

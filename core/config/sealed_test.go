package config

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hust-lai/vialync/core/secret"
	"github.com/hust-lai/vialync/core/transport"
)

type configTestProtector struct{ key byte }

func (p configTestProtector) Seal(plain []byte, purpose string) ([]byte, error) {
	out := append([]byte(purpose+"\x00"), plain...)
	for i := len(purpose) + 1; i < len(out); i++ {
		out[i] ^= p.key
	}
	return out, nil
}

func (p configTestProtector) Open(env []byte, purpose string) ([]byte, error) {
	prefix := []byte(purpose + "\x00")
	if !bytes.HasPrefix(env, prefix) {
		return nil, errors.New("purpose mismatch")
	}
	out := append([]byte{}, env[len(prefix):]...)
	for i := range out {
		out[i] ^= p.key
	}
	return out, nil
}

// ANDROID-P3-01: secrets.yaml is sealed on write; legacy plaintext migrates on load; a missing or
// wrong protector fails closed instead of treating credentials as absent.
func TestSecretsSealedAndMigrated(t *testing.T) {
	home := t.TempDir()
	if runtime.GOOS == "windows" {
		t.Setenv("ProgramData", home)
	} else {
		// The Linux machine root is hard-wired to /var/lib/vialync, which a non-root `go test` (CI)
		// cannot create; VIALYNC_DATA_DIR switches it off so the home redirect below takes effect.
		t.Setenv("VIALYNC_DATA_DIR", home)
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
	}
	secret.SetProtector(configTestProtector{key: 0x42})
	defer secret.SetProtector(nil)

	cfg := Default()
	cfg.Token = "sealed-token-value"
	cfg.DeviceKeys = map[string]string{"dev": "sealed-access-key"}
	if err := cfg.Save(); err != nil {
		t.Fatalf("save: %v", err)
	}
	sp, err := SecretsFilePath()
	if err != nil {
		t.Fatalf("secrets path: %v", err)
	}
	raw, err := os.ReadFile(sp)
	if err != nil {
		t.Fatalf("read secrets: %v", err)
	}
	if !secret.IsSealed(raw) || strings.Contains(string(raw), "sealed-token-value") {
		t.Fatalf("secrets.yaml must be sealed: %q", raw)
	}

	loaded, err := Load()
	if err != nil || loaded.Token != "sealed-token-value" || loaded.DeviceKeys["dev"] != "sealed-access-key" {
		t.Fatalf("load sealed: err=%v token=%q", err, loaded.Token)
	}

	// Legacy plaintext migrates in place and keeps the values.
	secret.SetProtector(nil)
	dir, _ := transport.MachineConfigDataDir()
	plainPath := filepath.Join(dir, "secrets.yaml")
	if err := os.WriteFile(plainPath, []byte("token: legacy-token\ndevice_keys:\n  dev: legacy-key\n"), 0600); err != nil {
		t.Fatalf("write legacy: %v", err)
	}
	secret.SetProtector(configTestProtector{key: 0x42})
	loaded, err = Load()
	if err != nil || loaded.Token != "legacy-token" {
		t.Fatalf("legacy load: err=%v token=%q", err, loaded.Token)
	}
	migrated, _ := os.ReadFile(plainPath)
	if !secret.IsSealed(migrated) {
		t.Fatal("legacy secrets must be sealed after load")
	}

	// Sealed state without the key (or with a different key) is a hard failure.
	secret.SetProtector(nil)
	if _, err := Load(); !errors.Is(err, ErrSecretsCorrupt) && !errors.Is(err, ErrSecretsUnreadable) {
		t.Fatalf("sealed without protector must fail closed, got %v", err)
	}
	secret.SetProtector(configTestProtector{key: 0x99})
	if _, err := Load(); !errors.Is(err, ErrSecretsCorrupt) {
		t.Fatalf("wrong protector must fail corrupt, got %v", err)
	}
}

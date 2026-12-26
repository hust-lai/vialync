package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hust-lai/vialync/core/transport"
)

// TestSecretsSplit guards P1-6: the login token and device Access Keys must live in secrets.yaml (0600),
// never in the possibly world-readable config.yaml.
func TestSecretsSplit(t *testing.T) {
	home := t.TempDir()
	// Keep the test fully hermetic: on Windows the config lives under %ProgramData%\Vialync (machine mode),
	// everywhere else under the user's home. Both must be redirected into the temp dir; the Linux machine
	// root (/var/lib/vialync) is only writable as root, so it is switched off via VIALYNC_DATA_DIR.
	if runtime.GOOS == "windows" {
		t.Setenv("ProgramData", home)
	} else {
		t.Setenv("VIALYNC_DATA_DIR", home)
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
	}

	cfg := Default()
	cfg.Token = "secret-token-value"
	cfg.DeviceKeys = map[string]string{"123456789": "device-access-key"}
	cfg.ConfigReadable = true
	if err := cfg.Save(); err != nil {
		t.Fatalf("save: %v", err)
	}

	dir, err := transport.MachineConfigDataDir()
	if err != nil {
		t.Fatalf("config dir: %v", err)
	}
	cfgData, err := os.ReadFile(filepath.Join(dir, "config.yaml"))
	if err != nil {
		t.Fatalf("read config.yaml: %v", err)
	}
	if strings.Contains(string(cfgData), "secret-token-value") || strings.Contains(string(cfgData), "device-access-key") {
		t.Fatalf("credentials leaked into config.yaml:\n%s", cfgData)
	}

	secData, err := os.ReadFile(filepath.Join(dir, "secrets.yaml"))
	if err != nil {
		t.Fatalf("read secrets.yaml: %v", err)
	}
	if !strings.Contains(string(secData), "secret-token-value") {
		t.Fatalf("token missing from secrets.yaml:\n%s", secData)
	}

	loaded, err := Load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if loaded.Token != "secret-token-value" {
		t.Fatalf("token = %q, want the saved value", loaded.Token)
	}
	if loaded.DeviceKeys["123456789"] != "device-access-key" {
		t.Fatalf("device key = %q, want the saved value", loaded.DeviceKeys["123456789"])
	}
}

// TestLegacyInlineCredentialsMigrated guards the P1-6 residual: a pre-split config.yaml that still carries
// token/device_keys inline must be migrated on the first Load — secrets.yaml gets the credentials and the
// config file is rewritten without them.
func TestLegacyInlineCredentialsMigrated(t *testing.T) {
	home := t.TempDir()
	if runtime.GOOS == "windows" {
		t.Setenv("ProgramData", home)
	} else {
		t.Setenv("VIALYNC_DATA_DIR", home)
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
	}

	dir, err := transport.MachineConfigDataDir()
	if err != nil {
		t.Fatalf("config dir: %v", err)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	legacy := "token: legacy-token\ndevice_keys:\n  123456789: legacy-key\ncontrol_plane: vialync.cn:4242\n"
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(legacy), 0644); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}

	loaded, err := Load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if loaded.Token != "legacy-token" || loaded.DeviceKeys["123456789"] != "legacy-key" {
		t.Fatalf("legacy credentials not loaded: token=%q keys=%v", loaded.Token, loaded.DeviceKeys)
	}

	cfgData, err := os.ReadFile(filepath.Join(dir, "config.yaml"))
	if err != nil {
		t.Fatalf("read migrated config: %v", err)
	}
	if strings.Contains(string(cfgData), "legacy-token") || strings.Contains(string(cfgData), "legacy-key") {
		t.Fatalf("credentials still inline after migration:\n%s", cfgData)
	}
	secData, err := os.ReadFile(filepath.Join(dir, "secrets.yaml"))
	if err != nil {
		t.Fatalf("read secrets.yaml: %v", err)
	}
	if !strings.Contains(string(secData), "legacy-token") || !strings.Contains(string(secData), "legacy-key") {
		t.Fatalf("credentials missing from secrets.yaml:\n%s", secData)
	}
}

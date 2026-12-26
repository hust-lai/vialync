package agent

import (
	"testing"

	"github.com/hust-lai/vialync/core/config"
)

func TestMergeTrayFileStateUpdatesOnlyFileMenuFields(t *testing.T) {
	on := true
	off := false
	cfg := config.Default()
	cfg.Token = "must-not-be-copied"
	cfg.DeviceKeys = map[string]string{"444444444": "secret"}
	cfg.Devices = map[string]string{"laptop": "444444444"}
	cfg.FileReadAll = &off
	cfg.FileWriteEnabled = &off
	cfg.PowerControlEnabled = false

	state := &trayFileState{
		FileReadAll:         &on,
		FileWriteEnabled:    &on,
		FileUploadDir:       "/home/devel/Downloads/Vialync",
		FileRoots:           []config.FileRoot{{RootID: "probe", Path: "/tmp/probe", ReadWrite: true}},
		FileTrashDisabled:   &off,
		PowerControlEnabled: true,
	}
	merged := mergeTrayFileState(cfg, state)
	if !merged.FileReadAllEnabled() || !merged.FileWriteEnabledOn() {
		t.Fatal("daemon read/write switches were not applied")
	}
	if merged.FileUploadDir != state.FileUploadDir || len(merged.FileRoots) != 1 || !merged.PowerControlEnabled {
		t.Fatalf("file menu state not applied: %+v", merged)
	}
	if merged.FileTrashOff() {
		t.Fatal("trash state was not applied")
	}
	if merged.Token != cfg.Token || len(merged.DeviceKeys) != 1 || merged.Devices["laptop"] != "444444444" {
		t.Fatal("merge must preserve unrelated local fields, not replace the whole config")
	}
	if cfg.FileReadAllEnabled() || cfg.FileWriteEnabledOn() || cfg.PowerControlEnabled {
		t.Fatal("merge mutated the original fallback config")
	}
}

func TestStateKeyChangesWithDaemonMergedSwitches(t *testing.T) {
	on, off := true, false
	base := &config.Config{FileReadAll: &off, FileWriteEnabled: &off}
	enabled := mergeTrayFileState(base, &trayFileState{FileReadAll: &on, FileWriteEnabled: &on})
	if stateKey(nil, true, base) == stateKey(nil, true, enabled) {
		t.Fatal("tray state key must change when daemon file switches change")
	}
}

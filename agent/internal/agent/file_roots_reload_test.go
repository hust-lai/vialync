// file_roots_reload_test.go hot-reload of the authorized browse roots: capability flips and inbox preservation.

package agent

import (
	"testing"

	"github.com/hust-lai/vialync/core/config"
)

// TestReloadFileRootsCapabilities covers the `vialync files allow/deny` effect on a RUNNING agent: file.ro
// appears as soon as a root is authorized, survives the next reload, and disappears when it is revoked —
// while the inbox (a separate, already-enabled capability) stays advertised throughout.
func TestReloadFileRootsCapabilities(t *testing.T) {
	t.Setenv("VIALYNC_DATA_DIR", t.TempDir())
	ConfigureFileService(FileServiceConfig{Enabled: true}) // inbox only, no roots
	t.Cleanup(func() { ConfigureFileService(FileServiceConfig{}) })

	if hasCapability(Capabilities(), CapabilityFileRO) {
		t.Fatal("file.ro advertised with no authorized root")
	}
	if !hasCapability(Capabilities(), CapabilityInboxWrite) {
		t.Fatal("inbox.write not advertised for an enabled inbox")
	}

	dir := t.TempDir()
	ReloadFileRoots([]FileRootConfig{{
		RootID:      config.DeriveFileRootID(dir),
		Path:        dir,
		DisplayName: "docs",
	}}, false, 0, nil, false)
	if !hasCapability(Capabilities(), CapabilityFileRO) {
		t.Fatal("file.ro not advertised after ReloadFileRoots")
	}
	if !hasCapability(Capabilities(), CapabilityInboxWrite) {
		t.Fatal("inbox.write lost after ReloadFileRoots")
	}
	svc := currentFileService()
	if svc == nil || len(svc.roots) != 1 || svc.dir == "" {
		t.Fatalf("snapshot after reload = %+v, want 1 root with the inbox preserved", svc)
	}

	ReloadFileRoots(nil, false, 0, nil, false) // `vialync files deny` on the last root
	if hasCapability(Capabilities(), CapabilityFileRO) {
		t.Fatal("file.ro still advertised after the root was revoked")
	}
	if !FileServiceEnabled() || !hasCapability(Capabilities(), CapabilityInboxWrite) {
		t.Fatal("revoking the last root must not disable the inbox")
	}
}

// TestReloadFileRootsWithoutInboxClearsService: with no inbox, revoking the last root turns the file service
// off entirely, so the agent stops advertising any file capability.
func TestReloadFileRootsWithoutInboxClearsService(t *testing.T) {
	t.Setenv("VIALYNC_DATA_DIR", t.TempDir())
	ConfigureFileService(FileServiceConfig{})
	t.Cleanup(func() { ConfigureFileService(FileServiceConfig{}) })

	ReloadFileRoots([]FileRootConfig{{Path: t.TempDir()}}, false, 0, nil, false)
	if !FileServiceEnabled() {
		t.Fatal("file service disabled after authorizing a root")
	}
	ReloadFileRoots(nil, false, 0, nil, false)
	if FileServiceEnabled() {
		t.Fatal("file service still enabled after the last root was revoked (no inbox)")
	}
}

func TestFileRootsFingerprint(t *testing.T) {
	if got := fileRootsFingerprint(nil); got != "" {
		t.Fatalf("fingerprint of an empty list = %q, want empty", got)
	}
	a := []config.FileRoot{{RootID: "root-1", Path: "/a", DisplayName: "A"}}
	same := []config.FileRoot{{RootID: "root-1", Path: "/a", DisplayName: "A"}}
	renamed := []config.FileRoot{{RootID: "root-1", Path: "/a", DisplayName: "B"}}
	writable := []config.FileRoot{{RootID: "root-1", Path: "/a", DisplayName: "A", ReadWrite: true}}
	if fileRootsFingerprint(a) != fileRootsFingerprint(same) {
		t.Fatal("identical root lists produced different fingerprints")
	}
	if fileRootsFingerprint(a) == fileRootsFingerprint(renamed) {
		t.Fatal("a renamed root must change the fingerprint (the menu row label changes)")
	}
	if fileRootsFingerprint(a) == fileRootsFingerprint(writable) {
		t.Fatal("a read/write mode change must change the fingerprint (otherwise --rw would not hot-reload)")
	}
}

// TestReloadFileRootsAppliesReadRate covers a `file_read_rate` edit on a running agent: the next file session
// takes the new cap instead of the one captured at startup, including when the reload leaves only the inbox.
func TestReloadFileRootsAppliesReadRate(t *testing.T) {
	t.Setenv("VIALYNC_DATA_DIR", t.TempDir())
	ConfigureFileService(FileServiceConfig{
		Enabled:  true,
		Roots:    []FileRootConfig{{Path: t.TempDir()}},
		ReadRate: 100,
	})
	t.Cleanup(func() { ConfigureFileService(FileServiceConfig{}) })

	if svc := currentFileService(); svc == nil || svc.readRate != 100 {
		t.Fatalf("initial snapshot = %+v, want read rate 100", svc)
	}
	ReloadFileRoots([]FileRootConfig{{Path: t.TempDir()}}, false, 4096, nil, false)
	svc := currentFileService()
	if svc == nil || svc.readRate != 4096 || len(svc.roots) != 1 {
		t.Fatalf("after reload = %+v, want read rate 4096 and one root", svc)
	}
	// Revoking the last root keeps the inbox, and the rate must survive that swap as well.
	ReloadFileRoots(nil, false, 8192, nil, false)
	svc = currentFileService()
	if svc == nil || svc.readRate != 8192 || svc.dir == "" {
		t.Fatalf("after revoking the last root = %+v, want read rate 8192 with the inbox", svc)
	}
}

// TestReloadFileRootsAppliesTrashSetting covers `vialync files trash on/off` on a running agent: the
// device-wide recycle-bin switch is part of the reloaded snapshot, not frozen at startup.
func TestReloadFileRootsAppliesTrashSetting(t *testing.T) {
	t.Setenv("VIALYNC_DATA_DIR", t.TempDir())
	ConfigureFileService(FileServiceConfig{Roots: []FileRootConfig{{Path: t.TempDir(), Writable: true}}})
	t.Cleanup(func() { ConfigureFileService(FileServiceConfig{}) })

	if svc := currentFileService(); svc == nil || svc.trashDisabled {
		t.Fatalf("initial snapshot = %+v, want trash enabled", svc)
	}
	ReloadFileRoots([]FileRootConfig{{Path: t.TempDir(), Writable: true}}, true, 0, nil, false)
	if svc := currentFileService(); svc == nil || !svc.trashDisabled || len(svc.roots) != 1 {
		t.Fatalf("after reload = %+v, want trash disabled and one root", svc)
	}
}

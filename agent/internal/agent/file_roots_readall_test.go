// file_roots_readall_test.go the automatic read-all roots (file_read_all) and their merge with file_roots.

package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hust-lai/vialync/core/config"
)

// TestFileReadAllOptIn pins the opt-in default: an absent key (or a nil config) means OFF, so a fresh install or a
// hand-written config never exposes the machine's disks to every bound controller. Only an explicit
// `file_read_all: true` enables the automatic roots. The upload folder follows the same rule.
func TestFileReadAllOptIn(t *testing.T) {
	if config.Default().FileReadAllEnabled() {
		t.Fatal("file_read_all must default to off (opt-in)")
	}
	if config.Default().FileWriteEnabledOn() {
		t.Fatal("file_write_enabled must default to off (opt-in)")
	}
	var nilCfg *config.Config
	if nilCfg.FileReadAllEnabled() || nilCfg.FileWriteEnabledOn() {
		t.Fatal("a nil config must default to read-all off and upload off")
	}
	off := false
	cfg := config.Default()
	cfg.FileReadAll = &off
	if cfg.FileReadAllEnabled() {
		t.Fatal("file_read_all: false must disable the automatic roots")
	}
	on := true
	cfg.FileReadAll = &on
	cfg.FileWriteEnabled = &on
	if !cfg.FileReadAllEnabled() || !cfg.FileWriteEnabledOn() {
		t.Fatal("explicit true must enable the automatic roots and the upload folder")
	}
}

// TestFileRootConfigsOptInByDefault guards the security default: with no explicit opt-in, NOTHING is generated —
// no disk root, no auto upload folder. A device authorizes roots only through explicit configuration.
func TestFileRootConfigsOptInByDefault(t *testing.T) {
	home := t.TempDir()
	if got := FileRootConfigs(nil, home); len(got) != 0 {
		t.Fatalf("nil config must generate no roots, got %+v", got)
	}
	if got := FileRootConfigs(&config.Config{}, home); len(got) != 0 {
		t.Fatalf("config without file_read_all/file_write_enabled must generate no roots, got %+v", got)
	}
	// Explicit roots are still served without either switch.
	dir := t.TempDir()
	got := FileRootConfigs(&config.Config{FileRoots: []config.FileRoot{{RootID: "docs", Path: dir}}}, home)
	if len(got) != 1 || got[0].RootID != "docs" || got[0].Writable {
		t.Fatalf("explicit root = %+v, want exactly the read-only docs entry", got)
	}
}

// TestFileRootConfigsReadAllExplicit: with read-all explicitly enabled and no explicit file_roots, the generated
// roots cover the platform's disks (Windows) or "/" plus the home directory (Unix), and all are read-only.
func TestFileRootConfigsReadAllExplicit(t *testing.T) {
	// home="" suppresses the automatic upload folder, leaving only the platform read-all roots here.
	on := true
	roots := FileRootConfigs(&config.Config{FileReadAll: &on}, "")
	if len(roots) == 0 {
		t.Fatal("read-all generated no roots")
	}
	for _, r := range roots {
		if r.Writable {
			t.Errorf("generated root %+v must be read-only", r)
		}
		if strings.TrimSpace(r.RootID) == "" || strings.TrimSpace(r.Path) == "" {
			t.Errorf("generated root %+v needs an id and a path", r)
		}
	}
	if runtime.GOOS == "windows" {
		for _, r := range roots {
			if len(r.RootID) != 1 || r.RootID != strings.ToLower(r.RootID) {
				t.Errorf("window drive root id = %q, want one lowercase letter", r.RootID)
			}
			if !strings.HasSuffix(r.Path, `:\`) {
				t.Errorf("window drive root path = %q, want a drive root", r.Path)
			}
		}
		return
	}
	if roots[0].RootID != "root" || roots[0].Path != "/" {
		t.Errorf("first unix read-all root = %+v, want the / root", roots[0])
	}
}

// TestFileRootConfigsReadAllDisabled: the two switches are independent. `file_read_all: false` drops every
// automatic browse root; the single upload folder only appears when write is explicitly enabled, because writing
// does not require reading but must still be opted into.
func TestFileRootConfigsReadAllDisabled(t *testing.T) {
	dir := t.TempDir()
	home := t.TempDir()
	off := false
	on := true
	explicit := []config.FileRoot{{RootID: "docs", Path: dir, DisplayName: "Docs", ReadWrite: true}}

	// Read off, write unset (off): only the explicit entry remains.
	got := FileRootConfigs(&config.Config{FileRoots: explicit, FileReadAll: &off}, home)
	if len(got) != 1 || got[0].RootID != "docs" || got[0].Path != dir || !got[0].Writable || got[0].DisplayName != "Docs" {
		t.Fatalf("roots = %+v, want exactly the explicit entry", got)
	}

	// Read off, write explicitly on: the upload folder is served alongside the explicit entry.
	got = FileRootConfigs(&config.Config{FileRoots: explicit, FileReadAll: &off, FileWriteEnabled: &on}, home)
	if len(got) != 2 {
		t.Fatalf("roots = %+v, want the explicit entry plus the upload folder", got)
	}
	if got[1].RootID != uploadRootID || got[1].Path != defaultUploadRoot(home) || !got[1].Writable {
		t.Errorf("auto root = %+v, want the writable upload folder", got[1])
	}
	// Read off and write off: nothing generated at all (a device that authorized nothing).
	if len(FileRootConfigs(&config.Config{FileReadAll: &off, FileWriteEnabled: &off}, home)) != 0 {
		t.Error("read-all and write both off with no explicit roots must generate nothing")
	}
}

// TestFileRootConfigsWriteDisabled: `file_write_enabled: false` removes the upload folder while read-all still
// generates its read-only roots.
func TestFileRootConfigsWriteDisabled(t *testing.T) {
	home := t.TempDir()
	off := false
	on := true
	got := FileRootConfigs(&config.Config{FileReadAll: &on, FileWriteEnabled: &off}, home)
	if len(got) == 0 {
		t.Fatal("read-all must still generate roots while write is off")
	}
	for _, r := range got {
		if r.Writable {
			t.Errorf("root %+v must be read-only: write is off", r)
		}
	}
}

// TestMergeFileRootConfigsDedup: the explicit entries come first and win, a path that already appeared is dropped
// from the generated list, and a root id that already appeared is kept at its FIRST definition.
func TestMergeFileRootConfigsDedup(t *testing.T) {
	dir := t.TempDir()
	explicit := []FileRootConfig{
		{RootID: "mine", Path: dir, DisplayName: "Mine", Writable: true},
	}
	auto := []FileRootConfig{
		{RootID: "auto", Path: dir, DisplayName: "Auto"},                       // same path: dropped, so "mine" keeps write access
		{RootID: "mine", Path: filepath.Join(dir, "x"), DisplayName: "Dup id"}, // same id: dropped
		{RootID: "d", Path: filepath.Join(dir, "y"), DisplayName: "D 盘"},
	}
	got := mergeFileRootConfigs(explicit, auto)
	if len(got) != 2 {
		t.Fatalf("merged = %+v, want the explicit root plus the one generated root", got)
	}
	if got[0].RootID != "mine" || !got[0].Writable || got[0].Path != dir {
		t.Errorf("merged[0] = %+v, want the explicit root unchanged (write access preserved)", got[0])
	}
	if got[1].RootID != "d" || got[1].Writable {
		t.Errorf("merged[1] = %+v, want the generated read-only d root", got[1])
	}
}

// TestMergeFileRootConfigsNoAuto returns the explicit list untouched when nothing was generated, so a
// `file_read_all: false` device behaves exactly like before this feature existed.
func TestMergeFileRootConfigsNoAuto(t *testing.T) {
	explicit := []FileRootConfig{{RootID: "docs", Path: t.TempDir()}}
	got := mergeFileRootConfigs(explicit, nil)
	if len(got) != len(explicit) {
		t.Fatalf("merged = %+v, want the explicit list", got)
	}
}

// TestAutoWritableRoots pins the single automatic upload folder: <home>/Downloads/Vialync, writable and
// flagged AutoUpload so the user-context worker re-resolves it against the real user's home.
func TestAutoWritableRoots(t *testing.T) {
	home := t.TempDir()
	got := autoWritableRoots(home, "")
	if len(got) != 1 {
		t.Fatalf("autoWritableRoots = %+v, want exactly the upload folder", got)
	}
	want := filepath.Join(home, "Downloads", uploadRootName)
	r := got[0]
	if r.RootID != uploadRootID || r.Path != want || r.DisplayName != uploadRootName || !r.Writable || !r.AutoUpload || !r.FromHome {
		t.Errorf("autoWritableRoots[0] = %+v, want id=%s path=%s writable+auto+from-home", r, uploadRootID, want)
	}
	if autoWritableRoots("", "") != nil {
		t.Error("an empty home must generate no writable roots")
	}
	if p := defaultUploadRoot(""); p != "" {
		t.Errorf("defaultUploadRoot(\"\") = %q, want empty", p)
	}
}

// TestResolveAutoUploadRoots covers the worker handoff: the privileged agent's root carries its own (root/
// SYSTEM) path, and the worker substitutes the logged-in user's folder and creates it before opening.
func TestResolveAutoUploadRoots(t *testing.T) {
	home := t.TempDir()
	cfgs := []FileRootConfig{{
		RootID: uploadRootID, Path: filepath.Join(home, "..", "agent-home", "Downloads", uploadRootName),
		DisplayName: uploadRootName, Writable: true, AutoUpload: true, FromHome: true,
	}}
	cfgs = resolveAutoUploadRoots(cfgs, home)
	want := filepath.Join(home, "Downloads", uploadRootName)
	if cfgs[0].Path != want {
		t.Fatalf("resolved path = %q, want %q", cfgs[0].Path, want)
	}
	if st, err := os.Stat(want); err != nil || !st.IsDir() {
		t.Fatalf("upload folder was not created: %v", err)
	}
	// The agent-side resolution must NOT skip an AutoUpload entry even when its own path does not exist,
	// otherwise the entry would never reach the worker.
	missing := []FileRootConfig{{RootID: uploadRootID, Path: filepath.Join(home, "nope"), Writable: true, AutoUpload: true}}
	roots := resolveFileRoots(missing)
	if len(roots) != 1 || roots[0].id != uploadRootID || roots[0].readOnly {
		t.Errorf("unresolved auto upload root = %+v, want it kept writable for the worker handoff", roots)
	}
	// The flag must survive the frame conversion, otherwise the worker would open the agent's root/SYSTEM folder.
	if cfgs := rootConfigsOf(roots); len(cfgs) != 1 || !cfgs[0].AutoUpload || !cfgs[0].Writable {
		t.Errorf("worker init roots = %+v, want auto_upload and writable preserved", cfgs)
	}
}

// TestUploadRootOverride: the user may move the single upload folder (config file_upload_dir), but there is still
// exactly one root. `~/...` stays home-anchored so the worker re-expands it in the logged-in account; an absolute
// path is kept verbatim and created on demand.
func TestUploadRootOverride(t *testing.T) {
	home := t.TempDir()
	abs := filepath.Join(t.TempDir(), "PhoneDrop")
	r := autoWritableRoots(home, abs)
	if len(r) != 1 || r[0].Path != abs || r[0].FromHome || r[0].DisplayName != "PhoneDrop" || !r[0].Writable {
		t.Fatalf("custom upload root = %+v, want the absolute path verbatim and still writable", r)
	}
	r = autoWritableRoots(home, "~/Pictures/Drop")
	if len(r) != 1 || r[0].Path != filepath.Join(home, "Pictures", "Drop") || !r[0].FromHome {
		t.Fatalf("home-relative upload root = %+v, want it anchored at the worker's home", r)
	}
	// The agent's path is under ITS home (root here); the worker must re-anchor the same suffix under the login
	// user's home — not silently fall back to Downloads/Vialync.
	agentHome := t.TempDir()
	moved := resolveAutoUploadRoots(autoWritableRoots(agentHome, "~/Pictures/Drop"), home)
	wantMoved := filepath.Join(home, "Pictures", "Drop")
	if len(moved) != 1 || moved[0].Path != wantMoved {
		t.Fatalf("worker re-anchored %q, want %q", moved[0].Path, wantMoved)
	}
	if st, err := os.Stat(wantMoved); err != nil || !st.IsDir() {
		t.Fatalf("re-anchored override folder was not created: %v", err)
	}
	// The worker keeps an absolute override and creates the folder under its own account.
	cfgs := resolveAutoUploadRoots([]FileRootConfig{{
		RootID: uploadRootID, Path: abs, DisplayName: "PhoneDrop", Writable: true, AutoUpload: true,
	}}, home)
	if cfgs[0].Path != abs {
		t.Fatalf("worker rewrote an absolute override to %q, want %q", cfgs[0].Path, abs)
	}
	if st, err := os.Stat(abs); err != nil || !st.IsDir() {
		t.Fatalf("override folder was not created: %v", err)
	}
}

// TestEffectiveFileRoots pins the display view shared by the tray menu and `vialync files list`: the single
// default upload folder is marked automatic, an explicit read-only entry on the same path is reported as an
// override of that default, and a writable root nested inside another writable root is clamped exactly like
// resolveFileRoots does.
func TestEffectiveFileRoots(t *testing.T) {
	home := t.TempDir()
	on := true

	var writable []EffectiveFileRoot
	for _, r := range effectiveFileRoots(&config.Config{FileWriteEnabled: &on}, home) {
		if r.Writable {
			writable = append(writable, r)
		}
	}
	if len(writable) != 1 {
		t.Fatalf("default writable roots = %+v, want exactly the upload folder", writable)
	}
	only := writable[0]
	if !only.Auto || only.Override || only.RootID != uploadRootID || only.Path != defaultUploadRoot(home) {
		t.Errorf("default writable root = %+v, want the automatic Vialync upload folder", only)
	}

	pinned := defaultUploadRoot(home)
	cfg := &config.Config{
		FileWriteEnabled: &on,
		FileRoots:        []config.FileRoot{{RootID: "my-ro", Path: pinned, DisplayName: "下载（只读）"}},
	}
	var sawOverride bool
	for _, r := range effectiveFileRoots(cfg, home) {
		if r.Path != pinned {
			continue
		}
		if r.Writable || !r.Override || r.RootID != "my-ro" {
			t.Errorf("pinned root = %+v, want a read-only override of the default", r)
		}
		sawOverride = true
	}
	if !sawOverride {
		t.Error("the explicit read-only entry on a default writable folder disappeared")
	}

	// A writable root containing another writable root keeps only the outer one writable.
	outer := &config.Config{FileRoots: []config.FileRoot{{RootID: "home", Path: home, ReadWrite: true}}}
	for _, r := range effectiveFileRoots(outer, home) {
		if r.Writable && r.Path != home {
			t.Errorf("nested root %+v must be clamped to read-only", r)
		}
	}

	// Read off does not mean "no writable root": the upload folder is independent, so the explicit writable entry
	// and the automatic upload folder are both served.
	off := false
	cfgOff := &config.Config{
		FileReadAll:      &off,
		FileWriteEnabled: &on,
		FileRoots:        []config.FileRoot{{RootID: "docs", Path: t.TempDir(), ReadWrite: true}},
	}
	got := effectiveFileRoots(cfgOff, home)
	if len(got) != 2 {
		t.Fatalf("read-all off roots = %+v, want the explicit entry plus the upload folder", got)
	}
	if got[0].RootID != "docs" || !got[0].Writable {
		t.Errorf("explicit writable root = %+v", got[0])
	}
	if got[1].RootID != uploadRootID || !got[1].Writable || !got[1].Auto {
		t.Errorf("auto root = %+v, want the automatic upload folder", got[1])
	}

	// Write off: no automatic writable root at all, only the (explicitly enabled) read-all ones.
	writeOff := &config.Config{FileReadAll: &on, FileWriteEnabled: &off}
	for _, r := range effectiveFileRoots(writeOff, home) {
		if r.Writable {
			t.Errorf("root %+v must be read-only: write is off", r)
		}
	}
}

// TestFileRootConfigsMergeWritable: with read-all on, the explicit roots stay first, the single automatic
// upload folder follows, and an explicit root wins over the generated one for the same path/id (so an explicit
// read-only entry on the upload folder is not turned writable behind the operator's back).
func TestFileRootConfigsMergeWritable(t *testing.T) {
	home := t.TempDir()
	docs := t.TempDir()
	explicit := []config.FileRoot{
		{RootID: "docs", Path: docs, DisplayName: "Docs"},
		{RootID: uploadRootID, Path: defaultUploadRoot(home), DisplayName: "我的上传"},
	}
	on := true
	got := FileRootConfigs(&config.Config{FileReadAll: &on, FileRoots: explicit}, home)
	// Read-all also appends the platform's read-only roots (drives on Windows, "/" + home on Unix), so count the
	// explicit entries only by their position: they must stay first in config order.
	if len(got) < len(explicit) || got[0].RootID != "docs" || got[0].Path != docs {
		t.Fatalf("roots = %+v, want the two explicit roots first", got)
	}
	if got[1].RootID != uploadRootID || got[1].Path != defaultUploadRoot(home) ||
		got[1].DisplayName != "我的上传" || got[1].Writable || got[1].AutoUpload {
		t.Errorf("merged[1] = %+v, want the explicit read-only upload entry", got[1])
	}
	for _, r := range got {
		if r.Writable {
			t.Errorf("root %+v must stay read-only: the operator pinned it", r)
		}
	}
	off := false
	if len(FileRootConfigs(&config.Config{FileRoots: explicit, FileReadAll: &off}, home)) != len(explicit) {
		t.Error("read-all off must keep exactly the explicit roots, writable folders included")
	}
}

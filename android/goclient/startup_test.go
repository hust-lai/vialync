// startup_test.go covers ANDROID-P1-12: damaged state must degrade into a login/fault state, never a crash,
// a silent new identity, or an overwrite of data the app could not read.

package goclient

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/transport"
)

// newClientAt builds a client on dir and fails on error (startup must not fail for damaged state).
func newClientAt(t *testing.T, dir string) *Client {
	t.Helper()
	c, err := NewClient(dir, nil)
	if err != nil {
		t.Fatalf("NewClient(%s): %v", dir, err)
	}
	return c
}

// issueKinds decodes the JSON issue list into kinds for assertions.
func issueKinds(t *testing.T, c *Client) []string {
	t.Helper()
	raw := c.StartupIssuesJSON()
	if raw == "" || raw == "[]" {
		return nil
	}
	// The JSON is a private, tiny array of objects; match the kind field directly to avoid pulling in
	// another decode layer just for the test.
	var kinds []string
	for _, part := range strings.Split(raw, `"kind":"`)[1:] {
		kinds = append(kinds, strings.SplitN(part, `"`, 2)[0])
	}
	return kinds
}

func containsKind(kinds []string, want string) bool {
	for _, k := range kinds {
		if k == want {
			return true
		}
	}
	return false
}

// configPathFor returns <dataDir>/.vialync/config.yaml (what NewClient's env overrides resolve to).
func configPathFor(dir string) string { return filepath.Join(dir, ".vialync", "config.yaml") }

// TestTruncatedConfigIsQuarantinedAndRebuilt pins the config recovery: a corrupt config.yaml is moved aside
// (bytes preserved), defaults are used, and the client starts logged out instead of failing.
func TestTruncatedConfigIsQuarantinedAndRebuilt(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".vialync"), 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := configPathFor(dir)
	if err := os.WriteFile(cfgPath, []byte("control_plane: [unterminated"), 0600); err != nil {
		t.Fatal(err)
	}

	c := newClientAt(t, dir)

	kinds := issueKinds(t, c)
	if !containsKind(kinds, IssueConfigCorrupt) {
		t.Fatalf("issues = %v, want %s", kinds, IssueConfigCorrupt)
	}
	if c.SafeMode() {
		t.Fatal("a recoverable corrupt config must not force safe mode")
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatalf("the corrupt config must be moved aside, stat err = %v", err)
	}
	matches, _ := filepath.Glob(cfgPath + ".corrupt-*")
	if len(matches) != 1 {
		t.Fatalf("quarantine copies = %d, want 1", len(matches))
	}
	if c.IsLoggedIn() {
		t.Fatal("a rebuilt config must not appear logged in")
	}
	if c.IdentityFingerprint() == "" {
		t.Fatal("identity must still load when only the config is damaged")
	}
}

// TestEmptyConfigStartsLoggedOut pins that an empty (but readable) config is a valid empty state, not a fault.
func TestEmptyConfigStartsLoggedOut(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".vialync"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPathFor(dir), nil, 0600); err != nil {
		t.Fatal(err)
	}

	c := newClientAt(t, dir)
	if kinds := issueKinds(t, c); len(kinds) != 0 {
		t.Fatalf("issues = %v, want none for an empty config", kinds)
	}
	if c.IsLoggedIn() || c.SafeMode() {
		t.Fatalf("empty config: loggedIn=%v safeMode=%v, want false/false", c.IsLoggedIn(), c.SafeMode())
	}
}

// TestCorruptForwardsStoreIsQuarantined pins the forward-store recovery: a truncated json is moved aside and
// the store starts empty.
func TestCorruptForwardsStoreIsQuarantined(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".vialync"), 0700); err != nil {
		t.Fatal(err)
	}
	fwdPath := filepath.Join(dir, ".vialync", "forwards.json")
	if err := os.WriteFile(fwdPath, []byte(`{"dev-1": {"device":`), 0600); err != nil {
		t.Fatal(err)
	}

	c := newClientAt(t, dir)

	if kinds := issueKinds(t, c); !containsKind(kinds, IssueForwardsCorrupt) {
		t.Fatalf("issues = %v, want %s", kinds, IssueForwardsCorrupt)
	}
	if len(c.PersistentDevices()) != 0 {
		t.Fatal("a rebuilt forward store must be empty")
	}
	if matches, _ := filepath.Glob(fwdPath + ".corrupt-*"); len(matches) != 1 {
		t.Fatalf("quarantine copies = %d, want 1", len(matches))
	}
}

// TestCorruptIdentityNeverRegenerates pins the hard rule: a damaged identity leaves the client without one,
// blocks every tunnel, and leaves the file bytes untouched so it can still be recovered manually.
func TestCorruptIdentityNeverRegenerates(t *testing.T) {
	dir := t.TempDir()
	// First run generates a real identity.
	_ = newClientAt(t, dir)
	home, err := transport.DataHomeDir()
	if err != nil {
		t.Fatalf("DataHomeDir: %v", err)
	}
	idPath := filepath.Join(home, transport.IdentityFile)
	damaged := []byte("truncated")
	if err := os.WriteFile(idPath, damaged, 0600); err != nil {
		t.Fatalf("damage identity: %v", err)
	}

	c := newClientAt(t, dir)

	if kinds := issueKinds(t, c); !containsKind(kinds, IssueIdentityCorrupt) {
		t.Fatalf("issues = %v, want %s", kinds, IssueIdentityCorrupt)
	}
	if !c.SafeMode() {
		t.Fatal("an unusable identity must force safe mode")
	}
	if got := c.IdentityFingerprint(); got != "" {
		t.Fatalf("fingerprint = %q, want empty while the identity is unusable", got)
	}
	after, err := os.ReadFile(idPath)
	if err != nil {
		t.Fatalf("identity file must still exist: %v", err)
	}
	if string(after) != string(damaged) {
		t.Fatal("a damaged identity must never be replaced or rewritten")
	}
	if n := c.RestorePersistent(); n != 0 {
		t.Fatalf("restorePersistent = %d in safe mode, want 0", n)
	}
}

// TestUnreadableConfigForcesReadOnlySafeMode pins the permission/IO case: the unreadable file is NOT moved or
// overwritten, writes are refused, and no tunnel is attempted.
func TestUnreadableConfigForcesReadOnlySafeMode(t *testing.T) {
	dir := t.TempDir()
	cfgPath := configPathFor(dir)
	// A directory at the config path is unreadable as a file on every supported OS (EISDIR / access denied).
	if err := os.MkdirAll(cfgPath, 0700); err != nil {
		t.Fatal(err)
	}

	c := newClientAt(t, dir)

	if kinds := issueKinds(t, c); !containsKind(kinds, IssueConfigUnreadable) {
		t.Fatalf("issues = %v, want %s", kinds, IssueConfigUnreadable)
	}
	if !c.SafeMode() {
		t.Fatal("an unreadable config must force safe mode")
	}
	if fi, err := os.Stat(cfgPath); err != nil || !fi.IsDir() {
		t.Fatalf("the unreadable path must be left untouched, stat = %v", err)
	}
	if err := c.updateConfig(func(cfg *config.Config) error { return nil }); err == nil {
		t.Fatal("writes must be refused in read-only safe mode")
	}
}

// TestUnreadableForwardsStoreForcesReadOnly pins the same rule for forwards.json.
func TestUnreadableForwardsStoreForcesReadOnly(t *testing.T) {
	dir := t.TempDir()
	fwdPath := filepath.Join(dir, ".vialync", "forwards.json")
	if err := os.MkdirAll(fwdPath, 0700); err != nil {
		t.Fatal(err)
	}

	c := newClientAt(t, dir)
	if kinds := issueKinds(t, c); !containsKind(kinds, IssueForwardsUnreadable) {
		t.Fatalf("issues = %v, want %s", kinds, IssueForwardsUnreadable)
	}
	if !c.SafeMode() {
		t.Fatal("an unreadable forward store must force safe mode")
	}
	if fi, err := os.Stat(fwdPath); err != nil || !fi.IsDir() {
		t.Fatalf("the unreadable path must be left untouched, stat = %v", err)
	}
}

// TestWriteFailureDegradesToReadOnly pins the ENOSPC/permission path: a failed persist flips the client to
// read-only safe mode once (not once per retry), so it stops overwriting state it cannot store.
func TestWriteFailureDegradesToReadOnly(t *testing.T) {
	dir := t.TempDir()
	c := newClientAt(t, dir)
	if c.SafeMode() {
		t.Fatal("a clean startup must not be in safe mode")
	}

	c.noteWriteFailure(&os.PathError{Op: "write", Path: "secrets.yaml", Err: errors.New("no space left on device")})
	c.noteWriteFailure(&os.PathError{Op: "write", Path: "secrets.yaml", Err: errors.New("no space left on device")})

	if !c.SafeMode() {
		t.Fatal("a failed write must force safe mode")
	}
	kinds := issueKinds(t, c)
	count := 0
	for _, k := range kinds {
		if k == IssueWriteFailed {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("write_failed issues = %d, want exactly 1 (no storm)", count)
	}
	if err := c.updateConfig(func(*config.Config) error { return nil }); err == nil {
		t.Fatal("writes must be refused after a persist failure")
	}
}

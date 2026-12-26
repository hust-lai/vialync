package agent

import (
	"testing"
)

func isolateAuthorizationCacheDir(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	// VIALYNC_DATA_DIR disables system-machine mode; HOME/USERPROFILE isolate the per-user .vialync fallback.
	t.Setenv("VIALYNC_DATA_DIR", dir)
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
}

func TestSyncAuthorizationFromAckCachesAndClears(t *testing.T) {
	isolateAuthorizationCacheDir(t)
	if c := LoadAuthorizationCache(); c != nil {
		t.Fatalf("fresh cache = %+v, want nil", c)
	}

	syncAuthorizationFromAck("alice@example.com", 1700000000, true)
	c := LoadAuthorizationCache()
	if c == nil {
		t.Fatal("cache not written after included ack")
	}
	if c.Account != "alice@example.com" || c.AuthorizedAt != 1700000000 {
		t.Fatalf("cache = %+v, want alice@example.com/1700000000", c)
	}
	if c.SyncedAt <= 0 {
		t.Fatalf("SyncedAt = %d, want > 0", c.SyncedAt)
	}

	// An old CP (or transient lookup error) sends authz_included=false: must preserve the existing cache.
	syncAuthorizationFromAck("ignored@example.com", 123, false)
	if c = LoadAuthorizationCache(); c == nil || c.Account != "alice@example.com" || c.AuthorizedAt != 1700000000 {
		t.Fatalf("included=false clobbered cache: %+v", c)
	}

	// An authoritative "unauthorized" ack clears the account but still records a successful sync.
	syncAuthorizationFromAck("", 0, true)
	if c = LoadAuthorizationCache(); c == nil || c.Account != "" || c.AuthorizedAt != 0 || c.SyncedAt <= 0 {
		t.Fatalf("cleared cache = %+v, want empty account with SyncedAt > 0", c)
	}
}

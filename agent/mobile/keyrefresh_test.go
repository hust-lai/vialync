// keyrefresh_test.go covers ANDROID-P1-05: every tunnel surface (upload, path upload, browse, download)
// shares one refresh-and-retry-once policy, so a rotated agent Access Key costs at most one KEY_FETCH and
// one retried open — never a refresh storm and never a permanent "access denied" until an app restart.

package mobile

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/hust-lai/vialync/agent/clientcore"
	"github.com/hust-lai/vialync/core/proto"
)

// scriptedRefresher counts calls and returns a fixed key.
type scriptedRefresher struct {
	calls atomic.Int64
	key   string
}

func (r *scriptedRefresher) RefreshAccessKey(string) string {
	r.calls.Add(1)
	return r.key
}

// withOpener swaps the tunnel opener for the duration of one test.
func withOpener(t *testing.T, fn func(context.Context, clientcore.Options, bool) (*clientcore.Tunnel, error)) {
	t.Helper()
	prev := openTunnelOpener
	openTunnelOpener = fn
	t.Cleanup(func() { openTunnelOpener = prev })
}

// deniedErr is the CP rejection the retry path reacts to.
func deniedErr() error {
	return clientcore.NewReject("会话失败：access denied", proto.ErrorCode_ERR_ACCESS_DENIED)
}

// TestOpenTunnelRetriesOnceWithRefreshedKey pins the happy retry: the stale Key is rejected, one refresh
// happens, and the second open carries the fresh Key.
func TestOpenTunnelRetriesOnceWithRefreshedKey(t *testing.T) {
	var opens atomic.Int64
	var secondKey string
	withOpener(t, func(_ context.Context, opts clientcore.Options, _ bool) (*clientcore.Tunnel, error) {
		if opens.Add(1) == 1 {
			if opts.AccessKey != "stale" {
				t.Errorf("first open key = %q, want stale", opts.AccessKey)
			}
			return nil, deniedErr()
		}
		secondKey = opts.AccessKey
		return &clientcore.Tunnel{Route: "direct"}, nil
	})
	refresher := &scriptedRefresher{key: "fresh"}

	tunnel, err := openTunnel(context.Background(), clientcore.Options{
		DeviceID: "dev-1", AccessKey: "stale",
	}, refresher)
	if err != nil {
		t.Fatalf("openTunnel: %v", err)
	}
	if tunnel == nil {
		t.Fatal("openTunnel returned no tunnel")
	}
	if got := opens.Load(); got != 2 {
		t.Fatalf("opens = %d, want 2 (original + one retry)", got)
	}
	if secondKey != "fresh" {
		t.Fatalf("retry key = %q, want fresh", secondKey)
	}
	if got := refresher.calls.Load(); got != 1 {
		t.Fatalf("refresh calls = %d, want 1", got)
	}
}

// TestOpenTunnelSecondDenialIsTerminal pins "retry once, then stop": a second rejection is returned as-is
// and never triggers another refresh (no loop, no storm).
func TestOpenTunnelSecondDenialIsTerminal(t *testing.T) {
	var opens atomic.Int64
	withOpener(t, func(context.Context, clientcore.Options, bool) (*clientcore.Tunnel, error) {
		opens.Add(1)
		return nil, deniedErr()
	})
	refresher := &scriptedRefresher{key: "fresh"}

	if _, err := openTunnel(context.Background(), clientcore.Options{DeviceID: "dev-1", AccessKey: "stale"}, refresher); err == nil {
		t.Fatal("a second denial must fail the open")
	}
	if got := opens.Load(); got != 2 {
		t.Fatalf("opens = %d, want exactly 2", got)
	}
	if got := refresher.calls.Load(); got != 1 {
		t.Fatalf("refresh calls = %d, want exactly 1", got)
	}
}

// TestOpenTunnelSkipsRefreshInSecurityPasswordMode pins that the password mode never touches the Key path:
// the Access Key is not used for admission there, so refreshing it would only add a CP round-trip.
func TestOpenTunnelSkipsRefreshInSecurityPasswordMode(t *testing.T) {
	var opens atomic.Int64
	withOpener(t, func(context.Context, clientcore.Options, bool) (*clientcore.Tunnel, error) {
		opens.Add(1)
		return nil, deniedErr()
	})
	refresher := &scriptedRefresher{key: "fresh"}

	_, err := openTunnel(context.Background(), clientcore.Options{
		DeviceID:         "dev-1",
		SecurityPassword: &clientcore.SecurityPassword{Plain: "pw"},
	}, refresher)
	if err == nil {
		t.Fatal("a denial must still fail in security-password mode")
	}
	if got := opens.Load(); got != 1 {
		t.Fatalf("opens = %d, want 1 (no retry)", got)
	}
	if got := refresher.calls.Load(); got != 0 {
		t.Fatalf("refresh calls = %d, want 0", got)
	}
}

// TestOpenTunnelWithoutRefresherFailsFast pins the nil-refresher case (no CP access): no refresh, no retry.
func TestOpenTunnelWithoutRefresherFailsFast(t *testing.T) {
	var opens atomic.Int64
	withOpener(t, func(context.Context, clientcore.Options, bool) (*clientcore.Tunnel, error) {
		opens.Add(1)
		return nil, deniedErr()
	})
	if _, err := openTunnel(context.Background(), clientcore.Options{DeviceID: "dev-1", AccessKey: "k"}, nil); err == nil {
		t.Fatal("a denial must fail without a refresher")
	}
	if got := opens.Load(); got != 1 {
		t.Fatalf("opens = %d, want 1", got)
	}
}

// TestOpenTunnelUnchangedKeyIsNotRetried pins that a refresher returning the same Key (or nothing) does not
// spend a second open on an answer that cannot succeed.
func TestOpenTunnelUnchangedKeyIsNotRetried(t *testing.T) {
	for _, key := range []string{"", "stale"} {
		var opens atomic.Int64
		withOpener(t, func(context.Context, clientcore.Options, bool) (*clientcore.Tunnel, error) {
			opens.Add(1)
			return nil, deniedErr()
		})
		refresher := &scriptedRefresher{key: key}
		_, err := openTunnel(context.Background(), clientcore.Options{DeviceID: "dev-1", AccessKey: "stale"}, refresher)
		if err == nil {
			t.Fatalf("key=%q: a denial must fail", key)
		}
		if got := opens.Load(); got != 1 {
			t.Fatalf("key=%q: opens = %d, want 1 (no pointless retry)", key, got)
		}
	}
}

// TestOpenTunnelNonDenialIsNotRefreshed pins that transport/other errors never trigger a Key refresh.
func TestOpenTunnelNonDenialIsNotRefreshed(t *testing.T) {
	withOpener(t, func(context.Context, clientcore.Options, bool) (*clientcore.Tunnel, error) {
		return nil, errors.New("dial timeout")
	})
	refresher := &scriptedRefresher{key: "fresh"}
	if _, err := openTunnel(context.Background(), clientcore.Options{DeviceID: "dev-1", AccessKey: "stale"}, refresher); err == nil {
		t.Fatal("a dial failure must be returned")
	}
	if got := refresher.calls.Load(); got != 0 {
		t.Fatalf("refresh calls = %d, want 0", got)
	}
}

// Ensure the test double satisfies the production interface.
var _ KeyRefresher = (*scriptedRefresher)(nil)

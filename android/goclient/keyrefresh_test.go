// keyrefresh_test.go covers ANDROID-P1-05 on the Android client side: the shared Access-Key resolution is
// expiry-aware and single-flight, so concurrent downloads/browses/uploads that hit a rotated Key perform
// exactly one Control-Plane KEY_FETCH.

package goclient

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hust-lai/vialync/core/config"
	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"
)

// startKeyCP runs a wire-level CP that authenticates the token and answers KEY_FETCH with key, counting
// every fetch and optionally holding the reply so concurrent callers overlap.
func startKeyCP(t *testing.T, fetches *atomic.Int64, key string, hold time.Duration) string {
	t.Helper()
	kp, err := randomKeypair()
	if err != nil {
		t.Fatalf("cp keypair: %v", err)
	}
	ln, err := transport.Listen("127.0.0.1:0", mustTLSConfig(t), kp)
	if err != nil {
		t.Fatalf("cp listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn *transport.SecureConn) {
				defer conn.Close()
				for {
					var env pb.Envelope
					if err := wire.ReadMessage(conn, &env); err != nil {
						return
					}
					switch env.Type {
					case pb.MessageType_AUTH_TOKEN:
						_ = wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_AUTH_TOKEN_ACK,
							&pb.AuthTokenAck{Success: true, UserId: "u1"}))
					case pb.MessageType_KEY_FETCH:
						fetches.Add(1)
						time.Sleep(hold)
						_ = wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_KEY_FETCH_ACK,
							&pb.KeyFetchAck{Success: true, Key: key, ExpiresAt: time.Now().Add(time.Hour).Unix()}))
					default:
						return
					}
				}
			}(conn)
		}
	}()
	return ln.Addr().String()
}

// newKeyTestClient builds a client pointed at addr with a login token (no Login round-trip needed).
func newKeyTestClient(t *testing.T, addr string) *Client {
	t.Helper()
	c, err := NewClient(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := c.SetControlPlane(addr); err != nil {
		t.Fatalf("SetControlPlane: %v", err)
	}
	if err := c.updateConfig(func(cfg *config.Config) error {
		cfg.Token = mockToken
		return nil
	}); err != nil {
		t.Fatalf("seed token: %v", err)
	}
	return c
}

// TestConcurrentKeyFetchesAreSingleFlight pins the storm guard: N concurrent resolutions of a stale Key
// produce exactly one KEY_FETCH and all callers see the same fresh Key.
func TestConcurrentKeyFetchesAreSingleFlight(t *testing.T) {
	var fetches atomic.Int64
	addr := startKeyCP(t, &fetches, "fresh-key", 150*time.Millisecond)
	c := newKeyTestClient(t, addr)

	const n = 8
	keys := make([]string, n)
	var wg sync.WaitGroup
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			keys[i] = c.resolveAccessKey(ctx, mockDeviceID)
		}(i)
	}
	wg.Wait()

	if got := fetches.Load(); got != 1 {
		t.Fatalf("KEY_FETCH count = %d, want exactly 1 (single-flight)", got)
	}
	for i, k := range keys {
		if k != "fresh-key" {
			t.Fatalf("caller %d resolved %q, want fresh-key", i, k)
		}
	}
}

// TestNewFileSessionForDeviceRefreshesStaleKey pins the browse wiring: a Key cached before an agent
// rotation is replaced from the CP instead of being sent once and rejected on every page.
func TestNewFileSessionForDeviceRefreshesStaleKey(t *testing.T) {
	var fetches atomic.Int64
	addr := startKeyCP(t, &fetches, "fresh-key", 0)
	c := newKeyTestClient(t, addr)
	if err := c.updateConfig(func(cfg *config.Config) error {
		cfg.SetDeviceKey(mockDeviceID, "stale-key")
		return nil
	}); err != nil {
		t.Fatalf("seed stale key: %v", err)
	}

	_ = c.NewFileSessionForDevice(mockDeviceID)

	if got := fetches.Load(); got != 1 {
		t.Fatalf("KEY_FETCH count = %d, want 1", got)
	}
	c.mu.Lock()
	cached := c.cfg.DeviceKey(mockDeviceID)
	c.mu.Unlock()
	if cached != "fresh-key" {
		t.Fatalf("cached key = %q, want fresh-key", cached)
	}
}

// TestResolveAccessKeyUsesKnownFreshCache pins the other half: a Key whose expiry is still in the future is
// used without any CP round-trip, so the refresh path cannot turn into a per-page KEY_FETCH.
func TestResolveAccessKeyUsesKnownFreshCache(t *testing.T) {
	var fetches atomic.Int64
	addr := startKeyCP(t, &fetches, "fresh-key", 0)
	c := newKeyTestClient(t, addr)
	if err := c.updateConfig(func(cfg *config.Config) error {
		cfg.SetDeviceKey(mockDeviceID, "cached-key")
		return nil
	}); err != nil {
		t.Fatalf("seed key: %v", err)
	}
	c.mu.Lock()
	c.keyExpiry[mockDeviceID] = time.Now().Add(time.Hour).Unix()
	c.mu.Unlock()

	if got := c.resolveAccessKey(context.Background(), mockDeviceID); got != "cached-key" {
		t.Fatalf("resolved %q, want cached-key", got)
	}
	if got := fetches.Load(); got != 0 {
		t.Fatalf("KEY_FETCH count = %d, want 0 for a fresh cache", got)
	}
}

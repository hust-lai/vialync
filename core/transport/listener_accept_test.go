// transport_listener_accept_test.go covers the concurrency-hardened accept path (AGENT-P1-05): one silent peer
// must not block a healthy client, over-cap peers are dropped instead of queued, the handshake budget closes a
// stalled connection, and Close unblocks every waiter.

package transport

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/flynn/noise"
	"github.com/quic-go/quic-go"
)

func newTestListener(t *testing.T) (*Listener, noise.DHKey) {
	t.Helper()
	serverKP := testNoiseKeypair(t)
	tlsConf, err := GenerateSelfSignedTLSConfig()
	if err != nil {
		t.Fatalf("server tls: %v", err)
	}
	ln, err := Listen("127.0.0.1:0", tlsConf, serverKP)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln, serverKP
}

// dialSlow opens a QUIC connection but never opens a stream: the server-side handshake worker waits for the
// first stream, which is exactly the slow-handshake case this fix has to survive.
func dialSlow(t *testing.T, addr string) *quic.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, addr, GenerateClientTLSConfig(), &quic.Config{})
	if err != nil {
		t.Fatalf("slow dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.CloseWithError(0, "test done") })
	return conn
}

// TestListenerSlowPeerDoesNotBlockHealthyClient is the core regression: a peer that connects and stays silent
// must occupy one worker slot, not the accept loop, so a second (healthy) client completes its handshake.
func TestListenerSlowPeerDoesNotBlockHealthyClient(t *testing.T) {
	ln, _ := newTestListener(t)
	_ = dialSlow(t, ln.Addr().String())

	accepted := make(chan *SecureConn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		// Real accept loops log per-connection failures and keep serving; mirror that here so the silent peer's
		// eventual error cannot be mistaken for the healthy client's result.
		for {
			sc, err := ln.Accept()
			if err != nil {
				acceptErr <- err
				return
			}
			select {
			case accepted <- sc:
			default:
				_ = sc.Close()
			}
			return
		}
	}()

	// Let the server start the silent peer's handshake before the healthy client dials.
	time.Sleep(200 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	clientKP := testNoiseKeypair(t)
	qconn, err := quic.DialAddr(ctx, ln.Addr().String(), GenerateClientTLSConfig(), &quic.Config{})
	if err != nil {
		t.Fatalf("healthy client dial: %v", err)
	}
	stream, err := qconn.OpenStreamSync(ctx)
	if err != nil {
		_ = qconn.CloseWithError(1, "open stream failed")
		t.Fatalf("healthy client stream: %v", err)
	}
	sc, err := HandshakeAsInitiator(stream, qconn.RemoteAddr(), func() error {
		return qconn.CloseWithError(0, "bye")
	}, clientKP, nil)
	if err != nil {
		t.Fatalf("healthy client handshake: %v", err)
	}

	select {
	case got := <-accepted:
		_ = got.Close()
	case err := <-acceptErr:
		_ = sc.Close()
		t.Fatalf("accept failed: %v", err)
	case <-time.After(3 * time.Second):
		_ = sc.Close()
		t.Fatal("a silent peer blocked the healthy client's accept")
	}
	_ = sc.Close()
}

// TestListenerHandshakeBudgetClosesSilentPeer proves the absolute budget: a connection that never opens a
// stream is closed by the server, freeing its worker slot.
func TestListenerHandshakeBudgetClosesSilentPeer(t *testing.T) {
	ln, _ := newTestListener(t)
	ln.handshakeBudget = 300 * time.Millisecond

	slow := dialSlow(t, ln.Addr().String())
	// A concurrent Accept drives the loop; the result is irrelevant here.
	go func() {
		if sc, err := ln.Accept(); err == nil {
			_ = sc.Close()
		}
	}()

	select {
	case <-slow.Context().Done():
		// Server closed the stalled connection at the budget.
	case <-time.After(5 * time.Second):
		t.Fatal("the handshake budget did not close a silent peer")
	}
}

// TestListenerPerSourceCapRejectsExcess proves over-cap connections are rejected immediately (closed) instead
// of accumulating: with one slot per source, a second silent connection from the same address is dropped.
func TestListenerPerSourceCapRejectsExcess(t *testing.T) {
	ln, _ := newTestListener(t)
	ln.perIPHandshakes = 1
	// Drive the accept loop; rejected connections surface as per-connection errors or are dropped silently.
	go func() {
		for {
			sc, err := ln.Accept()
			if err != nil {
				return
			}
			_ = sc.Close()
		}
	}()

	_ = dialSlow(t, ln.Addr().String())
	time.Sleep(200 * time.Millisecond) // first connection holds the only per-source slot

	second := dialSlow(t, ln.Addr().String())
	select {
	case <-second.Context().Done():
		// rejected with "server busy"
	case <-time.After(5 * time.Second):
		t.Fatal("an over-cap connection was queued instead of closed")
	}
}

// TestListenerCloseUnblocksAccept proves shutdown: a pending Accept returns instead of blocking forever, and a
// repeated Close is harmless.
func TestListenerCloseUnblocksAccept(t *testing.T) {
	ln, _ := newTestListener(t)

	done := make(chan error, 1)
	go func() {
		_, err := ln.Accept()
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	if err := ln.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Accept returned nil after Close")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Accept did not return after Close")
	}
	// Idempotent Close is part of the lifecycle contract (defer + explicit shutdown).
	_ = ln.Close()
}

// TestHandshakeIPKey pins the per-source normalization: IPv4 stays exact, IPv6 is masked to /64, and a
// v4-mapped IPv6 address counts as IPv4.
func TestHandshakeIPKey(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"203.0.113.7:1234", "v4:203.0.113.7"},
		{"[2001:db8:1:2:aaaa:bbbb:cccc:dddd]:443", "v6:2001:db8:1:2::"},
		{"[2001:db8:1:2:1111:2222:3333:4444]:443", "v6:2001:db8:1:2::"},
		{"[::ffff:198.51.100.9]:443", "v4:198.51.100.9"},
	}
	for _, c := range cases {
		addr := mustAddr(t, c.in)
		if got := handshakeIPKey(addr); got != c.want {
			t.Errorf("handshakeIPKey(%s) = %q, want %q", c.in, got, c.want)
		}
	}
}

// mustAddr parses a host:port into a *net.UDPAddr (the address type QUIC reports).
func mustAddr(t *testing.T, s string) *net.UDPAddr {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp", s)
	if err != nil {
		t.Fatalf("resolve %s: %v", s, err)
	}
	return addr
}

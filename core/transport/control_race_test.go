package transport

import (
	"context"
	"testing"
	"time"

	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/wire"
)

// raceEndpoint is one local Control Plane front-end used by the dial-race tests.
type raceEndpoint struct {
	addr   string
	accept func() (*SecureConn, error)
}

// TestControlDialRaceClosesLoser pins that a race returns the winner and closes every other connection that
// completed. An abandoned result used to sit in the buffered channel with its QUIC/TCP connection (and socket)
// open forever, which showed up as a per-reconnect UDP socket leak on the relay.
func TestControlDialRaceClosesLoser(t *testing.T) {
	cases := []struct {
		name        string
		newEndpoint func(t *testing.T) raceEndpoint
		dial        func(ctx context.Context, targets []string) (*SecureConn, error)
	}{
		{
			name: "quic",
			newEndpoint: func(t *testing.T) raceEndpoint {
				ln, _ := newTestListener(t)
				return raceEndpoint{addr: ln.Addr().String(), accept: ln.Accept}
			},
			dial: func(ctx context.Context, targets []string) (*SecureConn, error) {
				return dialQUICRace(ctx, targets, GenerateClientTLSConfig(), CPIdentityPolicy{Insecure: true})
			},
		},
		{
			name: "tcp",
			newEndpoint: func(t *testing.T) raceEndpoint {
				ln, err := ListenTCPControl("127.0.0.1:0", testNoiseKeypair(t))
				if err != nil {
					t.Fatalf("listen tcp control: %v", err)
				}
				t.Cleanup(func() { _ = ln.Close() })
				return raceEndpoint{addr: ln.Addr().String(), accept: ln.Accept}
			},
			dial: func(ctx context.Context, targets []string) (*SecureConn, error) {
				return dialTCPControlRace(ctx, targets, CPIdentityPolicy{Insecure: true})
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := tc.newEndpoint(t)
			b := tc.newEndpoint(t)

			// Each endpoint reports once the client closes its side: a blocked ReadMessage then fails.
			closed := make(chan string, 2)
			watch := func(ep raceEndpoint) {
				go func() {
					sc, err := ep.accept()
					if err != nil {
						// The race closed this end before the server finished its handshake (a loser that was
						// torn down right after the winner was chosen); that is still an observable close.
						closed <- ep.addr
						return
					}
					defer sc.Close()
					var env pb.Envelope
					_ = wire.ReadMessage(sc, &env)
					closed <- ep.addr
				}()
			}
			watch(a)
			watch(b)

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			win, err := tc.dial(ctx, []string{a.addr, b.addr})
			if err != nil {
				t.Fatalf("race dial: %v", err)
			}
			defer win.Close()
			winAddr := win.RemoteAddr().String()

			select {
			case addr := <-closed:
				if addr == winAddr {
					t.Fatalf("winner %s was closed by the race", addr)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("losing dial was never closed")
			}
			// The winner must stay usable: no second closure may arrive while it is open.
			select {
			case addr := <-closed:
				t.Fatalf("winner %s was closed by the race", addr)
			case <-time.After(300 * time.Millisecond):
			}
		})
	}
}

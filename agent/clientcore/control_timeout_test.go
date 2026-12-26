// control_timeout_test.go covers ANDROID-P1-11: every Control-Plane control read is bounded by the caller's
// context budget, and cancellation interrupts a blocking read even on a transport that exposes no deadline.

package clientcore

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/flynn/noise"

	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"

	pb "github.com/hust-lai/vialync/core/proto"
)

func newNoiseKeys(t *testing.T) (client, server noise.DHKey) {
	t.Helper()
	cs := noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)
	c, err := cs.GenerateKeypair(rand.Reader)
	if err != nil {
		t.Fatalf("client keypair: %v", err)
	}
	s, err := cs.GenerateKeypair(rand.Reader)
	if err != nil {
		t.Fatalf("server keypair: %v", err)
	}
	return c, s
}

// noDeadlineConn hides the pipe's deadline support, standing in for a transport (e.g. an in-process link)
// whose SetReadDeadline is a no-op. Only context cancellation can unblock such a read.
type noDeadlineConn struct{ net.Conn }

func (noDeadlineConn) SetReadDeadline(time.Time) error  { return nil }
func (noDeadlineConn) SetWriteDeadline(time.Time) error { return nil }

// newSilentCP returns an authenticated client connection whose peer completes the Noise handshake and then
// drains request frames without ever answering — the "accepts but never replies" CP.
func newSilentCP(t *testing.T, wrap func(net.Conn) io.ReadWriteCloser, clientKP, serverKP noise.DHKey) *transport.SecureConn {
	t.Helper()
	serverPipe, clientPipe := net.Pipe()
	t.Cleanup(func() {
		_ = serverPipe.Close()
		_ = clientPipe.Close()
	})
	go func() {
		conn, err := transport.HandshakeAsResponder(serverPipe, serverPipe.LocalAddr(),
			func() error { return serverPipe.Close() }, serverKP, clientKP.Public)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			var env pb.Envelope
			if err := wire.ReadMessage(conn, &env); err != nil {
				return
			}
		}
	}()
	var stream io.ReadWriteCloser = clientPipe
	if wrap != nil {
		stream = wrap(clientPipe)
	}
	conn, err := transport.HandshakeAsInitiator(stream, clientPipe.LocalAddr(),
		func() error { return clientPipe.Close() }, clientKP, serverKP.Public)
	if err != nil {
		t.Fatalf("initiator handshake: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestAuthenticateRejectedTokenIsDistinctFromMissingLogin(t *testing.T) {
	clientKP, serverKP := newNoiseKeys(t)
	serverPipe, clientPipe := net.Pipe()
	t.Cleanup(func() {
		_ = serverPipe.Close()
		_ = clientPipe.Close()
	})
	go func() {
		conn, err := transport.HandshakeAsResponder(serverPipe, serverPipe.LocalAddr(),
			func() error { return serverPipe.Close() }, serverKP, clientKP.Public)
		if err != nil {
			return
		}
		defer conn.Close()
		var req pb.Envelope
		if err := wire.ReadMessage(conn, &req); err != nil {
			return
		}
		ack := &pb.AuthTokenAck{Success: false, Error: "invalid or expired token"}
		_ = wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_AUTH_TOKEN_ACK, ack))
	}()
	conn, err := transport.HandshakeAsInitiator(clientPipe, clientPipe.LocalAddr(),
		func() error { return clientPipe.Close() }, clientKP, serverKP.Public)
	if err != nil {
		t.Fatalf("initiator handshake: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = Authenticate(ctx, conn, "expired-token-fixture")
	if !errors.Is(err, ErrTokenRejected) {
		t.Fatalf("Authenticate error = %v, want ErrTokenRejected", err)
	}
	if errors.Is(err, ErrNotLoggedIn) {
		t.Fatal("a rejected token must not be classified as a missing login")
	}
}

// TestAuthenticateBoundedByContextBudget pins the timeout half: a CP that accepts AUTH_TOKEN and never
// answers must fail the caller at its own budget, not after the 45s default.
func TestAuthenticateBoundedByContextBudget(t *testing.T) {
	clientKP, serverKP := newNoiseKeys(t)
	conn := newSilentCP(t, nil, clientKP, serverKP)

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := Authenticate(ctx, conn, "token"); err == nil {
		t.Fatal("a silent CP must fail authentication")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("Authenticate took %v; the auth read must be bounded by the context budget", elapsed)
	}
}

// TestOpenSessionCancellationInterruptsDeadlineLessTransport pins the cancellation half: with a transport
// that has no deadline support, cancelling the context still aborts the blocked auth read instead of leaving
// the caller and its goroutine stuck until the transport's own idle timeout.
func TestOpenSessionCancellationInterruptsDeadlineLessTransport(t *testing.T) {
	clientKP, serverKP := newNoiseKeys(t)
	conn := newSilentCP(t, func(c net.Conn) io.ReadWriteCloser { return noDeadlineConn{c} }, clientKP, serverKP)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()

	type result struct{ err error }
	done := make(chan result, 1)
	go func() {
		_, err := OpenSession(ctx, Options{
			CPConn:   conn,
			Token:    "token",
			DeviceID: "123456789",
			Identity: &transport.Identity{Keypair: clientKP},
		})
		done <- result{err: err}
	}()

	select {
	case r := <-done:
		if r.err == nil {
			t.Fatal("a cancelled establishment must return an error, not a session")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("OpenSession did not return after cancellation on a deadline-less transport")
	}
}

// TestRepeatedCancellationReturnsToBaseline pins the leak half: repeatedly starting and cancelling a session
// against a silent CP must not accumulate goroutines (each attempt owns a Noise responder goroutine and a
// blocked read whose only exit is connection teardown).
func TestRepeatedCancellationReturnsToBaseline(t *testing.T) {
	clientKP, _ := newNoiseKeys(t)
	baseline := runtime.NumGoroutine()

	for i := 0; i < 5; i++ {
		_, serverKP := newNoiseKeys(t)
		conn := newSilentCP(t, nil, clientKP, serverKP)
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		if _, err := OpenSession(ctx, Options{
			CPConn:   conn,
			Token:    "token",
			DeviceID: "123456789",
			Identity: &transport.Identity{Keypair: clientKP},
		}); err == nil {
			cancel()
			t.Fatal("a timed-out establishment must fail")
		}
		cancel()
		_ = conn.Close()
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseline+2 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("goroutines did not return to baseline: have %d, baseline %d", runtime.NumGoroutine(), baseline)
}

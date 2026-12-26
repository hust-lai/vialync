package main

import (
	"context"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"github.com/flynn/noise"

	"github.com/hust-lai/vialync/core/transport"
)

func diagTestNoiseKeys(t *testing.T) (client, server noise.DHKey) {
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

// newSilentReportPeer returns a completed SecureConn whose peer drains nothing and never sends a
// DIAG_REPORT_ACK. This models the field hang: CP accepted the connection but the ACK never arrived.
func newSilentReportPeer(t *testing.T) *transport.SecureConn {
	t.Helper()
	clientKP, serverKP := diagTestNoiseKeys(t)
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
		buf := make([]byte, 1)
		// Never answer; block until the client closes the connection.
		_, _ = conn.Read(buf)
	}()
	conn, err := transport.HandshakeAsInitiator(clientPipe, clientPipe.LocalAddr(),
		func() error { return clientPipe.Close() }, clientKP, serverKP.Public)
	if err != nil {
		t.Fatalf("initiator handshake: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestReadDiagnosticAckBoundedByContextBudget(t *testing.T) {
	conn := newSilentReportPeer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := readDiagnosticAck(ctx, conn); err == nil {
		t.Fatal("a silent peer must fail the ACK wait")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("readDiagnosticAck took %v; must be bounded by the context budget", elapsed)
	}
}

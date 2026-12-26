// capability_integration_test.go exercises the real post-Noise SESSION_BIND path (AGENT-P1-01): a capability
// issued over the control channel is only usable when the encrypted peer key matches and the first frame is a
// valid bind.

package agent

import (
	"crypto/rand"
	"net"
	"testing"
	"time"

	"github.com/flynn/noise"

	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"
)

func noisePair(t *testing.T) (client, server noise.DHKey) {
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

type bindResult struct {
	ic  *peerIntroContext
	err error
}

// runBindPath hands one end of an in-memory Noise pair to the Agent bind resolver and returns the client side
// so the caller can send its first frame.
func runBindPath(t *testing.T, clientKP, serverKP noise.DHKey) (*transport.SecureConn, <-chan bindResult) {
	t.Helper()
	serverPipe, clientPipe := net.Pipe()
	t.Cleanup(func() {
		_ = serverPipe.Close()
		_ = clientPipe.Close()
	})
	res := make(chan bindResult, 1)
	go func() {
		conn, err := transport.HandshakeAsResponder(serverPipe, serverPipe.LocalAddr(),
			func() error { return serverPipe.Close() }, serverKP, clientKP.Public)
		if err != nil {
			res <- bindResult{err: err}
			return
		}
		defer conn.Close()
		ic, err := tunnelIntroForConn(conn, conn.PeerStatic(), "p2p")
		res <- bindResult{ic: ic, err: err}
	}()
	conn, err := transport.HandshakeAsInitiator(clientPipe, clientPipe.LocalAddr(),
		func() error { return clientPipe.Close() }, clientKP, serverKP.Public)
	if err != nil {
		t.Fatalf("initiator handshake: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn, res
}

// TestCapabilityBindOverRealNoise pins the happy path: the CP-issued capability is looked up by the opaque ID
// and all scope fields come from the CP copy, not from the controller.
func TestCapabilityBindOverRealNoise(t *testing.T) {
	resetCapabilityLedger(t)
	clientKP, serverKP := noisePair(t)
	capability := newTestCapability("cap-bind", "audit-bind", clientKP.Public, time.Now().Add(time.Hour), "p2p")
	if !capabilities.record(capability) {
		t.Fatal("record failed")
	}

	conn, res := runBindPath(t, clientKP, serverKP)
	if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_SESSION_BIND,
		&pb.SessionBind{CapabilityId: "cap-bind"})); err != nil {
		t.Fatalf("write bind: %v", err)
	}

	select {
	case r := <-res:
		if r.err != nil {
			t.Fatalf("bind path: %v", r.err)
		}
		if r.ic == nil || r.ic.capabilityID != "cap-bind" {
			t.Fatalf("intro = %+v, want the capability", r.ic)
		}
		if r.ic.auditSession != "audit-bind" || r.ic.sessionKind != SessionKindSSH {
			t.Fatalf("scope not taken from the CP copy: %+v", r.ic)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("bind path did not complete")
	}
	// The ID is one-shot on this connection: a second connection cannot reuse it while it is active.
	if _, err := capabilities.consume("cap-bind", clientKP.Public, "p2p"); err == nil {
		t.Fatal("an already-bound capability must not be consumable concurrently")
	}
	capabilities.release("cap-bind")
}

// TestCapabilityBindRejectsNonBindFrame pins the first-frame contract: application bytes / another envelope are
// rejected instead of being silently treated as a legacy connection.
func TestCapabilityBindRejectsNonBindFrame(t *testing.T) {
	resetCapabilityLedger(t)
	clientKP, serverKP := noisePair(t)
	if !capabilities.record(newTestCapability("cap-x", "audit-x", clientKP.Public, time.Now().Add(time.Hour), "p2p")) {
		t.Fatal("record failed")
	}

	conn, res := runBindPath(t, clientKP, serverKP)
	if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_SESSION_REJECT,
		&pb.SessionReject{Error: "not a bind"})); err != nil {
		t.Fatalf("write frame: %v", err)
	}

	select {
	case r := <-res:
		if r.err == nil {
			t.Fatal("a non-SESSION_BIND first frame must be rejected")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("bind path did not complete")
	}
}

// runMuxConn hands one end of an in-memory Noise pair to handleMultiplexed and returns the controller side.
func runMuxConn(t *testing.T, clientKP, serverKP noise.DHKey, scope muxScope) *transport.SecureConn {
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
		handleMultiplexed(conn, "127.0.0.1:1", nil, "", "", scope)
	}()
	conn, err := transport.HandshakeAsInitiator(clientPipe, clientPipe.LocalAddr(),
		func() error { return clientPipe.Close() }, clientKP, serverKP.Public)
	if err != nil {
		t.Fatalf("initiator handshake: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// TestMultiplexedOpenRequiresBoundCapability pins the per-OPEN capability check: an OPEN without the bound ID,
// with another ID, outside the scope, or after revocation is closed before any target dial.
func TestMultiplexedOpenRequiresBoundCapability(t *testing.T) {
	resetCapabilityLedger(t)
	clientKP, serverKP := noisePair(t)
	mux := newTestCapability("cap-mux", "audit-mux", clientKP.Public, time.Now().Add(time.Hour), "p2p")
	mux.Multiplex = true
	mux.SessionKind = SessionKindSSH
	if !capabilities.record(mux) {
		t.Fatal("record failed")
	}
	if _, err := capabilities.consume("cap-mux", clientKP.Public, "p2p"); err != nil {
		t.Fatalf("bind mux capability: %v", err)
	}

	conn := runMuxConn(t, clientKP, serverKP,
		muxScope{kind: SessionKindSSH, capabilityID: "cap-mux"})
	expectClose := func(meta string) {
		t.Helper()
		_ = conn.SetWriteDeadline(3 * time.Second)
		if err := writeForwardFrame(conn, &forwardFrame{Kind: frameOpen, StreamID: 0x8000, Data: []byte(meta)}); err != nil {
			t.Fatalf("write OPEN %q: %v", meta, err)
		}
		_ = conn.SetReadDeadline(3 * time.Second)
		f, err := readForwardFrame(conn)
		if err != nil {
			t.Fatalf("read reply for %q: %v", meta, err)
		}
		if f.Kind != frameClose || f.StreamID != 0x8000 {
			t.Fatalf("OPEN %q reply = kind %d stream %d, want CLOSE", meta, f.Kind, f.StreamID)
		}
	}

	expectClose("ssh")                         // no capability prefix
	expectClose("cap=cap-other:ssh")           // another authorization
	expectClose("cap=cap-mux:keyinstall:root") // outside the SSH scope
	expectClose("cap=cap-mux")                 // malformed prefix

	// Revocation invalidates the authorization: even the exact ID is refused afterwards.
	if n := capabilities.revokeSession("audit-mux", 1); n != 0 {
		t.Fatalf("revoke closed %d live connections, want 0 (no hook attached in this test)", n)
	}
	expectClose("cap=cap-mux:ssh")
}

// TestCapabilityRenewExtendsExpiryAndRevokeCloses pins the 12h renewal/revocation timing contract with a short
// TTL: a CP renew moves the deadline forward, losing the CP closes the connection at the last deadline, and a
// revoke closes it immediately.
func TestCapabilityRenewExtendsExpiryAndRevokeCloses(t *testing.T) {
	resetCapabilityLedger(t)
	peer := []byte("cli-static-key")
	base := newTestCapability("cap-timer", "audit-timer", peer, time.Now().Add(2*time.Second), "p2p")
	if !capabilities.record(base) {
		t.Fatal("record failed")
	}
	if _, err := capabilities.consume("cap-timer", peer, "p2p"); err != nil {
		t.Fatalf("consume: %v", err)
	}
	closed := make(chan struct{}, 1)
	closeFn := func() {
		select {
		case closed <- struct{}{}:
		default:
		}
	}
	detach := capabilities.attachClose("cap-timer", closeFn)
	stop := watchCapability("cap-timer", closeFn)
	defer stop()
	defer detach()

	// Renew before the original deadline: the watchdog must NOT fire at the old expiry. The base expiry is
	// truncated to whole seconds by the ledger, so wait past the latest possible original deadline (2s).
	time.Sleep(300 * time.Millisecond)
	renew := newTestCapability("cap-timer", "audit-timer", peer, time.Now().Add(4*time.Second), "p2p")
	renew.Mode = CapabilityModeRenew
	if !capabilities.record(renew) {
		t.Fatal("renew must extend an existing authorization")
	}
	time.Sleep(1900 * time.Millisecond) // now past the ORIGINAL deadline
	select {
	case <-closed:
		t.Fatal("connection closed at the original expiry despite a renew")
	default:
	}

	// A revoke closes the live connection immediately, without waiting for the renewed deadline.
	if n := capabilities.revokeSession("audit-timer", 2); n != 1 {
		t.Fatalf("revoke closed %d connections, want 1", n)
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("revoke did not close the live connection")
	}
}

// TestCapabilityLosesCPAndExpires pins that when renewal stops (CP control connection lost) the connection is
// closed at the last renewed deadline instead of living forever.
func TestCapabilityLosesCPAndExpires(t *testing.T) {
	resetCapabilityLedger(t)
	peer := []byte("cli-static-key")
	base := newTestCapability("cap-lost", "audit-lost", peer, time.Now().Add(1*time.Second), "p2p")
	if !capabilities.record(base) {
		t.Fatal("record failed")
	}
	if _, err := capabilities.consume("cap-lost", peer, "p2p"); err != nil {
		t.Fatalf("consume: %v", err)
	}
	closed := make(chan struct{}, 1)
	closeFn := func() {
		select {
		case closed <- struct{}{}:
		default:
		}
	}
	stop := watchCapability("cap-lost", closeFn)
	defer stop()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("connection was not closed at the capability expiry after the CP stopped renewing")
	}
}

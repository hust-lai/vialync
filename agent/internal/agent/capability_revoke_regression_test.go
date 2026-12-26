package agent

import (
	"testing"
	"time"

	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/wire"
)

func resetPendingIntrosForTest(t *testing.T) {
	t.Helper()
	introMu.Lock()
	old := introPending
	introPending = map[string][]*peerIntroContext{}
	introMu.Unlock()
	t.Cleanup(func() {
		introMu.Lock()
		introPending = old
		introMu.Unlock()
	})
}

// TestRevokedCapabilityCannotFallBackToLegacyIntro is the state-machine half of R-P1-04: revocation must remove
// the stale intro/expected key while retaining capability-mode, so omission of SESSION_BIND cannot re-authorize.
func TestRevokedCapabilityCannotFallBackToLegacyIntro(t *testing.T) {
	resetCapabilityLedger(t)
	resetCLIKeys(t)
	resetPendingIntrosForTest(t)
	peer := []byte("revoked-controller-key")

	if !capabilities.record(newTestCapability("cap-revoke-fallback", "audit-revoke-fallback", peer, time.Now().Add(time.Hour), "p2p")) {
		t.Fatal("record capability")
	}
	AddExpectedCLIPubKey(peer)
	recordPeerIntro(&pb.PeerIntro{PeerPublicKey: peer, AuditSessionId: "audit-legacy", SessionKind: SessionKindSSH})

	revokedPeers := capabilities.peersForSession("audit-revoke-fallback", 1)
	if n := capabilities.revokeSession("audit-revoke-fallback", 1); n != 0 {
		t.Fatalf("revoke closed %d unattached connections, want 0", n)
	}
	for _, p := range revokedPeers {
		forgetPeerIntro(p)
		RemoveExpectedCLIPubKey(p)
	}

	if ExpectCLIPubKey(peer) {
		t.Fatal("revoked controller remains in the expected-key set")
	}
	if ic := takePeerIntro(peer); ic != nil {
		t.Fatalf("revoked controller's legacy intro survived: %+v", ic)
	}
	if capabilities.hasAuthorizationForPeer(peer) {
		t.Fatal("revoked capability still authorizes the peer")
	}
	if !capabilities.requireBind(peer) {
		t.Fatal("capability-mode was forgotten after revocation; legacy fallback is possible")
	}
	if _, err := capabilities.consume("cap-revoke-fallback", peer, "p2p"); err == nil {
		t.Fatal("revoked capability ID became consumable again")
	}
}

func hasPendingIntroForTest(peer []byte) bool {
	introMu.Lock()
	defer introMu.Unlock()
	return len(introPending[string(peer)]) != 0
}

// TestSessionRevokeControlMessageClearsLegacyState drives the actual authenticated control-plane dispatch,
// rather than manually duplicating its cleanup loop.
func TestSessionRevokeControlMessageClearsLegacyState(t *testing.T) {
	resetCapabilityLedger(t)
	resetCLIKeys(t)
	resetPendingIntrosForTest(t)
	peer := []byte("control-revoked-key")
	if !capabilities.record(newTestCapability("cap-control-revoke", "audit-control-revoke", peer, time.Now().Add(time.Hour), "p2p")) {
		t.Fatal("record capability")
	}
	AddExpectedCLIPubKey(peer)
	recordPeerIntro(&pb.PeerIntro{PeerPublicKey: peer, AuditSessionId: "stale-legacy"})

	cli, agentConn, cleanup := newTestTunnelTCP(t)
	defer cleanup()
	client := &Client{conn: agentConn}
	loopDone := make(chan error, 1)
	go func() { loopDone <- client.messageLoop() }()
	if err := wire.WriteMessage(cli, wire.NewEnvelope(pb.MessageType_SESSION_REVOKE, &pb.SessionRevoke{
		AuditSessionId: "audit-control-revoke", AuthVersion: 1,
	})); err != nil {
		t.Fatalf("write SESSION_REVOKE: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && (ExpectCLIPubKey(peer) || hasPendingIntroForTest(peer)) {
		time.Sleep(5 * time.Millisecond)
	}
	if ExpectCLIPubKey(peer) {
		t.Fatal("SESSION_REVOKE did not remove the expected public key")
	}
	if ic := takePeerIntro(peer); ic != nil {
		t.Fatalf("SESSION_REVOKE did not remove the legacy intro: %+v", ic)
	}
	if !capabilities.requireBind(peer) {
		t.Fatal("SESSION_REVOKE lost mandatory-bind capability mode")
	}
	_ = cli.Close()
	select {
	case <-loopDone:
	case <-time.After(3 * time.Second):
		t.Fatal("messageLoop did not stop after closing the test connection")
	}
}

// TestRevokedCapabilityRejectsNonBindOverNoise drives the real post-Noise resolver. A stale legacy intro was
// inserted before revocation; the controller's first frame is deliberately not SESSION_BIND.
func TestRevokedCapabilityRejectsNonBindOverNoise(t *testing.T) {
	resetCapabilityLedger(t)
	resetCLIKeys(t)
	resetPendingIntrosForTest(t)
	clientKP, serverKP := noisePair(t)
	peer := clientKP.Public

	if !capabilities.record(newTestCapability("cap-revoke-noise", "audit-revoke-noise", peer, time.Now().Add(time.Hour), "p2p")) {
		t.Fatal("record capability")
	}
	AddExpectedCLIPubKey(peer)
	recordPeerIntro(&pb.PeerIntro{PeerPublicKey: peer, AuditSessionId: "audit-stale-legacy", SessionKind: SessionKindSSH})
	revokedPeers := capabilities.peersForSession("audit-revoke-noise", 1)
	capabilities.revokeSession("audit-revoke-noise", 1)
	for _, p := range revokedPeers {
		forgetPeerIntro(p)
		RemoveExpectedCLIPubKey(p)
	}

	conn, result := runBindPath(t, clientKP, serverKP)
	if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_SESSION_REJECT,
		&pb.SessionReject{Error: "deliberately not SESSION_BIND"})); err != nil {
		t.Fatalf("write non-bind frame: %v", err)
	}
	select {
	case got := <-result:
		if got.err == nil {
			t.Fatalf("non-bind frame after revocation was accepted through legacy state: %+v", got.ic)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("post-revocation bind resolution did not finish")
	}
}

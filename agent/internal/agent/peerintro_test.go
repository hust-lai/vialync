package agent

import (
	"testing"

	pb "github.com/hust-lai/vialync/core/proto"
)

// TestPeerIntroLedgerIsPerController guards P2-5: the audit session / forward target / multiplex flag must be
// correlated with the controller that owns the data connection, not kept in one package-level slot.
func TestPeerIntroLedgerIsPerController(t *testing.T) {
	// Start from a clean ledger (other tests in this package may have recorded entries).
	introMu.Lock()
	introPending = map[string][]*peerIntroContext{}
	introMu.Unlock()

	keyA := []byte("controller-A-static-key")
	keyB := []byte("controller-B-static-key")
	recordPeerIntro(&pb.PeerIntro{
		PeerPublicKey:  keyA,
		AuditSessionId: "audit-A",
		ForwardTarget:  "127.0.0.1:3000",
		Multiplex:      true,
	})
	recordPeerIntro(&pb.PeerIntro{
		PeerPublicKey:  keyB,
		AuditSessionId: "audit-B",
		ForwardTarget:  "127.0.0.1:4000",
	})

	// B connecting first must NOT receive A's values.
	icB := takePeerIntro(keyB)
	if icB == nil {
		t.Fatal("no intro for controller B")
	}
	if icB.auditSession != "audit-B" || icB.forwardTarget != "127.0.0.1:4000" || icB.multiplex {
		t.Fatalf("controller B got the wrong context: %+v", icB)
	}

	icA := takePeerIntro(keyA)
	if icA == nil {
		t.Fatal("no intro for controller A")
	}
	if icA.auditSession != "audit-A" || icA.forwardTarget != "127.0.0.1:3000" || !icA.multiplex {
		t.Fatalf("controller A got the wrong context: %+v", icA)
	}

	// Consumed exactly once.
	if takePeerIntro(keyA) != nil {
		t.Fatal("intro was not removed on consumption")
	}
}

// TestPeerIntroLatestWins guards the reused-primary-connection case: a new intro for the same controller must
// replace the previous one so a later reconnect uses the latest audit session rather than a stale entry.
func TestPeerIntroLatestWins(t *testing.T) {
	introMu.Lock()
	introPending = map[string][]*peerIntroContext{}
	introMu.Unlock()

	key := []byte("controller-static-key")
	recordPeerIntro(&pb.PeerIntro{PeerPublicKey: key, AuditSessionId: "old"})
	recordPeerIntro(&pb.PeerIntro{PeerPublicKey: key, AuditSessionId: "new"})

	ic := takePeerIntro(key)
	if ic == nil {
		t.Fatal("no intro recorded")
	}
	if ic.auditSession != "new" {
		t.Fatalf("audit session = %q, want the latest intro (new)", ic.auditSession)
	}
}

// TestPeerIntroMultiplexQueuesSessions guards the same-controller concurrent case on a reused primary
// connection: each multiplex session must get its own intro (FIFO), not overwrite the previous one.
func TestPeerIntroMultiplexQueuesSessions(t *testing.T) {
	introMu.Lock()
	introPending = map[string][]*peerIntroContext{}
	introMu.Unlock()

	key := []byte("controller-static-key")
	recordPeerIntro(&pb.PeerIntro{PeerPublicKey: key, AuditSessionId: "session-A", Multiplex: true})
	recordPeerIntro(&pb.PeerIntro{PeerPublicKey: key, AuditSessionId: "session-B", Multiplex: true})

	first := takePeerIntro(key)
	if first == nil || first.auditSession != "session-A" {
		t.Fatalf("first queued intro = %+v, want session-A", first)
	}
	second := takePeerIntro(key)
	if second == nil || second.auditSession != "session-B" {
		t.Fatalf("second queued intro = %+v, want session-B", second)
	}
	if takePeerIntro(key) != nil {
		t.Fatal("multiplex intros must be consumed exactly once each")
	}
}

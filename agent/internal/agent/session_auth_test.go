package agent

import (
	"testing"
	"time"

	pb "github.com/hust-lai/vialync/core/proto"
)

// resetCLIKeys isolates the package-global controller-authorization set for one test.
func resetCLIKeys(t *testing.T) {
	t.Helper()
	cliKeyMu.Lock()
	old := cliKeys
	cliKeys = make(map[string]time.Time)
	cliKeyMu.Unlock()
	oldTTL := cliKeyTTL
	t.Cleanup(func() {
		cliKeyMu.Lock()
		cliKeys = old
		cliKeyMu.Unlock()
		cliKeyTTL = oldTTL
	})
}

// TestExpectCLIPubKeyNotExtendedByUse guards AGENT-P1-01: using an already-authorized key must not slide its
// expiry forward. Only a new PeerIntro (AddExpectedCLIPubKey) may renew the authorization.
func TestExpectCLIPubKeyNotExtendedByUse(t *testing.T) {
	resetCLIKeys(t)
	cliKeyTTL = 300 * time.Millisecond
	pub := []byte("cli-key-a")

	AddExpectedCLIPubKey(pub)
	time.Sleep(75 * time.Millisecond)
	if !ExpectCLIPubKey(pub) {
		t.Fatal("a freshly authorized key must be accepted")
	}
	// 300ms after the CP authorization, regardless of the successful use above, the key must have lapsed.
	time.Sleep(300 * time.Millisecond)
	if ExpectCLIPubKey(pub) {
		t.Fatal("a data-connection match must not extend the authorization (infinite renewal)")
	}

	// A NEW control-plane intro does renew it.
	AddExpectedCLIPubKey(pub)
	if !ExpectCLIPubKey(pub) {
		t.Fatal("a fresh PeerIntro must re-authorize the key")
	}
}

// TestAuthorizedPeerIntroRequiresOneShotIntro guards the second half of AGENT-P1-01: a data connection without a
// pending CP intro is rejected (nil), and each intro authorizes exactly one connection.
func TestAuthorizedPeerIntroRequiresOneShotIntro(t *testing.T) {
	introMu.Lock()
	old := introPending
	introPending = map[string][]*peerIntroContext{}
	introMu.Unlock()
	t.Cleanup(func() {
		introMu.Lock()
		introPending = old
		introMu.Unlock()
	})

	pub := []byte("cli-key-b")
	if got := authorizedPeerIntro(pub, "test"); got != nil {
		t.Fatal("a connection without any intro must be rejected")
	}

	recordPeerIntro(&pb.PeerIntro{PeerPublicKey: pub, SessionKind: SessionKindSSH, AuditSessionId: "audit-1"})
	ic := authorizedPeerIntro(pub, "test")
	if ic == nil || ic.sessionKind != SessionKindSSH || ic.auditSession != "audit-1" {
		t.Fatalf("the pending intro must be returned with its CP scope, got %+v", ic)
	}
	if got := authorizedPeerIntro(pub, "test"); got != nil {
		t.Fatal("an intro must authorize exactly one data connection")
	}
}

// TestAddExpectedCLIPubKeyBounded pins the capacity backstop while the authorization set is isolated.
func TestAddExpectedCLIPubKeyBounded(t *testing.T) {
	resetCLIKeys(t)
	for i := 0; i < cliKeyMax+10; i++ {
		AddExpectedCLIPubKey([]byte{byte(i), byte(i >> 8)})
	}
	cliKeyMu.RLock()
	n := len(cliKeys)
	cliKeyMu.RUnlock()
	if n > cliKeyMax {
		t.Fatalf("controller key set grew past its bound: %d > %d", n, cliKeyMax)
	}
}

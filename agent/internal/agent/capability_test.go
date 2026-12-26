// capability_test.go covers AGENT-P1-01: one-shot capability consumption, replay/concurrency rejection,
// wrong peer/route, expiry, renew-only semantics and revocation.

package agent

import (
	"errors"
	"testing"
	"time"

	pb "github.com/hust-lai/vialync/core/proto"
)

func resetCapabilityLedger(t *testing.T) {
	t.Helper()
	old := capabilities
	capabilities = newCapabilityLedger()
	t.Cleanup(func() { capabilities = old })
}

func newTestCapability(id, session string, peer []byte, expires time.Time, route string) *pb.SessionCapability {
	return &pb.SessionCapability{
		CapabilityId:        id,
		AuditSessionId:      session,
		DeviceId:            "device-1",
		PrincipalId:         "user-1",
		ControllerPublicKey: peer,
		SessionKind:         SessionKindSSH,
		IssuedAt:            time.Now().Unix(),
		ExpiresAt:           expires.Unix(),
		AuthVersion:         1,
		Mode:                CapabilityModeConnect,
		Route:               route,
	}
}

// TestCapabilityConsumeIsOneShot pins the replay/concurrency rule: only one live connection may bind an ID, and
// a released same-peer reconnect may reuse it without extending the original expiry. Revocation (not disconnect)
// is what invalidates it; strict single-use would require a CP-side renew-on-reconnect protocol.
func TestCapabilityConsumeIsOneShot(t *testing.T) {
	resetCapabilityLedger(t)
	peer := []byte("cli-static-key")
	exp := time.Now().Add(time.Hour)
	c := newTestCapability("cap-1", "audit-1", peer, exp, "p2p")
	if !capabilities.record(c) {
		t.Fatal("a fresh connect capability must be recorded")
	}
	got, err := capabilities.consume("cap-1", peer, "p2p")
	if err != nil {
		t.Fatalf("first consume: %v", err)
	}
	if got.GetExpiresAt() != exp.Unix() {
		t.Fatalf("expiry changed on consume: %d want %d", got.GetExpiresAt(), exp.Unix())
	}
	if _, err := capabilities.consume("cap-1", peer, "p2p"); !errors.Is(err, errCapabilityBusy) {
		t.Fatalf("concurrent replay = %v, want errCapabilityBusy", err)
	}
	capabilities.release("cap-1")
	again, err := capabilities.consume("cap-1", peer, "p2p")
	if err != nil {
		t.Fatalf("reconnect after release: %v", err)
	}
	if again.GetExpiresAt() != exp.Unix() {
		t.Fatal("a data reconnect must not extend the original expiry")
	}
	// Re-recording an already-consumed ID must never re-arm it.
	if capabilities.record(newTestCapability("cap-1", "audit-1", peer, time.Now().Add(2*time.Hour), "p2p")) {
		t.Fatal("a consumed capability must not be recorded again")
	}
}

// TestCapabilityRejectsWrongPeerAndRoute pins that the CP-authored binding cannot be redirected.
func TestCapabilityRejectsWrongPeerAndRoute(t *testing.T) {
	resetCapabilityLedger(t)
	peer := []byte("cli-static-key")
	if !capabilities.record(newTestCapability("cap-1", "audit-1", peer, time.Now().Add(time.Hour), "p2p")) {
		t.Fatal("record failed")
	}
	if _, err := capabilities.consume("cap-1", []byte("other-key"), "p2p"); !errors.Is(err, errCapabilityPeer) {
		t.Fatalf("wrong peer = %v, want errCapabilityPeer", err)
	}
	if _, err := capabilities.consume("cap-1", peer, "relay"); !errors.Is(err, errCapabilityRoute) {
		t.Fatalf("wrong route = %v, want errCapabilityRoute", err)
	}
	// The failed attempts must not have consumed the capability.
	if _, err := capabilities.consume("cap-1", peer, "p2p"); err != nil {
		t.Fatalf("correct bind after rejected attempts: %v", err)
	}
}

// TestCapabilityExpiryRejected pins that an expired authorization never enters or survives the ledger.
func TestCapabilityExpiryRejected(t *testing.T) {
	resetCapabilityLedger(t)
	peer := []byte("cli-static-key")
	expired := newTestCapability("cap-old", "audit-1", peer, time.Now().Add(-time.Minute), "p2p")
	if capabilities.record(expired) {
		t.Fatal("an already-expired capability must not be recorded")
	}
	if _, err := capabilities.consume("cap-old", peer, "p2p"); !errors.Is(err, errCapabilityMissing) {
		t.Fatalf("consume expired = %v, want errCapabilityMissing", err)
	}
}

// TestCapabilityRenewOnly pins that renew extends an existing authorization and can never create a new one.
func TestCapabilityRenewOnly(t *testing.T) {
	resetCapabilityLedger(t)
	peer := []byte("cli-static-key")
	base := newTestCapability("cap-1", "audit-1", peer, time.Now().Add(time.Hour), "p2p")
	if !capabilities.record(base) {
		t.Fatal("record failed")
	}

	renew := newTestCapability("cap-1", "audit-1", peer, time.Now().Add(3*time.Hour), "p2p")
	renew.Mode = CapabilityModeRenew
	renew.AuthVersion = 2
	if !capabilities.record(renew) {
		t.Fatal("a renew for an existing authorization must be accepted")
	}
	got, err := capabilities.consume("cap-1", peer, "p2p")
	if err != nil {
		t.Fatalf("consume after renew: %v", err)
	}
	if got.GetExpiresAt() != renew.ExpiresAt || got.GetAuthVersion() != 2 {
		t.Fatalf("renew did not extend the authorization: %+v", got)
	}

	// A renew for an unknown ID must be ignored and must never become a usable pending authorization.
	orphan := newTestCapability("cap-orphan", "audit-2", peer, time.Now().Add(3*time.Hour), "p2p")
	orphan.Mode = CapabilityModeRenew
	if capabilities.record(orphan) {
		t.Fatal("renew must never create a new authorization")
	}
	if _, err := capabilities.consume("cap-orphan", peer, "p2p"); !errors.Is(err, errCapabilityMissing) {
		t.Fatalf("renew-only new connection = %v, want errCapabilityMissing", err)
	}

	// A renew that tries to move the authorization to another session/key is rejected.
	moved := newTestCapability("cap-1", "audit-other", peer, time.Now().Add(4*time.Hour), "p2p")
	moved.Mode = CapabilityModeRenew
	moved.AuthVersion = 3
	if capabilities.record(moved) {
		t.Fatal("renew must not move an authorization to another session")
	}
}

// TestCapabilityRevokeClosesLiveConn pins revocation: the bound connection is closed and the ID cannot be reused.
func TestCapabilityRevokeClosesLiveConn(t *testing.T) {
	resetCapabilityLedger(t)
	peer := []byte("cli-static-key")
	if !capabilities.record(newTestCapability("cap-1", "audit-1", peer, time.Now().Add(time.Hour), "p2p")) {
		t.Fatal("record failed")
	}
	if _, err := capabilities.consume("cap-1", peer, "p2p"); err != nil {
		t.Fatalf("consume: %v", err)
	}
	closed := 0
	capabilities.attachClose("cap-1", func() { closed++ })
	if n := capabilities.revokeSession("audit-1", 1); n != 1 || closed != 1 {
		t.Fatalf("revoke closed=%d n=%d, want 1/1", closed, n)
	}
	if _, err := capabilities.consume("cap-1", peer, "p2p"); !errors.Is(err, errCapabilityMissing) {
		t.Fatalf("consume after revoke = %v, want errCapabilityMissing", err)
	}
}

// TestCapabilityHigherVersionDoesNotRevive pins that a stale version cannot re-arm a revoked authorization.
func TestCapabilityHigherVersionDoesNotRevive(t *testing.T) {
	resetCapabilityLedger(t)
	peer := []byte("cli-static-key")
	if !capabilities.record(newTestCapability("cap-1", "audit-1", peer, time.Now().Add(time.Hour), "p2p")) {
		t.Fatal("record failed")
	}
	capabilities.revokeSession("audit-1", 5)
	stale := newTestCapability("cap-1", "audit-1", peer, time.Now().Add(time.Hour), "p2p")
	stale.AuthVersion = 4
	if capabilities.record(stale) {
		t.Fatal("a revoked ID must stay tombstoned")
	}
}

// TestCapabilityRevokeDevice pins device-scoped revocation (unbind/delete): only that device's authorizations
// are invalidated and its live connections are closed.
func TestCapabilityRevokeDevice(t *testing.T) {
	resetCapabilityLedger(t)
	peer := []byte("cli-static-key")
	c1 := newTestCapability("cap-1", "audit-1", peer, time.Now().Add(time.Hour), "p2p")
	c2 := newTestCapability("cap-2", "audit-2", peer, time.Now().Add(time.Hour), "p2p")
	c2.DeviceId = "device-2"
	if !capabilities.record(c1) || !capabilities.record(c2) {
		t.Fatal("record failed")
	}
	if _, err := capabilities.consume("cap-1", peer, "p2p"); err != nil {
		t.Fatalf("consume cap-1: %v", err)
	}
	if _, err := capabilities.consume("cap-2", peer, "p2p"); err != nil {
		t.Fatalf("consume cap-2: %v", err)
	}
	closed1, closed2 := 0, 0
	capabilities.attachClose("cap-1", func() { closed1++ })
	capabilities.attachClose("cap-2", func() { closed2++ })
	if n := capabilities.revokeDevice("device-1", 5); n != 1 || closed1 != 1 || closed2 != 0 {
		t.Fatalf("device revoke n=%d closed1=%d closed2=%d, want 1/1/0", n, closed1, closed2)
	}
	if _, err := capabilities.consume("cap-1", peer, "p2p"); !errors.Is(err, errCapabilityMissing) {
		t.Fatalf("revoked device capability = %v, want errCapabilityMissing", err)
	}
	// cap-2 (another device) must survive the device-1 revoke and remain reusable after its connection ends.
	if _, ok := capabilities.expiry("cap-2"); !ok {
		t.Fatal("another device's capability must survive the revoke")
	}
	capabilities.release("cap-2")
	if _, err := capabilities.consume("cap-2", peer, "p2p"); err != nil {
		t.Fatalf("another device's capability must survive: %v", err)
	}
}

// TestMultiplexCapabilityIsReusableAndGuardsEveryOpen pins the mux authorization: it may be bound by the relay
// main connection and its direct upgrade at once, every OPEN must present the exact live ID, and revocation
// closes every bound connection.
func TestMultiplexCapabilityIsReusableAndGuardsEveryOpen(t *testing.T) {
	resetCapabilityLedger(t)
	peer := []byte("cli-static-key")
	c := newTestCapability("cap-mux", "audit-mux", peer, time.Now().Add(time.Hour), "p2p")
	c.Multiplex = true
	c.SessionKind = SessionKindSSH
	if !capabilities.record(c) {
		t.Fatal("a multiplex capability must be recorded")
	}
	// The relay main connection and the background direct upgrade may bind it simultaneously, and the route
	// is deliberately not binding because the main connection migrates between them.
	if _, err := capabilities.consume("cap-mux", peer, "relay"); err != nil {
		t.Fatalf("first multiplex bind: %v", err)
	}
	if _, err := capabilities.consume("cap-mux", peer, "p2p"); err != nil {
		t.Fatalf("a multiplex capability must allow a concurrent second bind: %v", err)
	}
	if _, err := capabilities.authorizeMuxOpen("cap-mux", peer); err != nil {
		t.Fatalf("authorized OPEN: %v", err)
	}
	if _, err := capabilities.authorizeMuxOpen("", peer); !errors.Is(err, errCapabilityMissing) {
		t.Fatalf("an OPEN without an ID = %v, want errCapabilityMissing", err)
	}
	if _, err := capabilities.authorizeMuxOpen("cap-other", peer); !errors.Is(err, errCapabilityMissing) {
		t.Fatalf("an OPEN with an unknown ID = %v, want errCapabilityMissing", err)
	}
	if _, err := capabilities.authorizeMuxOpen("cap-mux", []byte("other-controller")); !errors.Is(err, errCapabilityPeer) {
		t.Fatalf("an OPEN from another key = %v, want errCapabilityPeer", err)
	}
	// A one-shot (non-multiplex) authorization must never authorize a mux OPEN.
	oneShot := newTestCapability("cap-ssh", "audit-ssh", peer, time.Now().Add(time.Hour), "p2p")
	if !capabilities.record(oneShot) {
		t.Fatal("record one-shot failed")
	}
	if _, err := capabilities.consume("cap-ssh", peer, "p2p"); err != nil {
		t.Fatalf("consume one-shot: %v", err)
	}
	if _, err := capabilities.authorizeMuxOpen("cap-ssh", peer); !errors.Is(err, errCapabilityMissing) {
		t.Fatalf("a one-shot capability must not authorize a mux OPEN: %v", err)
	}

	closed := 0
	capabilities.attachClose("cap-mux", func() { closed++ })
	capabilities.attachClose("cap-mux", func() { closed++ })
	if n := capabilities.revokeSession("audit-mux", 1); n != 2 || closed != 2 {
		t.Fatalf("revoke closed %d connections (hooks=%d), want 2/2", n, closed)
	}
	if _, err := capabilities.authorizeMuxOpen("cap-mux", peer); !errors.Is(err, errCapabilityMissing) {
		t.Fatalf("a revoked multiplex capability must not authorize an OPEN: %v", err)
	}
}

// TestMuxScopeAllowsOnlyAuthorizedSubstreams pins the per-OPEN scope re-check on a multiplexed connection.
func TestMuxScopeAllowsOnlyAuthorizedSubstreams(t *testing.T) {
	ssh := muxScope{kind: SessionKindSSH}
	for _, meta := range []string{"ssh", "sftp", "forward:127.0.0.1:22", "reverse:tok:127.0.0.1:0"} {
		if !ssh.allowsMeta(meta) {
			t.Errorf("an SSH session must allow %q", meta)
		}
	}
	for _, meta := range []string{"", "file:anything", "power", "keyinstall:root"} {
		if ssh.allowsMeta(meta) {
			t.Errorf("an SSH session must deny %q (key install needs its own kind)", meta)
		}
	}

	fwd := muxScope{kind: SessionKindForward, forwardTarget: "10.0.0.5:22"}
	if !fwd.allowsMeta("forward:10.0.0.5:22") {
		t.Fatal("the authorized forward target must be allowed")
	}
	for _, meta := range []string{"forward:10.0.0.6:22", "ssh", "sftp", "keyinstall:root", "reverse:t:1.2.3.4:0"} {
		if fwd.allowsMeta(meta) {
			t.Errorf("a forward-only authorization must deny %q", meta)
		}
	}

	file := muxScope{kind: SessionKindFile}
	for _, meta := range []string{"ssh", "sftp", "forward:1.2.3.4:1", "keyinstall:root"} {
		if file.allowsMeta(meta) {
			t.Errorf("a file authorization must deny %q", meta)
		}
	}

	// A key-install authorization is its own kind: key install only, never ssh/sftp/forward/reverse.
	ki := muxScope{kind: SessionKindKeyInstall}
	if !ki.allowsMeta("keyinstall:root") {
		t.Fatal("a key-install authorization must allow its own substream")
	}
	for _, meta := range []string{"ssh", "sftp", "forward:127.0.0.1:22", "reverse:tok:127.0.0.1:0"} {
		if ki.allowsMeta(meta) {
			t.Errorf("a key-install authorization must deny %q", meta)
		}
	}

	if !(muxScope{}).allowsMeta("anything") {
		t.Fatal("an old CP without a scope must keep the legacy behavior")
	}
}

// TestCapabilityPresenceGatesBind pins that only an issued, unexpired authorization makes SESSION_BIND mandatory
// (an old CP issues none and keeps the legacy path).
func TestCapabilityPresenceGatesBind(t *testing.T) {
	resetCapabilityLedger(t)
	peer := []byte("cli-static-key")
	if capabilities.hasAuthorizationForPeer(peer) {
		t.Fatal("no authorization must mean no bind requirement")
	}
	if !capabilities.record(newTestCapability("cap-1", "audit-1", peer, time.Now().Add(time.Hour), "p2p")) {
		t.Fatal("record failed")
	}
	if !capabilities.hasAuthorizationForPeer(peer) {
		t.Fatal("a pending capability must require a bind")
	}
	if capabilities.hasAuthorizationForPeer([]byte("other-key")) {
		t.Fatal("another controller key must not be affected")
	}
}

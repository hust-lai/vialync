package agent

import (
	"errors"
	"testing"
	"time"
)

func TestCapabilityAuthFloorRejectsOldConsumeRenewAndMux(t *testing.T) {
	resetCapabilityLedger(t)
	peer := []byte("floor-controller-key")
	old := newTestCapability("cap-floor-old", "audit-floor", peer, time.Now().Add(time.Hour), "p2p")
	old.Multiplex = true
	old.AuthVersion = 3
	if !capabilities.record(old) {
		t.Fatal("record v3 capability")
	}
	if _, err := capabilities.consume(old.CapabilityId, peer, "p2p"); err != nil {
		t.Fatalf("consume before revoke: %v", err)
	}

	// Simulate a device-scoped revoke that was missed while offline, followed by registration snapshot v4.
	capabilities.observeDeviceAuthVersion("device-1", 4)
	if _, err := capabilities.consume(old.CapabilityId, peer, "p2p"); !errors.Is(err, errCapabilityAuthVersion) {
		t.Fatalf("old consume = %v, want stale auth version", err)
	}
	if _, err := capabilities.authorizeMuxOpen(old.CapabilityId, peer); !errors.Is(err, errCapabilityAuthVersion) {
		t.Fatalf("old mux OPEN = %v, want stale auth version", err)
	}

	renew := newTestCapability(old.CapabilityId, "audit-floor", peer, time.Now().Add(2*time.Hour), "p2p")
	renew.Mode = CapabilityModeRenew
	renew.AuthVersion = 3
	if capabilities.record(renew) {
		t.Fatal("stale renew must not extend an active authorization")
	}

	// A new ID at the current generation is valid; unrelated devices keep their own floors.
	fresh := newTestCapability("cap-floor-new", "audit-floor-new", peer, time.Now().Add(time.Hour), "p2p")
	fresh.Multiplex = true
	fresh.AuthVersion = 4
	if !capabilities.record(fresh) {
		t.Fatal("current-generation capability must be recorded")
	}
	if _, err := capabilities.consume(fresh.CapabilityId, peer, "p2p"); err != nil {
		t.Fatalf("current consume: %v", err)
	}
	if _, err := capabilities.authorizeMuxOpen(fresh.CapabilityId, peer); err != nil {
		t.Fatalf("current mux OPEN: %v", err)
	}
	other := newTestCapability("cap-floor-other", "audit-other", peer, time.Now().Add(time.Hour), "p2p")
	other.DeviceId = "device-2"
	other.AuthVersion = 1
	if !capabilities.record(other) {
		t.Fatal("another device must not inherit device-1's floor")
	}
}

func TestLegacyV1CapabilityRejectedAfterFirstRevokeAndACK2(t *testing.T) {
	resetCapabilityLedger(t)
	peer := []byte("legacy-v1-controller")
	old := newTestCapability("cap-legacy-v1", "audit-legacy-v1", peer, time.Now().Add(time.Hour), "p2p")
	old.Multiplex = true
	old.AuthVersion = 1
	if !capabilities.record(old) {
		t.Fatal("old CP v1 capability should be accepted before any revoke")
	}

	// Missed while offline: the first real revoke after baseline 2 advances to 3.
	capabilities.revokeDevice("device-1", 3)
	// Reconnect registration ACK=2 is older than the revoke floor and must not lower it.
	capabilities.observeDeviceAuthVersion("device-1", 2)
	if got := capabilities.deviceAuthFloor("device-1"); got != 3 {
		t.Fatalf("floor after ACK=2 = %d, want 3", got)
	}
	if _, err := capabilities.consume(old.CapabilityId, peer, "p2p"); !errors.Is(err, errCapabilityMissing) &&
		!errors.Is(err, errCapabilityAuthVersion) {
		t.Fatalf("old v1 consume after revoke = %v", err)
	}
	if _, err := capabilities.authorizeMuxOpen(old.CapabilityId, peer); err == nil {
		t.Fatal("old v1 mux OPEN survived first revoke")
	}
	renew := newTestCapability(old.CapabilityId, old.AuditSessionId, peer, time.Now().Add(2*time.Hour), "p2p")
	renew.Mode = CapabilityModeRenew
	renew.AuthVersion = 1
	if capabilities.record(renew) {
		t.Fatal("old v1 renew must not re-arm revoked capability")
	}
}

func TestDeviceRevokeSetsMonotonicFloor(t *testing.T) {
	resetCapabilityLedger(t)
	capabilities.revokeDevice("device-1", 9)
	capabilities.revokeDevice("device-1", 4)
	capabilities.observeDeviceAuthVersion("device-1", 7)
	if got := capabilities.deviceAuthFloor("device-1"); got != 9 {
		t.Fatalf("floor = %d, want monotonic 9", got)
	}
}

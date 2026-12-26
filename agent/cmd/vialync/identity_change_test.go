package main

import (
	"context"
	"strings"
	"testing"

	"github.com/hust-lai/vialync/agent/internal/agent"
	"github.com/hust-lai/vialync/core/config"
)

// TestControlPlaneReachabilityReportsUnreachable locks in the `vialync status` hint: a machine that lost the
// Control Plane must say so instead of printing the bare address, which made a retired/rotated CP root look
// healthy on the one screen users check first.
func TestControlPlaneReachabilityReportsUnreachable(t *testing.T) {
	note := controlPlaneReachability(context.Background(), &config.Config{ControlPlane: "127.0.0.1:1"})
	if !strings.Contains(note, "无法连接控制平面") {
		t.Fatalf("unreachable CP must be called out, got %q", note)
	}
	// Nothing to probe: no configured address means no note (and no network delay).
	if got := controlPlaneReachability(context.Background(), &config.Config{}); got != "" {
		t.Fatalf("empty CP address must not produce a note, got %q", got)
	}
	if got := controlPlaneReachability(context.Background(), nil); got != "" {
		t.Fatalf("nil config must not produce a note, got %q", got)
	}
}

// TestRenderReadInfoShowsIdentityChange locks in the user-visible side of the identity-change record: the
// delegated `status` renderer (the one Windows / Linux system mode actually print) must call out an automatic
// device-code change and the previous code, instead of leaving the user to discover a same-name duplicate.
func TestRenderReadInfoShowsIdentityChange(t *testing.T) {
	base := t.TempDir()
	t.Setenv("VIALYNC_DATA_DIR", base)
	// With VIALYNC_DATA_DIR set the data layout is the per-user one (~/.vialync), so point the home at the temp
	// dir as well and keep the real user profile untouched.
	t.Setenv("USERPROFILE", base)
	t.Setenv("HOME", base)

	if err := config.Update(func(c *config.Config) error {
		c.DeviceID = "444444444"
		c.ControlPlane = "vialync.cn:4242"
		return nil
	}); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	agent.RecordIdentityChange("555555555", "444444444", 2, agent.IdentityChangeReasonConflict)

	out, err := renderReadInfo()
	if err != nil {
		t.Fatalf("renderReadInfo: %v", err)
	}
	if !strings.Contains(out, "身份变更") || !strings.Contains(out, "555555555") || !strings.Contains(out, "444444444") {
		t.Fatalf("identity change not surfaced by status:\n%s", out)
	}
}

// TestRecordAndClearIdentityChange covers the durable record's round-trip and the manual-reset cleanup path.
func TestRecordAndClearIdentityChange(t *testing.T) {
	base := t.TempDir()
	t.Setenv("VIALYNC_DATA_DIR", base)
	t.Setenv("USERPROFILE", base)
	t.Setenv("HOME", base)

	if n := agent.LoadIdentityChange(); n != nil {
		t.Fatalf("expected no notice initially, got %+v", n)
	}
	agent.RecordIdentityChange("111111111", "222222222", 3, agent.IdentityChangeReasonMismatch)
	n := agent.LoadIdentityChange()
	if n == nil || n.OldDeviceID != "111111111" || n.NewDeviceID != "222222222" ||
		n.Generation != 3 || n.Reason != agent.IdentityChangeReasonMismatch || n.At <= 0 {
		t.Fatalf("unexpected notice: %+v", n)
	}
	agent.ClearIdentityChange()
	if n := agent.LoadIdentityChange(); n != nil {
		t.Fatalf("notice not cleared: %+v", n)
	}
}

package main

import (
	"testing"

	"github.com/hust-lai/vialync/core/config"
	pb "github.com/hust-lai/vialync/core/proto"
)

// TestDeviceMarker pins the per-row status marker for the three identity states (own / bound / authorized),
// so a merely-authorized device is visibly distinct from a manually bound one.
func TestDeviceMarker(t *testing.T) {
	cfg := &config.Config{DeviceID: "self-id"}
	cases := []struct {
		name    string
		boundBy string
		device  string
		want    string
	}{
		{"auto + self", "auto", "self-id", "*"},
		{"auto + other", "auto", "other-id", "•"},
		{"manual", "manual", "other-id", "+"},
		{"legacy empty bound_by", "", "other-id", "+"},
		{"authorized", "authorized", "other-id", "~"},
	}
	for _, c := range cases {
		d := &pb.DeviceInfo{DeviceId: c.device, BoundBy: c.boundBy}
		if got := deviceMarker(d, cfg); got != c.want {
			t.Errorf("%s: deviceMarker(%q, device=%q) = %q, want %q", c.name, c.boundBy, c.device, got, c.want)
		}
	}
}

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestRenderReadActiveSessionsJSON(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("VIALYNC_DATA_DIR", tmp)
	t.Setenv("HOME", tmp)
	t.Setenv("USERPROFILE", tmp)

	dir := filepath.Join(tmp, ".vialync", "sessions")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatalf("mkdir sessions: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sid1"), []byte("1700000000|p2p|203.0.113.5:2222|fp1\n"), 0600); err != nil {
		t.Fatalf("write session: %v", err)
	}

	raw, err := renderReadActiveSessionsJSON()
	if err != nil {
		t.Fatalf("renderReadActiveSessionsJSON: %v", err)
	}
	var rows []struct {
		ID        string `json:"id"`
		StartedAt int64  `json:"started_at"`
		Mode      string `json:"mode"`
		Remote    string `json:"remote"`
		Peer      string `json:"peer"`
	}
	if err := json.Unmarshal([]byte(raw), &rows); err != nil {
		t.Fatalf("unmarshal: %v (raw=%s)", err, raw)
	}
	if len(rows) != 1 || rows[0].ID != "sid1" || rows[0].StartedAt != 1700000000 ||
		rows[0].Mode != "p2p" || rows[0].Remote != "203.0.113.5:2222" || rows[0].Peer != "fp1" {
		t.Fatalf("unexpected rows: %+v", rows)
	}
}

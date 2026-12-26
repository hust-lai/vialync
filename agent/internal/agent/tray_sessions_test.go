package agent

import (
	"testing"
	"time"
)

func TestDecodeActiveSessionsJSON(t *testing.T) {
	raw := `[{"id":"s1","started_at":1700000000,"mode":"p2p","remote":"203.0.113.5:2222","peer":"fp1"},` +
		`{"id":"s2","started_at":1700000005,"mode":"relay","remote":"203.0.113.10:4243","peer":""}]`
	got, err := decodeActiveSessionsJSON(raw)
	if err != nil {
		t.Fatalf("decodeActiveSessionsJSON: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d sessions, want 2", len(got))
	}
	if got[0].ID != "s1" || got[0].StartedAt.Unix() != 1700000000 || got[0].Mode != "p2p" ||
		got[0].Remote != "203.0.113.5:2222" || got[0].Peer != "fp1" {
		t.Fatalf("first session decoded incorrectly: %+v", got[0])
	}
	if got[1].ID != "s2" || !got[1].StartedAt.Equal(time.Unix(1700000005, 0)) || got[1].Mode != "relay" {
		t.Fatalf("second session decoded incorrectly: %+v", got[1])
	}
}

func TestDecodeActiveSessionsJSONEmptyAndInvalid(t *testing.T) {
	got, err := decodeActiveSessionsJSON("[]")
	if err != nil || len(got) != 0 {
		t.Fatalf("empty array: got=%v err=%v", got, err)
	}
	if _, err := decodeActiveSessionsJSON("not-json"); err == nil {
		t.Fatal("invalid JSON must return an error")
	}
}

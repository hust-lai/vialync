package mobile

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hust-lai/vialync/agent/clientcore"
	"github.com/hust-lai/vialync/core/transport"
)

// TestCursorRoundTrip: nextCursor is opaque to Android but must round-trip back to the same offset.
func TestCursorRoundTrip(t *testing.T) {
	for _, offset := range []uint32{0, 1, 200, 1000, 4_000_000_000} {
		cursor := encodeCursor(offset)
		got, err := decodeCursor(cursor)
		if err != nil {
			t.Fatalf("decodeCursor(%q): %v", cursor, err)
		}
		if got != offset {
			t.Errorf("cursor round trip = %d, want %d", got, offset)
		}
	}
	if got, err := decodeCursor(""); err != nil || got != 0 {
		t.Errorf("empty cursor = %d, %v; want 0, nil", got, err)
	}
	// A malformed cursor is an error, never a silent restart from page one (that would duplicate rows).
	bad := []string{"not-base64!", base64.RawURLEncoding.EncodeToString([]byte("x:1")), base64.RawURLEncoding.EncodeToString([]byte("o:abc"))}
	for _, cursor := range bad {
		if _, err := decodeCursor(cursor); err == nil {
			t.Errorf("decodeCursor(%q) accepted a malformed cursor", cursor)
		}
	}
}

// TestBrowseEntryValidation covers ANDROID-P2-11: hostile names/sizes must be rejected at the source.
func TestBrowseEntryValidation(t *testing.T) {
	valid := []string{"report.pdf", "季度 报告.docx", "..hidden", "a b"}
	for _, name := range valid {
		if err := validateBrowseEntry(name, 0); err != nil {
			t.Errorf("validateBrowseEntry(%q) = %v, want nil", name, err)
		}
	}
	invalid := []string{"", ".", "..", "a/b", "a\\b", "bad\x01name", "del\x7f", strings.Repeat("x", browseMaxNameBytes+1)}
	for _, name := range invalid {
		if err := validateBrowseEntry(name, 0); err == nil {
			t.Errorf("validateBrowseEntry(%q) accepted an invalid name", name)
		}
	}
	if err := validateBrowseEntry("a", -1); err == nil {
		t.Error("negative size must be rejected")
	}
}

// TestBrowsePathValidation covers path escape and depth/length bounds.
func TestBrowsePathValidation(t *testing.T) {
	for _, path := range []string{"", "docs", "docs/2026", "a/b/c"} {
		if err := validateBrowsePath(path); err != nil {
			t.Errorf("validateBrowsePath(%q) = %v, want nil", path, err)
		}
	}
	deep := strings.Repeat("d/", browseMaxDepth+1) + "leaf"
	invalid := []string{"/abs", "../etc", "docs/../etc", "docs//x", "docs\\x", "a\x01b", deep, strings.Repeat("x", browseMaxPathBytes+1)}
	for _, path := range invalid {
		if err := validateBrowsePath(path); err == nil {
			t.Errorf("validateBrowsePath(%q) accepted an invalid path", path)
		}
	}
}

// TestSortKeyMapping pins the Android sort options onto the agent's sort keys.
func TestSortKeyMapping(t *testing.T) {
	cases := []struct {
		sortBy string
		desc   bool
		want   string
	}{
		{"", false, "name"},
		{"name", true, "name"}, // name is always ascending
		{"mtime", false, "mtime"},
		{"mtime", true, "mtime_desc"},
		{"size", false, "size"},
		{"SIZE", true, "size_desc"},
		{"unknown", true, "name"},
	}
	for _, c := range cases {
		if got := sortKey(c.sortBy, c.desc); got != c.want {
			t.Errorf("sortKey(%q,%v) = %q, want %q", c.sortBy, c.desc, got, c.want)
		}
	}
}

func TestRootKind(t *testing.T) {
	if got := rootKind("home"); got != "home" {
		t.Errorf("rootKind(home) = %q", got)
	}
	if got := rootKind("d"); got != "custom" {
		t.Errorf("rootKind(d) = %q", got)
	}
}

func stubFileIdentity(t *testing.T) {
	t.Helper()
	prev := loadFileIdentity
	loadFileIdentity = func() (*transport.Identity, error) { return &transport.Identity{}, nil }
	t.Cleanup(func() { loadFileIdentity = prev })
}

func TestFileSessionRejectsStaleGuardBeforeRegistrationAndDial(t *testing.T) {
	stubFileIdentity(t)
	prev := openTunnelOpener
	var dials atomic.Int32
	openTunnelOpener = func(context.Context, clientcore.Options, bool) (*clientcore.Tunnel, error) {
		dials.Add(1)
		return nil, errors.New("must not dial")
	}
	t.Cleanup(func() { openTunnelOpener = prev })

	epochErr := errors.New("epoch changed")
	s := NewFileSession(&FileSessionOptions{
		DeviceID:     "123456789",
		ControlPlane: "127.0.0.1:1",
		AccountGuard: func() error { return epochErr },
	})
	if s.untrack != nil {
		t.Fatal("stale handle must not be registered")
	}
	if err := s.Connect(); !errors.Is(err, epochErr) {
		t.Fatalf("Connect error = %v, want epoch error", err)
	}
	if dials.Load() != 0 {
		t.Fatalf("dials = %d, want 0", dials.Load())
	}
}

func TestFileSessionLogoutDuringDialDoesNotPublishTunnel(t *testing.T) {
	stubFileIdentity(t)
	prev := openTunnelOpener
	opened := make(chan struct{})
	release := make(chan struct{})
	tunnel := &clientcore.Tunnel{}
	openTunnelOpener = func(context.Context, clientcore.Options, bool) (*clientcore.Tunnel, error) {
		close(opened)
		<-release
		return tunnel, nil
	}
	t.Cleanup(func() { openTunnelOpener = prev })

	s := NewFileSession(&FileSessionOptions{DeviceID: "123456789", ControlPlane: "127.0.0.1:1"})
	done := make(chan error, 1)
	go func() { done <- s.Connect() }()
	<-opened
	s.abort()
	close(release)

	select {
	case err := <-done:
		if !errors.Is(err, errAccountSessionClosed) {
			t.Fatalf("Connect error = %v, want account closed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Connect did not return after logout")
	}
	s.mu.Lock()
	published := s.tunnel != nil || s.rs != nil
	s.mu.Unlock()
	if published {
		t.Fatal("dial completed after logout but tunnel was published")
	}
}

func TestFileSessionEpochFailureDuringHandshakeDoesNotPublish(t *testing.T) {
	stubFileIdentity(t)
	prevOpener := openTunnelOpener
	prevHandshake := openBrowseFileSession
	openTunnelOpener = func(context.Context, clientcore.Options, bool) (*clientcore.Tunnel, error) {
		return &clientcore.Tunnel{}, nil
	}
	guardErr := errors.New("account epoch changed")
	var valid atomic.Bool
	valid.Store(true)
	handshakeEntered := make(chan struct{})
	releaseHandshake := make(chan struct{})
	openBrowseFileSession = func(*transport.SecureConn, int) (*clientcore.ReadSession, error) {
		close(handshakeEntered)
		<-releaseHandshake
		return &clientcore.ReadSession{}, nil
	}
	t.Cleanup(func() {
		openTunnelOpener = prevOpener
		openBrowseFileSession = prevHandshake
	})

	s := NewFileSession(&FileSessionOptions{
		DeviceID:     "123456789",
		ControlPlane: "127.0.0.1:1",
		AccountGuard: func() error {
			if !valid.Load() {
				return guardErr
			}
			return nil
		},
	})
	done := make(chan error, 1)
	go func() { done <- s.Connect() }()
	<-handshakeEntered
	valid.Store(false)
	close(releaseHandshake)

	select {
	case err := <-done:
		if !errors.Is(err, guardErr) {
			t.Fatalf("Connect error = %v, want epoch error", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Connect did not return after epoch change")
	}
	s.mu.Lock()
	published := s.tunnel != nil || s.rs != nil
	s.mu.Unlock()
	if published {
		t.Fatal("handshake result was published after epoch invalidation")
	}
}

// TestBrowseJSONShape locks the §5 JSON contract Android parses: camelCase, mtime in Unix seconds, an empty
// entries array (never null) and nextCursor always present.
func TestBrowseJSONShape(t *testing.T) {
	empty := dirView{Version: browseJSONVersion, RootID: "home", Path: ""}
	empty.Entries = []entryView{}
	raw, err := json.Marshal(empty)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"version":1,"rootId":"home","path":"","entries":[],"nextCursor":"","truncated":false,"writable":false,"hidden":0}`
	if string(raw) != want {
		t.Errorf("empty dir view = %s, want %s", raw, want)
	}

	view := dirView{
		Version: browseJSONVersion,
		RootID:  "home",
		Path:    "Downloads",
		Entries: []entryView{
			{Name: "a.pdf", Size: 12, Mtime: 1750000000},
			{Name: "sub", Dir: true, Mtime: 1750000000, Writable: true},
		},
		NextCursor: encodeCursor(200),
		Truncated:  true,
		Writable:   true,
		Hidden:     2,
	}
	raw, err = json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	var back dirView
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatalf("dir view is not valid JSON: %v (%s)", err, raw)
	}
	if back.Entries[0] != view.Entries[0] || back.Entries[1] != view.Entries[1] || !back.Truncated ||
		!back.Writable || back.Hidden != 2 {
		t.Errorf("dir view round trip = %+v", back)
	}

	roots, err := json.Marshal(rootsView{Version: browseJSONVersion, Roots: []rootView{
		{ID: "home", Name: "主目录", Kind: "home", Writable: false},
		{ID: "docs", Name: "Documents", Kind: "custom", Writable: true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	wantRoots := `{"version":1,"roots":[` +
		`{"id":"home","name":"主目录","kind":"home","writable":false},` +
		`{"id":"docs","name":"Documents","kind":"custom","writable":true}]}`
	if string(roots) != wantRoots {
		t.Errorf("roots view = %s, want %s", roots, wantRoots)
	}
}

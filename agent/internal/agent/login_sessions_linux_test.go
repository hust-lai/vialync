//go:build linux

package agent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

func TestLoginSessionUsableFilters(t *testing.T) {
	base := LoginSession{ID: "2", UID: 1000, Name: "alice", Active: true, Class: "user", Seat: "seat0"}
	tests := []struct {
		name      string
		mutate    func(*LoginSession)
		usable    bool
		graphical bool
	}{
		{"active user", func(s *LoginSession) {}, true, true},
		{"inactive user", func(s *LoginSession) { s.Active = false }, false, false},
		{"root", func(s *LoginSession) { s.UID = 0; s.Name = "root" }, false, false},
		{"zero uid but ordinary name", func(s *LoginSession) { s.UID = 0 }, false, false},
		{"missing uid", func(s *LoginSession) { s.UID = -1 }, false, false},
		{"manager", func(s *LoginSession) { s.Class = "manager" }, false, false},
		{"manager early", func(s *LoginSession) { s.Class = "manager-early"; s.UID = 60592; s.Name = "gdm-greeter" }, false, false},
		{"greeter", func(s *LoginSession) { s.Class = "greeter" }, false, false},
		{"lock screen", func(s *LoginSession) { s.Class = "lock-screen" }, false, false},
		{"class case insensitive", func(s *LoginSession) { s.Class = "USER" }, true, true},
		{"unspecified desktop class", func(s *LoginSession) { s.Class = "unspecified" }, true, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := base
			tc.mutate(&s)
			if got := s.Usable(); got != tc.usable {
				t.Fatalf("Usable()=%v want %v", got, tc.usable)
			}
			if got := s.GraphicalCandidate(); got != tc.graphical {
				t.Fatalf("GraphicalCandidate()=%v want %v", got, tc.graphical)
			}
		})
	}
}

func TestIsGraphicalSession(t *testing.T) {
	base := LoginSession{ID: "2", UID: 1000, Name: "alice", Active: true, Class: "user"}
	tests := []struct {
		name   string
		mutate func(*LoginSession)
		want   bool
	}{
		{"wayland", func(s *LoginSession) { s.Type = "wayland" }, true},
		{"x11", func(s *LoginSession) { s.Type = "x11" }, true},
		{"mir", func(s *LoginSession) { s.Type = "mir" }, true},
		{"unspecified with seat", func(s *LoginSession) { s.Type = "unspecified"; s.Seat = "seat0" }, true},
		{"empty type with display", func(s *LoginSession) { s.Display = ":0" }, true},
		{"tty with seat remains text", func(s *LoginSession) { s.Type = "tty"; s.Seat = "seat0" }, false},
		{"remote tty remains text", func(s *LoginSession) { s.Type = "tty"; s.Remote = true; s.Display = "localhost:10" }, false},
		{"inactive wayland", func(s *LoginSession) { s.Type = "wayland"; s.Active = false }, false},
		{"manager wayland", func(s *LoginSession) { s.Type = "wayland"; s.Class = "manager" }, false},
		{"root x11", func(s *LoginSession) { s.UID = 0; s.Name = "root"; s.Type = "x11" }, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := base
			tc.mutate(&s)
			if got := IsGraphicalSession(s); got != tc.want {
				t.Fatalf("IsGraphicalSession(%+v)=%v want %v", s, got, tc.want)
			}
		})
	}
}

func TestActiveUIDsAndPrimaryActiveUID(t *testing.T) {
	sessions := []LoginSession{
		{ID: "9", UID: 1002, Name: "carol", Active: true, Class: "user", Type: "x11", Remote: true},
		{ID: "3", UID: 1000, Name: "alice", Active: true, Class: "user", Type: "unspecified", Seat: "seat0"},
		{ID: "4", UID: 1000, Name: "alice", Active: true, Class: "user", Type: "wayland", Seat: "seat0"},
		{ID: "5", UID: 1001, Name: "bob", Active: false, Class: "user", Type: "wayland", Seat: "seat0"},
		{ID: "6", UID: 1003, Name: "dave", Active: true, Class: "user", Type: "tty", Remote: true},
		{ID: "7", UID: 1004, Name: "gdm", Active: true, Class: "greeter", Type: "wayland"},
	}
	// Any active graphical session takes precedence over SSH/text sessions. Multiple graphical
	// seats remain routable; duplicate sessions for one UID are collapsed.
	if got := ActiveUIDs(sessions); len(got) != 2 || got[0] != 1000 || got[1] != 1002 {
		t.Fatalf("ActiveUIDs=%v, want [1000 1002]", got)
	}
	uid, ok := PrimaryActiveUID(sessions)
	if !ok || uid != 1000 {
		t.Fatalf("PrimaryActiveUID=(%d,%v), want (1000,true)", uid, ok)
	}
	if uid, ok := PrimaryActiveUID([]LoginSession{{UID: 1001, Active: false, Class: "user"}}); ok {
		t.Fatalf("inactive primary uid=%d", uid)
	}
}

func TestActiveUIDsAndPrimaryActiveUIDHeadlessFallback(t *testing.T) {
	sessions := []LoginSession{
		{ID: "9", UID: 1002, Name: "carol", Active: true, Class: "user", Type: "tty", Remote: true},
		{ID: "3", UID: 1000, Name: "alice", Active: true, Class: "user"},
		{ID: "5", UID: 1001, Name: "bob", Active: false, Class: "user", Type: "wayland", Seat: "seat0"},
	}
	if got := ActiveUIDs(sessions); len(got) != 2 || got[0] != 1000 || got[1] != 1002 {
		t.Fatalf("ActiveUIDs=%v, want [1000 1002]", got)
	}
	uid, ok := PrimaryActiveUID(sessions)
	if !ok || uid != 1000 {
		t.Fatalf("PrimaryActiveUID=(%d,%v), want local text uid 1000", uid, ok)
	}
	if uid, ok := PrimaryActiveUID(sessions[:1]); !ok || uid != 1002 {
		t.Fatalf("SSH-only PrimaryActiveUID=(%d,%v), want (1002,true)", uid, ok)
	}
}

func TestLoginSessionCacheUIDActiveUsesHybridRule(t *testing.T) {
	sessions := []LoginSession{
		{ID: "gui", UID: 1000, Name: "alice", Active: true, Class: "user", Type: "wayland"},
		{ID: "ssh", UID: 1001, Name: "bob", Active: true, Class: "user", Type: "tty", Remote: true},
	}
	c := &LoginSessionCache{Query: func(context.Context) ([]LoginSession, error) {
		return sessions, nil
	}}
	if active, err := c.UIDActive(context.Background(), 1000); err != nil || !active {
		t.Fatalf("graphical UIDActive=(%v,%v), want true", active, err)
	}
	if active, err := c.UIDActive(context.Background(), 1001); err != nil || active {
		t.Fatalf("SSH UID while desktop exists=(%v,%v), want false", active, err)
	}
	c = &LoginSessionCache{Query: func(context.Context) ([]LoginSession, error) {
		return []LoginSession{{ID: "ssh", UID: 1001, Name: "bob", Active: true, Class: "user", Type: "tty", Remote: true}}, nil
	}}
	if active, err := c.UIDActive(context.Background(), 1001); err != nil || !active {
		t.Fatalf("headless SSH UIDActive=(%v,%v), want true", active, err)
	}
}

func TestLoginSessionCacheErrorIsNotEmptySnapshot(t *testing.T) {
	var calls atomic.Int32
	wantErr := errors.New("dbus unavailable")
	c := &LoginSessionCache{Query: func(context.Context) ([]LoginSession, error) {
		calls.Add(1)
		return nil, wantErr
	}}
	if got, err := c.Sessions(context.Background(), true); !errors.Is(err, wantErr) || got != nil {
		t.Fatalf("Sessions()=(%v,%v), want nil,wantErr", got, err)
	}
	if active, err := c.UIDActive(context.Background(), 1000); err == nil || active {
		t.Fatalf("UIDActive()=(%v,%v), want false,error", active, err)
	}
}

func TestLoginSessionCacheTTLAndConcurrentUse(t *testing.T) {
	now := time.Unix(1000, 0)
	var calls atomic.Int32
	c := &LoginSessionCache{
		TTL: 5 * time.Second,
		Now: func() time.Time { return now },
		Query: func(context.Context) ([]LoginSession, error) {
			calls.Add(1)
			return []LoginSession{{ID: "2", UID: 1000, Name: "alice", Active: true, Class: "user"}}, nil
		},
	}
	if _, err := c.Sessions(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Sessions(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("calls=%d, want 1 within TTL", got)
	}
	now = now.Add(6 * time.Second)
	active, err := c.UIDActive(context.Background(), 1000)
	if err != nil || !active {
		t.Fatalf("UIDActive=(%v,%v)", active, err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("calls=%d after expiry, want 2", got)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = c.UIDActive(context.Background(), 1000)
		}()
	}
	wg.Wait()
}

func TestApplyLoginProperties(t *testing.T) {
	s := LoginSession{}
	props := map[string]dbus.Variant{
		"Active":  dbus.MakeVariant(true),
		"Remote":  dbus.MakeVariant(false),
		"Class":   dbus.MakeVariant("user"),
		"Name":    dbus.MakeVariant("alice"),
		"Type":    dbus.MakeVariant("wayland"),
		"State":   dbus.MakeVariant("active"),
		"Seat":    dbus.MakeVariant("seat0"),
		"Leader":  dbus.MakeVariant(uint32(42)),
		"VTNr":    dbus.MakeVariant(uint32(2)),
		"Unknown": dbus.MakeVariant("ignored"),
	}
	applyLoginProperties(&s, props)
	if !s.Active || s.Remote || s.Class != "user" || s.Name != "alice" || s.Type != "wayland" ||
		s.State != "active" || s.Seat != "seat0" || s.Leader != 42 || s.VTNr != 2 {
		t.Fatalf("unexpected session: %+v", s)
	}
}

func TestLiveLogindQueryReadOnly(t *testing.T) {
	if os.Getenv("VIALYNC_LIVE_LOGIND") != "1" {
		t.Skip("set VIALYNC_LIVE_LOGIND=1 for a read-only host logind check")
	}
	sessions, err := queryLoginSessions(context.Background())
	if err != nil {
		t.Fatalf("live logind query: %v", err)
	}
	for _, s := range sessions {
		if s.UID <= 0 || s.Name == "" {
			t.Fatalf("incomplete live session: %+v", s)
		}
	}
	t.Logf("sessions=%d active_uids=%v", len(sessions), ActiveUIDs(sessions))
}

func TestQueryLoginSessionsCLIShowFailureDoesNotTruncateSnapshot(t *testing.T) {
	bin := t.TempDir()
	script := `#!/bin/sh
case "$1" in
list-sessions)
  printf '10 1000 alice seat0\n'
  ;;
show-session)
  echo "Failed to show session: connection timed out" >&2
  exit 1
  ;;
*) exit 2 ;;
esac
`
	path := filepath.Join(bin, "loginctl")
	if err := os.WriteFile(path, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	sessions, err := queryLoginSessionsCLI(context.Background())
	if err == nil || sessions != nil {
		t.Fatalf("query=(%+v,%v), want nil and error for transient show-session failure", sessions, err)
	}
	if !strings.Contains(err.Error(), "show-session") {
		t.Fatalf("error=%v, want session query context", err)
	}
}

func TestSessionGoneErrOnlyAllowsMissingSession(t *testing.T) {
	if sessionGoneErr(errors.New("exec: timeout")) {
		t.Fatal("non-exit error treated as a vanished session")
	}
	for _, tc := range []struct {
		stderr string
		want   bool
	}{
		{"Failed to get session: No such session", true},
		{"Unknown session '10'", true},
		{"Session not found", true},
		{"Failed to show session: connection timed out", false},
		{"Access denied", false},
	} {
		err := &exec.ExitError{Stderr: []byte(tc.stderr)}
		if got := sessionGoneErr(err); got != tc.want {
			t.Errorf("sessionGoneErr(%q)=%v want %v", tc.stderr, got, tc.want)
		}
	}
}

func TestParseLogindBoolAndKV(t *testing.T) {
	for _, v := range []string{"yes", "true", "1", " YES "} {
		if !parseLogindBool(v) {
			t.Errorf("parseLogindBool(%q)=false", v)
		}
	}
	for _, v := range []string{"no", "false", "0", "", "active"} {
		if parseLogindBool(v) {
			t.Errorf("parseLogindBool(%q)=true", v)
		}
	}
	kv := parseLoginctlKV("Active=yes\nClass=user\nName=alice\n")
	if kv["Active"] != "yes" || kv["Class"] != "user" || kv["Name"] != "alice" {
		t.Fatalf("KV=%v", kv)
	}
}

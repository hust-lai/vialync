//go:build linux

package main

import (
	"context"
	"errors"
	"os/user"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hust-lai/vialync/agent/internal/agent"
)

type fakeTrayProcess struct {
	pid   int
	stops int
}

func (p *fakeTrayProcess) PID() int { return p.pid }
func (p *fakeTrayProcess) Stop(time.Duration) error {
	p.stops++
	return nil
}

type fakeTrayBackend struct {
	sessions []agent.LoginSession
	queryErr error
	env      map[int]map[string]string
	spawns   []traySpawnSpec
	procs    map[int]*fakeTrayProcess
	nextPID  int
}

func (b *fakeTrayBackend) ActiveSessions(context.Context) ([]agent.LoginSession, error) {
	if b.queryErr != nil {
		return nil, b.queryErr
	}
	return append([]agent.LoginSession(nil), b.sessions...), nil
}
func (b *fakeTrayBackend) DesktopEnv(uid int, _ string) (map[string]string, bool) {
	env, ok := b.env[uid]
	return env, ok
}
func (b *fakeTrayBackend) FindRunning(uid int, _ string) (trayProcess, bool) {
	p, ok := b.procs[uid]
	return p, ok
}
func (b *fakeTrayBackend) Spawn(spec traySpawnSpec) (trayProcess, error) {
	b.spawns = append(b.spawns, spec)
	b.nextPID++
	p := &fakeTrayProcess{pid: 4000 + b.nextPID}
	b.procs[spec.UID] = p
	return p, nil
}

func trayTestSession(uid int, active bool) agent.LoginSession {
	return agent.LoginSession{ID: "s", UID: uid, Name: "u", Active: active, Class: "user", Seat: "seat0"}
}

func TestTrayCoordinatorSwitchLogoutReloginAndStop(t *testing.T) {
	oldLookup := lookupTrayUser
	lookupTrayUser = func(uid string) (*user.User, error) {
		return &user.User{Uid: uid, Gid: uid, Username: "user" + uid, HomeDir: "/home/user" + uid}, nil
	}
	t.Cleanup(func() { lookupTrayUser = oldLookup })

	b := &fakeTrayBackend{
		env: map[int]map[string]string{
			1000: {"DISPLAY": ":0", "HOME": "/root", "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus"},
			1001: {"WAYLAND_DISPLAY": "wayland-0", "HOME": "/root"},
		},
		procs: make(map[int]*fakeTrayProcess),
	}
	c := newTrayCoordinator(b, "/usr/local/bin/vialync")
	ctx := context.Background()

	b.sessions = []agent.LoginSession{trayTestSession(1000, true)}
	c.reconcile(ctx)
	if len(b.spawns) != 1 || c.current != 1000 {
		t.Fatalf("A not started: spawns=%d current=%d", len(b.spawns), c.current)
	}
	pidA := b.procs[1000]
	c.reconcile(ctx)
	if len(b.spawns) != 1 || pidA.stops != 0 {
		t.Fatalf("duplicate spawn or stop on idempotent tick: spawns=%d stops=%d", len(b.spawns), pidA.stops)
	}

	b.sessions = []agent.LoginSession{trayTestSession(1001, true), trayTestSession(1000, false)}
	c.reconcile(ctx)
	if pidA.stops != 1 || c.current != 1001 || len(b.spawns) != 2 {
		t.Fatalf("A→B switch failed: A stops=%d current=%d spawns=%d", pidA.stops, c.current, len(b.spawns))
	}
	if _, ok := c.trays[1000]; ok {
		t.Fatal("old UID remained in managed map")
	}

	b.sessions = nil
	c.reconcile(ctx)
	if c.current != 0 || len(c.trays) != 0 || b.procs[1001].stops != 1 {
		t.Fatalf("logout did not clear B: current=%d trays=%d stops=%d", c.current, len(c.trays), b.procs[1001].stops)
	}

	// Simulate process exit; a new login must be allowed to spawn again.
	delete(b.procs, 1001)
	b.sessions = []agent.LoginSession{trayTestSession(1001, true)}
	c.reconcile(ctx)
	if len(b.spawns) != 3 || c.current != 1001 {
		t.Fatalf("re-login did not respawn: spawns=%d current=%d", len(b.spawns), c.current)
	}
	c.stop()
	if c.current != 0 || b.procs[1001].stops != 1 {
		t.Fatalf("agent stop did not stop tray")
	}
}

func TestTrayCoordinatorIgnoresSSHWhenDesktopExists(t *testing.T) {
	oldLookup := lookupTrayUser
	lookupTrayUser = func(uid string) (*user.User, error) {
		return &user.User{Uid: uid, Gid: uid, Username: "user" + uid, HomeDir: "/home/user" + uid}, nil
	}
	t.Cleanup(func() { lookupTrayUser = oldLookup })
	b := &fakeTrayBackend{
		sessions: []agent.LoginSession{
			{ID: "ssh", UID: 1001, Name: "devel", Active: true, Class: "user", Type: "tty", Remote: true},
			{ID: "gui", UID: 1000, Name: "lai", Active: true, Class: "user", Type: "wayland", Seat: "seat0"},
		},
		env: map[int]map[string]string{
			1000: {"WAYLAND_DISPLAY": "wayland-0"},
			1001: {"DISPLAY": ":99"},
		},
		procs: make(map[int]*fakeTrayProcess),
	}
	c := newTrayCoordinator(b, "/usr/local/bin/vialync")
	c.reconcile(context.Background())
	if c.current != 1000 || len(b.spawns) != 1 || b.spawns[0].UID != 1000 {
		t.Fatalf("desktop target current=%d spawns=%+v, want only uid1000", c.current, b.spawns)
	}

	// A text-only session on a headless host may still anchor file routing, but never a tray.
	c.stop()
	b.sessions = []agent.LoginSession{{ID: "ssh", UID: 1001, Name: "devel", Active: true, Class: "user", Type: "tty", Remote: true}}
	headless := newTrayCoordinator(b, "/usr/local/bin/vialync")
	headless.reconcile(context.Background())
	if headless.current != 0 || len(b.spawns) != 1 {
		t.Fatalf("SSH session started tray: current=%d spawns=%d", headless.current, len(b.spawns))
	}
}

func TestTrayCoordinatorQueryErrorKeepsState(t *testing.T) {
	oldLookup := lookupTrayUser
	lookupTrayUser = func(uid string) (*user.User, error) {
		return &user.User{Uid: uid, Gid: uid, Username: "u", HomeDir: "/home/u"}, nil
	}
	t.Cleanup(func() { lookupTrayUser = oldLookup })
	b := &fakeTrayBackend{
		sessions: []agent.LoginSession{trayTestSession(1000, true)},
		env:      map[int]map[string]string{1000: {"DISPLAY": ":0"}},
		procs:    make(map[int]*fakeTrayProcess),
	}
	c := newTrayCoordinator(b, "/usr/local/bin/vialync")
	c.reconcile(context.Background())
	p := b.procs[1000]
	b.queryErr = errors.New("dbus unavailable")
	b.sessions = nil
	c.reconcile(context.Background())
	if c.current != 1000 || p.stops != 0 {
		t.Fatalf("query error caused logout: current=%d stops=%d", c.current, p.stops)
	}
}

type blockingTrayBackend struct {
	*fakeTrayBackend
	findStarted chan struct{}
	findRelease chan struct{}
	once        sync.Once
}

func (b *blockingTrayBackend) FindRunning(uid int, exe string) (trayProcess, bool) {
	b.once.Do(func() { close(b.findStarted) })
	<-b.findRelease
	return b.fakeTrayBackend.FindRunning(uid, exe)
}

func TestTrayCoordinatorDesktopEnvFailurePreservesTray(t *testing.T) {
	lookupTrayUserForTest(t)
	b := &fakeTrayBackend{
		sessions: []agent.LoginSession{trayTestSession(1000, true)},
		env:      map[int]map[string]string{1000: {"DISPLAY": ":0"}},
		procs:    make(map[int]*fakeTrayProcess),
	}
	c := newTrayCoordinator(b, "/usr/local/bin/vialync")
	c.reconcile(context.Background())
	p := b.procs[1000]
	delete(b.env, 1000)
	c.reconcile(context.Background())
	if c.current != 1000 || p.stops != 0 {
		t.Fatalf("transient env failure stopped tray: current=%d stops=%d", c.current, p.stops)
	}
	b.env[1000] = map[string]string{"DISPLAY": ":0"}
	c.reconcile(context.Background())
	if len(b.spawns) != 1 || p.stops != 0 {
		t.Fatalf("env recovery spawned duplicate or stopped tray: spawns=%d stops=%d", len(b.spawns), p.stops)
	}
	c.stop()
}

func TestTrayCoordinatorEnvFailureAfterUserSwitchStopsOldTray(t *testing.T) {
	lookupTrayUserForTest(t)
	b := &fakeTrayBackend{
		sessions: []agent.LoginSession{trayTestSession(1000, true)},
		env:      map[int]map[string]string{1000: {"DISPLAY": ":0"}},
		procs:    make(map[int]*fakeTrayProcess),
	}
	c := newTrayCoordinator(b, "/usr/local/bin/vialync")
	c.reconcile(context.Background())
	old := b.procs[1000]

	b.sessions = []agent.LoginSession{
		trayTestSession(1001, true),
		{ID: "old", UID: 1000, Name: "u1000", Active: false, Class: "user", Type: "wayland"},
	}
	delete(b.env, 1000)
	delete(b.env, 1001)
	c.reconcile(context.Background())
	if old.stops != 1 || c.current != 0 || len(c.trays) != 0 {
		t.Fatalf("old tray retained after switch with unavailable new env: stops=%d current=%d trays=%d", old.stops, c.current, len(c.trays))
	}
	if len(b.spawns) != 1 {
		t.Fatalf("new tray spawned without display env: %d", len(b.spawns))
	}

	b.env[1001] = map[string]string{"WAYLAND_DISPLAY": "wayland-0"}
	c.reconcile(context.Background())
	if c.current != 1001 || len(b.spawns) != 2 {
		t.Fatalf("new desktop did not recover: current=%d spawns=%d", c.current, len(b.spawns))
	}
	c.stop()
}

func TestTrayCoordinatorStopWaitsForReconcileAndDoesNotRespawn(t *testing.T) {
	lookupTrayUserForTest(t)
	base := &fakeTrayBackend{
		sessions: []agent.LoginSession{trayTestSession(1000, true)},
		env:      map[int]map[string]string{1000: {"DISPLAY": ":0"}},
		procs:    make(map[int]*fakeTrayProcess),
	}
	b := &blockingTrayBackend{
		fakeTrayBackend: base,
		findStarted:     make(chan struct{}),
		findRelease:     make(chan struct{}),
	}
	c := newTrayCoordinator(b, "/usr/local/bin/vialync")
	reconcileDone := make(chan struct{})
	go func() {
		c.reconcile(context.Background())
		close(reconcileDone)
	}()
	select {
	case <-b.findStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("reconcile did not reach FindRunning")
	}
	stopDone := make(chan struct{})
	go func() {
		c.stop()
		close(stopDone)
	}()
	select {
	case <-stopDone:
		t.Fatal("stop returned while reconcile still held the lifecycle lock")
	case <-time.After(50 * time.Millisecond):
	}
	close(b.findRelease)
	select {
	case <-reconcileDone:
	case <-time.After(5 * time.Second):
		t.Fatal("reconcile did not finish")
	}
	select {
	case <-stopDone:
	case <-time.After(5 * time.Second):
		t.Fatal("stop did not finish after reconcile")
	}
	if len(base.spawns) != 1 {
		t.Fatalf("spawns=%d, want exactly one", len(base.spawns))
	}
	p := base.procs[1000]
	if p.stops != 1 {
		t.Fatalf("stop count=%d, want 1", p.stops)
	}
	c.mu.Lock()
	managed := len(c.trays)
	current := c.current
	stopped := c.stopped
	c.mu.Unlock()
	if managed != 0 || current != 0 || !stopped {
		t.Fatalf("post-stop state trays=%d current=%d stopped=%v", managed, current, stopped)
	}

	// A late tick after permanent shutdown must not spawn/adopt another process.
	c.reconcile(context.Background())
	if len(base.spawns) != 1 || p.stops != 1 {
		t.Fatalf("late reconcile changed stopped state: spawns=%d stops=%d", len(base.spawns), p.stops)
	}
}

func lookupTrayUserForTest(t *testing.T) {
	t.Helper()
	oldLookup := lookupTrayUser
	lookupTrayUser = func(uid string) (*user.User, error) {
		return &user.User{Uid: uid, Gid: uid, Username: "user" + uid, HomeDir: "/home/user" + uid}, nil
	}
	t.Cleanup(func() { lookupTrayUser = oldLookup })
}

func TestTraySpawnSpecEnvironmentAndRootRefusal(t *testing.T) {
	oldLookup := lookupTrayUser
	lookupTrayUser = func(uid string) (*user.User, error) {
		return &user.User{Uid: uid, Gid: uid, Username: "alice", HomeDir: "/home/alice"}, nil
	}
	t.Cleanup(func() { lookupTrayUser = oldLookup })
	env := map[string]string{
		"DISPLAY":                  ":0",
		"WAYLAND_DISPLAY":          "",
		"XAUTHORITY":               "/home/alice/.Xauthority",
		"HOME":                     "/root",
		"DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus; rm -rf /",
		"PATH":                     "/unexpected",
	}
	spec, err := makeTraySpawnSpec(1000, "", env, "/usr/local/bin/vialync")
	if err != nil {
		t.Fatal(err)
	}
	rendered := strings.Join(spec.environment(), "\n")
	if !strings.Contains(rendered, "HOME=/home/alice") || strings.Contains(rendered, "HOME=/root") {
		t.Fatalf("bad HOME: %s", rendered)
	}
	if !strings.Contains(rendered, "PATH=/usr/local/bin:/usr/bin:/bin") || strings.Contains(rendered, "PATH=/unexpected") {
		t.Fatalf("PATH must be the fixed trusted value: %s", rendered)
	}
	if !strings.Contains(rendered, "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus; rm -rf /") {
		// The metacharacter is passed verbatim as one exec env value; there is no shell.
		t.Fatalf("environment allowlist mismatch: %s", rendered)
	}
	if _, err := makeTraySpawnSpec(0, "root", env, "/x"); err == nil {
		t.Fatal("root tray must be refused")
	}
	if _, err := makeTraySpawnSpec(1000, "", map[string]string{"HOME": "/root"}, "/x"); err == nil {
		t.Fatal("tray without display must be refused")
	}
}

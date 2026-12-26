//go:build linux

// tray_session_linux.go coordinates the companion tray with the active logind desktop user.
// Unlike the old one-shot probe, reconciliation continues after startup so fast user switching,
// logout and a crashed tray all converge. Processes started by root are direct children with
// explicit UID/GID credentials and a minimal environment; no `su -c` shell is involved.

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/agent/internal/agent"
	"github.com/hust-lai/vialync/core/log"
)

const trayReconcileInterval = 5 * time.Second

// traySessionEnvKeys is intentionally narrow. Values come from the selected user's own desktop
// process and are passed directly as exec environment entries, never through a shell.
var traySessionEnvKeys = []string{
	"DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "XAUTHORITY",
	"XDG_SESSION_TYPE", "XDG_SESSION_DESKTOP", "XDG_CURRENT_DESKTOP", "DESKTOP_SESSION",
	"LANG", "LC_ALL", "LC_CTYPE", "TZ",
}

type trayProcess interface {
	PID() int
	Stop(time.Duration) error
}

// unmanagedExistingTray marks an exact pre-existing process that cannot be safely adopted
// (for example, pidfd unavailable). It prevents duplicate spawns but is never signaled.
type unmanagedExistingTray struct{ pid int }

func (p unmanagedExistingTray) PID() int                 { return p.pid }
func (p unmanagedExistingTray) Stop(time.Duration) error { return nil }

type traySpawnSpec struct {
	UID  int
	GID  int
	Home string
	User string
	Env  map[string]string
	Exe  string
}

type traySessionBackend interface {
	ActiveSessions(context.Context) ([]agent.LoginSession, error)
	DesktopEnv(uid int, name string) (map[string]string, bool)
	FindRunning(uid int, exe string) (trayProcess, bool)
	Spawn(spec traySpawnSpec) (trayProcess, error)
}

type trayManagedState struct {
	process trayProcess
}

type trayCoordinator struct {
	backend traySessionBackend
	exe     string
	now     func() time.Time

	// reconcileMu serializes a whole reconciliation (including process spawn/stop) with
	// permanent shutdown. stop therefore cannot clear the map while a late reconcile is
	// about to publish a newly adopted/spawned process.
	reconcileMu sync.Mutex
	mu          sync.Mutex
	current     int
	trays       map[int]trayManagedState
	stopped     bool
}

func newTrayCoordinator(backend traySessionBackend, exe string) *trayCoordinator {
	return &trayCoordinator{backend: backend, exe: exe, trays: make(map[int]trayManagedState)}
}

// reconcile selects one primary active graphical user. If the active account changes, the old
// managed tray is stopped before the new one is started. A query error preserves the last known
// state: a transient D-Bus failure is not evidence that everybody logged out.
func (c *trayCoordinator) reconcile(ctx context.Context) {
	c.reconcileMu.Lock()
	defer c.reconcileMu.Unlock()

	c.mu.Lock()
	stopped := c.stopped
	c.mu.Unlock()
	if stopped {
		return
	}
	sessions, err := c.backend.ActiveSessions(ctx)
	if err != nil {
		log.Warn("agent: logind session query failed; keeping current tray state", zap.Error(err))
		return
	}
	target, env, status := c.selectDesktop(sessions)
	if status != desktopSelected {
		if status == desktopEnvUnavailable {
			c.mu.Lock()
			currentUID := c.current
			c.mu.Unlock()
			if currentUID != 0 && graphicalSessionUID(sessions, currentUID) {
				// The current account is still an eligible graphical candidate; only its
				// environment probe failed transiently, so keep its healthy tray.
				return
			}
			// The old desktop is gone/ineligible and the new desktop's environment cannot be
			// read yet. Stop the old tray now; a later tick starts the new one when ready.
			c.clearTrays("previous desktop is no longer eligible")
			return
		}
		// A successful snapshot with no active graphical user means logout/headless. Stop only
		// the processes this coordinator started or precisely adopted, never another user's.
		c.clearTrays("no active graphical session")
		return
	}

	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		return
	}
	if c.current != 0 && c.current != target.UID {
		oldUID := c.current
		state := c.trays[oldUID]
		delete(c.trays, oldUID)
		c.current = 0
		c.mu.Unlock()
		if state.process != nil {
			if err := state.process.Stop(5 * time.Second); err != nil {
				log.Warn("agent: old tray did not stop cleanly", zap.Int("uid", oldUID), zap.Error(err))
			}
		}
		c.mu.Lock()
	}
	c.current = target.UID
	existing := c.trays[target.UID]
	c.mu.Unlock()

	if existing.process != nil {
		if alive, found := c.backend.FindRunning(target.UID, c.exe); found && alive.PID() == existing.process.PID() {
			return
		}
	}
	if running, found := c.backend.FindRunning(target.UID, c.exe); found {
		c.mu.Lock()
		c.trays[target.UID] = trayManagedState{process: running}
		c.mu.Unlock()
		return
	}

	spec, err := makeTraySpawnSpec(target.UID, target.Name, env, c.exe)
	if err != nil {
		log.Warn("agent: cannot construct tray process identity", zap.Int("uid", target.UID), zap.Error(err))
		return
	}
	proc, err := c.backend.Spawn(spec)
	if err != nil {
		log.Warn("agent: tray spawn failed", zap.Int("uid", target.UID), zap.Error(err))
		return
	}
	c.mu.Lock()
	if !c.stopped && c.current == target.UID {
		c.trays[target.UID] = trayManagedState{process: proc}
	} else {
		c.mu.Unlock()
		_ = proc.Stop(5 * time.Second)
		return
	}
	c.mu.Unlock()
	log.Info("agent: tray started for active desktop user", zap.Int("uid", target.UID), zap.Int("pid", proc.PID()))
}

type desktopSelectionStatus uint8

const (
	desktopNone desktopSelectionStatus = iota
	desktopSelected
	desktopEnvUnavailable
)

func (c *trayCoordinator) selectDesktop(sessions []agent.LoginSession) (agent.LoginSession, map[string]string, desktopSelectionStatus) {
	candidates := make([]agent.LoginSession, 0, len(sessions))
	// The same desktop-first snapshot used by file routing excludes SSH/text users whenever a
	// graphical session exists. A tray still requires a real display environment below; the
	// headless fallback to text sessions never starts a tray.
	for _, s := range agent.FileWorkerSessions(sessions) {
		if agent.IsGraphicalSession(s) {
			candidates = append(candidates, s)
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if a.Remote != b.Remote {
			return !a.Remote
		}
		if (a.Seat != "") != (b.Seat != "") {
			return a.Seat != ""
		}
		if a.UID != b.UID {
			return a.UID < b.UID
		}
		return a.ID < b.ID
	})
	if len(candidates) > 0 {
		// All candidate session lookups failed while graphical sessions still exist. This is
		// not proof of logout; preserve current state and retry on the next reconciliation.
		for _, s := range candidates {
			if env, ok := c.backend.DesktopEnv(s.UID, s.Name); ok {
				return s, env, desktopSelected
			}
		}
		return agent.LoginSession{}, nil, desktopEnvUnavailable
	}
	return agent.LoginSession{}, nil, desktopNone
}

func graphicalSessionUID(sessions []agent.LoginSession, uid int) bool {
	for _, s := range agent.FileWorkerSessions(sessions) {
		if s.UID == uid && agent.IsGraphicalSession(s) {
			return true
		}
	}
	return false
}

func (c *trayCoordinator) clearTrays(reason string) {
	c.mu.Lock()
	trays := c.trays
	c.trays = make(map[int]trayManagedState)
	c.current = 0
	c.mu.Unlock()
	for uid, state := range trays {
		if state.process == nil {
			continue
		}
		if err := state.process.Stop(5 * time.Second); err != nil {
			log.Warn("agent: managed tray stop failed", zap.Int("uid", uid), zap.String("reason", reason), zap.Error(err))
		}
	}
}

// stop is used by agent graceful shutdown. Unlike a transient logout, it permanently disables
// further reconciliation for this coordinator.
func (c *trayCoordinator) stop() {
	c.reconcileMu.Lock()
	defer c.reconcileMu.Unlock()
	c.mu.Lock()
	c.stopped = true
	c.mu.Unlock()
	c.clearTrays("agent stopping")
}

var lookupTrayUser = user.LookupId

func makeTraySpawnSpec(uid int, name string, env map[string]string, exe string) (traySpawnSpec, error) {
	if uid <= 0 {
		return traySpawnSpec{}, fmt.Errorf("refusing root/invalid uid %d", uid)
	}
	u, err := lookupTrayUser(strconv.Itoa(uid))
	if err != nil {
		return traySpawnSpec{}, err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return traySpawnSpec{}, err
	}
	// The passwd record, not the logind display name, determines USER/LOGNAME and home.
	name = u.Username
	cleanEnv := make(map[string]string)
	for _, key := range traySessionEnvKeys {
		if value := strings.TrimSpace(env[key]); value != "" {
			cleanEnv[key] = value
		}
	}
	if cleanEnv["DISPLAY"] == "" && cleanEnv["WAYLAND_DISPLAY"] == "" {
		return traySpawnSpec{}, fmt.Errorf("target has no display environment")
	}
	return traySpawnSpec{UID: uid, GID: gid, Home: u.HomeDir, User: name, Env: cleanEnv, Exe: exe}, nil
}

func (s traySpawnSpec) environment() []string {
	env := []string{
		"HOME=" + s.Home,
		"USER=" + s.User,
		"LOGNAME=" + s.User,
		"SHELL=/bin/sh",
		// Fixed trusted path for xdg-open/notify-send/systemctl; do not inherit root's PATH.
		"PATH=/usr/local/bin:/usr/bin:/bin",
	}
	for _, key := range traySessionEnvKeys {
		if value := s.Env[key]; value != "" {
			env = append(env, key+"="+value)
		}
	}
	return env
}

// linuxTrayProcess wraps an os.Process. Stop first terminates only the child's own process group;
// the child was started with Setpgid, so this cannot signal the root agent or another user.
type linuxTrayProcess struct {
	pid     int
	process *os.Process
	done    chan struct{}
	once    sync.Once
}

func (p *linuxTrayProcess) PID() int { return p.pid }

func (p *linuxTrayProcess) Stop(timeout time.Duration) error {
	if p == nil || p.process == nil {
		return nil
	}
	select {
	case <-p.done:
		return nil
	default:
	}
	// Setsid gives the child its own process group/pgid equal to its PID. Signaling the
	// negative PID reaches only that child's group, never the root agent's group.
	p.once.Do(func() { _ = syscall.Kill(-p.pid, syscall.SIGTERM) })
	select {
	case <-p.done:
		return nil
	case <-time.After(timeout):
		_ = syscall.Kill(-p.pid, syscall.SIGKILL)
		select {
		case <-p.done:
		case <-time.After(time.Second):
			return fmt.Errorf("tray process %d did not exit after SIGKILL", p.pid)
		}
		return nil
	}
}

func startLinuxTrayProcess(spec traySpawnSpec) (trayProcess, error) {
	if os.Geteuid() != 0 && spec.UID != os.Getuid() {
		return nil, fmt.Errorf("non-root agent cannot spawn another user's tray")
	}
	// Do not open a path under another user's home while still root: a user-controlled symlink
	// could redirect root's append open. The tray process itself creates/opens its log after
	// dropping privileges. stdout/stderr are left nil and discarded by the child runtime.
	cmd := exec.Command(spec.Exe, "tray")
	cmd.Env = spec.environment()
	cmd.Stdout, cmd.Stderr = nil, nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if os.Geteuid() == 0 {
		var groups []uint32
		if u, err := user.LookupId(strconv.Itoa(spec.UID)); err == nil {
			if gids, err := u.GroupIds(); err == nil {
				for _, gidText := range gids {
					if gid, err := strconv.ParseUint(gidText, 10, 32); err == nil {
						groups = append(groups, uint32(gid))
					}
				}
			}
		}
		cmd.SysProcAttr.Credential = &syscall.Credential{
			Uid: uint32(spec.UID), Gid: uint32(spec.GID), Groups: groups,
		}
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &linuxTrayProcess{pid: cmd.Process.Pid, process: cmd.Process, done: make(chan struct{})}
	go func() { _, _ = cmd.Process.Wait(); close(p.done) }()
	return p, nil
}

//go:build linux

// tray_managed_linux.go Linux implementation of the agent-managed tray.
//
// The root system service owns the tray lifecycle. A coordinator follows the active logind
// graphical user, starts at most one tray per UID with the target account's credentials, and
// stops only the process group it started/adopted when the user switches or logs out. Headless
// machines keep retrying in the background; SSH/CP connectivity never depends on a tray.

package main

import (
	"context"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	"github.com/hust-lai/vialync/agent/internal/agent"
	"github.com/hust-lai/vialync/core/log"
)

// desktopSessionProcs is a fallback for systems without usable logind session metadata.
var desktopSessionProcs = []string{
	"gnome-shell", "plasmashell", "kwin_wayland", "xfce4-session",
	"mate-session", "cinnamon", "lxsession", "openbox",
}

// sessionEnvKeys is kept for the /proc parser. The spawn allowlist is traySessionEnvKeys.
var sessionEnvKeys = []string{
	"DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR",
	"DBUS_SESSION_BUS_ADDRESS", "XAUTHORITY",
}

var (
	trayCoordMu     sync.Mutex
	trayCoord       *trayCoordinator
	trayCoordCancel context.CancelFunc
)

// linuxTrayBackend connects the coordinator to the real logind/proc/process implementation.
type linuxTrayBackend struct{}

func (linuxTrayBackend) ActiveSessions(ctx context.Context) ([]agent.LoginSession, error) {
	return agent.SharedLoginSessions().Sessions(ctx, true)
}

func (linuxTrayBackend) DesktopEnv(uid int, name string) (map[string]string, bool) {
	if envs, ok := findDisplayEnvForUID(uid); ok {
		return envs, true
	}
	// /proc fallback for logind implementations whose leader/environment is incomplete.
	home := userHomeDir(name)
	for _, procName := range desktopSessionProcs {
		out, err := exec.Command("pgrep", "-u", strconv.Itoa(uid), "-x", procName).Output()
		if err != nil {
			continue
		}
		pid := strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)[0]
		if pid == "" {
			continue
		}
		envs := readProcEnviron(pid)
		if hasDisplay(envs) {
			_ = home // home is resolved by makeTraySpawnSpec via passwd; retained for clarity.
			return envs, true
		}
	}
	return nil, false
}

func (linuxTrayBackend) FindRunning(uid int, exe string) (trayProcess, bool) {
	pid := findTrayPIDForUID(uid, exe)
	if pid <= 0 {
		return nil, false
	}
	process, err := os.FindProcess(pid)
	if err != nil {
		return nil, false
	}
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		// Without pidfd (older kernel/seccomp), do not adopt a process we cannot prove
		// stays the same PID for the later signal. The coordinator will still avoid
		// starting a duplicate while the exact tray command is running.
		_ = process.Release()
		return unmanagedExistingTray{pid: pid}, true
	}
	start := processStartTime(pid)
	if start == 0 || !adoptedIdentityMatches(pid, exe, start) {
		_ = unix.Close(pidfd)
		_ = process.Release()
		return nil, false
	}
	return &adoptedTrayProcess{pid: pid, exe: exe, start: start, pidfd: pidfd, process: process}, true
}

func (linuxTrayBackend) Spawn(spec traySpawnSpec) (trayProcess, error) {
	return startLinuxTrayProcess(spec)
}

// adoptedTrayProcess is a pre-existing exact-path tray. Stop signals only its PID (not a broad
// pkill), and the coordinator removes it from the managed map after termination.
type adoptedTrayProcess struct {
	pid     int
	exe     string
	start   uint64
	pidfd   int
	process *os.Process
	once    sync.Once
}

func (p *adoptedTrayProcess) PID() int { return p.pid }

func (p *adoptedTrayProcess) identityMatches() bool {
	return adoptedIdentityMatches(p.pid, p.exe, p.start)
}

func (p *adoptedTrayProcess) signal(sig syscall.Signal) error {
	if !p.identityMatches() {
		return os.ErrProcessDone
	}
	return unix.PidfdSendSignal(p.pidfd, sig, nil, 0)
}

func (p *adoptedTrayProcess) Stop(timeout time.Duration) error {
	if !p.identityMatches() {
		_ = unix.Close(p.pidfd)
		return nil
	}
	p.once.Do(func() { _ = p.signal(syscall.SIGTERM) })
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !p.identityMatches() {
			_ = unix.Close(p.pidfd)
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = p.signal(syscall.SIGKILL)
	_ = unix.Close(p.pidfd)
	return nil
}

// processStartTime reads field 22 (starttime in clock ticks) from /proc/<pid>/stat.
func processStartTime(pid int) uint64 {
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0
	}
	raw := string(data)
	closeParen := strings.LastIndexByte(raw, ')')
	if closeParen < 0 || closeParen+2 >= len(raw) {
		return 0
	}
	fields := strings.Fields(raw[closeParen+2:])
	// After "(comm)" the first field is state (field 3); starttime is field 22, index 19.
	if len(fields) <= 19 {
		return 0
	}
	n, _ := strconv.ParseUint(fields[19], 10, 64)
	return n
}

func adoptedIdentityMatches(pid int, exe string, start uint64) bool {
	if processStartTime(pid) != start {
		return false
	}
	resolved, err := os.Readlink(filepath.Join("/proc", strconv.Itoa(pid), "exe"))
	if err != nil || strings.TrimSuffix(resolved, " (deleted)") != exe {
		return false
	}
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cmdline"))
	if err != nil {
		return false
	}
	args := strings.Split(string(data), "\x00")
	return len(args) >= 2 && args[0] == exe && args[1] == "tray"
}

// findDesktopUserSession retains the old helper signature for tests/diagnostics. It returns the
// primary active non-root graphical user only; the coordinator performs ongoing reconciliation.
func findDesktopUserSession() (name, home string, envs map[string]string, ok bool) {
	sessions, err := agent.SharedLoginSessions().Sessions(context.Background(), false)
	if err != nil {
		return "", "", nil, false
	}
	uid, found := agent.PrimaryActiveUID(sessions)
	if !found {
		return "", "", nil, false
	}
	for _, s := range agent.FileWorkerSessions(sessions) {
		if s.UID != uid || !agent.IsGraphicalSession(s) {
			continue
		}
		backend := linuxTrayBackend{}
		env, found := backend.DesktopEnv(uid, s.Name)
		if !found {
			return "", "", nil, false
		}
		return s.Name, userHomeDir(s.Name), env, true
	}
	return "", "", nil, false
}

// findDisplayEnvForUID scans only the target UID's /proc entries for a display environment.
func findDisplayEnvForUID(uid int) (map[string]string, bool) {
	out, err := exec.Command("pgrep", "-u", strconv.Itoa(uid), "-d", " ").Output()
	if err != nil {
		return nil, false
	}
	for _, pid := range strings.Fields(string(out)) {
		envs := readProcEnviron(pid)
		if hasDisplay(envs) {
			return envs, true
		}
	}
	return nil, false
}

func parseLoginctlKV(out string) map[string]string {
	// Shared parser lives in internal/agent; this wrapper is only for legacy cmd tests.
	m := make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if i := strings.IndexByte(line, '='); i >= 0 {
			m[line[:i]] = line[i+1:]
		}
	}
	return m
}

func currentUserName() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return ""
}

func userHomeDir(name string) string {
	if u, err := user.Lookup(name); err == nil && u.HomeDir != "" {
		return u.HomeDir
	}
	if name == "root" {
		return "/root"
	}
	return filepath.Join("/home", name)
}

func readProcEnviron(pid string) map[string]string {
	envs := map[string]string{}
	data, err := os.ReadFile(filepath.Join("/proc", pid, "environ"))
	if err != nil {
		return envs
	}
	for _, kv := range strings.Split(string(data), "\x00") {
		eq := strings.IndexByte(kv, '=')
		if eq < 0 {
			continue
		}
		k, v := kv[:eq], kv[eq+1:]
		for _, want := range sessionEnvKeys {
			if k == want {
				envs[k] = v
			}
		}
	}
	return envs
}

func hasDisplay(envs map[string]string) bool {
	return envs["DISPLAY"] != "" || envs["WAYLAND_DISPLAY"] != ""
}

// findTrayPIDForUID finds an exact executable path + `tray` process belonging to uid. It does not
// inspect other users and avoids the old regex over every user's command line.
func findTrayPIDForUID(uid int, exe string) int {
	out, err := exec.Command("pgrep", "-u", strconv.Itoa(uid), "-f", regexp.QuoteMeta(exe)+".* tray( |$)").Output()
	if err != nil {
		return 0
	}
	for _, line := range strings.Fields(string(out)) {
		pid, err := strconv.Atoi(line)
		if err != nil || pid <= 0 {
			continue
		}
		// Verify /proc/<pid>/exe resolves to the same binary where possible, preventing a regex
		// collision from adopting an unrelated process.
		if resolved, err := os.Readlink(filepath.Join("/proc", line, "exe")); err == nil {
			resolved = strings.TrimSuffix(resolved, " (deleted)")
			if resolved != exe {
				continue
			}
		}
		return pid
	}
	return 0
}

// trayRunningFor reports whether the user already has a tray running.
func trayRunningFor(name, exe string) bool {
	u, err := user.Lookup(name)
	if err != nil {
		return false
	}
	uid, err := strconv.Atoi(u.Uid)
	return err == nil && findTrayPIDForUID(uid, exe) > 0
}

// spawnManagedTray starts the continuous coordinator. It returns after launching the goroutine;
// headless/logind failures are retried forever until stopManagedTray or process exit.
func spawnManagedTray() {
	exe, err := os.Executable()
	if err != nil {
		log.Warn("agent: cannot locate executable for tray coordinator", zap.Error(err))
		return
	}
	trayCoordMu.Lock()
	if trayCoord != nil {
		trayCoordMu.Unlock()
		return
	}
	coord := newTrayCoordinator(linuxTrayBackend{}, exe)
	ctx, cancel := context.WithCancel(context.Background())
	trayCoord, trayCoordCancel = coord, cancel
	trayCoordMu.Unlock()

	go func() {
		coord.reconcile(ctx)
		ticker := time.NewTicker(trayReconcileInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				coord.reconcile(ctx)
			}
		}
	}()
}

// ensureTrayAfterUpdate is a no-op on Linux: the running coordinator re-checks process health.
func ensureTrayAfterUpdate() {}

// ensureTrayForDesktop performs one synchronous reconciliation and reports whether a graphical
// target was found. It is retained for compatibility with older call sites/tests.
func ensureTrayForDesktop() bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	coord := newTrayCoordinator(linuxTrayBackend{}, exe)
	coord.reconcile(context.Background())
	defer coord.stop()
	return coord.current != 0
}

// spawnTrayIntoSession is retained only as a narrow compatibility wrapper; new code should use
// the coordinator so process ownership and cleanup are tracked.
func spawnTrayIntoSession(name, home string, envs map[string]string, exe string) {
	u, err := user.Lookup(name)
	if err != nil {
		return
	}
	uid, _ := strconv.Atoi(u.Uid)
	spec, err := makeTraySpawnSpec(uid, name, envs, exe)
	if err != nil {
		return
	}
	if home != "" {
		spec.Home = home
	}
	_, _ = startLinuxTrayProcess(spec)
}

// stopManagedLink remains separate: the on-demand root link daemon is not a tray process.
func stopManagedLink() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	out, err := exec.Command("pkill", "-f", regexp.QuoteMeta(exe)+" link").Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 1 {
			return
		}
		log.Warn("agent: stop link via pkill", zap.Error(err), zap.ByteString("out", out))
	}
}

// stopManagedTray stops only coordinator-owned trays. The old broad pkill over all users is gone.
func stopManagedTray() {
	trayCoordMu.Lock()
	coord := trayCoord
	cancel := trayCoordCancel
	trayCoord = nil
	trayCoordCancel = nil
	trayCoordMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if coord != nil {
		coord.stop()
	}
}

// appendLogFile is kept for other Linux callers that may still use it.
func appendLogFile(path string) *os.File {
	if dir := filepath.Dir(path); dir != "" {
		_ = os.MkdirAll(dir, 0750)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0640)
	if err != nil {
		return nil
	}
	return f
}

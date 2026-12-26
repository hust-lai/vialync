//go:build windows

// tray_pid_windows.go Windows tray PID lock file.
// The Windows double-click entry (bare `vialync`) needs to know whether a tray is already running to
// avoid launching a second one; the login-autostart and a double-click can race. The tray records its
// PID here at startup and removes it on exit; the launcher checks PID liveness via tasklist.
package agent

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// trayPidPath returns the tray PID lock file (%LOCALAPPDATA%\vialync\tray.pid).
func trayPidPath() string {
	if d := os.Getenv("LOCALAPPDATA"); d != "" {
		return filepath.Join(d, "vialync", "tray.pid")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "AppData", "Local", "vialync", "tray.pid")
}

// writeTrayPid records the current tray PID (best-effort).
func writeTrayPid() {
	p := trayPidPath()
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return
	}
	_ = os.WriteFile(p, []byte(strconv.Itoa(os.Getpid())), 0600)
}

// trayAlreadyRunning reports whether another tray companion process is already alive, by reading the
// tray PID lock file and probing the recorded process with tasklist. The tray is a single-instance
// user-level process: the installer's [Run] starts one, login autostart starts one, and a double-click
// may start one — without this guard they'd all draw an identical icon and pile up in the tray.
func trayAlreadyRunning() bool {
	data, err := os.ReadFile(trayPidPath())
	if err != nil {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 || pid == os.Getpid() {
		return false
	}
	// An exact-PID liveness probe is not enough here: the record can be stale (the tray died without
	// clearing it) and Windows reuses PIDs, so the image name must also match — otherwise a newcomer would
	// treat an unrelated process as an existing tray and exit, leaving no icon. See vialyncProcessAlive.
	return vialyncProcessAlive(pid)
}

// removeTrayPid removes the tray PID lock file, but only while it still records THIS process. During a binary
// handover the successor has already claimed the file, and deleting it would leave the next double-click without the
// single-instance guard (it would start a second tray next to the one that just took over).
func removeTrayPid() {
	p := trayPidPath()
	if data, err := os.ReadFile(p); err == nil {
		if pid, cerr := strconv.Atoi(strings.TrimSpace(string(data))); cerr == nil && pid == os.Getpid() {
			_ = os.Remove(p)
		}
	}
}

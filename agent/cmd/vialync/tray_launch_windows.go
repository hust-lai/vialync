//go:build windows

// tray_launch_windows.go lets the SYSTEM agent service bring up the desktop tray in the logged-on user's
// session — the one thing a Session-0 service cannot do by itself.
//
// Background: the tray is the user's only visible sign that vialync is running. It is normally started by the
// login autostart (HKCU Run) or by an interactive `vialync up`/`vialync update`. Two cases therefore lost the
// icon until the next logon:
//   - the tray died (crash, or killed during an update by an older build) and nothing restarted it;
//   - `vialync update` ran non-interactively (e.g. over `vialync ssh`), so no interactive CLI was there to
//     restore it.
//
// A Session-0 service cannot CreateProcess a user-session GUI directly, so we ask Task Scheduler for an
// interactive-token task (`schtasks /create ... /ru <user> /it`) and trigger it on demand (`/run`). The task is
// per-user and reused; it is never relied on as an autostart (HKCU Run already does that), so it is created only
// when a tray is actually missing. The tray's own single-instance guard makes an accidental duplicate exit.
//
// The desktop session/user is discovered through explorer.exe ownership rather than WTS: WTSQuerySessionInformation
// (WTSUserName) returns ERROR_ACCESS_DENIED for a plain interactive caller on this platform, while
// Win32_Process.GetOwner is readable and gives exactly the sessions that have a desktop.

package main

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/log"
)

// desktopTrayWatchInterval is how often the service checks that the logged-on user still has a tray. This is a
// safety net (crashes, non-interactive updates), not the primary path, and each check costs a PowerShell/CIM
// round-trip, so a few minutes is the right trade: the icon comes back on its own, without per-minute churn.
const desktopTrayWatchInterval = 5 * time.Minute

// desktopTrayStartupDelay lets boot/login (and an update's tray self-reexec) settle before the first check, so
// the watchdog does not race the normal startup path and spawn a redundant instance.
const desktopTrayStartupDelay = 25 * time.Second

// startDesktopTrayWatchdog runs the periodic "does the desktop user have a tray?" check. Called by the Windows
// service once the agent is running; harmless on a headless machine (no explorer session → no-op).
func startDesktopTrayWatchdog() {
	go func() {
		time.Sleep(desktopTrayStartupDelay)
		for {
			ensureDesktopTray()
			time.Sleep(desktopTrayWatchInterval)
		}
	}()
}

// ensureDesktopTray starts the tray for every desktop session that has none. Best-effort: failures are logged
// (once per distinct message) and retried on the next tick.
func ensureDesktopTray() {
	for _, du := range desktopSessions() {
		if du.tray {
			continue
		}
		msg, err := launchTrayInUserSession(du.user)
		if err != nil {
			logDesktopTrayOnce(err.Error(), "agent: cannot start desktop tray",
				zap.String("user", du.user), zap.Uint32("session", du.session), zap.Error(err))
			continue
		}
		log.Info("agent: desktop tray restored",
			zap.String("user", du.user), zap.Uint32("session", du.session), zap.String("detail", msg))
	}
}

type desktopSession struct {
	user    string
	session uint32
	tray    bool
}

// desktopSessions lists the Windows sessions that own an explorer.exe desktop and whether a `vialync tray`
// process is already alive in that session. Session-scoped so a tray belonging to another logged-on user does
// not mask a missing one.
//
// One PowerShell round-trip returns everything; the output format is deliberately pipe-separated with no
// command line (which contains quotes and would need CSV unescaping):
//
//	explorer.exe|1|DESKTOP-X\lai|0
//	vialync.exe|1|DESKTOP-X\lai|1
func desktopSessions() []desktopSession {
	ps := `Get-CimInstance Win32_Process -Filter "Name = 'explorer.exe' OR Name = 'vialync.exe'" | ` +
		`ForEach-Object { $o = Invoke-CimMethod -InputObject $_ -MethodName GetOwner; ` +
		`$t = if ($_.CommandLine -match '(^|\s)tray(\s|$)') { 1 } else { 0 }; ` +
		`'{0}|{1}|{2}\{3}|{4}' -f $_.Name, $_.SessionId, $o.Domain, $o.User, $t }`
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", ps).Output()
	if err != nil {
		return nil
	}
	return parseDesktopSessions(string(out))
}

// parseDesktopSessions turns the pipe-separated probe output into the session list. Kept separate (and tested)
// so the parsing rules are covered without depending on a real desktop being present.
func parseDesktopSessions(out string) []desktopSession {
	users := map[uint32]string{}
	trays := map[uint32]bool{}
	for _, line := range strings.Split(out, "\n") {
		parts := strings.Split(strings.TrimSpace(line), "|")
		if len(parts) != 4 {
			continue
		}
		sid, perr := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 32)
		if perr != nil {
			continue
		}
		user := strings.TrimSpace(parts[2])
		session := uint32(sid)
		switch strings.TrimSpace(parts[0]) {
		case "explorer.exe":
			if user != "" && !strings.HasSuffix(user, `\`) {
				users[session] = user
			}
		case "vialync.exe":
			if strings.TrimSpace(parts[3]) == "1" {
				trays[session] = true
			}
		}
	}
	sessions := make([]desktopSession, 0, len(users))
	for session, user := range users {
		sessions = append(sessions, desktopSession{user: user, session: session, tray: trays[session]})
	}
	return sessions
}

// trayTaskCommand returns the Task Scheduler action for the tray. It must go through `tray-autostart`, not
// `tray`: the tray is a console-subsystem executable, and Task Scheduler starting it directly allocates a
// visible console window in the user's session. That window stays open for the tray's lifetime, and closing it
// delivers CTRL_CLOSE_EVENT and kills the tray (the icon disappears). tray-autostart hides its own short-lived
// console and relaunches `tray` with CREATE_NO_WINDOW, matching the HKCU Run login startup path.
func trayTaskCommand(exe string) string {
	return `"` + exe + `" tray-autostart`
}

// launchTrayInUserSession creates (or refreshes) the per-user interactive task and triggers it. The task is
// created as the desktop user with /it (interactive token, no password), which is what makes Task Scheduler
// start the GUI in that user's desktop session instead of Session 0.
func launchTrayInUserSession(user string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	taskName := "VialyncTray-" + sanitizeTaskName(user)
	create := exec.Command("schtasks", "/create",
		"/tn", taskName,
		"/tr", trayTaskCommand(exe),
		"/sc", "once", "/st", "00:00",
		"/ru", user,
		"/it", // run only when that user is logged on, in their interactive session
		"/f")
	if out, cerr := create.CombinedOutput(); cerr != nil {
		return "", fmt.Errorf("schtasks create: %v: %s", cerr, strings.TrimSpace(string(out)))
	}
	run := exec.Command("schtasks", "/run", "/tn", taskName)
	if out, rerr := run.CombinedOutput(); rerr != nil {
		return "", fmt.Errorf("schtasks run: %v: %s", rerr, strings.TrimSpace(string(out)))
	}
	return "task " + taskName + " started", nil
}

// sanitizeTaskName strips the characters that schtasks treats as task-folder separators.
func sanitizeTaskName(s string) string {
	r := strings.NewReplacer(`\`, "-", "/", "-", ":", "-")
	return r.Replace(s)
}

// logDesktopTrayOnce logs a repeated failure only when the message changes, so a machine where task creation is
// blocked by policy does not fill the log with one identical line per minute.
var (
	trayLogMu   sync.Mutex
	trayLogLast string
)

func logDesktopTrayOnce(key, msg string, fields ...zap.Field) {
	trayLogMu.Lock()
	repeated := key == trayLogLast
	trayLogLast = key
	trayLogMu.Unlock()
	if !repeated {
		log.Warn(msg, fields...)
	}
}

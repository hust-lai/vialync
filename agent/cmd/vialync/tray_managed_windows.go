//go:build windows

// tray_managed_windows.go Windows implementation of the agent-managed tray (stage: up/down/uninstall
// start/stop the tray and the link daemon together with the agent).
//
// Background: the Windows architecture is "the tray is the unified entry" — the tray pulls up the core
// agent in reverse (see tray_manage_windows.go) and is normally the only thing the user interacts with.
// That model has two gaps that make `vialync up` / `vialync down` from a shell behave inconsistently:
//
//   - `vialync up` only started the core agent; the tray (which is what actually shows the icon and
//     notifications) never came back up, so the user had to re-double-click or run `vialync tray`.
//   - `vialync down` (runAgentStop) fed the agent PID to taskkill but left the tray AND the link daemon
//     running, so the tray icon lingered and the connection-reuse daemon kept holding the binary inode
//     (making a subsequent update/uninstall fail with "being used by another process").
//
// Like on Linux, the agent now fully manages both companion processes: when the agent starts it brings up
// the tray (if a GUI session exists); when the agent stops (down/exit/signal) it tears the tray and the
// link daemon down with it. This makes `vialync up` / `vialync down` start/stop everything as one unit.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/log"
)

// ensureTrayAfterUpdate makes sure a tray is running once an update has restarted the agent, and is called by
// `vialync update` from the user's own interactive shell.
//
// A single trayRunning() check is not enough here: while the service is being stopped, the OLD tray notices the
// replaced binary and re-execs itself (see self_reexec_windows.go), so for a moment tray.pid points at a process
// that is about to die. Spawning on "not running" races that hand-over, and skipping on "running" races the
// agent's shutdown sweep — the reported symptom was exactly the second case: "tray already running, not spawning
// another", followed by no icon at all. Wait out the hand-over, then spawn when nothing survived, and re-check
// after spawning so a late disappearance is repaired instead of leaving the machine icon-less.
func ensureTrayAfterUpdate() {
	time.Sleep(2 * time.Second)
	for attempt := 0; attempt < 3; attempt++ {
		if trayRunning() {
			return
		}
		spawnManagedTray()
		time.Sleep(2 * time.Second)
	}
}

// spawnManagedTray launches the tray companion in the background when the agent starts, so `vialync up`
// brings the icon up too (Windows is a GUI platform; the agent is always run by a user who has a desktop).
// It is skipped when:
//   - a tray is already running (e.g. it was started first and pulled this agent up), or
//   - the current process has NO interactive desktop on which a tray could appear — i.e. the Session-0
//     system service / a headless run. The criterion is the actual session, NOT whether the service is
//     installed: a user's `vialync up` from their own desktop session (even on a service-installed machine,
//     even as Administrator) HAS a desktop and MUST bring the tray up with the agent as one unit.
func spawnManagedTray() {
	if !interactiveSession() {
		log.Info("agent: tray not spawned (no interactive desktop session)")
		return // Session 0 service / headless: no desktop to show a GUI tray on.
	}
	if trayRunning() {
		log.Info("agent: tray already running, not spawning another")
		return
	}
	exe, err := os.Executable()
	if err != nil {
		log.Warn("agent: cannot locate executable", zap.Error(err))
		return
	}
	cmd := exec.Command(exe, "tray")
	// CREATE_NO_WINDOW, not CREATE_NEW_CONSOLE: the tray is a console-subsystem exe, and a console that is
	// merely hidden can still be dismissed along with its window, which delivers CTRL_CLOSE_EVENT and kills
	// the tray — the user then sees `vialync up` succeed while no icon ever appears. Not allocating a
	// console at all is exactly what the proven login-autostart launcher (RunTrayAutostart) does.
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}
	if err := cmd.Start(); err != nil {
		log.Warn("agent: spawn tray background failed", zap.Error(err))
		return
	}
	_ = cmd.Process.Release()
	log.Info("agent: tray spawned in background")
}

// interactiveSession reports whether the current process runs in an interactive desktop session where a
// tray icon can actually be shown. On Windows the binding signal is the session name: Session 0 — where
// system services run and where there is no user desktop — reports SESSIONNAME "Services" (or "Service-…");
// an interactive user session reports "Console" / "RDP-Tcp#N". An empty SESSIONNAME is treated conservatively
// as headless. This is what lets the agent spawn the tray from a user's `vialync up` while still skipping the
// always-headless Session-0 service process.
func interactiveSession() bool {
	sn := strings.ToLower(os.Getenv("SESSIONNAME"))
	if sn == "" {
		return false
	}
	return !strings.HasPrefix(sn, "service")
}

// stopManagedTray terminates the running tray companion (called when the agent stops), so its icon
// disappears and the stable exe it runs from is unlocked for update/uninstall.
//
// It first tries the PID recorded in tray.pid, then falls back to matching the `vialync tray` command
// line. The fallback is essential: the lock file lives under the invoking user's %LOCALAPPDATA%, so a
// stop driven through the SYSTEM link daemon can never see a user tray's PID at all; and
// stopTrayCompanion removes the file before taskkill, so a single failed attempt would otherwise leave a
// tray that no later `down` can find — permanently locking the exe ("being used by another process").
// This mirrors stopManagedLink's IPC-then-killLinkProcesses design.
func stopManagedTray() {
	if stopTrayCompanion() {
		return // the recorded PID was killed; nothing else to do
	}
	killTrayProcesses()
}

// killTrayProcesses force-terminates every `vialync tray` process on this host (best-effort and quiet),
// so a tray whose PID was never recorded (or was already consumed) is still brought down.
func killTrayProcesses() {
	for _, p := range vialyncProcesses() {
		if cmdIsTrayCommand(p) {
			_ = exec.Command("taskkill", "/PID", p.pid, "/F").Run()
		}
	}
}

// stopManagedLink terminates the `vialync link` connection-reuse daemon (called when the agent stops).
// It first notifies the daemon registered in link.info (clean IPC stop), then force-terminates any
// orphan `vialync link` processes it finds. The link daemon is re-launched on demand whenever the next
// `vialync ssh`/system ssh needs it (see ensureLinkDaemon), so this only stops it; stopping it here
// releases the binary inode so an update or uninstall can overwrite/delete the executable — the exact
// cause of the "being used by another process" error on uninstall.
func stopManagedLink() {
	// When the link daemon runs as the SYSTEM service (vialynclink), it is independent of the
	// agent/tray lifecycle and owned by the SCM — the agent stopping (down/tray exit) must NOT stop or
	// kill it, per the unified-service management model.
	if linkDaemonAsService() {
		return
	}
	stopLinkQuiet()
	// Robustness: the IPC stop only reaches the daemon that wrote link.info. If a stale/orphan `vialync
	// link` process survives (e.g. from before the agent-managed model, or an aborted run), kill it too so
	// nothing lingers. This mirrors the Linux pkill -f '<exe> link'.
	killLinkProcesses()
}

// killLinkProcesses force-terminates every `vialync link` subprocess on this host (same logic as the
// Linux tray_managed_linux.go pkill). It is best-effort and quiet.
func killLinkProcesses() {
	procs := vialyncProcesses()
	for _, p := range procs {
		// Match <exe> link (and any other copy of the binary running as the link subcommand), so an old
		// installed copy — not just the one we're running from — is cleaned when the agent stops.
		if cmdIsLinkCommand(p) {
			_ = exec.Command("taskkill", "/PID", p.pid, "/F").Run()
		}
	}
}

// mdProc is a minimal "process + its command line" record used to match the link subcommand.
type mdProc struct {
	pid string
	cmd string
}

// vialyncProcesses enumerates every running vialync agent/tray/link process and its command line via
// PowerShell CIM (wmic was removed in modern Windows). It is best-effort: a failure returns nil (no
// cleanup then).
//
// The name filter is the EXACT "vialync.exe" (NOT `Name like 'vialync%'`), because the separately
// distributed control-plane/gateway binaries ("vialync-cp.exe", "vialync-gateway.exe") live outside the
// agent lifecycle and must not be touched. Agent/tray/link all run as "vialync.exe".
//
// Crucially, this also excludes our own process AND every ancestor of it (via the parent chain). That way
// cleanup can never kill the process that launched us — in particular an Inno setup wizard. A user who
// renames the installer to "vialync.exe" and double-clicks it makes the setup process itself match the
// exact-name filter; without ancestor exclusion, cleanup would taskkill that setup (with /T killing the
// install child midway) and the wizard would vanish with no install. Walking the parent chain makes the
// exclusion robust regardless of what the launcher is called.
func vialyncProcesses() []mdProc {
	exclude := windowsAncestorPIDs(os.Getpid())
	ps := `Get-CimInstance Win32_Process -Filter "Name = 'vialync.exe'" | Select-Object ProcessId,ParentProcessId,CommandLine | ConvertTo-Csv -NoTypeInformation`
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", ps).Output()
	if err != nil {
		return nil
	}
	var procs []mdProc
	for _, line := range strings.Split(string(out), "\n") {
		// CSV: "ProcessId","ParentProcessId","CommandLine"
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "\"") {
			continue
		}
		parts := splitCSV(line)
		if len(parts) < 3 {
			continue
		}
		pid := strings.Trim(parts[0], `"`)
		cmd := strings.Trim(parts[2], `"`)
		// skip the CSV header row ("ProcessId",...,"CommandLine") and empty/phantom entries, and
		// never return ourselves or any ancestor of ourselves.
		pidNum, perr := strconv.Atoi(pid)
		if perr != nil || cmd == "" || exclude[pidNum] {
			continue
		}
		procs = append(procs, mdProc{pid: pid, cmd: cmd})
	}
	return procs
}

// windowsAncestorPIDs returns the set of PIDs formed by pid and its parent chain (bounded by height).
// Used to keep process cleanup from ever killing the process that launched us (e.g. the Inno setup wizard,
// whatever name it was given), while still letting it kill genuinely lingering agent processes.
func windowsAncestorPIDs(pid int) map[int]bool {
	exclude := map[int]bool{pid: true}
	cur := pid
	for i := 0; i < 64 && cur != 0; i++ {
		out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
			fmt.Sprintf("(Get-CimInstance Win32_Process -Filter \"ProcessId=%d\").ParentProcessId", cur)).Output()
		if err != nil {
			break
		}
		parent, perr := strconv.Atoi(strings.TrimSpace(string(out)))
		if perr != nil || parent == 0 || exclude[parent] {
			break
		}
		exclude[parent] = true
		cur = parent
	}
	return exclude
}

// splitCSV splits a single CSV data row into its quoted fields (handles the common case only).
//
// (P3-70) Recorded/limitations, accepted as best-effort process cleanup:
//   - TOCTOU between the CIM enumeration (vialyncProcesses) and taskkill: a PID reused by an unrelated
//     process in that window could be killed. Mitigated in practice because we only kill processes whose
//     freshly-read command line is exactly our own `vialync link`, and Windows reuses a PID only after a
//     full process-exit drain (rare within this seconds-scale window).
//   - splitCSV does not unescape doubled quotes (""). Only vialync link command lines are parsed here,
//     which never contain embedded quotes, so the common case suffices.
//
// Kept as-is.
func splitCSV(line string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	for _, r := range line {
		switch {
		case r == '"':
			inQuote = !inQuote
		case r == ',' && !inQuote:
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	out = append(out, cur.String())
	return out
}

// cmdIsLinkCommand reports whether a process's command line runs the `link` subcommand.
func cmdIsLinkCommand(p mdProc) bool {
	args := splitCommandLine(p.cmd)
	for _, a := range args {
		if a == "link" {
			return true
		}
	}
	return false
}

// cmdIsTrayCommand reports whether a process's command line runs the `tray` subcommand.
func cmdIsTrayCommand(p mdProc) bool {
	for _, a := range splitCommandLine(p.cmd) {
		if a == "tray" {
			return true
		}
	}
	return false
}

// splitCommandLine splits a raw Windows command line into its arguments (space-separated, honoring quotes).
func splitCommandLine(s string) []string {
	var args []string
	var cur strings.Builder
	inQuote := false
	for _, r := range s {
		switch {
		case r == '"':
			inQuote = !inQuote
		case (r == ' ' || r == '\t') && !inQuote:
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	return args
}

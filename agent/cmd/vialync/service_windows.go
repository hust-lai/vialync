//go:build windows

// service_windows.go adds Windows system service support: register the core agent as a service so
// this machine can be reached over SSH before any user logs in (matching todesk/rustdesk behavior).
//
// Relation to the portable version:
//   - The portable version (tray HKCU Run launcher) only runs after a user logs in and cannot satisfy
//     "connected before login";
//   - The service version is started by the Windows SCM in Session 0 and keeps the agent online without
//     any user login.
//
// This file provides:
//   - InstallService / RemoveService: create/delete the Windows service via sc.exe;
//   - runAsService: entry point when started by the SCM as a service process (svc.Run callback, reusing runAgentStart logic).
//
// Service name: vialyncd. Startup type Automatic (starts at boot).

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"go.uber.org/zap"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/log"
	"github.com/hust-lai/vialync/core/transport"
)

// serviceName is the Windows service name (aligned with the Linux systemd unit name for a consistent mental model).
const serviceName = "vialyncd"

// serviceDisplayName is the service display name.
const serviceDisplayName = "vialync 代理（远程 SSH 目标）"

// serviceDesc is the service description.
const serviceDesc = "vialync 核心代理：使本机可通过远程 SSH 访问（即使未登录）；由托盘或 CLI 管理。"

// InstallService registers the current binary as a boot-start Windows service.
// The service runs the single installed copy (%ProgramFiles%\vialync\vialync.exe) so every account and the
// SCM share the same binary, and it survives the originally-downloaded exe being moved/deleted.
//
// It uses the SCM API (golang.org/x/sys/windows/svc/mgr) instead of shelling out to `sc.exe`: sc's
// option parsing is brittle when a value contains spaces AND a trailing argument (here the binPath is
// `"C:\Program Files\vialync\vialync.exe" up --service`). mgr.CreateService handles escaping via
// syscall.EscapeArg and sets DisplayName/Description directly, so this cannot regress into sc's
// "exit 1639 / DisplayName= unrecognized" failure.
func InstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(serviceName)
	if err == nil {
		// Already registered. Under the single-exe model the binary must be the Program Files copy; a service
		// left over from the old dual-dir layout points at %ProgramData%\vialync\vialync.exe. mgr cannot change
		// an existing service's binary path, so when the registered binPath differs we must delete and
		// re-create it (non-destructive: only the service registration changes, identity/data untouched).
		defer s.Close()
		if cfg, qerr := s.Config(); qerr == nil && cfg.BinaryPathName != "" {
			want := machineInstallExe()
			if oldPath := binaryPathOnly(cfg.BinaryPathName); oldPath != "" && !equalPathFold(oldPath, want) {
				// Stop before deleting: SCM refuses to delete a running service (returns
				// ERROR_SERVICE_MARKED_FOR_DELETE). We replace the old registration with the Program Files path.
				if st, q := s.Query(); q == nil && st.State != svc.Stopped {
					_, _ = s.Control(svc.Stop)
				}
				_ = s.Delete() // drop the stale registration; re-create below with the Program Files path
				s = nil
			}
		}
		if s != nil {
			st, qerr := s.Query()
			if qerr == nil && st.State != svc.Running {
				_ = s.Start()
			}
			return nil
		}
	}

	s, err = m.CreateService(
		serviceName,
		machineInstallExe(), // exe path, escaped by mgr
		mgr.Config{
			DisplayName:  serviceDisplayName,
			Description:  serviceDesc,
			StartType:    mgr.StartAutomatic,
			ErrorControl: mgr.ErrorNormal,
		},
		"up", "--service", // remaining argv — mgr appends these via EscapeArg
	)
	if err != nil {
		return err
	}
	defer s.Close()

	// Start the service (Session 0, connectable without login). A race can start it twice; that is benign.
	// (P3-72) Match by Windows error code instead of the error message: the previous English-substring checks
	// ("already"/"start service") silently break on a non-English Windows where SCM messages are localized.
	if err := s.Start(); err != nil {
		if !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return err
		}
	}
	return nil
}

// binaryPathOnly strips the trailing SCM argv from a service BinaryPathName (the exe path is the first
// double-quoted or space-delimited token), returning just the exe path.
func binaryPathOnly(binPath string) string {
	binPath = strings.TrimSpace(binPath)
	if binPath == "" {
		return ""
	}
	if binPath[0] == '"' {
		if end := strings.IndexByte(binPath[1:], '"'); end >= 0 {
			return binPath[1 : 1+end]
		}
		return binPath[1:]
	}
	if sp := strings.IndexByte(binPath, ' '); sp >= 0 {
		return binPath[:sp]
	}
	return binPath
}

// equalPathFold reports whether two Windows filesystem paths refer to the same file (case-insensitive, and
// tolerant of the short-path differences that can appear in a persisted SCM BinaryPathName).
func equalPathFold(a, b string) bool {
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

// RemoveService stops and deletes the Windows service.
func RemoveService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(serviceName)
	if err != nil {
		// Not installed — nothing to do.
		return nil
	}
	defer s.Close()

	st, qerr := s.Query()
	if qerr == nil && st.State != svc.Stopped {
		_, _ = s.Control(svc.Stop)
	}
	return s.Delete()
}

// StartService starts the Windows service (SCM runs it in Session 0, no login needed).
// Uses `sc start` (not the SCM API's mgr.Connect, which needs SC_MANAGER_ALL_ACCESS and so fails for a
// non-elevated interactive user — the user who runs `vialync up` from a normal PowerShell). `sc start` is
// permitted for interactive users when the service's ACL grants them SERVICE_START, which is the norm for a
// boot-start service we installed; it also works elevated. Idempotent: starting an already-running service
// is a harmless no-op from sc's perspective.
func StartService() error {
	out, err := exec.Command("sc", "start", serviceName).CombinedOutput()
	if err != nil {
		// "service has already been started" is not a failure. (P3-72) `sc start` on an already-running
		// service returns exit code 1056 = ERROR_SERVICE_ALREADY_RUNNING; match that code rather than the
		// English output text, which is localized on non-English Windows and would make this idempotency
		// check fail there.
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 1056 {
			return nil
		}
		return fmt.Errorf("sc start: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// vialyncdRunning reports whether the vialyncd system service is currently Running in SCM.
// `agentProcessRunning` uses this on Windows so `vialync status` can tell the user the agent is already
// up (as the boot service) instead of wrongly suggesting `vialync up`. This is not cached here —
// `vialync status` / key rotation call it rarely, and the Linux systemctl shim is equally uncached.
// Like ServiceInstalled it uses `sc query` (not the SCM API) so a non-elevated interactive user gets an
// accurate answer; "RUNNING" is matched from the STATE line.
func vialyncdRunning() bool {
	out, err := exec.Command("sc", "query", serviceName).CombinedOutput()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), "RUNNING")
}

// SCM service state codes (SERVICE_STOPPED..SERVICE_CONTINUE_PENDING). `sc query` prints them numerically on the
// STATE line, so parsing the number is locale-proof (the trailing text is localized on non-English Windows).
const (
	scmStateStopped         = 1
	scmStateStartPending    = 2
	scmStateStopPending     = 3
	scmStateRunning         = 4
	scmStateContinuePending = 5
	scmStatePausePending    = 6
	scmStatePaused          = 7
)

// windowsServiceState returns vialyncd's SCM state code, or 0 when it cannot be determined.
func windowsServiceState() int {
	out, err := exec.Command("sc", "query", serviceName).CombinedOutput()
	if err != nil {
		return 0
	}
	return parseServiceState(string(out))
}

// parseServiceState extracts the numeric state code from `sc query` output. The STATE line looks like
// "        STATE              : 4  RUNNING"; only the number is used, so localized state text cannot break it.
func parseServiceState(out string) int {
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "STATE") {
			continue
		}
		i := strings.Index(line, ":")
		if i < 0 {
			continue
		}
		fields := strings.Fields(strings.TrimSpace(line[i+1:]))
		if len(fields) == 0 {
			continue
		}
		if n, perr := strconv.Atoi(fields[0]); perr == nil {
			return n
		}
	}
	return 0
}

// ensureAgentRunningAfterUpdate makes sure the agent service is actually RUNNING once an update has finished.
//
// The update may be delegated to the long-lived vialynclink daemon, which is NOT restarted by an update and can
// therefore still be executing an OLDER release's stop→start hand-over (the STOP_PENDING/1056 race: it reports
// success while the pending stop completes afterwards, leaving vialyncd STOPPED). This check runs from the
// freshly installed CLI, so it closes that gap immediately rather than waiting for the user to notice the device
// went offline. `sc start` is permitted to interactive users, so no elevation is involved.
func ensureAgentRunningAfterUpdate() {
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if windowsServiceState() == scmStateRunning {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err := StartService(); err != nil {
		statusf("警告：升级后未能启动 vialyncd 服务：%v；请运行 `vialync up` 重试", err)
		return
	}
	if waitForServiceRunning(10 * time.Second) {
		statusf("vialyncd 服务已重新启动 ✓")
		return
	}
	statusf("警告：vialyncd 启动后未保持运行；请运行 `vialync up` 并查看日志")
}

// agentServiceLogPath returns where the agent writes its file log when running as the SYSTEM service
// (<machine data>/log/agent.log). Empty when the directory cannot be resolved (logging stays on stdout).
func agentServiceLogPath() string {
	if dir, err := transport.MachineLogDir(); err == nil && dir != "" {
		return filepath.Join(dir, "agent.log")
	}
	return ""
}

// waitForServiceStopped polls `sc query vialyncd` until the service has actually reached STOPPED, or a timeout
// elapses. It is used by `vialync down` after dropping the agent exit-request and by the Windows self-update,
// so both get a definitive result.
//
// The check must be "is STOPPED", NOT "is not RUNNING": during STOP_PENDING the old agent is still tearing down
// (its shutdown includes killing the tray and several PowerShell process probes, so it takes seconds). Treating
// STOP_PENDING as stopped made the updater swap the binary and immediately re-start the service while the old
// process was still exiting; the `sc start` then hit ERROR_SERVICE_ALREADY_RUNNING (1056, swallowed as success)
// and the pending stop completed afterwards — leaving vialyncd STOPPED after a "successful" upgrade.
func waitForServiceStopped() bool {
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if windowsServiceState() == scmStateStopped {
			return true
		}
		time.Sleep(300 * time.Millisecond)
	}
	return windowsServiceState() == scmStateStopped
}

// waitForServiceRunning polls `sc query vialyncd` until SCM reports RUNNING and the service actually STAYS up,
// or the timeout elapses. Paired with waitForServiceStopped it closes the stop→start race in `vialync update`.
//
// The final "still RUNNING after a short delay" check matters: SCM reports RUNNING as soon as the process has
// started, so without it an agent that exits during startup (stale PID file, port conflict, config error) would
// still be reported as a successful upgrade.
func waitForServiceRunning(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if windowsServiceState() == scmStateRunning {
			time.Sleep(2 * time.Second)
			return windowsServiceState() == scmStateRunning
		}
		time.Sleep(300 * time.Millisecond)
	}
	return false
}

// StopService stops the Windows service. Idempotent: stopping an ALREADY-stopped service is not a failure.
// This matters for `vialync update`, which stops the service before swapping the binary — a user who just ran
// `vialync down` (leaving it stopped) must still be able to upgrade. Mirrors StartService's already-running case.
func StopService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()
	_, err = s.Control(svc.Stop)
	if errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return nil
	}
	return err
}

// ServiceInstalled reports whether the service is registered.
//
// It deliberately shells out to `sc.exe query` instead of the SCM API (mgr.Connect): mgr.Connect requests
// SC_MANAGER_ALL_ACCESS, which a non-elevated interactive user does NOT have, so the SCM-API check would always
// report "not installed" for the exact users we must support (regular `vialync down`/`vialync status` from a
// normal PowerShell). `sc query` runs fine as a normal user and returns exit 0 when the service exists — the
// query-visible answer we actually need. (Stopping the service itself is granted to interactive users for a
// service's default ACL by SCM, so detection is the only privileged-sensitive part here.)
func ServiceInstalled() (bool, error) {
	_, err := exec.Command("sc", "query", serviceName).CombinedOutput()
	if err == nil {
		return true, nil // exit 0 → service exists (regardless of state)
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		// sc returns 1 when the service does not exist; other exit codes / forked fatal errors we still
		// treat as not-installed for the caller (down falls back to the PID path / info shows nothing).
		_ = exitErr
		return false, nil
	}
	return false, err
}

// runAsService enters the core agent main loop as a Windows service.
// Called by SCM via svc.Run; the process must have been started as a service first (see up --service).
func runAsService() error {
	return svc.Run(serviceName, &agentService{})
}

// agentService implements svc.Handler.
type agentService struct{}

// Execute is the service callback: runs the core logic of runAgentStart in the service context.
// It reuses runAgentStart (blocking until process exit), replacing os.Exit with a signal-based return.
func (a *agentService) Execute(args []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	s <- svc.Status{State: svc.StartPending}

	// A Session-0 service has no console: stdout/stderr (where every agent log line goes) are discarded, so
	// after an unexplained stop there is literally nothing to inspect. Pin the logger to a file, exactly like
	// the link daemon does — this is what makes "why did the agent stop?" answerable afterwards.
	if p := agentServiceLogPath(); p != "" {
		if lerr := log.InitFile(p); lerr != nil {
			log.Warn("agent service: failed to open file log", zap.String("path", p), zap.Error(lerr))
		} else {
			log.Info("agent service: logging to file", zap.String("path", p))
		}
	}
	log.Info("agent service: starting")

	// Start the core agent with the cobra-free entry (P1-F1: pass nil cmd to runAgentStart once caused a
	// nil-pointer panic on the first cmd.Flags() read). The core defaults are used, but the data-channel /
	// sshd / Key-rotation values come from the config file when the user set them, so a service install honors
	// the same knobs `vialync up --tunnel/--sshd/--key-rotation` provides in the portable mode (P3-71).
	params := agentStartParams{tunnelAddr: ":8443", sshdAddr: "localhost:22", keyRotation: 24 * time.Hour}
	if cfg, err := config.Load(); err == nil && cfg != nil {
		if cfg.TunnelAddr != "" {
			params.tunnelAddr = cfg.TunnelAddr
		}
		if cfg.SSHDAddr != "" {
			params.sshdAddr = cfg.SSHDAddr
		}
		if cfg.KeyRotation != "" {
			if d, derr := time.ParseDuration(cfg.KeyRotation); derr == nil && d > 0 {
				params.keyRotation = d
			}
		}
	}
	go runAgent(params)

	// The tray runs in the logged-on user's desktop session; a Session-0 service cannot enter it. Watch for a
	// missing tray and restore it via an interactive-token scheduled task, so a crashed tray — or one killed by
	// an update that ran without an interactive CLI — comes back on its own instead of staying gone until logon.
	startDesktopTrayWatchdog()

	s <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

	for c := range r {
		switch c.Cmd {
		case svc.Stop, svc.Shutdown:
			// Give the SCM a wait hint: the shutdown below includes a network round-trip to the Control Plane
			// (the device-offline notice). Without a hint the SCM could give up and TerminateProcess us in the
			// middle of it — losing exactly the notice this path exists to deliver. 10s is far above the real cost
			// (a synchronous frame write + a 200ms flush delay) and still well inside the SCM's 30s pipe timeout.
			s <- svc.Status{State: svc.StopPending, WaitHint: 10000}
			log.Info("agent service: stop requested by SCM", zap.String("reason", "service-stop"))
			// A Windows service stop does NOT deliver SIGTERM (there is no such signal on Windows), so the
			// graceful shutdown that the POSIX signal path performs never ran here: the process was simply torn
			// down. Two consequences, both user-visible:
			//   1. the CP kept believing this device was online until its staleness sweep;
			//   2. worse, a following stop→start within the CP's 60s device-conflict window (exactly `vialync
			//      update`'s stop → swap → start, and also `vialync down`'s service self-stop) made the restarted
			//      agent look like a SECOND live machine holding our device code — so the CP answered
			//      DeviceCodeConflict and the agent minted a NEW identity (new device code), leaving a duplicate
			//      device on the account and forcing a rename at the next login.
			// Running the same sequence as the signal path (it reports offline FIRST, so the CP drops our registry
			// entry before the new process registers) is what fixes that.
			agentGracefulStop("service-stop")
			return false, 0
		}
	}
	return false, 0
}

// machineInstallExe returns the single installed binary path used as the service binPath. Under the single-exe
// model that is %ProgramFiles%\vialync\vialync.exe (windowsInstallExe), so the service runs straight from Program
// Files like RustDesk/Tailscale. This indirection keeps service registration decoupled from the GUI path helpers
// while pointing at the one canonical exe.
func machineInstallExe() string {
	return windowsInstallExe()
}

// windowsUpdateReplace swaps the installed binary while the service owns it: stop the vialyncd service, replace
// the exe (target, the running Program Files copy) with the freshly downloaded one, then restart the service. When
// the service is not installed (non-service/portable), it falls back to the manual rename hint so the running
// exe (which may be locked in live use) is handled the same as before. Returns a human-readable outcome.
func windowsUpdateReplace(newBin, target string) string {
	// Windows refuses to OVERWRITE a running executable, and during a self-update the process doing the swap is
	// usually executing from `target` itself (the elevated `vialync update` re-run). Renaming a running exe IS
	// allowed, so every path below swaps by rename (see swapBinary) instead of copying over the file.
	installed, _ := ServiceInstalled()
	if !installed {
		// Portable (not installed as a service): nothing to stop, and the swap-by-rename still works even though
		// this very process runs from `target`.
		if _, err := swapBinary(target, newBin); err != nil {
			return portableReplaceFallback(target, newBin, err)
		}
		return "新版本已就位（" + target + "）；重新运行 vialync 即使用新版本，无需手动替换。"
	}

	// Service mode: BOTH services execute this same binary, so both must release it before the swap.
	linkInstalled, _ := LinkServiceInstalled()
	// restoreUndo brings back everything we stopped. It is declared before the waits below and called on EVERY
	// failure path, so a failed upgrade can never leave the machine with a stopped agent or a dead link daemon:
	// previously only vialyncd was restored, which is exactly why the 连接守护进程 stayed down after a failed upgrade.
	restoreUndo := func() {
		_ = StartService()
		if linkInstalled {
			_ = startServiceNamed(linkServiceName)
		}
	}
	statusf("正在停止 vialyncd 服务...")
	if err := StopService(); err != nil {
		return "停止服务失败：" + err.Error()
	}
	// StopService only requests the stop (svc.Stop is asynchronous); it returns while the agent may still be
	// running. Wait for it to actually reach Stopped before swapping anything, because the agent's shutdown is
	// what tells the Control Plane this device is going offline — and the CP needs that record gone BEFORE the
	// restarted agent registers. Registering while the CP still holds the old connection makes the restart look
	// like a second live machine sharing our device code: the CP answers DeviceCodeConflict and the agent mints a
	// brand-new identity (new device code), leaving a duplicate device on the account. Seeing Stopped also proves
	// the old process is gone, so neither the swap nor the restart can race it.
	if !waitForServiceStopped() {
		restoreUndo()
		return "vialyncd 未在 15 秒内停止（旧进程仍在退出）；未替换二进制，请稍后重试 `vialync update`。若服务停在了停止状态，用 `vialync up` 重新启动。"
	}
	if linkInstalled {
		_ = stopServiceNamed(linkServiceName)
	}
	backup, err := swapBinary(target, newBin)
	if err != nil {
		restoreUndo()
		return "替换二进制文件失败：" + err.Error()
	}
	statusf("正在重启 vialyncd 服务...")
	if err := StartService(); err != nil {
		restoreUndo()
		return "已替换二进制文件，但重启服务失败：" + err.Error()
	}
	// Same post-start check as the delegated path: never report a successful upgrade when the new process
	// disappeared during startup.
	if !waitForServiceRunning(10 * time.Second) {
		return "已替换二进制文件，但 vialyncd 启动后未保持运行；请执行 `sc.exe start vialyncd` 并检查事件日志"
	}
	if linkInstalled {
		_ = startServiceNamed(linkServiceName)
	}
	return "服务已更新并重启（旧版本备份：" + filepath.Base(backup) + "）"
}

// swapBinary replaces target with newBin by staging newBin in the SAME directory and swapping the two names.
// Renaming works even while the current process is executing from target — which is what a plain overwrite cannot
// do and the whole reason a Windows self-update used to fail. Same-directory staging keeps this a same-volume
// move (a cross-volume rename cannot succeed, and the download temp file may live on another volume). Returns the
// backup path so the caller can report it.
func swapBinary(target, newBin string) (string, error) {
	return swapBinaryVerified(target, newBin, "")
}

// swapBinaryVerified is swapBinary with an optional post-copy integrity check. The delegated self-update path
// passes the expected SHA256 so the staged copy is RE-HASHED after copyFile, immediately before the rename; a
// local process swapping the downloader's temp file between the earlier verification and this copy is thus
// detected and the live binary is left untouched (P1-7).
func swapBinaryVerified(target, newBin, expectedSHA256 string) (string, error) {
	staged := target + ".new"
	if err := copyFile(newBin, staged, 0755); err != nil {
		return "", fmt.Errorf("暂存新版本失败：%w", err)
	}
	if expectedSHA256 != "" {
		actual, herr := sha256File(staged)
		if herr != nil {
			_ = os.Remove(staged)
			return "", fmt.Errorf("校验暂存文件失败：%w", herr)
		}
		if !strings.EqualFold(actual, expectedSHA256) {
			_ = os.Remove(staged)
			return "", fmt.Errorf("暂存文件 SHA256 校验失败（期望 %s，实际 %s）；已放弃替换", expectedSHA256, actual)
		}
	}
	// Unique backup name: on the delegated path the link daemon keeps running from the renamed file until its
	// next restart, so a FIXED "<exe>.old" would still be locked and the next upgrade's replace-of-backup would
	// fail. A per-run suffix sidesteps that (and a leftover backup is best-effort cleaned below).
	backup := fmt.Sprintf("%s.old.%d", target, time.Now().Unix())
	_ = os.Remove(backup)
	if err := os.Rename(target, backup); err != nil {
		_ = os.Remove(staged)
		return "", fmt.Errorf("重命名当前版本失败（可能仍被其他 vialync 进程占用；可先运行 `vialync down` 再重试）：%w", err)
	}
	if err := os.Rename(staged, target); err != nil {
		_ = os.Rename(backup, target) // roll back so the target is never left missing
		return "", fmt.Errorf("移入新版本失败：%w", err)
	}
	return backup, nil
}

// portableReplaceFallback is the last resort when the swap cannot be done (typically another vialync process
// still holds the exe): keep the old download-to-`<exe>.new` behaviour so the user still has a manual way out.
func portableReplaceFallback(target, newBin string, cause error) string {
	newPath := target + ".new"
	if err := copyFile(newBin, newPath, 0755); err != nil {
		return "替换二进制文件失败：" + cause.Error()
	}
	fmt.Println()
	statusf("自动替换失败（%v）。新版本已下载到：", cause)
	statusf("  %s", newPath)
	statusf("关闭所有 vialync 进程后，用下面命令完成替换：")
	statusf(`  Move-Item -Force %s %s`, filepath.Base(newPath), filepath.Base(target))
	return ""
}

// runServiceIfRequested is called by main to special-case --service; it transitions into service mode if in a service.
// Returns true to indicate the process has been handed off to the SCM (caller should return directly).
func runServiceIfRequested() bool {
	// SCM launches the service with the binPath configured by InstallService: `"<exe>" up --service`,
	// so os.Args = [exe, "up", "--service"]. Detect that exact argv so the service branch actually
	// triggers. (P1-F1: previously checked os.Args[1]=="--service", which never matched the SCM argv,
	// so the process fell through to cobra and exited with an "unknown flag" error, repeatedly
	// failing to start.)
	if len(os.Args) >= 3 && os.Args[1] == "up" && os.Args[2] == "--service" {
		// Block (svc.Run only returns after SCM stops the service) instead of dispatching a goroutine:
		// otherwise main returns immediately, the OS kills the process, and the SCM-run service dies.
		if err := runAsService(); err != nil {
			log.Error("agent service run error", zap.Error(err))
		}
		return true
	}
	return false
}

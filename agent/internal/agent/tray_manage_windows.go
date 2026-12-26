//go:build windows

// tray_manage_windows.go Windows tray "unified entry" management (phase: one-click stop/start of the Windows managed end).
//
// Background: on Linux the core agent is managed by a systemd service (auto-start on boot, independent lifecycle),
// and the tray is only a companion display process. Windows has no system-level service mechanism (by default),
// so `vialync up` must be started manually by the user and does not auto-start on boot, causing a fragmented
// "manually up first, then tray" experience.
//
// This file implements "tray as unified entry", in two levels:
//   - System service mode (recommended): after the user has run `vialync svc install`, the core agent runs
//     in Session 0 via SCM (SSH-able even without login). When the tray detects the service exists, it only
//     manages the service (start/stop/auto-start on boot) and does not spawn a separate portable version.
//   - Portable version mode (default): with no service, the tray on startup detects the agent is not running and
//     spawns a hidden background `up`; the tray menu "Start/Stop the managed end" directly starts/stops that portable process.
//
// Process detection is based on the portable PID file ~/.vialync/agent.pid (written by the core agent on startup,
// removed on exit); service mode uses the SCM state instead.

package agent

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/log"
	"github.com/hust-lai/vialync/core/transport"
)

// agentPidPath returns the core agent's PID file path (~/.vialync/agent.pid).
func agentPidPath() string {
	dir, err := transport.MachineConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "agent.pid")
}

// readPid reads the process number from the PID file.
func readPid() (int, bool) {
	p := agentPidPath()
	if p == "" {
		return 0, false
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return 0, false
	}
	return pid, true
}

// processAlive verifies whether the process for the PID is actually alive (Windows FindProcess does not verify liveness).
// The result is cached for processTTL (P2-60): the tray polls state every 2s while building the menu, and a raw
// `tasklist` query forks a child process on every poll. The agent's PID never changes while it is the same
// process, so a brief cache is safe — if the agent exits, liveness flips false at most processTTL later.
func processAlive(pid int) bool {
	procMu.Lock()
	defer procMu.Unlock()
	now := time.Now()
	if procCachePID == pid && now.Sub(procCacheAt) < processTTL {
		return procCacheAlive
	}
	alive := probeProcessAlive(pid)
	procCachePID, procCacheAt, procCacheAlive = pid, now, alive
	return alive
}

// probeProcessAlive runs the actual tasklist liveness probe (uncached).
// /FI "PID eq N" scopes tasklist to that PID; the PID is then matched exactly against the CSV PID column
// (field 1), never by substring, so a number appearing inside another token (a memory figure, a padded or
// session number) cannot be mistaken for the process. tasklist CSV row: "ImageName","PID","SessionName",...
func probeProcessAlive(pid int) bool {
	out, err := exec.Command("tasklist", "/FI", "PID eq "+strconv.Itoa(pid), "/NH", "/FO", "CSV").Output()
	if err != nil {
		return false
	}
	return tasklistCSVHasPID(out, strconv.Itoa(pid))
}

// tasklistCSVHasPID reports whether a `tasklist /FO CSV` buffer contains a row whose PID column (field 1)
// exactly equals want.
func tasklistCSVHasPID(out []byte, want string) bool {
	r := csv.NewReader(bytes.NewReader(out))
	r.FieldsPerRecord = -1
	for {
		row, rerr := r.Read()
		if rerr != nil {
			return false
		}
		if len(row) >= 2 && row[1] == want {
			return true
		}
	}
}

// vialyncImageName is the image name shared by every vialync binary (agent, tray and link daemon all run
// from the same vialync.exe).
const vialyncImageName = "vialync.exe"

// vialyncProcessAlive reports whether pid is a live process whose image is vialync.exe. It is
// probeProcessAlive plus an image-name check, which the tray PID lock needs: tray.pid can outlive the tray
// and Windows reuses PIDs, so a bare liveness test would let an unrelated process that inherited the
// number masquerade as a running tray — the single-instance guard would then make the real tray exit
// immediately as a "duplicate", leaving the user with no icon at all.
func vialyncProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	out, err := exec.Command("tasklist", "/FI", "PID eq "+strconv.Itoa(pid), "/NH", "/FO", "CSV").Output()
	if err != nil {
		return false
	}
	return tasklistCSVHasPIDAndImage(out, strconv.Itoa(pid), vialyncImageName)
}

// tasklistCSVHasPIDAndImage reports whether a `tasklist /FO CSV` buffer has a row whose PID column
// (field 1) exactly equals wantPID AND whose image name (field 0) equals wantImage, case-insensitively.
func tasklistCSVHasPIDAndImage(out []byte, wantPID, wantImage string) bool {
	r := csv.NewReader(bytes.NewReader(out))
	r.FieldsPerRecord = -1
	for {
		row, rerr := r.Read()
		if rerr != nil {
			return false
		}
		if len(row) >= 2 && row[1] == wantPID && strings.EqualFold(row[0], wantImage) {
			return true
		}
	}
}

// procCache* back the processAlive short-lived cache.
var (
	procMu         sync.Mutex
	procCachePID   int
	procCacheAt    time.Time
	procCacheAlive bool
)

// processTTL caps how long a tasklist liveness result is reused before re-probing.
const processTTL = 2 * time.Second

// agentRunning determines whether the core agent is running (based on PID file + liveness check).
func agentRunning() bool {
	pid, ok := readPid()
	if !ok {
		return false
	}
	return processAlive(pid)
}

// spawnAgent starts an independent `up` process with a hidden window (detached from the tray lifecycle).
func spawnAgent() bool {
	exe, err := os.Executable()
	if err != nil {
		log.Warn("spawn agent: get executable path failed", zap.Error(err))
		return false
	}
	cmd := exec.Command(exe, "up")
	// Hide the console window and detach the child process from the tray's process group/console.
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Start(); err != nil {
		log.Warn("spawn agent failed", zap.Error(err))
		return false
	}
	// Release the handle: the child process is not terminated when the tray exits.
	_ = cmd.Process.Release()
	return true
}

// ensureAgentRunning called on tray startup: brings up the core agent if not running. Returns whether it is ensured running.
func ensureAgentRunning() bool {
	// When the service is installed, the core agent is managed by SCM (can run without login); the tray does not spawn a portable version.
	if serviceInstalled() {
		return true
	}
	if agentRunning() {
		return true
	}
	if spawnAgent() {
		log.Info("agent not running, spawned background up")
		return true
	}
	return false
}

// ===== System service management (via this binary itself calling `vialync svc ...`) =====
//
// The tray and the core agent are the same executable, so the tray directly spawns a child process using
// os.Executable()'s own path to run svc management commands, avoiding re-implementing SCM logic in the agent package.

// serviceName keeps in sync with the service name in cmd/vialync.
const serviceName = "vialyncd"

// serviceInstalled determines whether the system service is installed. The result is cached for
// svcInstTTL (P2-22): it is polled every 2s by stateKey while building the menu, and running
// `sc query` each time would fork a child process forever. After a tray install/remove action the
// cache is invalidated by resetServiceInstalledCache so the next poll reflects the new state.
func serviceInstalled() bool {
	svcInstMu.Lock()
	defer svcInstMu.Unlock()
	if svcInstForced || time.Since(svcInstAt) >= svcInstTTL {
		svcInstForced = false
		svcInstCache = queryServiceInstalled()
		svcInstAt = time.Now()
	}
	return svcInstCache
}

// resetServiceInstalledCache invalidates the cached service-install state so the next poll re-queries.
// Called from tray install/remove actions to reflect the change immediately.
func resetServiceInstalledCache() {
	svcInstMu.Lock()
	svcInstForced = true
	svcInstMu.Unlock()
}

// svcInst* back the serviceInstalled cache.
var (
	svcInstMu     sync.Mutex
	svcInstCache  bool
	svcInstForced bool // an install/uninstall action just ran; the next poll must re-check immediately
	svcInstAt     time.Time
)

const svcInstTTL = 30 * time.Second

// queryServiceInstalled runs `sc query` to ask SCM whether the service exists (running or stopped).
func queryServiceInstalled() bool {
	out, err := exec.Command("sc", "query", serviceName).CombinedOutput()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), "RUNNING") || strings.Contains(string(out), "STOPPED")
}

// runSvc spawns a child process to run `vialync svc <arg>`, returning the combined output (both success and failure text).
func runSvc(arg string) string {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Sprintf("无法定位可执行文件：%v", err)
	}
	cmd := exec.Command(exe, "svc", arg)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return strings.TrimSpace(string(out))
	}
	return strings.TrimSpace(string(out))
}

// rotateAccessKeyFromTrayImpl manually rotates this machine's Access Key once.
// The companion tray itself has no CP connection, so it spawns a child process to run `vialync key rotate <device code>`,
// reusing the CLI's login/CP interaction; CP pushes the rotation to the local core agent immediately. Hides the child console window.
func rotateAccessKeyFromTrayImpl(cfg *config.Config) string {
	if cfg == nil || cfg.DeviceID == "" {
		return "暂无可轮换的设备（尚未获取设备识别码）"
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Sprintf("轮换失败：无法定位可执行文件（%v）", err)
	}
	cmd := exec.Command(exe, "key", "rotate", cfg.DeviceID)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true} // hide the black console window
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Sprintf("轮换失败：%s", msg)
	}
	if msg := strings.TrimSpace(string(out)); msg != "" {
		return msg
	}
	return "临时密码轮换成功"
}

// installAgentService installs the system service (auto-start on boot, connectable without login). Returns a user-facing message.
func installAgentService() string {
	out := runSvc("install")
	resetServiceInstalledCache() // P2-22: make the tray aware of the new state right after install/uninstall
	if out == "" {
		return "系统服务已安装并启动"
	}
	return out
}

// removeAgentService removes the system service. Returns a user-facing message.
func removeAgentService() string {
	out := runSvc("uninstall")
	resetServiceInstalledCache() // P2-22: make the tray aware of the new state right after install/uninstall
	if out == "" {
		return "系统服务已移除"
	}
	return out
}

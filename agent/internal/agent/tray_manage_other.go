//go:build linux || darwin

// tray_manage_other.go no-op implementation of the tray "unified entry" for Linux / macOS.
//
// On these two platforms the core agent is managed by a system-level service (Linux via systemd service,
// macOS via user/LaunchAgent), with a lifecycle independent of the tray, so the tray neither can nor should
// start/stop it. The tray menu's "Start/Stop the managed end" hint is handled by the system service management.

package agent

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/hust-lai/vialync/core/config"
)

// ensureAgentRunning is a no-op on Linux/macOS: the core agent is managed by the system service,
// the tray does not bring it up. Returns true (treated as ready, does not interrupt normal tray startup).
func ensureAgentRunning() bool {
	return true
}

// rotateAccessKeyFromTrayImpl manually rotates this machine's Access Key once.
// The companion tray itself has no CP connection, so it spawns a child process to run the CLI, reusing the
// CLI's login/CP interaction; CP pushes the rotation to the local core agent immediately.
func rotateAccessKeyFromTrayImpl(cfg *config.Config) string {
	// The tray may be unable to read the machine config (Linux system install: root-owned 0600), in which case
	// the device id comes from the link daemon instead (see tray_identity.go). Without that fallback the menu
	// claimed "no device yet" even though the machine was registered and online.
	id := ""
	readable := cfg != nil && cfg.DeviceID != ""
	if readable {
		id = cfg.DeviceID
	} else {
		id, _ = daemonIdentity()
	}
	if id == "" {
		return "暂无可轮换的设备（尚未获取设备识别码）"
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Sprintf("轮换失败：无法定位可执行文件（%v）", err)
	}

	// Route choice. `key rotate <id>` rotates through the Control Plane account API and needs the login token,
	// which lives in the root-only secrets.yaml on a Linux system install — a tray that could not read
	// config.yaml cannot read it either. When the token is unavailable, rotate the LOCAL device instead: it
	// needs no vialync account, only the local admin (the running agent performs the actual rotation).
	if readable && cfg.Token != "" {
		out, err := exec.Command(exe, "key", "rotate", id).CombinedOutput()
		return rotateOutput(out, err)
	}
	out, err := exec.Command(exe, "key", "rotate").CombinedOutput()
	if err == nil {
		return rotateOutput(out, nil)
	}
	// A non-root tray on a Linux system install cannot write the root-owned control directory. Escalate to the
	// desktop's administrator dialog (pkexec); a failed elevation/cancel is reported as such below.
	msg := strings.ToLower(strings.TrimSpace(string(out)))
	if !strings.Contains(msg, "permission denied") && !strings.Contains(msg, "需要管理员权限") && !strings.Contains(msg, "请求轮换失败") {
		return rotateOutput(out, err)
	}
	if _, lookErr := exec.LookPath("pkexec"); lookErr != nil {
		return "无法获取管理员授权：请在终端执行 `sudo vialync key rotate` 轮换临时密码"
	}
	out, err = exec.Command("pkexec", exe, "key", "rotate").CombinedOutput()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && (ee.ExitCode() == 126 || ee.ExitCode() == 127) {
			return "轮换已取消（需要管理员授权）"
		}
	}
	return rotateOutput(out, err)
}

// rotateOutput renders a finished CLI rotation attempt as the tray's notification text.
func rotateOutput(out []byte, err error) string {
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

// The entries below are the system service management handled by Windows; on non-Windows platforms they are managed
// by the system service, and the tray does not provide "install service / auto-start on boot" operations.

// serviceInstalled has no service concept on non-Windows platforms; treat as already managed by the system service.
func serviceInstalled() bool { return true }

// installAgentService unavailable on non-Windows platforms.
func installAgentService() string { return "由系统服务管理（无需安装）" }

// removeAgentService unavailable on non-Windows platforms.
func removeAgentService() string { return "由系统服务管理（无需移除）" }

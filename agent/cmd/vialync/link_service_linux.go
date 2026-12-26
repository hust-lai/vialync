//go:build linux

// link_service_linux.go registers/removes/runs the link connection-reuse daemon as a root systemd
// service (vialynclink.service). This is the Linux counterpart of the Windows SYSTEM service
// (link_service_windows.go): it makes `vialync up` / `vialync down` symmetric and elevation-free —
// a normal user's CLI delegates the systemctl start/stop to the already-running root link daemon
// (IPC svcstart/svcstop) instead of prompting for sudo/password.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/log"
	"github.com/hust-lai/vialync/core/transport"
)

// linkServiceUnitPath is the systemd unit for the root link daemon service.
func linkServiceUnitPath() string {
	return "/etc/systemd/system/vialynclink.service"
}

// installLinkService writes and starts the root link daemon systemd unit. Requires root (the unit
// lives under /etc/systemd/system); an unprivileged caller is expected to go through `vialync link install`
// which the CLI runs elevated, or through the agent setup that already owns root.
func installLinkService() string {
	exe, err := os.Executable()
	if err != nil {
		return "无法定位可执行文件：" + err.Error()
	}
	unit := fmt.Sprintf(`[Unit]
Description=vialync link（连接复用守护进程，用于免提权 up/down 的 SYSTEM 式中介）
After=network.target vssd

[Service]
Type=simple
ExecStart=%s link --service
Restart=on-failure
RestartSec=5
TimeoutStopSec=15

[Install]
WantedBy=multi-user.target
`, systemdExecArg(exe))
	if err := os.WriteFile(linkServiceUnitPath(), []byte(unit), 0644); err != nil {
		return "写入单元文件失败：" + err.Error()
	}
	_ = exec.Command("systemctl", "daemon-reload").Run()
	if err := exec.Command("systemctl", "enable", "--now", "vialynclink").Run(); err != nil {
		return "已写入 " + linkServiceUnitPath() + "，但启用/启动失败：" + err.Error() +
			"；请确认 systemd 可用且以 root 运行"
	}
	return "连接守护进程已注册为 root 系统服务（vialynclink，已启用，运行中）。"
}

// removeLinkService stops and removes the root link daemon systemd unit.
func removeLinkService() string {
	installed, err := LinkServiceInstalled()
	if err == nil && !installed {
		return "连接守护进程服务未安装。"
	}
	_ = exec.Command("systemctl", "disable", "--now", "vialynclink").Run()
	_ = os.Remove(linkServiceUnitPath())
	_ = exec.Command("systemctl", "daemon-reload").Run()
	return "连接守护进程服务已移除。"
}

// LinkServiceInstalled reports whether the root link daemon systemd unit is registered.
func LinkServiceInstalled() (bool, error) {
	_, err := os.Stat(linkServiceUnitPath())
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, err
}

// linkServiceRunning reports whether the link daemon service is active (systemctl is-active).
func linkServiceRunning() bool {
	return exec.Command("systemctl", "is-active", "--quiet", "vialynclink").Run() == nil
}

// waitForLinkServiceStopped polls until the link daemon service leaves the active state (bounded).
// Used by `vialync down` after it asks the link daemon to self-stop.
func waitForLinkServiceStopped() bool {
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if !linkServiceRunning() {
			return true
		}
		time.Sleep(500 * time.Millisecond)
	}
	return false
}

// linkServiceStatus renders a human-readable status line for the link daemon service.
func linkServiceStatus() string {
	installed, err := LinkServiceInstalled()
	if err != nil {
		return "连接服务状态：未知（" + err.Error() + "）"
	}
	if !installed {
		return "连接服务状态：未安装"
	}
	if linkServiceRunning() {
		return "连接服务状态：运行中（vialynclink，已启用）"
	}
	return "连接服务状态：已安装但未运行（vialynclink）"
}

// startServiceNamed starts a given systemd service by name (idempotent).
func startServiceNamed(name string) error {
	out, err := exec.Command("systemctl", "start", name).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl start %s: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// stopServiceNamed stops a given systemd service by name (idempotent).
func stopServiceNamed(name string) error {
	out, err := exec.Command("systemctl", "stop", name).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl stop %s: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// runLinkServiceIfRequested detects the systemd argv `vialync link --service` (used by
// vialynclink.service ExecStart) and hands off to the foreground daemon loop. Returns true when it
// did (the caller should return immediately).
func runLinkServiceIfRequested() bool {
	if len(os.Args) >= 3 && os.Args[1] == "link" && os.Args[2] == "--service" {
		if err := runAsLinkService(); err != nil {
			// Exit NON-ZERO on a failed daemon loop. The unit is Restart=on-failure, so a crashed service is
			// revived by systemd; returning normally (exit 0, as `return` did) made systemd read a failed
			// daemon as a clean stop and leave it dead — after which every later ssh/sftp on this machine
			// failed with "本地连接守护进程未运行", and nothing else could bring the daemon back (a non-root
			// controller cannot start a root systemd unit).
			log.Error("link service run error", zap.Error(err))
			log.Sync()
			os.Exit(1)
		}
		return true
	}
	return false
}

// runAsLinkService runs the link daemon in the foreground as the root systemd service, forwarding
// SIGTERM/SIGINT to the daemon so `systemctl stop` makes it exit cleanly (releasing its resources).
func runAsLinkService() error {
	// Redirect in-process logging to the machine log so diagnostics are visible (the service's own
	// stdout/stderr go to the journal; keep both: journald already captures stdout).
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("加载配置失败：%w", err)
	}
	identity, err := transport.LoadIdentity()
	if err != nil {
		return fmt.Errorf("加载本地身份失败：%w", err)
	}
	d := &daemon{
		// A minimal root command provides the context used by reach/control-plane helpers (bind delegation
		// calls d.cmd.Context()); without it d.cmd is nil and every `vialync bind` panics the IPC handler,
		// which then closes the connection with no reply (the CLI reports "waiting for connection daemon reply: EOF").
		cmd:           newRootCommandForService(),
		cfg:           cfg,
		identity:      identity,
		idleTimeout:   60 * time.Second,
		masters:       map[string]*deviceConns{},
		reverseRules:  map[string]*reverseRule{},
		secpwSessions: map[string]*secpwSession{},
	}
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	done := make(chan error, 1)
	go func() { done <- d.run() }()
	select {
	case <-sigCh:
		d.stop() // closes the IPC listener so run() unblocks and the process exits
		<-done
		return nil
	case err := <-done:
		return err
	}
}

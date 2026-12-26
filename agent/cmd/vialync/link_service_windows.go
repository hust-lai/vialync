//go:build windows

// link_service_windows.go registers/removes/runs the link connection-reuse daemon as a SYSTEM
// Windows service.
//
// Rationale: `vialync bind` / `vialync login` need to write the machine config
// (%ProgramData%\Vialync\config.yaml) which a standard user can only read (RX). Previously that
// forced a UAC prompt. Running the link daemon as a SYSTEM service lets the CLI delegate those
// machine-write operations to the daemon (bindinfo/bindcommit over the named pipe), so a normal
// user does bind without elevation — exactly the Linux root-daemon model, ported to Windows.
//
// Security: the daemon runs as LocalSystem and listens on a named pipe (link_pipe.go). Write-class
// operations (bindinfo/bindcommit) are gated by the caller's SID (see daemon.handleIPC /
// callerPrivileged), so a background/SYSTEM-context or anonymous local process cannot drive them
// even though it can reach the pipe.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"go.uber.org/zap"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/log"
	"github.com/hust-lai/vialync/core/transport"
)

// linkServiceName is the Windows service name for the connection-reuse daemon. Distinct from the
// agent service (vialyncd): that one is the remote-access target (listens for incoming), while this
// one is the controller-side reuse daemon that also serves machine-write delegation.
const linkServiceName = "vialynclink"

// linkServiceDisplayName / linkServiceDesc for the service.
const (
	linkServiceDisplayName = "vialync 连接守护进程"
	linkServiceDesc        = "为 SSH/SFTP/forward 复用保持主隧道连接，并以 SYSTEM 身份为本地 CLI 提供机器级写入委托（bind/login）。"
)

// installLinkService registers + starts the link daemon as a boot-start SYSTEM service. It is called
// by the Windows-only `link install` subcommand. Like InstallService it uses the SCM API (mgr) so a
// binPath with spaces / trailing argument is escaped correctly.
func installLinkService() string {
	m, err := mgr.Connect()
	if err != nil {
		return "无法打开服务管理器：" + err.Error()
	}
	defer m.Disconnect()

	s, err := m.OpenService(linkServiceName)
	if err == nil {
		s.Close()
		if derr := ensureLinkServiceRegistered(); derr != nil {
			return "无法调谐现有连接守护进程服务：" + derr.Error()
		}
		// Reconcile may leave the service installed-but-stopped (e.g. after an upgrade that rewrote the
		// exe without restarting the service). Ensure it is actually running so bind/login work immediately
		// instead of requiring the user to open an elevated console and `sc start` it.
		if !linkServiceRunning() {
			if serr := startServiceNamed(linkServiceName); serr != nil {
				return "已调谐，但启动连接守护进程服务失败：" + serr.Error()
			}
		}
		return "连接守护进程服务已安装。"
	}

	s, err = m.CreateService(
		linkServiceName,
		machineInstallExe(),
		mgr.Config{
			DisplayName:  linkServiceDisplayName,
			Description:  linkServiceDesc,
			StartType:    mgr.StartAutomatic,
			ErrorControl: mgr.ErrorNormal,
		},
		"link", "--service", // remaining argv — mgr appends via EscapeArg
	)
	if err != nil {
		return "注册连接守护进程服务失败：" + err.Error()
	}
	s.Close()

	if err := startServiceNamed(linkServiceName); err != nil {
		return "已注册，但启动连接守护进程服务失败：" + err.Error()
	}
	return "连接守护进程已注册为系统服务（vialynclink，自动启动）并已启动。"
}

// removeLinkService stops and deletes the link daemon service.
func removeLinkService() string {
	installed, err := LinkServiceInstalled()
	if err == nil && !installed {
		return "连接守护进程服务未安装。"
	}
	m, err := mgr.Connect()
	if err != nil {
		return "无法打开服务管理器：" + err.Error()
	}
	defer m.Disconnect()
	s, err := m.OpenService(linkServiceName)
	if err != nil {
		return "无法打开连接守护进程服务：" + err.Error()
	}
	defer s.Close()
	if st, qerr := s.Query(); qerr == nil && st.State != svc.Stopped {
		_, _ = s.Control(svc.Stop)
	}
	if err := s.Delete(); err != nil {
		return "删除连接守护进程服务失败：" + err.Error()
	}
	return "连接守护进程服务已删除。"
}

// LinkServiceInstalled reports whether the link daemon service is registered (sc query, works for
// a non-elevated interactive user, like ServiceInstalled).
func LinkServiceInstalled() (bool, error) {
	_, err := exec.Command("sc", "query", linkServiceName).CombinedOutput()
	if err == nil {
		return true, nil
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		_ = exitErr
		return false, nil
	}
	return false, err
}

// linkServiceRunning reports whether the link daemon service is Running in SCM.
func linkServiceRunning() bool {
	out, err := exec.Command("sc", "query", linkServiceName).CombinedOutput()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), "RUNNING")
}

// waitForLinkServiceStopped polls until the link daemon service leaves the RUNNING state (bounded). Used by
// `vialync down` after it asks the link daemon to self-stop, so it can report a definitive result.
func waitForLinkServiceStopped() bool {
	deadline := time.Now().Add(15 * time.Second)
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
		return "连接服务状态：运行中（vialynclink，自动启动）"
	}
	return "连接服务状态：已安装但未运行（vialynclink）"
}

// startServiceNamed starts a given Windows service by name via `sc start` (user-safe, idempotent;
// matches the pattern of the existing StartService()).
func startServiceNamed(name string) error {
	out, err := exec.Command("sc", "start", name).CombinedOutput()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 1056 { // already running
			return nil
		}
		return fmt.Errorf("sc start %s: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// stopServiceNamed stops a given Windows service by name via `sc stop` (user-safe, idempotent).
func stopServiceNamed(name string) error {
	out, err := exec.Command("sc", "stop", name).CombinedOutput()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 1062 { // not running
			return nil
		}
		return fmt.Errorf("sc stop %s: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ensureLinkServiceRegistered reconciles an existing (possibly stale-path) link service to point at
// the current Program Files exe and ensures it is running.
func ensureLinkServiceRegistered() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(linkServiceName)
	if err != nil {
		return err
	}
	defer s.Close()
	want := machineInstallExe()
	if cfg, qerr := s.Config(); qerr == nil && cfg.BinaryPathName != "" {
		if oldPath := binaryPathOnly(cfg.BinaryPathName); oldPath != "" && !equalPathFold(oldPath, want) {
			if st, q := s.Query(); q == nil && st.State != svc.Stopped {
				_, _ = s.Control(svc.Stop)
			}
			_ = s.Delete()
			s.Close()
			ns, c2err := m.CreateService(linkServiceName, want, mgr.Config{
				DisplayName:  linkServiceDisplayName,
				Description:  linkServiceDesc,
				StartType:    mgr.StartAutomatic,
				ErrorControl: mgr.ErrorNormal,
			}, "link", "--service")
			if c2err != nil {
				return c2err
			}
			ns.Close()
			st, q := ns.Query()
			_ = st
			_ = q
			return startServiceNamed(linkServiceName)
		}
	}
	st, qerr := s.Query()
	if qerr == nil && st.State != svc.Running {
		return startServiceNamed(linkServiceName)
	}
	return nil
}

// runAsLinkService enters the link daemon as a Windows service (System), blocking until the SCM
// stops the service. It reuses the daemon's run() with viaPipe=true so it listens on the named pipe
// and enforces caller-SID gating.
func runAsLinkService() error {
	return svc.Run(linkServiceName, &linkServiceHandler{})
}

// linkServiceHandler implements svc.Handler for the link daemon service.
type linkServiceHandler struct{}

// Execute runs the link daemon in the service context.
func (h *linkServiceHandler) Execute(args []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	s <- svc.Status{State: svc.StartPending}
	// Start the daemon body in a goroutine; it constructs the daemon (viaPipe=true) and runs it.
	done := make(chan error, 1)
	go func() { done <- runLinkDaemonAsService() }()
	s <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}
	for {
		select {
		case c := <-r:
			if c.Cmd == 0 {
				return false, 0 // SCM tore down the command channel
			}
			switch c.Cmd {
			case svc.Stop, svc.Shutdown:
				s <- svc.Status{State: svc.StopPending}
				stopLinkQuiet() // best-effort; the daemon also drops its listeners when the process exits
				return false, 0
			}
		case err := <-done:
			// The daemon stopped on its own (e.g. `vialync down` / `vialync link stop` sent its daemon an IPC
			// "stop"; d.stop() closed the IPC listener and run() returned). A service whose process keeps running
			// with no daemon would linger "Running" while doing nothing — and would still hold the installed exe
			// inode, keeping the exe locked after `vialync down` (the exact "being used by another process" on
			// update/uninstall). Stop the service cleanly so SCM marks it STOPPED and the exe is unlocked.
			if err != nil {
				log.Error("link service exited", zap.Error(err))
			}
			s <- svc.Status{State: svc.StopPending}
			return false, 0
		}
	}
}

// runLinkServiceIfRequested detects the SCM argv `vialync link --service` and hands off to the
// service loop. Returns true when it did (caller should return immediately).
func runLinkServiceIfRequested() bool {
	if len(os.Args) >= 3 && os.Args[1] == "link" && os.Args[2] == "--service" {
		if err := runAsLinkService(); err != nil {
			log.Error("link service run error", zap.Error(err))
		}
		return true
	}
	return false
}

// linkServiceUnitPath is Linux-only (systemd). Stub so agent.go compiles on Windows.
func linkServiceUnitPath() string { return "" }

// linkDaemonLogPath returns where the link daemon's file log is written when running as the SYSTEM service.
// System-service stdout/stderr go into session 0 (discarded), so in-process diagnostics would be invisible;
// writing them here lets us locate where a stale daemon is stuck (e.g. which establish step never completes).
func linkDaemonLogPath() string {
	if dir, err := transport.MachineConfigDir(); err == nil && dir != "" {
		return filepath.Join(dir, "link-daemon.log")
	}
	return "" // best-effort: no log file when the dir can't be resolved
}

// runLinkDaemonAsService builds and runs the link daemon in SYSTEM-service mode. It reuses the same
// construction as the foreground `vialync link` but with viaPipe=true, so the named pipe is used
// and caller-SID gating is active. It blocks until the daemon stops.
func runLinkDaemonAsService() error {
	// The SYSTEM service has no console (session 0): establish-time logs would be lost. Pin the global
	// logger to an on-disk file so a stale/hung main-connection establish can be traced afterward.
	if p := linkDaemonLogPath(); p != "" {
		if err := log.InitFile(p); err != nil {
			log.Warn("link daemon: failed to open file log", zap.String("path", p), zap.Error(err))
		} else {
			log.Info("link daemon: started as SYSTEM service, logging to file", zap.String("path", p))
		}
	}
	// A minimal root command provides the context used by reach/control-plane helpers; the real
	// config/identity come from the machine store (which the SYSTEM service can read/write).
	serviceCmd := newRootCommandForService()
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("加载配置失败：%w", err)
	}
	identity, err := transport.LoadIdentity()
	if err != nil {
		return fmt.Errorf("加载身份失败：%w", err)
	}
	d := &daemon{
		cmd:           serviceCmd,
		cfg:           cfg,
		identity:      identity,
		idleTimeout:   60 * time.Second,
		viaPipe:       true,
		masters:       map[string]*deviceConns{},
		reverseRules:  map[string]*reverseRule{},
		secpwSessions: map[string]*secpwSession{},
	}
	if err := d.run(); err != nil {
		return err
	}
	d.removeOwnLinkInfo()
	return nil
}

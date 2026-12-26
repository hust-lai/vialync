//go:build linux || darwin

// up_daemon_unix.go makes `vialync up` tailscale-like on Unix: when a user runs it from an interactive
// terminal, start the agent in the background and return to the prompt immediately, instead of occupying
// the terminal for the life of the daemon (and dying if the terminal is closed).

package main

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"syscall"
)

// maybeDaemonizeInteractive makes a terminal `vialync up` non-blocking. It is a no-op (keep running in
// the foreground as the daemon) when:
//   - launched as the systemd service (Type=simple foreground, stdin has no controlling terminal), or
//   - re-executed as the detached background child (VIALYNC_UP_DAEMON=1).
//
// From an interactive terminal the behavior is:
//   - Linux: the agent is normally managed by the vialyncd systemd service (the unified systemctl
//     model), so drive that service and return — no separate detached instance to fight it over the
//     data-channel port. If the service isn't installed, fall back to a detached background agent.
//   - macOS/other: fall back to a detached background agent.
func maybeDaemonizeInteractive() {
	// Only an interactive terminal invocation should be backgrounded; the systemd service and the
	// detached child both run without a controlling terminal and must stay in the foreground.
	if !terminalStdin() {
		return
	}
	// The background child is re-launched with this marker so it never re-daemonizes.
	if os.Getenv("VIALYNC_UP_DAEMON") == "1" {
		return
	}
	// Linux + a vialyncd systemd service installed → drive the service and return immediately.
	if runtime.GOOS == "linux" && agentUnitInstalled() {
		// Drop a legacy hardcoded `--cp=` from the unit (see unit_migrate.go) so the agent resolves the CP
		// from config. Only meaningful when running as root; a non-root caller is handled by `vialync update`.
		migrated := rewriteUnitDropExplicitCP()
		if systemdServiceActive("vialyncd") {
			if migrated {
				// The unit changed (dropped --cp); restart so the running agent picks up the new ExecStart.
				cmdline := []string{"systemctl", "restart", "vialyncd"}
				if os.Geteuid() != 0 {
					cmdline = append([]string{"sudo"}, cmdline...)
				}
				cmd := exec.Command(cmdline[0], cmdline[1:]...)
				cmd.Stdin = os.Stdin
				cmd.Stdout = os.Stdout
				cmd.Stderr = os.Stderr
				if err := cmd.Run(); err != nil {
					fmt.Fprintf(os.Stderr, "迁移单元后重启代理失败：%v\n", err)
					os.Exit(1)
				}
				fmt.Println("代理已作为 systemd 服务 `vialyncd` 重启（已移除硬编码的控制平面）")
			} else {
				fmt.Println("代理已作为 systemd 服务 `vialyncd` 运行")
			}
			// `vialync up` owns the whole local stack: on Linux every ssh/sftp/scp/forward goes through the
			// connection daemon (link), and that daemon is torn down whenever the agent stops (see
			// stopManagedLink). Answering "agent already running" while leaving a dead link daemon behind would
			// strand the user with a broken controller and no supported command to repair it, so warm it here.
			// Idempotent: a no-op when the daemon is already reachable.
			if !linkDaemonRunning() {
				ensureLinkDaemonUp()
			}
			os.Exit(0)
		}
		cmdline := []string{"systemctl", "start", "vialyncd"}
		// Guardian-mediator: if a running root link service is available to `systemctl start` on our
		// behalf, delegate (no sudo/password needed). Otherwise start directly (root) or via sudo.
		if !isSuperuser() && linkDaemonAsService() {
			if _, err := linkServiceAction("svcstart"); err == nil {
				fmt.Println("代理已作为 systemd 服务 `vialyncd` 启动（经由连接守护进程）")
				os.Exit(0)
			}
		}
		if os.Geteuid() != 0 {
			// A non-root user cannot start a system unit; escalate via sudo (may prompt for the password).
			cmdline = append([]string{"sudo"}, cmdline...)
		}
		cmd := exec.Command(cmdline[0], cmdline[1:]...)
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Fprintf(os.Stderr, "代理启动失败：%v\n", err)
			os.Exit(1)
		}
		fmt.Println("代理已作为 systemd 服务 `vialyncd` 启动")
		os.Exit(0)
	}
	// No systemd service on this machine: fall back to a detached background agent.
	exe, err := os.Executable()
	if err != nil {
		return
	}
	logFile, err := openAgentLog()
	if err != nil {
		return
	}
	// Re-exec ourselves (same args, so flags like --cp/--name are preserved) detached from the terminal,
	// with stdout/stderr redirected to a log file so the background agent keeps its diagnostics.
	cmd := exec.Command(exe, os.Args[1:]...)
	cmd.Env = append(os.Environ(), "VIALYNC_UP_DAEMON=1")
	cmd.Stdin = nil
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return
	}
	_ = logFile.Close() // the child holds its own dup; drop the parent's copy so no fd leaks here
	_ = cmd.Process.Release()
	fmt.Printf("代理正在后台启动（日志：%s）\n", logFile.Name())
	os.Exit(0)
}

// maybeDaemonizeLink makes a terminal `vialync link` non-blocking, matching `vialync up`: the daemon is
// started detached from the terminal and the shell returns immediately. Without this, `vialync link` occupied
// the terminal for the daemon's whole life, and the natural Ctrl-C then killed the daemon and (because the
// manual instance had re-published link.info) removed the record the real daemon was discoverable by.
//
// Returns true when this process is the (returning) parent, so the caller stops instead of becoming the daemon.
// A non-terminal invocation — the systemd/SCM service (`link --service`, intercepted in main before cobra) or
// spawnLinkBackground's detached child — keeps running in the foreground as the daemon.
func maybeDaemonizeLink() bool {
	if !terminalStdin() {
		return false // service / detached spawn: this process IS the daemon
	}
	if os.Getenv("VIALYNC_LINK_DAEMON") == "1" {
		return false // the detached background child: run as the daemon
	}
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	logFile, err := openAgentLog()
	if err != nil {
		return false
	}
	// Re-exec ourselves (same args, so flags are preserved) with Setsid so it survives this terminal.
	cmd := exec.Command(exe, os.Args[1:]...)
	cmd.Env = append(os.Environ(), "VIALYNC_LINK_DAEMON=1")
	cmd.Stdin = nil
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		fmt.Fprintf(os.Stderr, "连接守护进程启动失败：%v\n", err)
		return false
	}
	_ = logFile.Close() // the child holds its own dup; drop the parent's copy so no fd leaks here
	_ = cmd.Process.Release()
	fmt.Printf("连接守护进程已在后台启动（日志：%s）\n", logFile.Name())
	return true
}

// agentUnitInstalled reports whether the vialyncd systemd unit is installed on this host.
func agentUnitInstalled() bool {
	_, err := os.Stat("/etc/systemd/system/vialyncd.service")
	return err == nil
}

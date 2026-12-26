package main

import (
	"context"
	"errors"
	"fmt"
	"github.com/hust-lai/vialync/agent/internal/agent"
	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/cpcert"
	"github.com/hust-lai/vialync/core/log"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/spf13/cobra"
	"go.uber.org/zap"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func newUpCmd() *cobra.Command {
	startCmd := &cobra.Command{
		Use:   "up",
		Short: "加入远程访问网络（使本机可通过 SSH 访问）",
		Run:   runAgentStart,
	}
	startCmd.Flags().String("cp", "", "控制平面地址（默认：从配置文件读取）")
	startCmd.Flags().String("name", "", "设备名（默认：主机名）")
	startCmd.Flags().String("tunnel", ":8443", "数据通道监听地址")
	startCmd.Flags().String("sshd", "localhost:22", "本地 sshd 地址")
	startCmd.Flags().Duration("key-rotation", 24*time.Hour, "临时密码轮换周期（>=1m；短期凭证不再支持永久不轮换的密钥）")
	// Stage A extension (auto-bind): after the device registers, if this machine is already logged in,
	// automatically bind this device to the current account, so it appears in the user's own devices/Web list
	// without manual bind. Enabled by default.
	startCmd.Flags().Bool("no-auto-bind", false, "注册后不要将本设备自动绑定到当前登录的账号（默认：自动绑定）")

	return startCmd
}

func newDownCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "down",
		Short: "停止本机的远程访问守护进程",
		Run:   runAgentStop,
	}
}

// newStatusCmd returns the status subcommand. "status" is the canonical name: besides Device ID / Access Key it
// also reports whether the local agent daemon (vialyncd) is actually running — the authoritative "is the agent up"
// signal, more reliable than `vialync devices` (which only reflects the last CP sync). "info" is kept as a
// hidden alias for backward compatibility.
func newStatusCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "status",
		Aliases: []string{"info"}, // keep the historical name working as a hidden alias
		Short:   "显示本机代理状态（运行状态、设备识别码 / 临时密码）",
		Run:     runAgentStatus,
	}
	// --reveal renders the Access Key, which is an account credential and therefore administrator-only
	// (P1-03). It re-runs this command elevated once (UAC on Windows, sudo elsewhere) instead of making the
	// user open an elevated terminal by hand.
	cmd.Flags().Bool("reveal", false, "显示临时密码（需要管理员权限；Windows 会弹出 UAC，Linux 使用 sudo）")
	// --key-ui is internal: the tray spawns `status --key-ui` elevated to show the key in a message box.
	cmd.Flags().Bool("key-ui", false, "内部使用：用消息框显示临时密码并复制到剪贴板")
	_ = cmd.Flags().MarkHidden("key-ui")
	return cmd
}

// killByPort attempts to reclaim the tunnel's UDP port when the previous agent still holds it, returning
// whether it succeeded. It deliberately kills ONLY a stale vialync agent holding that port — never
// everything on the port (a blind `fuser -k` could take down unrelated services like tailscale, or the
// peer in a two-agent port fight, producing the endless mutual-SIGKILL crash loop seen on some hosts).
// Platform helpers do the /proc discovery; non-Linux is a safe no-op (the conflict is reported instead).
func killByPort(tunnelAddr string) bool {
	_, port, err := net.SplitHostPort(tunnelAddr)
	if err != nil {
		return false
	}
	return killStaleAgentByPort(port)
}

// superviseTunnel keeps the P2P data channel alive for the whole lifetime of the agent.
//
// StartTunnel blocks: it only returns when the listener is gone (socket closed / repeated accept failures) or
// when the bind failed. Running it once in a bare goroutine made a dead listener invisible — the process stayed
// connected to the Control Plane and kept accepting sessions, so every client silently fell back to the relay
// (or failed outright) while the device looked perfectly healthy. Rebind here instead, and keep the "port held
// by a foreign process" case fatal so a real conflict is still surfaced by systemd/the operator.
func superviseTunnel(tunnelAddr, sshdAddr string, identity *transport.Identity) {
	const (
		minBackoff     = 500 * time.Millisecond
		healthyRuntime = 30 * time.Second // a run this long counts as healthy and resets the backoff
		maxBindRetries = 10               // consecutive port conflicts we are willing to resolve ourselves
	)
	backoff := minBackoff
	bindFailures := 0
	for {
		start := time.Now()
		reflexive, err := agent.StartTunnel(tunnelAddr, sshdAddr, identity)
		if time.Since(start) >= healthyRuntime {
			backoff = minBackoff
			bindFailures = 0
		}
		if err == nil {
			if reflexive != "" {
				agent.SetTunnelReflexiveAddr(reflexive)
			}
			log.Warn("tunnel listener stopped, rebinding data channel", zap.Duration("backoff", backoff))
			time.Sleep(backoff)
			backoff = nextBackoff(backoff)
			continue
		}
		if errors.Is(err, syscall.EADDRINUSE) {
			// Usually an old agent (or another service) still holding the port: kill it and retry.
			bindFailures++
			log.Warn("tunnel failed, attempting to kill stale process", zap.Error(err))
			if !killByPort(tunnelAddr) || bindFailures >= maxBindRetries {
				log.Fatal("tunnel listen "+tunnelAddr+" is held by a process that is not a vialync agent; stop the conflicting service or set --tunnel to another address", zap.Error(err))
			}
		} else {
			// Not a port conflict (QUIC listen failure, socket torn down, ...): retry with backoff.
			log.Warn("tunnel stopped, rebinding data channel",
				zap.Error(err), zap.Duration("backoff", backoff))
		}
		time.Sleep(backoff)
		backoff = nextBackoff(backoff)
	}
}

// nextBackoff doubles d, capped at maxBackoff.
func nextBackoff(d time.Duration) time.Duration {
	const maxBackoff = 10 * time.Second
	if d *= 2; d > maxBackoff {
		return maxBackoff
	}
	return d
}

// pidAlive reports whether the given PID refers to a live process on this host.
// On Windows os.FindProcess does not validate liveness and signal 0 is a no-op, so liveness is probed by
// querying the OS for the process; a stale PID file is never mistaken for a running agent.
func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		// os.FindProcess always succeeds and signal 0 is a no-op on Windows, so liveness must be probed
		// with a real process query. A stale agent.pid left over after `vialync down`/a crash MUST NOT be
		// treated as a live agent — otherwise the single-instance guard (otherAgentRunning) would refuse to
		// start a fresh `up` forever until the stale PID file is removed by hand.
		return processAliveOnWindows(pid)
	}
	return proc.Signal(syscall.Signal(0)) == nil
}

// otherAgentRunning reports whether another vialync agent process is currently alive. Two guards, so a single
// failure mode never slips through (the reinstall-after-botched-uninstall double-run that splits one identity):
//   - PID-file guard: an agent writes a PID file whose PID we verify is a real vialync process (P2-14).
//   - Residual-process guard: a by-name scan of /proc (or Win32_Process) catches an agent whose PID file is
//     missing or stale — e.g. a prior uninstall removed the file while the process kept running.
//
// The scan excludes our own process, and mis-identifying a running tray/link as the core agent is avoided by
// matching the `up`/`agent` subcommand, so a tray does not block starting the agent.
func otherAgentRunning() bool {
	if agentPIDFileShowsLiveAgent() {
		return true
	}
	return len(vialyncAgentPIDs()) > 0
}

// agentPIDFileShowsLiveAgent checks the PID-file guard. A PID existing is NOT enough: after a crash,
// reboot or PID wrap the number may now belong to an unrelated process (or a zombie), and treating that
// as "another vialync agent is running" wedges the service behind a stale file forever. Verify the PID
// really is a vialync core agent; otherwise clear the stale file and let startup continue.
func agentPIDFileShowsLiveAgent() bool {
	pid, err := readAgentPID()
	if err != nil || pid <= 0 {
		return false
	}
	if pid == os.Getpid() {
		removeAgentPID() // stale file from a previous process whose PID now belongs to us
		return false
	}
	if !pidAlive(pid) {
		return false
	}
	if isVialyncAgentPID(pid) {
		return true
	}
	log.Warn("ignoring stale agent PID file pointing to a non-agent process",
		zap.Int("pid", pid), zap.String("path", agentPIDPath()))
	removeAgentPID()
	return false
}

// lanReportAddr if tunnelAddr is a wildcard listen address (empty host, e.g. ":8443"),
// completes it with the LAN IP of the default-route interface to "lanIP:port" and reports it to the CP.
// This way the CP hands it to same-subnet CLIs as a "LAN direct-connect candidate":
// when controller and controlled are on the same LAN, they connect over the intranet IP instantly,
// no longer relying on NAT-loopback hole punching.
func lanReportAddr(tunnelAddr string) string {
	host, port, err := net.SplitHostPort(tunnelAddr)
	if err != nil || host != "" {
		return tunnelAddr
	}
	if lanIP := transport.PrimaryLANIP(); lanIP != "" {
		return net.JoinHostPort(lanIP, port)
	}
	return tunnelAddr
}

// runAgentStart starts the Agent: data channel + CP connection + message loop + auto reconnect.
// agentStartParams carries the effective `up` options, decoupled from cobra so the Windows SCM
// service can start the agent with defaults without a *cobra.Command (P1-F1). Values mirror the
type agentStartParams struct {
	cpAddr      string
	name        string
	tunnelAddr  string
	sshdAddr    string
	keyRotation time.Duration
	noAutoBind  bool
}

func runAgentStart(cmd *cobra.Command, args []string) {
	// Windows system-service mode: the core agent is owned by SCM (runs in Session 0). `vialync up` here must
	// NOT start a second, user-visible agent (which would hit the single-instance guard, spawn its own consoles,
	// and cause the "three flashing windows" on re-start). Instead it just (re)starts the service and returns —
	// the Session-0 agent does the actual registration, and the tray comes up via its own login autostart /
	// `vialync tray`. Gate on the service being installed; a portable (non-service) install still runs the agent
	// directly below.
	if runtime.GOOS == "windows" {
		if installed, _ := ServiceInstalled(); installed {
			// Bring the tray up FIRST, from this process: it is the user's own interactive shell, so it has
			// the right session and token. It must NOT sit after the service start below — when the start
			// needs elevation (which is exactly what happens when `vialync down` has stopped the link
			// daemon that mediates svcstart), elevateToRoot re-runs us elevated and os.Exit(0)s, so anything
			// placed after it either never runs or runs only in the hidden elevated copy whose output the
			// user cannot see. That was the observed symptom: `vialync up` printed only
			// "Starting the vialyncd service..." and no tray ever appeared.
			// No-op when a tray is already running (e.g. via login autostart).
			spawnManagedTray()
			if !vialyncdRunning() {
				fmt.Println("正在启动 vialyncd 服务...")
				// Guardian-mediator: a non-elevated interactive user does NOT hold SERVICE_START on the service.
				// Instead of re-elevating (UAC prompt), ask the running SYSTEM link daemon to `sc start` for us
				// (svcstart, gated by caller-SID — see handleIPC). This keeps `vialync up` elevation-free and,
				// combined with svcstop on `down`, symmetric. Only if the link daemon is unavailable do we fall
				// back to the legacy UAC-elevate path.
				if _, err := linkServiceAction("svcstart"); err != nil {
					if !isWindowsAdmin() {
						// Say so explicitly: the elevation re-run is hidden and this process exits right here, so
						// without this line the command would appear to stop for no reason.
						fmt.Println("正在请求管理员权限以启动服务（请在 UAC 提示中确认）...")
						elevateToRoot(elevateHidden) // silent elevated re-run: no flashing console, service just starts
					}
					if err := StartService(); err != nil {
						failf("启动 vialyncd 服务失败：%v", err)
					}
				}
			}
			fmt.Println("vialync 代理正以 vialyncd 服务方式运行。")
			// Service mode never reaches runAgent in this process, so surface the missing-SSH-server notice here
			// too (silent when sshd is already listening).
			if cfg, cerr := config.Load(); cerr == nil {
				printSSHDHintIfUnavailable(sshdAddrFromConfig(cfg))
			}
			return
		}
	}

	// On Unix, running `vialync up` from a terminal backgrounds the agent and returns to the prompt
	// (tailscale-like) instead of occupying the terminal; the systemd-service and detached-child cases
	// are handled inside. See up_daemon_unix.go. No-op on Windows.
	maybeDaemonizeInteractive()

	cpAddr, _ := cmd.Flags().GetString("cp")
	name, _ := cmd.Flags().GetString("name")
	tunnelAddr, _ := cmd.Flags().GetString("tunnel")
	sshdAddr, _ := cmd.Flags().GetString("sshd")
	keyRotation, _ := cmd.Flags().GetDuration("key-rotation")
	noAutoBind, _ := cmd.Flags().GetBool("no-auto-bind")
	runAgent(agentStartParams{cpAddr, name, tunnelAddr, sshdAddr, keyRotation, noAutoBind})
}

// agentGracefulStop is the single shutdown sequence every agent exit path must run before the process ends: the
// POSIX signal handler below, and the Windows SCM stop (see agentService.Execute — Windows never delivers SIGTERM,
// so that path used to skip all of this).
//
// Steps, in order, and why each one matters:
//   - CloseActiveConns: tell every connected controller to disconnect now. The data channel is QUIC (no OS-level
//     FIN), so merely exiting would leave `vialync ssh`/tunnel sessions hanging until the QUIC idle timeout —
//     most visible during an in-tunnel `vialync update`, where the restart must drop the live session at once.
//   - ReportOfflineOnExit: tell the Control Plane we are going offline. This is NOT merely cosmetic for the
//     device list — it is what stops a restart from being mistaken for a CLONED device, and it is therefore done
//     BEFORE the slower process-teardown steps below, so a caller waiting for us to finish (the update's
//     wait-for-Stopped, the SCM's stop timeout) cannot cut it short. The CP treats "same device code + same
//     public key, but arriving on a different connection while the previous one still looks alive" as two live
//     machines sharing one code and answers DeviceCodeConflict (see the CP's deviceConflictFreshWindow); the
//     agent then responds by minting a brand-new identity — a different device code. Since the CP only drops the
//     old connection when it notices the teardown (and the QUIC data channel reports no OS-level close, so it can
//     linger), a plain stop→start inside that 60s window — exactly what `vialync update` does — used to change
//     the device's identity code and leave a duplicate device on the account. Reporting offline removes our
//     registry entry first, turning the restart into an ordinary reconnect.
//   - stopManagedTray / stopManagedLink: the agent owns both. The link daemon is also stopped so it does not hold
//     the binary open (an ETXTBSY-style failure on the next update's swap). The link is relaunched on demand.
//   - removeAgentPID: clear the PID file so the next start's single-instance guard does not refuse to run.
func agentGracefulStop(reason string) {
	log.Info("agent stopping gracefully", zap.String("reason", reason))
	agent.CloseActiveConns()
	agent.ReportOfflineOnExit()
	// Windows service stop (which is also how `vialync update` restarts the agent) must leave the tray ALONE.
	// The tray re-execs itself onto the new binary the moment it sees the file change, so killing it here races
	// that hand-over: either the successor is killed right after it appears (leaving no icon) or tray.pid points
	// at a dying process, which then makes the updater's "is a tray already running?" check skip the spawn.
	// `vialync down` still stops the tray as one unit — the CLI does it before stopping the service, and the
	// link daemon's svcstop handler does it again with SYSTEM rights — so nothing is lost by skipping here.
	if !(runtime.GOOS == "windows" && reason == "service-stop") {
		stopManagedTray()
	}
	stopManagedLink()
	removeAgentPID()
}

// runAgent is the cobra-free, blocking agent entry. It is used both by `vialync up` (via
// runAgentStart) and by the Windows SCM service with default params, so the service does not need
// to synthesize a *cobra.Command (P1-F1: passing nil previously caused a nil-pointer panic on the
func runAgent(p agentStartParams) {
	cpAddr, name, tunnelAddr := p.cpAddr, p.name, p.tunnelAddr
	sshdAddr, keyRotation, noAutoBind := p.sshdAddr, p.keyRotation, p.noAutoBind

	// On Windows, open an inbound firewall allow for the agent's UDP data port so same-LAN and P2P direct
	// connections (which handshake over UDP) aren't silently dropped by Windows Firewall, which would make
	// even same-subnet matches fall back to the relay. Idempotent, best-effort, no-op elsewhere. Requires
	// admin; when the agent isn't elevated the rule simply isn't added (no start failure).
	ensureInboundUDPFirewall(tunnelAddr)

	// Keep the connection-reuse daemon (link) warm: as soon as the agent comes up, spawn the daemon if it is
	// not running, so a machine that acts as a *controller* has it ready before the first `vialync ssh`. The
	// daemon used to be pulled up only on login (ensureLinkAutostart) or on-demand per ssh, so on a system
	// that is online without a logged-in desktop user (system-service mode) the very first ssh had to cold-start
	// the daemon inside a short readiness window and could flicker to "daemon unavailable". Warming it at agent
	// start fixes that; the daemon's own idle timeout still reaps idle master connections, so no long-lived
	// relay connections pile up just because the process now stays resident. Fire-and-forget: never delay agent
	// startup over it, and a pure *target* machine (never a controller) simply runs a tiny idle-resident process.
	go ensureLinkDaemonUp()

	// Self-heal a wedged connection daemon: on Windows the agent service runs as SYSTEM, so it can restart
	// vialynclink via SCM when its IPC stops answering. Without this, a hung link service stayed "Running"
	// for days and forced users into an admin terminal (Restart-Service) just to run `vialync devices`.
	startLinkServiceWatchdog()

	// Load the device's Noise static identity (auto-generated on first run, reused later, persisted in the
	// purge-surviving identity store OUTSIDE ~/.vialync — see core/transport/paths.go).
	identity, err := transport.LoadIdentity()
	if err != nil {
		log.Fatal("load identity failed", zap.Error(err))
	}
	// P1-5 residual: an upgraded old install may still carry the machine-id-derivable keypair. Rotating it
	// changes the device code (and requires re-binding), so surface it loudly instead of doing it silently.
	if transport.IsLegacyDeterministicIdentity() {
		log.Warn("legacy deterministic identity detected; rotate it with `vialync identity reset`")
		statusf("安全提示：本机身份密钥由 machine-id 派生，可被本机用户重建。请运行 `vialync identity reset` 生成新身份（设备识别码会变化，需要重新绑定）。")
	}

	// Read the CP address and saved device_id from the config file.
	cfg, err := config.Load()
	if err != nil {
		failf("加载配置：%v", err)
	}
	// Stage-1 inbox + stage-2 browse roots: configure BEFORE registration, so the capabilities advertised to
	// the CP reflect what this device actually enabled (clients hide entries whose capability is absent).
	agent.ConfigureFileService(agent.FileServiceConfig{
		Enabled:       cfg.FileAccess,
		InboxDir:      cfg.FileInbox,
		MaxFileSize:   cfg.FileMaxSize,
		Quota:         cfg.FileQuota,
		ReadRate:      cfg.FileReadRate,
		Roots:         agent.FileRootConfigs(cfg, agent.UserHomeDir()),
		DenyPaths:     cfg.FileDenyPaths,
		AllowAnyWrite: cfg.FileAllowAnyWrite,
		TrashDisabled: cfg.FileTrashOff(),
	})
	// Snapshot the remote-power switch so Capabilities() advertises power.reboot/power.shutdown from the very
	// first DEVICE_REGISTER (the CP caches the set, and the phone hides the menu while it is absent).
	agent.SetPowerControlEnabled(cfg.PowerControlEnabled)
	// `vialync files allow/deny` writes config.yaml while this agent is running; watch it so an authorization
	// change is served by the next file session instead of waiting for a restart.
	agent.StartFileRootsWatcher()
	// Bootstrap: on a fresh install with no control-plane candidates yet, seed the bundled default
	// candidates (e.g. a domestic gateway in front of the overseas CP) so a machine that cannot reach
	// the overseas CP directly can still connect via the closer front-end. The CP re-advertises the
	// authoritative list on registration, which overwrites this seed.
	if cfg.EnsureDefaultControlPlaneCandidates() {
		if err := cfg.Save(); err != nil {
			log.Warn("failed to seed default control-plane candidates", zap.Error(err))
		}
	}
	// explicitCP keeps the raw --cp flag value (may be ""), so connectFallback can still build the full
	// candidate list with fallback when the user did NOT pin a single address, instead of collapsing to one.
	explicitCP := cpAddr
	if cpAddr == "" {
		// Control-plane front-end auto-selection (mirrors how the relay is picked): probe the configured
		// candidate front-ends (e.g. a domestic gateway + the overseas CP) by TCP connect RTT and use the
		// fastest, so a domestic device reaches the CP over a short stable path instead of a long, lossy
		// international one. Falls back to cfg.ControlPlane when no candidates are configured.
		cpAddr = pickControlPlaneAddr(context.Background(), cfg, "")
		log.Info("control plane address selected", zap.String("cp", cpAddr))
	}
	// Deterministic machine identity, SYSTEM-MANAGED: the 9-digit device code is always a pure function of
	// (OS install id, identity generation) — users cannot choose it (e.g. cannot squat a "lucky" number by
	// hand-editing config.yaml). Any stored device_id that differs from the derived value is overwritten.
	// The whole identity (code + keypairs) is reproducible: an uninstall (even --purge) or manual deletion of
	// the identity store keeps the same code (generation persists); re-install/system keep it stable.
	gen := transport.IdentityGeneration()
	deviceID := transport.DeriveDeviceID(gen)
	if cfg.DeviceID != deviceID {
		cfg.DeviceID = deviceID
		if err := cfg.Save(); err != nil {
			log.Warn("failed to enforce system device id", zap.Error(err))
		} else {
			log.Info("enforced system device id", zap.String("device_id", deviceID))
		}
	}

	// Background Control-Plane route probe (invisible to the user): the long-lived agent periodically
	// re-measures the front-ends and caches the fastest-first order on disk (~/.vialync/cp_route). CLI
	// commands (devices/ssh/doctor/...) only READ that cache and never probe on their own, so their timing
	// is constant and fast — probing never sits in front of a command's wait.
	go func() {
		refresh := func() {
			base := controlPlaneBaseAddrs(cfg)
			if len(base) == 0 {
				return
			}
			picked := transport.PickFastestControlPlane(context.Background(), base, 3*time.Second)
			config.WriteControlPlaneRoute(orderWithFirst(base, picked))
		}
		refresh() // prime the cache on start
		ticker := time.NewTicker(config.ControlPlaneRouteTTL)
		defer ticker.Stop()
		for range ticker.C {
			refresh()
		}
	}()

	if name == "" {
		name, _ = os.Hostname()
	}

	log.Info("starting agent",
		zap.String("cp", cpAddr),
		zap.String("name", name),
		zap.String("tunnel", tunnelAddr),
		zap.String("sshd", sshdAddr),
		zap.Duration("key_rotation", keyRotation),
		zap.String("pubkey_fp", identity.Fingerprint()),
	)
	// One-time startup notice (also lands in the service journal): the agent needs a local SSH server to
	// forward to. Silent when one is already listening.
	printSSHDHintIfUnavailable(sshdAddr)

	// Stage D (two processes): the core agent no longer embeds a tray. System services (headless) show no tray;
	// the tray/connection notifications for graphical sessions are handled by a separate `vialync tray` companion process (see tray.go).

	// Write the PID file (used by `vialync down`), and clean it up when handling exit signals.
	// Refuse to start when another agent (the one recorded in the PID file) is still alive: two agents on the
	// same tunnel port would reclaim it from each other via killByPort and enter an endless mutual-SIGKILL
	// crash loop (e.g. a leftover old service alongside a newly-installed one).
	if otherAgentRunning() {
		pid, _ := readAgentPID()
		log.Fatal("another vialync agent is already running; stop it first (`vialync down` or `systemctl stop vialyncd <name>`)", zap.Int("pid", pid))
	}
	if err := writeAgentPID(); err != nil {
		log.Fatal("failed to write agent PID file", zap.String("path", agentPIDPath()), zap.Error(err))
	}
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		log.Info("agent received signal, stopping", zap.String("signal", sig.String()))
		agentGracefulStop(sig.String())
		// P3-32: a second signal force-exits, so a graceful stop that hung (e.g. a stuck tray kill) cannot
		// leave the process unkillable.
		go func() {
			<-sigCh
			log.Warn("agent received a second signal, forcing exit")
			os.Exit(2)
		}()
		os.Exit(0)
	}()

	// The tray is fully managed by the agent: best-effort to bring up the graphical-session tray (in background, failure does not affect the agent).
	// install.sh no longer installs XDG autostart / a user-level tray unit; the tray lifecycle follows the agent.
	go spawnManagedTray()

	// 1. Start the data channel (separate goroutine, supervised: it rebinds if the listener dies)
	// StartTunnel returns the reflexive address, saved for use in CP registration.
	go superviseTunnel(tunnelAddr, sshdAddr, identity)

	// Companion tray "disconnect" control: poll ~/.vialync/control to close the current active session.
	agent.WatchDisconnectControl(nil)

	// Companion processes (`vialync status`, tray) drop a rotate-key request file to have the key
	// rotated at query time; clear any stale request then start polling for new ones.
	agent.ClearKeyRotationRequest()
	agent.WatchKeyRotationRequest(nil)

	// Clear leftover session state from any prior abruptly-terminated agent process, so `vialync who`
	// and the tray don't keep showing stale connections across restarts.
	agent.PruneStaleSessions()

	// The tray cannot stop a (usually non-root) systemd-managed agent itself (pkexec is unreliable from a
	// process with no controlling terminal), so when the tray Quit is chosen it writes ~/.vialync/exit;
	// watch for that request and stop the whole managed end here.
	// A root agent can `systemctl stop` the service directly, but the common install runs the agent as a
	// non-root user (install.sh: User=<user>), which cannot stop a system unit. Both converge on stopping
	// by exiting cleanly (code 0): the unit uses Restart=on-failure, so a clean exit is NOT respawned.
	// The request file is transient; clear any leftover from a previous quit so a fresh start (restart/
	// boot) is not immediately self-stopped.
	agent.ClearAgentExitRequest()
	agent.WatchAgentExit(func() error {
		switch runtime.GOOS {
		case "linux":
			// Preferred when it works: systemctl stop marks the unit stopped authoritatively. As a non-root
			// agent this fails (permission denied) and we fall through to the clean self-exit below.
			if systemdServiceActive("vialyncd") {
				if exec.Command("systemctl", "stop", "vialyncd").Run() == nil {
					return nil
				}
			}
		case "windows":
			// Best-effort: if the SCM service is installed, stop it; otherwise fall through to self-exit.
			if exec.Command("sc", "stop", "vialyncd").Run() == nil {
				return nil
			}
		}
		// Clear the request first (os.Exit bypasses WatchAgentExit's own cleanup after the callback),
		// then exit cleanly so Restart=on-failure does not respawn it. Shared with the signal and Windows
		// service-stop paths (agentGracefulStop) so all three exits behave identically — in particular so every
		// one of them reports offline to the CP (see agentGracefulStop for why that is now load-bearing).
		agent.ClearAgentExitRequest()
		agentGracefulStop("exit-request")
		os.Exit(0)
		return nil
	}, nil)

	// 2. CP connection + auto reconnect (exponential backoff). The first connect is deliberately delayed inside
	//    agentConnectLoop (so a crash-looping agent never registers), and the loop owns the mutable deviceID /
	//    identity (both re-derived on a device-code conflict) — keeping runAgent as one-shot lifecycle setup (P3-35).
	agentConnectLoop(agentConnectParams{
		cfg:             cfg,
		explicitCP:      explicitCP,
		cpAddr:          cpAddr,
		name:            name,
		tunnelAddr:      tunnelAddr,
		identity:        identity,
		keyRotation:     keyRotation,
		noAutoBind:      noAutoBind,
		initialDeviceID: deviceID,
	})
}

// agentConnectParams bundles the inputs of the Control-Plane reconnect loop (P3-35), so runAgent stays a
// one-shot lifecycle setup instead of a ~290-line monolith.
type agentConnectParams struct {
	cfg             *config.Config
	explicitCP      string // raw --cp flag value ("" = build the full candidate list with fallback)
	cpAddr          string // the selected control-plane address (for auto-bind)
	name            string
	tunnelAddr      string
	identity        *transport.Identity
	keyRotation     time.Duration
	noAutoBind      bool
	initialDeviceID string
}

// persistDeviceID safely records a device-id change on disk. The agent keeps a startup snapshot (cfg.Persist
// below loads once and is never refreshed), so a full cfg.Save() here would rewrite config.yaml from that
// stale snapshot and silently drop fields other processes wrote after startup — most importantly the login
// token that `vialync login` (elevated, since Windows config.yaml is Users-RX) persists at runtime. That exact
// race showed up as "login works once, then `vialync devices` reports not logged in": the agent's reconnect
// (identity-mismatch / code-conflict auto-bump, or first-registration device-id persist) saved its logged-out
// snapshot and erased the just-written token. config.Update reloads the latest on-disk config, applies only
// the DeviceID change and re-saves, so the token (and relay hint / aliases / access keys) survive.
func persistDeviceID(cfg *config.Config, id string) error {
	if cfg != nil {
		cfg.DeviceID = id // keep the in-memory snapshot in sync for display/logging
	}
	return config.Update(func(c *config.Config) error { c.DeviceID = id; return nil })
}

// rederiveIdentity attempts to move this machine onto a brand-new identity generation (a new device code AND a
// new keypair) so it can re-register, returning (newCode, newIdentity) on success.
//
// A device that can no longer register under its current identity (a persisted public-key / signing-key anchor
// mismatch, or a device-code conflict) is told so by the Control Plane. The recovery must change BOTH the code
// and the keypair; rederiveIdentity verifies both actually changed. If the OS install id feeding identitySeed
// is unstable, a bump can silently collapse back to the same code/key — reconnecting would just re-trigger the
// same rejection forever, so that case is rejected here (returning "") and the caller keeps auto-retrying;
// a manual `vialync identity reset` is never required for recovery.
func rederiveIdentity(currentID string, old *transport.Identity) (string, *transport.Identity) {
	newGen, err := transport.BumpIdentity()
	if err != nil {
		log.Warn("identity recovery: bump identity failed", zap.Error(err))
		return "", nil
	}
	agent.ResetDeviceSigningKeyCache() // signing key must follow the new identity generation
	id, err := transport.LoadIdentity()
	if err != nil {
		log.Warn("identity recovery: reload identity failed", zap.Error(err))
		return "", nil
	}
	newID := transport.DeriveDeviceID(newGen)
	if newID == currentID || id.Fingerprint() == old.Fingerprint() {
		log.Error("identity recovery: new identity did not actually change; will keep auto-retrying",
			zap.String("old_device_id", currentID), zap.String("new_device_id", newID), zap.Uint64("generation", newGen))
		return "", nil
	}
	return newID, id
}

// agentConnectLoop maintains the Control-Plane connection forever with exponential-backoff auto-reconnect.
// It owns the mutable deviceID/identity (re-derived on a device-code conflict), so runAgent does not. The
// first connect is deliberately late (initialConnectDelay) so a crash-looping agent that cannot stay up long
// enough never registers and keeps the CP believing the device is online.
func agentConnectLoop(p agentConnectParams) {
	deviceID := p.initialDeviceID
	identity := p.identity
	ctx := context.Background()
	backoff := time.Second
	// Cap the reconnect backoff at 15s so that after a Control Plane restart the device comes back online faster.
	maxBackoff := 15 * time.Second
	// Delay the very first Control Plane connection (see the doc comment above).
	const initialConnectDelay = 15 * time.Second
	// Set when the in-memory device code is not yet written to config.yaml. Registration is held back until the
	// write succeeds: every other reader of the code (tray, link daemon, `vialync info`) takes it from the config,
	// so registering under a code the config doesn't carry leaves the CP with a new online device while the
	// account and the local UI keep the stale code — the machine then shows "offline" forever even though the
	// agent is connected.
	needsPersist := false
	// conflictRechecked tracks whether the CURRENT conflict episode already used its one freshness-window
	// re-check. It bounds the wait to ONE per episode: a real clone pair would otherwise stall every retry for
	// the full window, while a restart only ever needs the single re-check (see below).
	conflictRechecked := false
	// identityConflictRecheck is how long we keep the SAME identity before concluding that a code conflict is
	// a real second live machine. The CP calls a registration a conflict only while the code's current holder
	// has heartbeated within deviceConflictFreshWindow (60s, relay/internal/controlplane/server.go); a live
	// device heartbeats every 30s, so one full window of silence means that holder is gone. Waiting that long
	// turns "fast restart whose previous process could not say goodbye" (crash, kill -9, or an OLD build without
	// the graceful DEVICE_OFFLINE report — exactly what every pre-upgrade release used to do) into an ordinary
	// reconnect instead of a new identity code + a duplicate device on the account.
	const identityConflictRecheck = 75 * time.Second
	// AgentVersionRetryWait is how long the agent waits before retrying after the CP rejected this build as too
	// old (--min-agent-version). Retrying cannot succeed until the user upgrades, so a normal backoff would just
	// spam the CP and journald; the wait is long but not forever, so an upgrade is picked up without a restart.
	const agentVersionRetryWait = 5 * time.Minute
	// upgradePrompted bounds the user-visible prompt to once per process (statusf/desktop notification would
	// otherwise repeat every retry, which is exactly the noise this gate is supposed to avoid).
	upgradePrompted := false
	time.Sleep(initialConnectDelay)

	for {
		if needsPersist {
			if perr := persistDeviceID(p.cfg, deviceID); perr != nil {
				log.Error("device_id not persisted yet, holding registration and retrying",
					zap.String("device_id", deviceID), zap.Duration("retry_in", backoff), zap.Error(perr))
				time.Sleep(backoff)
				backoff = min(backoff*2, maxBackoff)
				continue
			}
			needsPersist = false
			log.Info("device_id saved", zap.String("id", deviceID))
		}

		// Try each configured control-plane front-end (domestic gateway + overseas CP) in order via the
		// fallback list, so a single unreachable front-end never keeps the agent offline.
		client, err := agent.Connect(orderedControlPlaneAddrs(ctx, p.cfg, p.explicitCP), p.name, lanReportAddr(p.tunnelAddr), deviceID, identity, p.keyRotation, p.cfg.KeyPolicy, p.cfg.RelayRegion)
		if err != nil {
			// The CP rejects a registration in two ways that need DIFFERENT recovery:
			//   - ErrIdentityMismatch: the persisted public-key/signing anchor no longer matches, so retrying the
			//     same identity can never succeed — re-derive immediately.
			//   - DeviceCodeConflict: the code looks like it is held by another LIVE machine. A fast restart whose
			//     old connection never reported offline looks identical for one freshness window, so first wait
			//     that window out and retry the SAME identity; only a conflict that survives the wait is a real
			//     second machine and gets a new identity (new code + keypair). This is what used to make an
			//     `vialync update` silently change the device code and leave a same-name duplicate on the account.
			// rederiveIdentity verifies the code and the key actually changed; if it can't (bump error, or an
			// unstable OS id collapsing back to the same code) it backs off and retries, because auto-recovery is
			// still the right path and there is no better user action to take.
			mismatch := errors.Is(err, agent.ErrIdentityMismatch)
			conflict := strings.Contains(err.Error(), transport.DeviceCodeConflict)
			// Too-old is NOT an identity problem: keep the device code and the keys, tell the user to upgrade,
			// and retry slowly. Treating it as a mismatch would silently mint a new code and leave a duplicate
			// device on the account — the exact failure mode the identity-recovery path exists to avoid.
			if errors.Is(err, agent.ErrAgentTooOld) {
				if !upgradePrompted {
					upgradePrompted = true
					statusf("控制平面已不再支持本客户端版本，请升级后重连：%v", err)
					agent.NotifyUpgradeRequired(err.Error())
				}
				log.Warn("control plane rejected this agent as too old; waiting for an upgrade",
					zap.Duration("retry_in", agentVersionRetryWait), zap.Error(err))
				time.Sleep(agentVersionRetryWait)
				continue
			}
			if conflict && !conflictRechecked {
				conflictRechecked = true
				statusf("控制平面提示识别码 %s 可能仍被另一条连接占用；先等待 %s 复核，避免把重启误判成第二台机器而更换识别码。",
					FormatDeviceID(deviceID), identityConflictRecheck)
				log.Warn("device code conflict; re-checking the same identity after the freshness window",
					zap.String("device_id", deviceID), zap.Duration("wait", identityConflictRecheck))
				time.Sleep(identityConflictRecheck)
				continue
			}
			if identity != nil && (mismatch || conflict) {
				reason := agent.IdentityChangeReasonMismatch
				if conflict {
					reason = agent.IdentityChangeReasonConflict
				}
				if newID, newIdent := rederiveIdentity(deviceID, identity); newID != "" {
					oldID := deviceID
					identity = newIdent
					deviceID = newID
					conflictRechecked = false
					// Hold registration until the new code is on disk. Persisting it here and ignoring the
					// error was the bug: the CP ended up with the new code online while config.yaml, the
					// account snapshot and the local UI kept the old one, and the device showed offline
					// forever. The write is retried at the top of the loop; a failed write skips Connect, so
					// rederiveIdentity is never triggered twice for the same failure (no repeated bump).
					needsPersist = true
					// Durable record + desktop notification: the agent's stderr goes to journald/Session-0, so
					// a bare statusf line is invisible to the user (the old behaviour: they only found out by
					// spotting a same-name duplicate later). See identitychange.go.
					agent.RecordIdentityChange(oldID, newID, transport.IdentityGeneration(), reason)
					agent.NotifyIdentityChanged(FormatDeviceID(oldID), FormatDeviceID(newID))
					statusf("本设备的身份已变更；现以新的设备识别码 %s 注册（若此前已绑定到你的账号，请重新绑定；旧识别码可在 Web 设备管理器删除）。", FormatDeviceID(deviceID))
					log.Warn("identity recovery: derived a new identity; reconnecting",
						zap.String("old_device_id", oldID),
						zap.String("new_device_id", deviceID),
						zap.String("reason", reason))
					backoff = time.Second // re-attempt promptly
					continue
				}
				statusf("注意：仍在恢复本设备身份（识别码 %s 已被控制平面拒绝）。代理将持续自动尝试新身份。", FormatDeviceID(deviceID))
				time.Sleep(backoff)
				backoff = min(backoff*2, maxBackoff)
				continue
			}
			log.Warn("connect to control plane failed, retrying",
				zap.Duration("retry_in", backoff),
				zap.Error(err),
			)
			time.Sleep(backoff)
			backoff = min(backoff*2, maxBackoff)
			continue
		}

		// connected; reset the backoff and any pending conflict re-check for this identity.
		backoff = time.Second
		conflictRechecked = false
		log.Info("agent connected", zap.String("device_id", client.DeviceID()))

		// persist device_id after first registration (not changing after CP assignment; reuse the same ID on reconnect).
		// Write it BEFORE the auto-bind below: bindDevice binds this code on the account, so a config still carrying
		// the previous code would split the account/CP (new code) from the local UI (old code). A failed write is
		// kept pending in needsPersist and retried at the top of the loop, which also holds the next registration.
		if client.DeviceID() != deviceID {
			deviceID = client.DeviceID()
			needsPersist = true
		}
		if needsPersist {
			if err := persistDeviceID(p.cfg, deviceID); err != nil {
				log.Error("save device_id failed; retrying before next registration",
					zap.String("device_id", deviceID), zap.Error(err))
			} else {
				needsPersist = false
				log.Info("device_id saved", zap.String("id", deviceID))
			}
		}

		// Stage A extension (auto-bind): if this machine is logged in, automatically bind this device to the current account.
		// Idempotent (already bound to this account counts as success); not logged in / expired login only warns, does not affect agent operation.
		// The login state MUST be read fresh from disk on every reconnect, not from the startup snapshot (p.cfg):
		// the agent commonly starts before the user logs in (boot-time service), and the snapshot would then keep
		// saying "not logged in" forever. Skipping this re-assert is not benign — the CP treats a device that
		// comes online carrying a persisted owner but sends no BIND_DEVICE within its 60s grace as a stale
		// ownership (machine changed hands) and WIPES the binding, so the device silently vanishes from the
		// account's list. bindDevice reloads the config itself, but the gate must too (it must not call
		// bindDevice when logged out — that path prints login guidance and exits the process).
		if needsPersist {
			// The code the CP knows us by is not on disk yet; binding it now would bind a code the account
			// snapshot and the local UI don't carry — the same split this loop now prevents on registration.
			// Bind on a later reconnect once the write has landed.
			log.Warn("auto-bind postponed: device_id not persisted yet", zap.String("device_id", deviceID))
		} else if p.noAutoBind {
			log.Debug("auto-bind disabled (--no-auto-bind)")
		} else if cur, cerr := config.Load(); cerr != nil {
			log.Warn("auto-bind skipped: reload config failed", zap.Error(cerr))
		} else if cur.Token == "" {
			log.Debug("auto-bind skipped: not logged in (run `vialync login` to auto-bind)")
		} else if _, err := bindDevice(p.cpAddr, deviceID, true); err != nil {
			log.Warn("auto-bind failed (device may be bound to another account, or the login state has expired)",
				zap.String("device_id", deviceID), zap.Error(err))
		} else {
			log.Info("device auto-bound to account", zap.String("device_id", deviceID), zap.String("email", cur.Email))
			// An automatic identity change leaves the old code's record on the account. Now that this device is
			// confirmed as the account's own, ask the CP to retire it — the CP unbinds it only when it belongs to
			// the same account and has no live connection, so a real second machine is never touched.
			if n := agent.LoadIdentityChange(); n != nil && n.OldDeviceID != "" &&
				NormalizeDeviceID(n.NewDeviceID) == deviceID {
				retired, rerr := retireOldDevice(cur, n.OldDeviceID, deviceID)
				if rerr != nil {
					// A self-hosted CP without console_base_url has no retire endpoint; that is a configuration
					// choice, not an incident, so do not warn on every reconnect.
					if errors.Is(rerr, errConsoleNotConfigured) {
						log.Debug("old device code left for manual cleanup", zap.String("old", n.OldDeviceID), zap.Error(rerr))
					} else {
						log.Warn("old device code could not be retired", zap.String("old", n.OldDeviceID), zap.Error(rerr))
					}
				} else if retired {
					log.Info("old device code retired", zap.String("old", n.OldDeviceID), zap.String("new", deviceID))
				} else {
					log.Debug("old device code left as-is by the control plane", zap.String("old", n.OldDeviceID))
				}
			}
		}

		// Run the message loop (blocking; on disconnect it returns an error).
		runErr := client.Run()
		// P2-34: a nil return (Run ended without an error) must still be backed off — otherwise the loop
		// reconnects immediately in a hot loop instead of a clean retry cadence.
		if runErr == nil {
			runErr = fmt.Errorf("control-plane session ended unexpectedly")
		}
		// Stop the heartbeat/key-rotation background loops spawned by Run (they exit on c.done).
		// Without this, every reconnect cycle leaks that goroutine and its ticker (P1-8); a fresh
		// client is built at the top of the next iteration below.
		_ = client.Close()
		log.Warn("disconnected from control plane, reconnecting",
			zap.Duration("retry_in", backoff),
			zap.Error(runErr),
		)
		time.Sleep(backoff)
		backoff = min(backoff*2, maxBackoff)
	}
}

// uninstallSudoRerun re-runs the uninstall under sudo on Unix when not root and the install touches system
// files, so a non-root user still removes /usr/local/bin + systemd instead of only user files while systemd
// keeps restarting the agent. Returns true when it re-executed (the caller should return). (P3-35)
func uninstallSudoRerun(exe string, yes, keep bool) bool {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 || !uninstallNeedsRoot(exe) {
		return false
	}
	// re-run under sudo when not root. sudo prompts for a password only when it needs one (cached credentials
	// skip the prompt), so we don't pre-print a "enter your password" note that could mislead when already authorized.
	// (P3-33) Rebuild the argument list from the parsed flags (not a raw os.Args[2:] slice): the latter assumes the
	// subcommand sits at os.Args[1], which breaks when a root-level flag precedes it (`vialync --verbose uninstall -y`
	// would turn into "uninstall uninstall -y"). uninstall accepts only -y/--yes and --keep, so re-emitting exactly
	// those from cmd.Flags() is complete and position-independent.
	sudoArgs := []string{exe, "uninstall"}
	if yes {
		sudoArgs = append(sudoArgs, "-y")
	}
	if keep {
		sudoArgs = append(sudoArgs, "--keep")
	}
	su := exec.Command("sudo", sudoArgs...)
	su.Stdin, su.Stdout, su.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := su.Run(); err != nil {
		fmt.Printf("sudo 重新执行失败；请手动运行：sudo %s uninstall\n", exe)
	}
	return true
}

// uninstallItemList collects what would be removed (for the confirmation prompt): the binary, the Linux
// systemd unit, and (unless keep) the existing config dirs (per-user ~/.vialync + the Linux system root config).
func uninstallItemList(exe string, keep bool) (items, cfgDirs []string) {
	items = append(items, "二进制文件："+exe)
	if runtime.GOOS == "linux" {
		if _, err := os.Stat("/etc/systemd/system/vialyncd.service"); err == nil {
			items = append(items, "systemd 服务：vialyncd")
		}
	}
	// which config dirs exist (may be empty).
	for _, h := range agent.CandidateHomes() {
		if _, err := os.Stat(agent.VialyncDir(h)); err == nil {
			cfgDirs = append(cfgDirs, agent.VialyncDir(h))
		}
	}
	// Linux system-level layout: the login config lives under the system root (e.g. /var/lib/vialync/config),
	// which the per-home scan above does not see — surface it so it is offered for removal like any config.
	if runtime.GOOS == "linux" {
		if root, err := transport.MachineDataRoot(); err == nil && root != "" {
			cfgDir := filepath.Join(root, "config")
			if _, err := os.Stat(cfgDir); err == nil {
				cfgDirs = append(cfgDirs, cfgDir)
			}
		}
	}
	if !keep {
		for _, d := range cfgDirs {
			items = append(items, "配置："+d)
		}
	}
	return items, cfgDirs
}

// agentPIDPath returns the agent process PID file path (machine-level root / ~/.vialync/agent.pid).
func agentPIDPath() string {
	dir, err := transport.MachineConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "agent.pid")
}

func writeAgentPID() error {
	path := agentPIDPath()
	if path == "" {
		return errors.New("agent PID path unavailable")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())), 0600)
}

func removeAgentPID() {
	_ = os.Remove(agentPIDPath())
}

func readAgentPID() (int, error) {
	data, err := os.ReadFile(agentPIDPath())
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(data)))
}

func systemdServiceActive(name string) bool {
	if runtime.GOOS != "linux" {
		return false
	}
	return exec.Command("systemctl", "is-active", "--quiet", name).Run() == nil
}

func terminateProcess(pid int) error {
	if runtime.GOOS == "windows" {
		return exec.Command("taskkill", "/PID", strconv.Itoa(pid), "/F").Run()
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	if err := proc.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	// wait for the process to exit (at most 3 seconds), force-kill on timeout
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if err := proc.Signal(syscall.Signal(0)); err != nil {
			return nil // process exited
		}
		time.Sleep(200 * time.Millisecond)
	}
	_ = proc.Kill()
	return nil
}

// runAgentStop stops the agent daemon.
// On Linux, if running as a systemd service, prefer systemctl (to avoid Restart=always respawning);
func runAgentStop(cmd *cobra.Command, args []string) {
	// 1. Linux: if running as a systemd service, prefer stopping with systemctl.
	if systemdServiceActive("vialyncd") {
		if os.Geteuid() == 0 {
			// already root: stop directly
			if err := exec.Command("systemctl", "stop", "vialyncd").Run(); err != nil {
				log.Fatal("stop via systemctl failed", zap.Error(err))
			}
			fmt.Println("vialyncd 服务已停止（systemd）")
			return
		}
		// not root: prefer the guardian-mediator — a running root link service can `systemctl stop` for
		// us over IPC (no sudo/password). Fall back to sudo only if no link service is available.
		if linkDaemonAsService() {
			if _, err := linkServiceAction("svcstop"); err == nil {
				fmt.Println("vialyncd 服务已停止（systemd，经由连接守护进程）")
				return
			}
		}
		// stop via sudo. Let sudo decide whether a password prompt is needed (it filters on
		// cached credentials or tty); we don't pre-print a prompt to avoid misleading the user.
		cmd := exec.Command("sudo", "systemctl", "stop", "vialyncd")
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if cmd.Run() != nil {
			failf("通过 sudo systemctl 停止失败；若你手动管理，请使用：sudo systemctl stop vialyncd")
		}
		fmt.Println("vialyncd 服务已停止（systemd）")
		return
	}

	// 2. Windows system-service mode: the agent runs as the vialyncd service in Session 0 (LocalSystem).
	//    taskkill a Session-0 service process from a user shell returns "access denied" (exit 1), and stopping
	//    the service via SCM (mgr.Connect needs SC_MANAGER_ALL_ACCESS) also fails for a non-elevated interactive
	//    user — the exact user who runs `vialync down` in a normal PowerShell. The reliable, privilege-free path
	//    is to drop an exit-request file in %ProgramData%\vialync (which install grants write to "Users" via
	//    icacls); the LocalSystem agent watches it and self-stops the service (sc stop) or exits cleanly.
	//    This is the ToDesk-style service-layer self-stop and MUST come before the PID-file/taskkill fallback.
	//    We then poll for the service to actually stop so the user gets a definitive result, not a vague
	//    "stopping..." that leaves them unsure whether it worked.
	if runtime.GOOS == "windows" {
		if installed, _ := ServiceInstalled(); installed {
			// Guardian-mediator first: the running SYSTEM link daemon can `sc stop vialyncd` for us (svcstop)
			// in one privilege-free IPC call — no UAC, no RequestAgentExit race.
			stopManagedTray() // the tray icon is the user's only visible sign; stop it regardless
			med := false
			if linkDaemonAsService() {
				if _, err := linkServiceAction("svcstop"); err == nil {
					med = true
				} else if isAdminRequiredErr(err) {
					// Security-first: the daemon only accepts machine-wide stop from an administrator. Fail fast
					// with an actionable message instead of waiting 15s for a self-stop that cannot be requested.
					stopManagedTray()
					failf("停止系统服务需要管理员权限：请在管理员 PowerShell 中运行 `vialync down`（会触发 UAC，或先以管理员身份打开终端）")
				}
			}
			if !med {
				if err := agent.RequestAgentExit(); err != nil {
					failf("%v", err)
				}
			}
			if waitForServiceStopped() {
				removeAgentPID()
				fmt.Println("vialyncd 服务已停止")
			} else {
				failf("vialyncd 服务停止超时；应会很快停止（检查：sc.exe query vialyncd）")
			}
			// P4-opt-out-of-mediator for a FULL stop: also stop the link daemon service itself (via its SYSTEM
			// svcstoplink), so every vialync process is down and the binary inode is released for a clean
			// update/uninstall — no need to force-kill in Task Manager. The link service is AUTO_START, so it
			// returns on the next boot; until then `vialync up` re-elevates via UAC once. Best-effort.
			if linkDaemonAsService() {
				lerr := linkStopLinkService()
				if lerr == nil {
					fmt.Println("vialynclink 服务已停止")
				} else if serr := stopServiceNamed(linkServiceName); serr == nil {
					// The IPC path only works when the daemon is responsive. A wedged daemon must still be
					// stoppable with the one command the user already ran; fall back to SCM directly.
					fmt.Println("vialynclink 服务已停止")
				} else if isSuperuser() {
					statusf("注意：无法停止连接守护进程服务（%v）；请检查服务状态（sc.exe query vialynclink）", lerr)
				} else if runtime.GOOS == "windows" {
					// Non-elevated SCM stop is denied. Re-run `vialync down` elevated (one UAC prompt) so
					// users never need an admin terminal or a manual Restart-Service.
					statusf("连接守护进程无响应，需要管理员权限停止其服务；正在请求 UAC…")
					elevateToRoot(elevateVisible)
				} else {
					statusf("注意：无法停止连接守护进程服务（%v）；请用 sudo 停止 vialynclink", lerr)
				}
			}
			return
		}
	}

	// 3. Fall back: stop via PID file.
	pid, err := readAgentPID()
	if err != nil {
		log.Fatal("no running agent found (no PID file); if managed by systemd use `systemctl stop vialyncd`",
			zap.Error(err))
	}
	// P2-14: the PID file may be stale (agent crashed) with the PID reused by an unrelated process. Verify the
	// process at pid is actually a vialync agent before signaling it, or we could SIGTERM/taskkill an innocent
	// program. A non-matching (or gone) process means there is no running agent — just clear the stale file.
	if !processIsVialyncAgentName(pid) {
		removeAgentPID()
		log.Fatal("no running agent found (stale PID file)",
			zap.Int("pid", pid),
			zap.String("hint", "if managed by systemd use `systemctl stop vialyncd`"))
	}
	// On Windows, `vialync down` must bring the WHOLE managed end down, not just the agent: the tray (whose
	// icon is the user's only visible indication) and the connection-reuse link daemon (which otherwise keeps
	// holding the binary inode, breaking the next update/uninstall). The agent is taskkill'd below, so it
	// never gets to run its own exit cleanup — stop its companions here instead. No-op on Linux (the tray/link
	// follow the agent's own signal handling there).
	if runtime.GOOS == "windows" {
		stopManagedTray()
		stopManagedLink()
	}
	// Only Linux distinguishes root here: a non-root Linux user needs sudo to kill a root/other-owned daemon.
	// On Windows os.Geteuid() always returns -1, so it must NOT be used to gate the sudo hint (Windows kills via
	// taskkill, no sudo).
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		// stop a non-root (e.g. terminal foreground) daemon: check permission to kill.
		if err := terminateProcess(pid); err != nil {
			failf("停止代理进程失败（pid %d）：%v；请尝试 sudo vialync down", pid, err)
		}
	} else {
		if err := terminateProcess(pid); err != nil {
			log.Fatal("failed to stop agent process", zap.Int("pid", pid), zap.Error(err))
		}
	}
	removeAgentPID()
	fmt.Printf("代理（pid %d）已停止\n", pid)
}

// cpStatusProbeTimeout bounds the Control-Plane reachability check printed by `vialync status`. Status is a local
// diagnostic and must stay responsive even when the network path to the CP is broken, so the whole probe (every
// front-end candidate) shares this budget.
const cpStatusProbeTimeout = 3 * time.Second

// controlPlaneReachability returns "" when the Control Plane answers, or a short reason when it does not.
// `vialync status` used to print only the address, so a device that had silently lost the CP — an untrusted
// (rotated) CP certificate, blocked UDP/TCP, DNS failure — still looked healthy on the one screen users check
// first. The error was visible in `vialync devices`, but an expired Key or a stopped agent sends users to `status`.
func controlPlaneReachability(ctx context.Context, cfg *config.Config) string {
	if cfg == nil || cfg.ControlPlane == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, cpStatusProbeTimeout)
	defer cancel()
	if _, _, err := probeControlPlaneLatency(ctx, cfg, "", cpStatusProbeTimeout); err != nil {
		if cpcert.IsUntrusted(err) || strings.Contains(err.Error(), "not signed by a trusted root") {
			return "无法连接控制平面：控制平面证书不受信任（服务端可能已轮换根证书，请将本机升级到最新版本）"
		}
		return "无法连接控制平面：" + briefProbeError(err)
	}
	return ""
}

// briefProbeError condenses a transport dial error into one short line: the full text (every front-end, nested
// Noise handshake detail) is far too long for a status row, and `vialync devices` already shows it in full.
func briefProbeError(err error) string {
	msg := strings.Join(strings.Fields(err.Error()), " ")
	const limit = 120
	if r := []rune(msg); len(r) > limit {
		msg = string(r[:limit]) + "…"
	}
	return msg
}

// runAgentStatus shows this machine's agent status (Device ID / Access Key / CP address).
func runAgentStatus(cmd *cobra.Command, args []string) {
	// Tray path (`vialync status --key-ui`): show the Access Key in a message box and copy it to the
	// clipboard. The tray itself cannot read the administrator-only key file, so it spawns this elevated
	// copy — one UAC confirmation instead of making the user open an elevated terminal. Handled before the
	// agent-state check: the key on disk is still meaningful when the agent is stopped.
	if keyUI, _ := cmd.Flags().GetBool("key-ui"); keyUI {
		runStatusKeyUI() // never returns
	}
	// If the agent is down, nothing can connect to this device, so the Device ID / Access Key it would render
	// are useless — and on a root-managed host showing them costs a sudo prompt, which feels like the command
	// is broken. Say it plainly and point at the fix instead. agentRunState() only checks systemd/SCM/PID, so
	// this works without elevation.
	if state := agentRunState(); state == "" {
		fmt.Println("本机的 vialync 代理未运行，因此无人能连接到本设备。")
		fmt.Println("运行 `vialync up` 启动代理，使本设备可被访问。")
		if statusElevated() {
			printAccountStatus(collectAccountStatusInfo())
		} else {
			printAccountStatus(loadLiteAccountStatusInfo())
		}
		return
	}
	// `--reveal` re-runs the command elevated once (UAC on Windows, sudo elsewhere) so the user can read
	// the Access Key without a separate elevated shell.
	reveal, _ := cmd.Flags().GetBool("reveal")
	if reveal && !statusElevated() {
		elevateKeepOpen = true        // the elevated window exists only to show the key: keep it readable
		elevateToRoot(elevateVisible) // never returns on success
	}
	// Lite view: unelevated without --reveal. It shows the running state and device code only; the Access
	// Key row becomes a hint. On a Linux system-mode host config.yaml is root-owned, so this path also
	// falls back to the link daemon's device-id read (no key material).
	if !reveal && !statusElevated() {
		printAgentStatusLite()
		return
	}
	cfg, err := config.Load()
	if err != nil {
		failf("加载配置：%v", err)
	}
	// ReadAccessKey doubles as the freshness check: it signals a running agent to rotate a due key
	// (dropping ~/.vialync/rotate-key). It still returns the current on-disk value, which may be the
	// stale previous Key while the agent's rotation is still in flight — so we re-read after waiting.
	agent.ReadAccessKey()

	// If the key is due and a running agent can rotate it, wait for the rotation to complete and re-read
	// the actual Key value, so what we print is the fresh, CP-adopted Key — never a stale "already expired"
	// one shown as if it were current.
	exp := agent.KeyExpiry(0)
	key := ""
	if exp.HasExpiry && exp.IsExpired && agentProcessRunning() {
		// Signal the running agent ONCE to rotate: its watch loop consumes <state>/control/rotate-key
		// continuously (P3-89 stopCh ticker loop), so a single RequestKeyRotation is enough — NOT a file
		// write every poll. Then wait for the rotation to actually land using a file-change notification:
		// the agent persists the post-rotation key_expires_at / access_key via config.Update (P2-19), so an
		// advance of config.yaml's mtime means the fresh key is on disk. This replaces the old busy-loop that
		// re-parsed KeyExpiry (a full config load) and re-dropped rotate-key up to 40× (~6s) per status (P3-34).
		_ = agent.RequestKeyRotation()
		base, _ := config.FileModTime()
		deadline := time.Now().Add(6 * time.Second) // same cap as before, covering slow agent rotation/report
		for time.Now().Before(deadline) {
			time.Sleep(150 * time.Millisecond)
			if mt, err := config.FileModTime(); err == nil && mt.After(base) {
				break // the agent rewrote the config (rotation persisted) — the new key is authoritative
			}
		}
		exp = agent.KeyExpiry(0)
		key = agent.LoadAccessKey() // the (post-rotation) actual Key
	}
	if key == "" {
		key = agent.LoadAccessKey()
	}

	// Show whether the local agent daemon is actually running — the primary meaning of "status". This is
	// authoritative (systemd service / Windows service / PID file) rather than inferred from the CP device list.
	if state := agentRunState(); state != "" {
		fmt.Printf("%s: %s\n", padCell("代理", 13), state)
	} else {
		fmt.Printf("%s: 未运行（运行 `vialync up` 启动）\n", padCell("代理", 13))
	}

	// Show a device code only once it is real: a machine only obtains an Access Key after the Control Plane has
	// accepted at least one registration. Before that, the derived code is unconfirmed (it may later collide or
	// be rejected on first register), so printing it would reproduce the "install shows a code, then it changes
	// after login" confusion. Show "— (pending)" until registration genuinely lands.
	identityChange := agent.LoadIdentityChange()
	if key == "" {
		fmt.Printf("%s: —（等待控制平面注册）\n", padCell("设备识别码", 13))
	} else {
		// Prefer the persisted config value; a machine whose config never got device_id written (older
		// service build) still has the durable identity-change record with the current generation's code.
		id := cfg.DeviceID
		if id == "" && identityChange != nil {
			id = identityChange.NewDeviceID
		}
		if id != "" {
			fmt.Printf("%s: %s\n", padCell("设备识别码", 13), FormatDeviceID(id))
		} else {
			fmt.Printf("%s: —\n", padCell("设备识别码", 13))
		}
	}
	// An automatic identity change used to leave no trace the user could see (the agent's stderr only reaches
	// journald/Session-0), so a same-name duplicate appeared out of nowhere. Surface the durable record here,
	// next to the code it explains; the tray also turns it into a notification/menu hint.
	if n := identityChange; n != nil && cfg != nil && n.NewDeviceID == cfg.DeviceID {
		why := "识别码冲突"
		if n.Reason == agent.IdentityChangeReasonMismatch {
			why = "身份密钥不匹配"
		}
		fmt.Printf("%s: 旧码 %s → 新码 %s（%s，%s；旧识别码可在 Web 设备管理器删除）\n",
			padCell("身份变更", 13),
			FormatDeviceID(n.OldDeviceID),
			FormatDeviceID(n.NewDeviceID),
			time.Unix(n.At, 0).Format("2006-01-02 15:04"),
			why)
	}
	printAccountStatus(collectAccountStatusInfoFor(cfg))
	fmt.Printf("%s: %s\n", padCell("临时密码", 13), key)

	if exp.HasExpiry {
		when := time.Unix(exp.ExpiresAt, 0).Format("2006-01-02 15:04:05")
		if exp.IsExpired {
			if agentProcessRunning() {
				fmt.Printf("%s: 已于 %s 过期（代理正在运行但无法刷新它）\n", padCell("密钥轮换", 13), when)
			} else {
				fmt.Printf("%s: 已于 %s 过期（无运行中的代理；请启动 `vialync up`）\n", padCell("密钥轮换", 13), when)
			}
		} else {
			rot := exp.Policy
			if rot == "" {
				// Older installs that predate key-policy persistence leave cfg.KeyPolicy empty even though
				// the agent's built-in default (rotate_24h) is in effect. Fall back so the line reads cleanly.
				rot = "rotate_24h"
			}
			fmt.Printf("%s: %s，将于 %s 过期\n", padCell("密钥轮换", 13), rot, when)
		}
	} else {
		if exp.Policy != "" {
			fmt.Printf("%s: %s（无自动轮换）\n", padCell("密钥轮换", 13), exp.Policy)
		} else {
			fmt.Printf("%s: 无自动轮换\n", padCell("密钥轮换", 13))
		}
	}

	if note := controlPlaneReachability(cmd.Context(), cfg); note != "" {
		fmt.Printf("%s: %s（%s）\n", padCell("控制平面", 13), cfg.ControlPlane, note)
	} else {
		fmt.Printf("%s: %s\n", padCell("控制平面", 13), cfg.ControlPlane)
	}
	if transport.IsLegacyDeterministicIdentity() {
		fmt.Printf("%s: 旧版（可由 machine-id 重建，建议 `vialync identity reset` 轮换；识别码会变化并需重新绑定）\n", padCell("身份密钥", 13))
	}
	// The agent only tunnels TCP to the local sshd; warn when this machine has no SSH server yet, otherwise
	// a remote `vialync ssh` connects successfully and then dies during login with no actionable explanation.
	printSSHDHintIfUnavailable(sshdAddrFromConfig(cfg))
	if key == "" {
		// Note: on a root-managed host the root global PersistentPreRunE already re-execs this command via
		// sudo, so reaching here with an empty ID means the (already elevated) identity is truly unregistered.
		if agentProcessRunning() {
			// agent is running but hasn't got an ID: usually not yet connected to the Control Plane; suggest troubleshooting rather than starting it again.
			fmt.Println("（代理正在运行但尚未注册：请检查控制平面是否可达，并通过 journalctl -u vialyncd -f 查看日志）")
		} else {
			fmt.Println("（代理尚未注册 — 请先运行 `vialync up`）")
		}
	}
}

// printAgentStatusLite renders the unelevated `vialync status` view: the running state and the device
// code (both non-secret), plus a hint that the Access Key needs administrator rights. The key itself is
// never read here, so this works for a standard local user and never prompts for elevation.
func printAgentStatusLite() {
	state := agentRunState()
	fmt.Printf("%s: %s\n", padCell("代理", 13), state)

	// config.yaml is readable under the Windows machine layout and unreadable for a non-root user on a
	// Linux system-mode host; both cases fall back to the durable identity-change record. config.Load() is
	// preferred, but it also merges secrets.yaml (administrator-only on Windows), so a standard user falls
	// back to the public file instead of losing the device code entirely.
	var cfg *config.Config
	if c, err := config.Load(); err == nil {
		cfg = c
	} else if c := loadPublicConfig(); c != nil {
		cfg = c
	}
	id := ""
	if cfg != nil {
		id = cfg.DeviceID
	}
	if id == "" {
		if n := agent.LoadIdentityChange(); n != nil {
			id = n.NewDeviceID
		}
	}
	// Linux system mode: the root-owned config is unreadable, so ask the link daemon for the code only
	// (the daemon authorizes this read for any identified local caller; no key material is returned).
	if id == "" && daemonDelegate && runtime.GOOS != "windows" {
		if rep, err := requestRead("device-id"); err == nil {
			id = strings.TrimSpace(rep.Msg)
		}
	}
	if id != "" {
		fmt.Printf("%s: %s\n", padCell("设备识别码", 13), FormatDeviceID(id))
	} else {
		fmt.Printf("%s: —\n", padCell("设备识别码", 13))
	}
	printAccountStatus(loadLiteAccountStatusInfo())
	fmt.Printf("%s: —（需要管理员权限；运行 `vialync status --reveal` 查看）\n", padCell("临时密码", 13))
	if cfg != nil && cfg.ControlPlane != "" {
		fmt.Printf("%s: %s\n", padCell("控制平面", 13), cfg.ControlPlane)
	}
}

// loadPublicConfig reads only the non-secret config.yaml. config.Load() also needs secrets.yaml, which is
// administrator-only on Windows, so a standard user would otherwise lose the device code in the lite view.
func loadPublicConfig() *config.Config {
	return agent.LoadPublicConfig()
}

func agentProcessRunning() bool {
	if systemdServiceActive("vialyncd") {
		return true
	}
	// On Windows the agent runs as the vialyncd system service (Session 0). systemdServiceActive is
	// Linux-only and the service agent writes its PID file under %ProgramData%\vialync (visible to the
	// user too), but relying solely on that PID file is fragile — query SCM directly so `vialync status`
	// does not wrongly tell the user to `vialync up` when the boot service already runs the agent.
	if runtime.GOOS == "windows" && vialyncdRunning() {
		return true
	}
	pid, err := readAgentPID()
	if err != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		return true // on Windows FindProcess doesn't validate liveness; approximate by PID file existence
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return proc.Signal(syscall.Signal(0)) == nil
}

// agentRunState reports how (if at all) the local agent daemon is running, as a short human-readable
// descriptor. This is the authoritative "is the agent up" signal for `vialync status` — far more reliable than
// inferring from `vialync devices`, which only reflects the last Control-Plane sync (an agent can be healthy but
// not yet synced, or a stale CP list can linger after the agent stopped; a flaky network reads as "offline" even
// while the daemon is alive).
//
// Detection order mirrors agentProcessRunning but returns *why*: the Linux systemd service, the Windows SCM
// service, then a live PID-file process (e.g. a manually-started/unmanaged agent). Returns "" when nothing is
// running.
func agentRunState() string {
	if runtime.GOOS == "linux" && systemdServiceActive("vialyncd") {
		return "运行中（systemd 服务：vialyncd）"
	}
	if runtime.GOOS == "windows" && vialyncdRunning() {
		return "运行中（服务：vialyncd）"
	}
	if pid, err := readAgentPID(); err == nil && pid > 0 && pidAlive(pid) {
		return fmt.Sprintf("运行中（pid %d）", pid)
	}
	return ""
}

// FormatDeviceID returns the display form of the device code: returns it as-is, no dashes/grouping.
func FormatDeviceID(id string) string { return id }

func NormalizeDeviceID(id string) string {
	return strings.ReplaceAll(id, "-", "")
}

// safeProxyDevice validates a device identifier used to build a ProxyCommand string, rejecting shell
// metacharacters ($, `;`, `|`, `&`, backtick, space, newline, etc.). ProxyCommand is executed by the
// system's ssh/sftp through a shell, so if the device comes from user input, a failed validation is
// rejected outright to avoid attack chains like `vialync ssh '$dev;echo pwned'`.
func safeProxyDevice(s string) string {
	if s == "" {
		return ""
	}
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r == '.' || r == '_' || r == '-':
		default:
			return ""
		}
	}
	return s
}

// installerUninstaller returns Inno's uninstaller next to the running binary, or "" for portable installs.
func installerUninstaller(exe string) string {
	unins := filepath.Join(filepath.Dir(exe), "unins000.exe")
	if fileExists(unins) {
		return unins
	}
	return ""
}

// launchInstallerUninstall starts unins000.exe so the installer removes files, services, PATH and its
// Add/Remove entry in one pass. Non-elevated callers go through ShellExecute "runas" (UAC); the CLI then
// exits so the uninstaller can delete the binary it was started from.
func launchInstallerUninstall(unins string, keep bool) error {
	args := []string{"/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/VIALYNC_CLI=1"}
	if keep {
		args = append(args, "/KEEP=1")
	} else {
		args = append(args, "/KEEP=0")
	}
	if isSuperuser() {
		c := exec.Command(unins, args...)
		c.Stdout, c.Stderr = os.Stdout, os.Stderr
		return c.Start()
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	quoted := make([]string, 0, len(args))
	for _, a := range args {
		quoted = append(quoted, quote(a))
	}
	ps := fmt.Sprintf("Start-Process -FilePath %s -ArgumentList %s -Verb RunAs",
		quote(unins), strings.Join(quoted, ","))
	return exec.Command("powershell.exe", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps).Start()
}

func newUninstallCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "从本机卸载 vialync（停止服务、移除自启动、删除二进制文件）",
		Long: "从本机卸载 vialync：停止并移除系统服务（Linux systemd），\n" +
			"清除托盘登录自启动，并删除二进制文件本身。还会移除 vialync 在 ~/.ssh/config 中的 Host 条目，\n" +
			"以保持 `ssh` 干净。\n\n" +
			fmt.Sprintf("默认会删除 %s 下的登录/账号信息，并且（在线时）登录令牌会被撤销、\n", machineDataLabel()) +
			"设备会在服务端被移除，不留残留。传入 --keep 可保留。\n\n" +
			"设备身份由硬件派生（OS 安装 id），因此重装后设备识别码不变，即使磁盘上未保留任何内容。\n\n" +
			"用法：\n" +
			"  sudo vialync uninstall     # 默认：删除你的登录信息；在线时撤销令牌并在服务端移除设备\n" +
			"  sudo vialync uninstall --keep  # 卸载时保留登录配置\n" +
			"  vialync uninstall -y       # 跳过确认并立即卸载",
		Run: runUninstall,
	}
	cmd.Flags().BoolP("yes", "y", false, "跳过确认并立即卸载")
	cmd.Flags().Bool("keep", false,
		fmt.Sprintf("保留 %s 下的登录配置（默认会删除；若在线，令牌也会被撤销且设备会在服务端被移除）", machineDataLabel()))
	// Internal: set by the Windows installer's uninstaller when it invokes this command. It stops the CLI
	// from delegating back to unins000.exe (which would recurse) and forces the built-in cleanup path.
	cmd.Flags().Bool("installer-managed", false, "")
	_ = cmd.Flags().MarkHidden("installer-managed")
	return cmd
}

func runUninstall(cmd *cobra.Command, args []string) {
	yes, _ := cmd.Flags().GetBool("yes")
	keep, _ := cmd.Flags().GetBool("keep")
	installerManaged, _ := cmd.Flags().GetBool("installer-managed")

	// When uninstall is triggered from a GUI (the Windows "Settings -> Apps" uninstaller runs us with no
	// interactive terminal, always passing -y), Windows still briefly allocates a console window for this
	// console-subsystem binary right before it is hidden — producing the one-frame black flash users read
	// as a bug. If there is no TTY here, the user is not reading our prompts anyway, so hide our own
	// console immediately. In an interactive shell (a TTY), keep the window so confirmations stay visible.
	if !isTTY(os.Stdin) {
		hideConsoleWindow()
	}

	exe, err := os.Executable()
	if err != nil {
		log.Fatal("cannot determine own executable path", zap.Error(err))
	}

	// Linux/macOS: uninstall touches system-level files (systemd service, /usr/local/bin binary),
	// so it auto re-runs with sudo when not root (as in install.sh; requires entering a password).
	// This avoids only clearing user-directory files but failing to delete system files, while systemd keeps restarting the agent.
	if uninstallSudoRerun(exe, yes, keep) {
		return
	}

	// collect the items to be removed, for the confirmation prompt.
	items, _ := uninstallItemList(exe, keep)

	if !yes {
		fmt.Println("将卸载 vialync。以下内容将被移除：")
		for _, it := range items {
			fmt.Println("  - " + it)
		}
		if !keep {
			fmt.Printf("  （将删除 %s 下的登录/账号信息；传入 --keep 可保留）\n", machineDataLabel())
		}
		if !confirmUninstall() {
			fmt.Println("已取消")
			return
		}
	}

	// Windows setup installs live under Program Files next to Inno's unins000.exe. The CLI's manual
	// cleanup would delete the binary/services but leave the installer's Add/Remove entry behind;
	// hand off to the uninstaller so Settings and CLI converge on one cleanup path. `--installer-managed`
	// (passed by the installer back into this CLI) breaks the otherwise infinite delegation loop, and
	// startedByInstallerUninstaller covers installers built before that flag existed (they call us with
	// no marker; delegating again would bounce control back into the running uninstaller).
	if runtime.GOOS == "windows" && !installerManaged {
		if unins := installerUninstaller(exe); unins != "" && !startedByInstallerUninstaller() {
			if lerr := launchInstallerUninstall(unins, keep); lerr != nil {
				fmt.Printf("无法启动安装程序卸载器（%v），改用内置卸载流程。\n", lerr)
			} else {
				fmt.Println("已启动安装程序的卸载流程；如出现 UAC 提示请确认，完成后无需再执行其他命令。")
				return
			}
		}
	}

	// 1. Stop and remove the systemd service (Linux).
	if runtime.GOOS == "linux" {
		stopSystemdAgent()
	}

	// 2. Fall back: stop a manually started agent via the PID file.
	stopAgentByPID()

	// Windows: also terminate the running tray and the connection-reuse link daemon so the tray icon
	// disappears, the stable exe they hold is unlocked (Windows locks a running executable), and nothing
	// lingers after the binaries are deleted. Then clean up the managed stable install + its PATH entry
	// (robust even when uninstall is run from a copy).
	if runtime.GOOS == "windows" {
		stopManagedTray()
		stopManagedLink()
		cleanupStableInstall(exe)
	}

	// Confirm the agent is FULLY stopped by scanning actual processes (not just the PID file) before deleting
	// anything. If an agent is still running we must not remove its config/binary: a partial removal is exactly
	// what lets a later reinstall start a second agent and split one identity/code into two live devices.
	if !ensureNoAgentRunning() {
		fmt.Println("卸载已中止：仍有 vialync 代理进程在运行且无法停止。")
		fmt.Println("请先停止它（`systemctl stop vialyncd` 或 `vialync down`），然后重新运行卸载。")
		return
	}
	fmt.Println("已确认：没有残留的 vialync 代理进程")

	// 3. Clean up tray login autostart (all platforms).
	for _, a := range agent.UninstallAutostart() {
		fmt.Println("已清理：" + a)
	}

	// 3b. Remove vialync's ~/.ssh/config Host entries under every candidate user home. After uninstall the
	//     `vialync ssh` ProxyCommands are dead (the binary is gone), so keeping them would only make `ssh`
	//     hang and read as unclean leftover junk — clean them regardless of whether config is kept.
	for _, h := range agent.CandidateHomes() {
		if n := removeVialyncSSHHostsIn(filepath.Join(h, ".ssh", "config")); n > 0 {
			fmt.Printf("已从 %s/.ssh/config 移除 %d 条 vialync 条目\n", h, n)
		}
		// P2-58: also strip the injected PowerShell ssh-completion snippet so a removed vialync leaves no
		// leftover profile block (Windows-only, no-op elsewhere).
		for _, p := range agent.CleanupSSHCompleter(h) {
			fmt.Println("已清理：" + p)
		}
	}

	// 4. Delete the local data by default (kept only with --keep). When online, first tell the Control Plane to
	//    remove this device from the account and revoke the login token, so no account residue is left behind;
	//    then delete the whole data root (identity included — the device code is redriven from the hardware OS
	//    install id, so a reinstall still gets the same code without keeping anything on disk).
	if !keep {
		if cfg, cerr := config.Load(); cerr == nil && (cfg.Token != "" || cfg.DeviceID != "") {
			fmt.Println("正在通知服务端卸载（移除设备、撤销登录）...")
			cpAddr, _ := cmd.Flags().GetString("cp")
			notifyCPLeaveAccount(cmd.Context(), cfg, cpAddr, cpLeaveByDelete)
		}
		for _, d := range agent.PurgeVialyncDirs() {
			fmt.Println("已移除：" + d)
		}
		// Windows machine-level mode: the config/data (config.yaml, cp_route, logs, PID) also live under
		// %ProgramData%\vialync on Windows — remove them too (identity is redriven deterministically).
		if runtime.GOOS == "windows" {
			for _, p := range purgeWindowsMachineData() {
				fmt.Println("已移除：" + p)
			}
		}
	}

	fmt.Println("vialync 卸载完成")
	if keep {
		// The user chose to retain the login config; a one-line note is enough.
		fmt.Printf("（已保留 %s 登录配置）\n", machineDataLabel())
	}

	// On Windows, hold the window open after uninstall (the self-delete below happens only after this
	// process exits, so we must pause BEFORE scheduling it). The user opened this window; let them close it.
	if runtime.GOOS == "windows" {
		waitForAnyKey()
	}

	// 5. Delete the binary itself.
	removeBinary(exe)
}

func confirmUninstall() bool {
	fmt.Print("确认卸载？[y/N] ")
	var ans string
	_, _ = fmt.Scanln(&ans)
	ans = strings.TrimSpace(strings.ToLower(ans))
	return ans == "y" || ans == "yes"
}

// uninstallNeedsRoot reports whether the uninstall needs root:
// a systemd service exists (Linux), or the directory containing the binary is not writable by the current user.
func uninstallNeedsRoot(exe string) bool {
	if runtime.GOOS == "linux" {
		if _, err := os.Stat("/etc/systemd/system/vialyncd.service"); err == nil {
			return true
		}
	}
	return !dirWritable(filepath.Dir(exe))
}

// dirWritable reports whether the directory is writable (tries creating/deleting a temporary file in it).
func dirWritable(dir string) bool {
	tmp := filepath.Join(dir, ".vialync-wtest-"+strconv.Itoa(os.Getpid()))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return false
	}
	_ = f.Close()
	_ = os.Remove(tmp)
	return true
}

func stopSystemdAgent() {
	svc := "/etc/systemd/system/vialyncd.service"
	if _, err := os.Stat(svc); err != nil {
		return // not a systemd install, handled by the PID fallback
	}
	if exec.Command("systemctl", "is-active", "--quiet", "vialyncd").Run() == nil {
		if err := exec.Command("systemctl", "stop", "vialyncd").Run(); err == nil {
			fmt.Println("已停止服务：vialyncd")
		}
	}
	_ = exec.Command("systemctl", "disable", "vialyncd").Run()
	if err := os.Remove(svc); err == nil {
		fmt.Println("已移除服务单元：" + svc)
	}
	_ = exec.Command("systemctl", "daemon-reload").Run()
	// Also drop the root link-daemon mediator service introduced for elevation-free up/down, so an
	// uninstall leaves no orphaned vialynclink unit behind.
	if _, err := os.Stat(linkServiceUnitPath()); err == nil {
		_ = exec.Command("systemctl", "disable", "--now", "vialynclink").Run()
		if os.Remove(linkServiceUnitPath()) == nil {
			fmt.Println("已移除服务单元：" + linkServiceUnitPath())
		}
		_ = exec.Command("systemctl", "daemon-reload").Run()
	}
}

func stopAgentByPID() {
	pid, err := readAgentPID()
	if err != nil {
		return
	}
	if err := terminateProcess(pid); err == nil {
		fmt.Printf("已停止代理进程（pid %d）\n", pid)
	}
	removeAgentPID()
}

// ensureNoAgentRunning kills any remaining vialync agent process found by scanning actual processes (not just
// the PID file) and waits until none is left, returning true when the machine is confirmed agent-free so the
// uninstall may delete config/binary. It returns false — and the uninstall must abort before deleting anything —
// when a vialync agent is still alive and could not be terminated within the deadline. This closes the gap
// where a prior stop (systemctl/PID-file) leaves a process running with the same identity, so a later reinstall
// can never start a second agent on the same device code.
func ensureNoAgentRunning() bool {
	deadline := time.Now().Add(10 * time.Second)
	for {
		pids := vialyncAgentPIDs()
		if len(pids) == 0 {
			return true
		}
		for _, pid := range pids {
			// double-check it is really ours before killing (a reused PID must not be an innocent process).
			if processIsVialyncAgentName(pid) {
				_ = terminateProcess(pid)
			}
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// removeBinary deletes this binary itself. The actual deletion differs by platform
func removeBinary(exe string) {
	removeOwnBinary(exe)
}

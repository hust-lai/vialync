package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/spf13/cobra"
	"go.uber.org/zap"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"github.com/hust-lai/vialync/agent/internal/agent"
	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/log"
	"github.com/hust-lai/vialync/core/transport"
)

func newForwardCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "forward",
		Short: "端口转发：托管式（add/rm/list）或经 vialync 隧道的一次性 -L/-R",
		Long: "复用 vialync 加密隧道进行端口转发，等同于 ssh 的 -L / -R。\n" +
			"托管式（持久）：将设备加入开机自动转发列表，绑定固定本地端口 → 设备 SSH。\n" +
			"  vialync forward add xiaomi                     # 自动分配固定端口，开机自动转发\n" +
			"  vialync forward rm xiaomi                     # 停止自动转发\n" +
			"  vialync forward list                          # 列出托管转发\n" +
			"允许列表（受控端）：限制本设备可被转发到哪些目标。\n" +
			"  vialync forward allow 127.0.0.1:3000          # 允许转发到此目标\n" +
			"  vialync forward deny 127.0.0.1:3000           # 移除它（空列表 = 允许任意目标）\n" +
			"一次性（临时）：\n" +
			"  vialync forward -L 10022:127.0.0.1:22 <device> # 本地 10022 → 设备 sshd\n" +
			"  vialync forward -L 13000:127.0.0.1:3000 <device>\n" +
			"  vialync forward -R 8080:127.0.0.1:3000 <device># 反向：设备上的 *:8080 → 本机的 127.0.0.1:3000",
		Args: cobra.RangeArgs(1, 2),
		Run:  runForward,
	}
	cmd.Flags().StringP("local", "L", "", "转发映射：localPort:remoteHost:remotePort")
	cmd.Flags().StringP("remote", "R", "", "反向映射：remotePort:localHost:localPort 或 remoteBind:remotePort:localHost:localPort")
	cmd.Flags().String("cp", "", "控制平面地址（默认：从配置文件读取）")
	cmd.Flags().String("key", "", "临时密码（设备识别码 + 密钥；留空则从环境变量 / 本地配置读取；更安全的方式是 --key-stdin 或 VIALYNC_ACCESS_KEY）")
	cmd.Flags().Bool("key-stdin", false, "从标准输入读取一行作为临时密码（避免密钥出现在 ps/argv；与 --key 同时给出时以 --key 为准）")
	cmd.Flags().BoolP("verbose", "v", false, "输出详细调试日志（默认：静默）")
	cmd.Flags().BoolP("password", "p", false, "使用设备的固定密码连接（挑战-响应；无需登录）")
	return cmd
}

type forwardSpec struct {
	Direction string // "L" forward (CLI→Agent) / "R" reverse (Agent→CLI)

	// Forward -L: CLI listens (after accept sends data to the tunnel); Target is the host:port the Agent side must dial
	// Reverse -R: Agent listens (after accept pushes to the CLI via the tunnel); Target is the host:port the CLI side must dial
	ListenAddr string // bind address of the side performing accept
	TargetAddr string // address the dial-performing side must connect to

	// forwardTarget is sent as-is to the CP, passed through PeerIntro to the Agent, with the agreed format:
	//   forward:  "<host:port>" (no prefix by default, equivalent to L:<host:port>)
	//   reverse:  "R:<agent_bind_host:port>#<cli_local_host:port>"
	ForwardTarget string
}

func parseForwardSpec(localSpec, remoteSpec string) (*forwardSpec, error) {
	switch {
	case localSpec != "" && remoteSpec == "":
		// forward: local port : remote host : remote port → listen locally on "127.0.0.1:port"
		idx := strings.Index(localSpec, ":")
		if idx <= 0 || idx == len(localSpec)-1 {
			return nil, fmt.Errorf("无效的 -L 格式；期望：localPort:remoteHost:remotePort")
		}
		localPort, target := localSpec[:idx], localSpec[idx+1:]
		p, err := strconv.Atoi(localPort)
		if err != nil || p < 1 || p > 65535 { // P3-38: reject out-of-range (incl. 0, which would silently bind an ephemeral port)
			return nil, fmt.Errorf("无效的本地端口：%s", localPort)
		}
		if _, _, err := net.SplitHostPort(target); err != nil {
			return nil, fmt.Errorf("无效的远程地址 %q：%v", target, err)
		}
		return &forwardSpec{
			Direction:     "L",
			ListenAddr:    "127.0.0.1:" + localPort,
			TargetAddr:    target,
			ForwardTarget: target, // keep the old format so old Agents can recognize it
		}, nil

	case remoteSpec != "" && localSpec == "":
		// reverse: two syntaxes
		//   1) remote port : local host : local port → remote binds 127.0.0.1:remote port
		//   2) remote bind addr : remote port : local host : local port → remote binds the specified interface
		count := strings.Count(remoteSpec, ":")
		if count < 2 || count > 3 {
			return nil, fmt.Errorf("无效的 -R 格式；期望：remotePort:localHost:localPort 或 remoteBind:remotePort:localHost:localPort")
		}
		// find the 2nd-to-last colon; the part after it must be local host : local port
		last := strings.LastIndex(remoteSpec, ":")
		prev := strings.LastIndex(remoteSpec[:last], ":")
		if prev < 0 {
			return nil, fmt.Errorf("无效的 -R 格式")
		}
		localTarget := remoteSpec[prev+1:]
		remotePart := remoteSpec[:prev]
		if _, _, err := net.SplitHostPort(localTarget); err != nil {
			return nil, fmt.Errorf("无效的本地目标 %q：%v", localTarget, err)
		}
		var bindAddr string
		if count == 2 {
			// remotePart is just the port number
			port, err := strconv.Atoi(remotePart)
			if err != nil {
				return nil, fmt.Errorf("无效的远程端口：%s", remotePart)
			}
			bindAddr = fmt.Sprintf("127.0.0.1:%d", port)
		} else {
			// remotePart is a host:port
			if _, _, err := net.SplitHostPort(remotePart); err != nil {
				return nil, fmt.Errorf("无效的远程绑定 %q：%v", remotePart, err)
			}
			bindAddr = remotePart
		}
		return &forwardSpec{
			Direction:     "R",
			ListenAddr:    bindAddr,    // the address the remote (agent) actually binds
			TargetAddr:    localTarget, // the address the CLI side actually dials
			ForwardTarget: fmt.Sprintf("R:%s#%s", bindAddr, localTarget),
		}, nil

	default:
		return nil, fmt.Errorf("必须提供 -L 或 -R")
	}
}
func runForward(cmd *cobra.Command, args []string) {
	applyVerbose(cmd)
	localSpec, _ := cmd.Flags().GetString("local")
	remoteSpec, _ := cmd.Flags().GetString("remote")

	// Managed (persistent) forward subcommands. These verbs occupy slot 0
	// (the slot that used to hold a device name), so a device never collides with them; one-shot forward is
	// only reachable via -L/-R, where the device name sits at the END of the -L/-R mapping argument.
	if localSpec == "" && remoteSpec == "" && len(args) > 0 {
		if args[0] == "list" {
			runForwardList(cmd)
			return
		}
		if args[0] == "allow" || args[0] == "deny" {
			runForwardAllowCmd(cmd, args[0], args[1:])
			return
		}
		if isForwardManagedVerb(args[0]) {
			runForwardManaged(cmd, args[0], args[1:])
			return
		}
		// Positional short form removed: a bare device without -L/-R is not a valid forward anymore.
		failf("用法：\n  %s\n  %s\n  %s\n  %s\n  %s\n  %s",
			"vialync forward list",
			"vialync forward add <device>",
			"vialync forward rm <device>",
			"vialync forward allow <host:port>  (受控端)",
			"vialync forward deny <host:port>   (受控端)",
			"vialync forward -L <localPort>:<host>:<port> <device>")
	}
	if localSpec == "" && remoteSpec == "" {
		failf("一次性转发需要 -L 或 -R：`vialync forward -L <localPort>:<host>:<port> <device>`")
	}

	spec, err := parseForwardSpec(localSpec, remoteSpec)
	if err != nil {
		failf("%v（用法：vialync forward -L 13000:127.0.0.1:3000 <device> 或 -R 8080:127.0.0.1:3000 <device>）", err)
	}

	// In delegate mode (Linux system, non-root) the CLI can't read the root-owned config; the daemon resolves the
	// device + access key from ITS config. So cfg stays nil and we send the RAW target to the daemon; only an
	// explicit --key/VIALYNC_ACCESS_KEY is honored locally.
	var cfg *config.Config
	var deviceID string
	var accessKey string
	useSecPw, _ := cmd.Flags().GetBool("password")
	if daemonDelegate {
		deviceID = args[0]
		accessKey = readKeyFlag(cmd)
		if accessKey == "" {
			accessKey = os.Getenv("VIALYNC_ACCESS_KEY")
		}
	} else {
		c, loadErr := config.Load()
		if loadErr != nil {
			failf("加载配置：%v", loadErr)
		}
		cfg = c
		id, rerr := resolveDeviceID(cmd, cfg, args[0])
		if rerr != nil {
			failf("%v", rerr)
		}
		deviceID = id
		accessKey = resolveAccessKey(cmd, cfg, deviceID)
	}
	if useSecPw {
		// Security-password sessions don't need a locally saved Access Key nor login; the
		// credential is collected interactively during establishment (see openSession).
		accessKey = ""
	} else if accessKey == "" && !daemonDelegate && !accountLoggedIn(cfg) {
		// No login token → an explicit Access Key is the only way in; explain how to get one.
		// A logged-in account is NOT stopped here: if the device's root AUTHORIZED this account, the CP admits the
		// session with an empty Key (see handleSessionRequest), so we attempt first instead of bailing out.
		failf("本机未为设备（%s）保存临时密码。\n"+
			"  · 常见原因：绑定时跳过了临时密码（默认不保存），或本机从未成功连接过。\n"+
			"  · 要获取目标当前的密钥，请在其上运行 `vialync status`。\n"+
			"  · 可用 --key <key> 指定，或用 --key-stdin 从标准输入读取，或设置环境变量 VIALYNC_ACCESS_KEY。\n"+
			"  · 注意：如果已保存密钥但校验失败，你会收到\"临时密码无效/已更新\"的提示。", deviceID)
	}
	secMode := (*secPWMode)(nil)
	if useSecPw {
		secMode = &secPWMode{}
	}

	switch spec.Direction {
	case "L":
		runForwardLocal(cmd, cfg, deviceID, accessKey, spec, args[0], secMode)
	case "R":
		runForwardRemote(cmd, cfg, deviceID, accessKey, spec, args[0], secMode)
	}
}

// openSecPWForwardSession creates the dedicated fixed-password connection a port forward reuses for every
// accepted local connection: one prompt, one challenge, then many substreams. Exits on failure.
func openSecPWForwardSession(deviceID string) string {
	handle, err := requestSecPWSessionOpen(deviceID)
	if err != nil {
		if daemonUnavailable(err) {
			failf("连接失败：%s", daemonDelegateUpHint())
		}
		if strings.Contains(err.Error(), "无效请求") {
			failf("连接失败：连接守护进程版本过旧（不支持固定密码转发）；请重启该服务后重试，或改用临时密码。")
		}
		failf("连接失败：%v", err)
	}
	return handle
}

func runForwardLocal(cmd *cobra.Command, cfg *config.Config, deviceID, accessKey string, spec *forwardSpec, deviceAlias string, secMode *secPWMode) {
	// listen locally (default reachable only from this machine, to avoid exposing to the LAN)
	ln, err := net.Listen("tcp", spec.ListenAddr)
	if err != nil {
		failf("监听本地端口失败：%v", err)
	}
	defer ln.Close()
	log.Info("port forward listening",
		zap.String("local", spec.ListenAddr),
		zap.String("target", spec.TargetAddr),
		zap.String("device", deviceID),
	)

	// do a tunnel precheck before starting. P3-40: prefer reusing the link daemon's persistent main
	// connection (multiplexed forward substream) so the master is warm before the listener starts and
	// steady-state local connections reuse it; security-password sessions (each an independent one-time
	// challenge) and daemon-unavailable cases fall back to the standalone precheck below. A rejected
	// controlled-end allowlist also surfaces here as a `forward:<target>` that closes immediately, but
	// both paths reach the same conclusion, so a nulled allowlist behaves identically either way.
	statusf("正在校验到设备 %s（%s）的隧道……", deviceAlias, deviceID)
	// secSession non-empty means the fixed-password connection was already established once and every accepted
	// local connection will ride it as a substream.
	var secSession string
	if secMode == nil {
		if sub, _, _, serr := requestStream(deviceID, "forward", spec.TargetAddr, accessKey); serr == nil {
			// The reused (warmed) master connection accepted a forward substream: the Access Key is
			// correct. Close only this probe substream; the main connection stays resident for reuse.
			_ = sub.Close()
			statusf("隧道校验通过。")
			if cfg != nil { // delegate mode has no readable config to persist into
				persistAccessKey(cfg, deviceID, accessKey)
			}
		} else {
			statusf("隧道校验失败：%v", serr)
			if credTempDisabled(serr) {
				statusf("该设备已设置为仅固定密码连接，临时密码不可用。请加上 -p 用固定密码转发。")
			} else if isAccessDenied(serr) {
				statusf("注意：目标拒绝了该临时密码 — 通常是旧密钥在 24 小时自动轮换后过期了；请在目标上通过 `vialync status` 获取最新密钥，并用 --key 重试。")
			} else {
				statusf("可能原因：设备离线 / 控制平面不可达 / UDP 被网络或防火墙拦截。")
			}
			statusf("运行 `vialync doctor` 诊断网络，或加 -v 查看详细日志。")
			os.Exit(1)
		}
	} else if daemonDelegate {
		// System mode: the daemon is the only dialer. Create one dedicated fixed-password connection now and
		// reuse it for every forwarded connection — the user types the password once.
		secSession = openSecPWForwardSession(deviceID)
		go keepSecPWSession(secSession)
		statusf("隧道校验通过（固定密码会话已建立，本次转发只需输入一次密码）。")
	} else {
		// Standalone: each accepted connection builds its own tunnel, so cache the password for this process
		// instead of prompting on every connection.
		secMode.cachePrompt()
		probeIdentity, err := transport.LoadIdentity()
		if err == nil {
			ptr, perr := establishTunnelWithAuth(cmd, cfg, deviceID, &accessKey, probeIdentity, spec.ForwardTarget, agent.SessionKindForward, false, false, false, secMode)
			if perr != nil {
				statusf("隧道校验失败：%v", perr)
				statusf("可能原因：设备离线 / 控制平面不可达 / UDP 被网络或防火墙拦截。")
				statusf("运行 `vialync doctor` 诊断网络，或加 -v 查看详细日志。")
				os.Exit(1)
			}
			ptr.conn.Close()
			ptr.cliUDP.Close()
			statusf("隧道校验通过。")
		}
	}
	statusf("端口转发就绪，正在监听：%s → %s（%s）", spec.ListenAddr, spec.TargetAddr, deviceAlias)
	statusf("按 Ctrl-C 停止端口转发。")

	// One-shot warning when the dedicated fixed-password session is gone mid-run.
	var secFailOnce sync.Once

	// P3-40: local connections normally reuse the link daemon's persistent main connection (see the accept
	// goroutine below), so the common path needs no new tunnel at all. This semaphore still bounds the
	// remaining in-flight tunnel establishments — the standalone fallbacks (daemon unavailable / security
	// password) and the link daemon's substream-open IPC round-trips — so a burst of local connections can
	// neither exhaust CPU/UDP sockets nor hammer the daemon's IPC. (Reverse forwarding -R uses a single
	// bridge tunnel, so it is already bounded.)
	const maxForwardTunnels = 32
	tunnelSlots := make(chan struct{}, maxForwardTunnels)

	for {
		localConn, err := ln.Accept()
		if err != nil {
			log.Warn("accept failed", zap.Error(err))
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			tunnelSlots <- struct{}{} // bound concurrent tunnel establishments
			defer func() { <-tunnelSlots }()

			// Fixed-password forwarding: every accepted connection becomes a substream on the ONE dedicated
			// connection authenticated at startup, so no extra challenge (or password prompt) is needed here.
			if secSession != "" {
				if sub, _, _, serr := requestSecPWSessionStream(secSession, "forward", spec.TargetAddr); serr == nil {
					done := make(chan struct{}, 2)
					go func() { io.Copy(sub, c); done <- struct{}{} }()
					go func() { io.Copy(c, sub); done <- struct{}{} }()
					<-done
					_ = sub.Close()
					return
				} else {
					log.Warn("forward: fixed-password session stream failed", zap.Error(serr))
					// Tell the user once (not per connection): the session is gone (daemon restarted / expired).
					secFailOnce.Do(func() {
						statusf("注意：固定密码会话不可用（%v）；请重新启动端口转发。", serr)
					})
					return // daemon-delegate mode has no standalone fallback
				}
			}
			// P3-40: reuse the link daemon's persistent main connection (multiplexed forward substream) so all
			// local connections of this -L share one tunnel instead of each re-punching/re-laying. Security-password
			// sessions each carry an independent one-time challenge and never go through the daemon (same rule as
			// ssh). When the daemon is unavailable (or an Access Key is stale), fall through to a standalone tunnel
			// below — establishTunnelWithAuth already refreshes a stale Key from the Control Plane and retries.
			if secMode == nil {
				if sub, _, _, serr := requestStream(deviceID, "forward", spec.TargetAddr, accessKey); serr == nil {
					done := make(chan struct{}, 2)
					go func() { io.Copy(sub, c); done <- struct{}{} }()
					go func() { io.Copy(c, sub); done <- struct{}{} }()
					<-done
					_ = sub.Close()
					return
				} else if cliVerbose {
					log.Debug("forward: connection daemon reuse unavailable, falling back to standalone", zap.Error(serr))
				}
			}
			// A non-root controller in Linux system mode has no standalone dial (no readable identity); a
			// per-connection daemon miss drops this one connection instead of probing a broken tunnel.
			if daemonDelegate {
				log.Warn("forward: connection daemon unavailable for non-root controller, dropping connection")
				return
			}

			identity, ierr := transport.LoadIdentity()
			if ierr != nil {
				log.Warn("load identity failed", zap.Error(ierr))
				return
			}
			ttr, terr := establishTunnelWithAuth(cmd, cfg, deviceID, &accessKey, identity, spec.ForwardTarget, agent.SessionKindForward, false, false, false, secMode)
			if terr != nil {
				log.Warn("establish forward tunnel failed", zap.Error(terr))
				return
			}
			tunnelConn := ttr.conn
			cliUDP := ttr.cliUDP
			defer tunnelConn.Close()
			defer cliUDP.Close()
			done := make(chan struct{}, 2)
			go func() { io.Copy(tunnelConn, c); done <- struct{}{} }()
			go func() { io.Copy(c, tunnelConn); done <- struct{}{} }()
			<-done
		}(localConn)
	}
}

// runForwardRemote reverse -R: first establishes a long-lived reverse bridge tunnel;
// the Agent side listens on bindAddr, and for each accepted remote TCP connection creates a logical
// "sub-stream" over the bridge tunnel's simple framing protocol; the CLI side dials spec.TargetAddr for
// each sub-stream and forwards bidirectionally.
//
// Simple frame (an extra layer over SecureConn, completely non-invasive to the existing forward -L):
//
//	byte[0]    frame type: 0x01 OPEN, 0x02 DATA, 0x03 CLOSE
//	byte[1..2] stream ID (big-endian, uint16)
func runForwardRemote(cmd *cobra.Command, cfg *config.Config, deviceID, accessKey string, spec *forwardSpec, deviceAlias string, secMode *secPWMode) {
	// P3-40: when the link daemon is available, ride its persistent main connection (Agent-initiated reverse
	// substream reuse) instead of building an independent bridge tunnel. Security-password sessions never
	// go through the daemon's shared master (each carries an independent one-time challenge), but in system
	// mode they use a dedicated fixed-password SESSION created once below and reuse it for the whole run.
	if secMode == nil {
		ok, derr := runForwardRemoteViaDaemon(cfg, deviceID, accessKey, "", spec)
		if ok {
			return
		}
		// The daemon is the only dialer for a non-root controller in system mode (see below), so report what it
		// actually said when it answered: blaming a missing daemon for a business failure (e.g. the CP rejecting
		// this machine's login token) sent the user chasing a service that was running all along.
		if daemonDelegate {
			if reason := daemonReason(derr); reason != "" {
				statusf("连接失败：%s", reason)
				os.Exit(1)
			}
		}
	} else if daemonDelegate {
		// Fixed-password reverse forward: one dedicated session, one prompt, then the daemon binds through it.
		session := openSecPWForwardSession(deviceID)
		go keepSecPWSession(session)
		ok, derr := runForwardRemoteViaDaemon(cfg, deviceID, "", session, spec)
		if ok {
			return
		}
		if reason := daemonReason(derr); reason != "" {
			statusf("连接失败：%s", reason)
		} else {
			statusf("连接失败：%s", daemonDelegateUpHint())
		}
		os.Exit(1)
	}
	// In Linux system mode a non-root controller can only dial via the root daemon (it can't read the root-owned
	// identity to build the independent bridge tunnel).
	if daemonDelegate {
		statusf("连接失败：本地连接守护进程未运行。请运行 `vialync up` 重新拉起它，然后重试。")
		os.Exit(1)
	}

	// First bring up a "reverse bridge tunnel". forwardTarget already encodes R:<agentBind>#<cliTarget>;
	// on the Agent side handleTunnelConn sees the R: prefix and switches to reverse-mode bind listen + framing protocol.
	statusf("正在建立到设备 %s（%s）的反向转发桥接隧道……", deviceAlias, deviceID)
	identity, err := transport.LoadIdentity()
	if err != nil {
		failf("加载身份密钥失败：%v", err)
	}
	tr, err := establishTunnelWithAuth(cmd, cfg, deviceID, &accessKey, identity, spec.ForwardTarget, agent.SessionKindForward, false, false, false, secMode)
	if err != nil {
		if isNotLoggedIn(err) {
			loginRequired(cfg, "vialync forward")
		}
		statusf("隧道建立失败：%v", err)
		if secMode == nil && credTempDisabled(err) {
			statusf("该设备已设置为仅固定密码连接，临时密码不可用。请加上 -p 用固定密码转发。")
		} else if secMode == nil && isAccessDenied(err) {
			statusf("注意：目标拒绝了该临时密码 — 通常是旧密钥在 24 小时自动轮换后过期了。")
			statusf("在目标上运行 `vialync status` 获取最新密钥，然后用 --key <key> 重新连接。")
		} else {
			statusf("可能原因：设备离线 / 控制平面不可达 / 远程端口已被占用（绑定失败）。")
		}
		statusf("运行 `vialync doctor` 诊断网络，或加 -v 查看详细日志。")
		os.Exit(1)
	}
	tunnelConn := tr.conn
	cliUDP := tr.cliUDP
	defer tunnelConn.Close()
	defer cliUDP.Close()

	// after a successful connection, auto-save the Access Key used this time (Access Key sessions only)
	if secMode == nil {
		if cfg != nil { // delegate mode has no readable config to persist into
			persistAccessKey(cfg, deviceID, accessKey)
		}
	}

	statusf("反向端口转发就绪：远程 %s → 本地 %s（%s）", spec.ListenAddr, spec.TargetAddr, deviceAlias)
	statusf("按 Ctrl-C 停止端口转发。")

	// syncWriter serializes frame writes to the bridge tunnel so concurrent sub-stream
	// goroutines cannot interleave their frames (P1-2).
	type syncWriter struct {
		w  io.Writer
		mu sync.Mutex
	}
	sw := &syncWriter{w: tunnelConn}
	sendFrame := func(f *forwardFrame) error {
		sw.mu.Lock()
		defer sw.mu.Unlock()
		return writeForwardFrame(sw.w, f)
	}

	// manage sub-streams (P1-3): done channel signals a sub-stream is gone, so the read
	// loop never sends to a closed send channel (avoiding a send-on-closed panic).
	type subStream struct {
		id    uint16
		local net.Conn
		send  chan []byte
		done  chan struct{}
	}
	var (
		mu      sync.Mutex
		streams = make(map[uint16]*subStream)
	)
	addStream := func(id uint16, c net.Conn) *subStream {
		s := &subStream{id: id, local: c, send: make(chan []byte, 16), done: make(chan struct{})}
		mu.Lock()
		streams[id] = s
		mu.Unlock()
		// sender goroutine: each sub-stream writes DATA frames to the local connection independently, avoiding cross-talk
		go func() {
			for {
				select {
				case data := <-s.send:
					_, werr := c.Write(data)
					if werr != nil {
						return
					}
				case <-s.done:
					return
				}
			}
		}()
		return s
	}
	delStream := func(id uint16) {
		mu.Lock()
		s, ok := streams[id]
		if ok {
			delete(streams, id)
			close(s.done)
		}
		mu.Unlock()
		if ok && s.local != nil {
			_ = s.local.Close()
		}
	}

	// read end: loop reading frames, dispatching to sub-streams
	errCh := make(chan error, 1)
	go func() {
		for {
			frame, ferr := readForwardFrame(tunnelConn)
			if ferr != nil {
				errCh <- ferr
				return
			}
			switch frame.Kind {
			case frameOpen:
				// the Agent accepted a remote connection → dial the target locally
				id := frame.StreamID
				log.Debug("reverse forward open", zap.Uint16("stream_id", id))
				// (P3-39) A duplicate OPEN for a stream ID already present would otherwise overwrite the map entry
				// without closing the old sub-stream, leaking its send/done goroutines; close the old one first.
				mu.Lock()
				_, exists := streams[id]
				mu.Unlock()
				if exists {
					delStream(id)
				}
				local, derr := net.DialTimeout("tcp", spec.TargetAddr, 10*time.Second)
				if derr != nil {
					log.Warn("reverse forward dial target failed",
						zap.String("target", spec.TargetAddr), zap.Error(derr))
					// local target unreachable: immediately write a CLOSE back, telling the Agent to drop that remote client
					_ = sendFrame(&forwardFrame{Kind: frameClose, StreamID: id})
					continue
				}
				addStream(id, local)
				// sub-stream read goroutine: data from the local target → DATA frames → bridge tunnel → Agent → remote client
				go func(id uint16, local net.Conn) {
					defer delStream(id)
					defer sendFrame(&forwardFrame{Kind: frameClose, StreamID: id})
					buf := make([]byte, 32*1024)
					for {
						n, rerr := local.Read(buf)
						if n > 0 {
							wbuf := make([]byte, n)
							copy(wbuf, buf[:n])
							if werr := sendFrame(&forwardFrame{Kind: frameData, StreamID: id, Data: wbuf}); werr != nil {
								return
							}
						}
						if rerr != nil {
							return
						}
					}
				}(id, local)

			case frameData:
				mu.Lock()
				s, ok := streams[frame.StreamID]
				mu.Unlock()
				if !ok {
					log.Warn("reverse forward data for unknown stream", zap.Uint16("stream_id", frame.StreamID))
					continue
				}
				// write to the sub-stream send chan; if full or the stream is gone, drop without blocking the read goroutine
				select {
				case s.send <- frame.Data:
				case <-s.done:
				default:
					log.Warn("reverse forward substream congested, dropping frame",
						zap.Uint16("stream_id", frame.StreamID), zap.Int("bytes", len(frame.Data)))
				}

			case frameClose:
				log.Debug("reverse forward close", zap.Uint16("stream_id", frame.StreamID))
				delStream(frame.StreamID)
			}
		}
	}()

	<-errCh
	log.Warn("reverse forward bridge closed", zap.Error(err))
}

// runForwardRemoteViaDaemon runs `-R` through the link daemon's persistent main connection: it registers a
// reverse rule (the Agent binds spec.ListenAddr on the controlled end), then repeatedly pulls each accepted
// remote connection (revfetch), dials spec.TargetAddr locally and relays it. It returns true after it has
// run to completion (the daemon carrying the -R until exit or a hard channel loss), and false only when it
// cannot register or the channel dies — in which case the caller falls back to the independent bridge (or, when
// the daemon is the only dialer, reports the failure: the returned error carries the daemon's own reason when it
// answered, and is nil when the daemon could not be reached at all — see daemonReason).
func runForwardRemoteViaDaemon(cfg *config.Config, deviceID, accessKey, secSession string, spec *forwardSpec) (bool, error) {
	info, err := readLinkInfo()
	if err != nil || !linkInfoUsable(info) {
		return false, nil // daemon unavailable → independent bridge
	}
	if info.Port > 0 {
		probe, perr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", info.Port), 500*time.Millisecond)
		if perr != nil {
			return false, nil
		}
		_ = probe.Close()
	}

	token := reverseRuleToken()
	ruleFwd := fmt.Sprintf("%s#%s", spec.ListenAddr, spec.TargetAddr)
	if err := reverseIPC(info, ipcRequest{T: "reverse", Token: info.Token, Device: deviceID, Rule: token, Fwd: ruleFwd, AccessKey: accessKey, SecPWSession: secSession}); err != nil {
		if cliVerbose {
			log.Debug("reverse: daemon register failed, falling back to standalone tunnel", zap.Error(err))
		}
		return false, err
	}
	// A successful register means the credential was accepted; keep an Access Key for later (key sessions only).
	if secSession == "" && cfg != nil { // delegate mode has no readable config to persist into
		persistAccessKey(cfg, deviceID, accessKey)
	}
	statusf("反向端口转发就绪（经连接守护进程）：远程 %s → 本地 %s", spec.ListenAddr, spec.TargetAddr)
	statusf("按 Ctrl-C 停止端口转发。")
	defer reverseIPC(info, ipcRequest{T: "revclose", Token: info.Token, Rule: token}) // best-effort; daemon TTL reaps on crash

	for {
		port, streamToken, ferr := reverseFetch(info, deviceID, token)
		if ferr != nil {
			// The reverse rule or daemon is gone mid-run: fall back to an independent bridge when one exists (a
			// non-root system-mode controller has none, so the caller reports the reason instead of this note).
			if !daemonDelegate {
				statusf("注意：连接守护进程的反向通道不可用（%v）；回退到独立隧道。", ferr)
			}
			return false, ferr
		}
		if port == 0 {
			continue // revfetch heartbeat timeout: no connection yet; keep polling
		}
		sub, derr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
		if derr != nil {
			continue
		}
		// Prove identity to the daemon's data port (P2-6), using the one-shot token from the revfetch reply.
		if _, werr := fmt.Fprintf(sub, "%s\n", streamToken); werr != nil {
			_ = sub.Close()
			continue
		}
		target, terr := net.DialTimeout("tcp", spec.TargetAddr, 10*time.Second)
		if terr != nil {
			log.Warn("reverse: dial local target failed", zap.String("target", spec.TargetAddr), zap.Error(terr))
			_ = sub.Close()
			continue
		}
		go func() { _, _ = io.Copy(sub, target); _ = sub.Close(); _ = target.Close() }()
		go func() { _, _ = io.Copy(target, sub); _ = sub.Close(); _ = target.Close() }()
	}
}

// daemonReason extracts the link daemon's own failure reason from a reverse-IPC error, or "" when the error is a
// transport failure instead (the daemon could not be reached at all — a different situation, which the caller
// still reports as "daemon not running"). reverseIPC prefixes the daemon's answer with "守护进程：", so the prefix
// is what separates "it answered and refused" from "we never got to it".
func daemonReason(err error) string {
	if err == nil {
		return ""
	}
	const tag = "守护进程："
	if !strings.HasPrefix(err.Error(), tag) {
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(err.Error(), tag))
}

// reverseIPC sends a single reverse IPC request to the link daemon and expects an ok reply in return.
func reverseIPC(info linkInfo, req ipcRequest) error {
	c, err := dialLinkIPC(info)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return err
	}
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	var rep ipcReply
	if err := json.NewDecoder(c).Decode(&rep); err != nil {
		return err
	}
	if rep.T != "ok" {
		return fmt.Errorf("守护进程：%s", rep.Msg)
	}
	return nil
}

// reverseFetch pulls the next reverse connection's loopback port and one-shot data token from the daemon.
// A "timeout" reply is the CLI's heartbeat and returns (0, "", nil); a hard failure returns an error.
func reverseFetch(info linkInfo, deviceID, token string) (int, string, error) {
	c, err := dialLinkIPC(info)
	if err != nil {
		return 0, "", err
	}
	defer c.Close()
	if err := json.NewEncoder(c).Encode(ipcRequest{T: "revfetch", Token: info.Token, Device: deviceID, Rule: token}); err != nil {
		return 0, "", err
	}
	_ = c.SetReadDeadline(time.Now().Add(reverseFetchWait + 5*time.Second))
	var rep ipcReply
	if err := json.NewDecoder(c).Decode(&rep); err != nil {
		return 0, "", err
	}
	if rep.T != "ok" {
		if strings.Contains(strings.ToLower(rep.Msg), "timeout") {
			return 0, "", nil // heartbeat: no remote connection arrived yet
		}
		return 0, "", fmt.Errorf("反向取端口失败：%s", rep.Msg)
	}
	return rep.Port, rep.StreamToken, nil
}

// reverseRuleToken returns a fresh CLI-generated rule token used to route Agent-initiated reverse
// substreams back to this -R.
func reverseRuleToken() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

const (
	frameOpen   uint8 = 0x01
	frameData   uint8 = 0x02
	frameClose  uint8 = 0x03
	framePing   uint8 = 0x04 // RTT probe: the controlled end echoes, for the daemon to measure end-to-end round-trip latency
	frameHdrLen       = 7    // 1(type) + 2(streamID) + 4(len)
	// maxForwardFrame is the largest accepted single-frame DATA payload; anything larger is treated
	// as invalid so a bad sender cannot blow up memory.
	maxForwardFrame = 4 << 20
)

type forwardFrame struct {
	Kind     uint8
	StreamID uint16
	Data     []byte
}

func readForwardFrame(r io.Reader) (*forwardFrame, error) {
	hdr := make([]byte, frameHdrLen)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	f := &forwardFrame{
		Kind:     hdr[0],
		StreamID: binary.BigEndian.Uint16(hdr[1:3]),
	}
	dataLen := binary.BigEndian.Uint32(hdr[3:7])
	if dataLen > 0 {
		if dataLen > maxForwardFrame {
			// guard: a single frame > 4MB is treated as invalid, to avoid blowing up memory
			return nil, fmt.Errorf("转发帧过大（%d 字节）", dataLen)
		}
		buf := make([]byte, int(dataLen))
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		f.Data = buf
	}
	return f, nil
}
func writeForwardFrame(w io.Writer, f *forwardFrame) error {
	// single Write: header + payload in one buffer so the frame is written contiguously (P1-2)
	buf := make([]byte, frameHdrLen+len(f.Data))
	buf[0] = f.Kind
	binary.BigEndian.PutUint16(buf[1:3], f.StreamID)
	binary.BigEndian.PutUint32(buf[3:7], uint32(len(f.Data)))
	copy(buf[7:], f.Data)
	_, err := w.Write(buf)
	return err
}

// dialAgent uses cliUDP to punch holes and directly connect to the Agent.
// cliUDP must share the same socket as the reflexive address reported to the CP (port must match),
// otherwise the Agent punches to the reported port but the CLI's QUIC is on another port, and hole punching necessarily fails.
// Tries all candidates **serially** (LAN addresses before reflexive, because same-subnet direct is fastest);

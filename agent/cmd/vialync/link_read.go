// link_read.go read-only queries served over the link daemon's local IPC.
//
// In Linux system single-identity mode the machine config/access key are root-owned 0600, so a non-root CLI
// cannot read them itself (it would need sudo). The link daemon runs as root and already holds that state and a
// caller-identified local IPC (the same channel used to delegate ssh/sftp/forward dials), so we reuse it to
// answer high-frequency read commands (devices / info) as well — the CLI never touches the root-owned files and
// never needs to elevate.
//
// These reads expose the machine account (device IDs, and for info/identity the Access Key), so they are part
// of the privileged operation matrix: the machine daemon serves them only to an administrator, and a per-user
// daemon only to its own account (P1-03). They are NOT available to arbitrary local users any more.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/agent/internal/agent"
	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/log"
	"github.com/hust-lai/vialync/core/nat"
	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/sessionid"
	"github.com/hust-lai/vialync/core/transport"
)

// accountAuthErrorCode returns the stable IPC classification for a CP authentication failure.
func accountAuthErrorCode(err error) string {
	switch {
	case isNotLoggedIn(err):
		return "missing"
	case isTokenRejected(err):
		return "token_rejected"
	default:
		return ""
	}
}

// delegatedAuthFailure prefers the daemon's structured classification. The text fallback is only for mixed-version
// daemons that predate auth_error; it must not classify unrelated errors merely because they mention login.
func delegatedAuthFailure(rep ipcReply, err error) string {
	switch rep.AuthError {
	case "missing", "token_rejected":
		return rep.AuthError
	}
	msg := err.Error()
	lower := strings.ToLower(msg)
	if strings.Contains(msg, "登录状态无效") || strings.Contains(lower, "invalid or expired token") ||
		strings.Contains(lower, "invalid token") || strings.Contains(lower, "token expired") {
		return "token_rejected"
	}
	if strings.Contains(msg, "尚未登录") || strings.Contains(msg, "未登录") || strings.Contains(msg, "您必须登录") ||
		strings.Contains(lower, "not logged in") || strings.Contains(lower, "must be logged in") {
		return "missing"
	}
	return ""
}

func readReadDelegated(kind string) {
	rep, err := requestRead(kind)
	if err != nil {
		switch delegatedAuthFailure(rep, err) {
		case "missing":
			loginRequired(nil, "vialync "+kind) // prints guidance and os.Exit(1)
		case "token_rejected":
			reloginRequired("vialync "+kind, err) // prints reason and os.Exit(1)
		}
		failf("%v", err)
	}
	// `devices`: the daemon (root/SYSTEM) can't write the INVOKING user's ~/.ssh/config — it would resolve to
	// /root and silently do nothing for the user — so it hands the account device list back over IPC and we write
	// the user-level ssh shortcuts HERE, as this user. This is also what makes merely-authorized devices appear:
	// unlike owned/bound devices they have no `bind` step, so this sync is their only writer.
	if kind == "devices" && rep.Devices != "" {
		if data, derr := base64.StdEncoding.DecodeString(rep.Devices); derr == nil {
			var list pb.DeviceList
			if proto.Unmarshal(data, &list) == nil {
				if failures := syncSSHConfigFromDevices(list.Devices); failures > 0 {
					statusf("注意：无法更新 ~/.ssh/config（ssh 快捷方式可能不完整）；请使其对你的用户可写，例如 `sudo chown -R $(id -u):$(id -g) ~/.ssh`")
				}
			}
		}
	}
	fmt.Print(rep.Msg)
}

// requestRead asks the local link daemon to render a read-only query (kind = "info" | "devices" | ...) and returns
// the reply (whose Msg is the already-rendered text; Devices carries the base64 device list for kind=devices). It
// mirrors requestStream's plumbing: ensure the daemon, connect to its loopback IPC, authenticate with the token,
// send the request, read the reply.
func requestRead(kind string) (ipcReply, error) {
	info, err := ensureLinkDaemon()
	if err != nil {
		return ipcReply{}, wrapDaemonUnavailable(err)
	}
	ipcConn, err := dialLinkIPC(info)
	if err != nil {
		return ipcReply{}, fmt.Errorf("连接守护进程不可达：%w", err)
	}
	defer ipcConn.Close()
	if err := json.NewEncoder(ipcConn).Encode(ipcRequest{T: "read", Token: info.Token, Kind: kind}); err != nil {
		return ipcReply{}, err
	}
	_ = ipcConn.SetReadDeadline(time.Now().Add(ipcReadTimeout))
	var rep ipcReply
	if err := json.NewDecoder(ipcConn).Decode(&rep); err != nil {
		return ipcReply{}, fmt.Errorf("等待连接守护进程回复：%w", err)
	}
	if rep.T != "ok" {
		return rep, fmt.Errorf("%s", strings.TrimSpace(rep.Msg))
	}
	return rep, nil
}

// readRenderMu serializes read-query rendering inside the daemon so concurrent IPC clients cannot interleave
// their output through the temporary os.Stdout capture below.
var readRenderMu sync.Mutex

// renderRead renders a read-only query to plain text, running INSIDE the (root) link daemon process. It must
// NEVER failf/os.Exit — that would kill the daemon — so every failure is returned as an error for the IPC
// handler to surface as an `err` reply.
//
// For kind=devices it ALSO returns the account device list, proto-marshaled and base64-encoded, which the IPC
// handler forwards to the CLI: the daemon runs as root and cannot write the INVOKING user's ~/.ssh/config (it
// would resolve to /root), so the CLI writes the user-level ssh shortcuts from this list itself.
func renderRead(kind string) (string, string, error) {
	plain := func(out string, err error) (string, string, error) { return out, "", err }
	switch kind {
	case "info":
		return plain(renderReadInfo())
	case "identity":
		// Machine identity (device id + current Access Key) as a small JSON object, for the tray companion.
		// The tray runs as the logged-in desktop user, which cannot read the root-owned config/access_key on a
		// Linux system-mode install (unless config_readable is on), so it asks this root daemon instead.
		return plain(renderIdentityJSON())
	case "device-id":
		// Device code only — no key material. Served to any identified local caller so the unelevated
		// `vialync status` can show it on hosts where config.yaml is not readable.
		return plain(renderReadDeviceID())
	case "status-account":
		// Masked login/authorization summary (no secrets/full emails) for the unelevated `vialync status`
		// lite view when the root-owned config/cache cannot be read directly by the invoking user.
		return plain(renderReadStatusAccount())
	case "devices":
		out, list, err := renderReadDevices()
		if err != nil {
			return "", "", err
		}
		b64 := ""
		if list != nil {
			if data, merr := proto.Marshal(list); merr == nil {
				b64 = base64.StdEncoding.EncodeToString(data)
			}
		}
		return out, b64, nil
	case "active-sessions":
		// Live session snapshot as JSON for the desktop tray, which in system-service mode cannot read the
		// private session state dir directly (same data `vialync who` exposes, structured for polling).
		return plain(renderReadActiveSessionsJSON())
	case "sessions":
		return plain(renderReadSessions())
	case "who":
		return plain(renderReadWho())
	case "doctor":
		return plain(renderReadDoctor())
	case "forwardcfg":
		// The forward-relevant config slice (alias map + rules) as JSON, for `forward list/add/rm` run by a
		// non-root user who cannot read the root-owned config.yaml itself. See loadForwardConfig.
		return plain(renderForwardCfgJSON())
	case "fileroots":
		// Authorized browse roots, for `vialync files list` run by a non-root user who cannot read the root-owned
		// config.yaml. printFileRoots is shared with the CLI, so both paths render identically.
		return plain(renderReadFileRoots())
	case "filestate":
		// Non-secret file-transfer settings for the desktop tray. Unlike fileroots (human-readable text), this
		// JSON lets the tray keep the exact switch/menu state after a local config permission failure.
		return plain(renderReadFileState())
	case "forwardcfg_sync":
		// Same snapshot, but refresh the account device list FIRST, so the reconcile-driven prune (stale aliases
		// / forward rules) has already run by the time `forward list` reads it — otherwise the list lags until
		// the next `vialync devices`/login/ssh. Best-effort: a CP outage or a logged-out state must leave the
		// existing rules untouched rather than fail the listing.
		if cfg, err := config.Load(); err == nil {
			if _, serr := syncAccountDevices(cfg); serr != nil {
				log.Debug("forward list: device sync skipped", zap.Error(serr))
			}
		}
		return plain(renderForwardCfgJSON())
	}
	return "", "", fmt.Errorf("未知的读取类型：%s", kind)
}

// renderReadDeviceID returns just the current device code (no key material), for the unelevated
// `vialync status` on hosts where the CLI cannot read config.yaml itself.
func renderReadDeviceID() (string, error) {
	if cfg, err := config.Load(); err == nil && cfg.DeviceID != "" {
		return cfg.DeviceID, nil
	}
	if n := agent.LoadIdentityChange(); n != nil && n.NewDeviceID != "" {
		return n.NewDeviceID, nil
	}
	return "", nil
}

// renderReadInfo renders the local registration info (Device ID / Access Key / rotation / Control Plane),
// a superset of what `vialync status` (alias `info`) prints. Simpler than runAgentStatus: it reads the current on-disk
// state rather than waiting for key rotation, which is a per-CLI goodie that has no place inside the daemon.
func renderReadInfo() (string, error) {
	cfg, err := config.Load()
	if err != nil {
		return "", fmt.Errorf("加载配置失败：%w", err)
	}
	key := agent.LoadAccessKey()
	var b strings.Builder

	// Authoritative agent-daemon running state (systemd / Windows service / PID file), the primary "status"
	// signal — not inferred from the CP device list (which lags a live agent and lingers after a stopped one).
	if state := agentRunState(); state != "" {
		fmt.Fprintf(&b, "%s: %s\n", padCell("代理", 13), state)
	} else {
		fmt.Fprintf(&b, "%s: 未运行（运行 `vialync up` 启动）\n", padCell("代理", 13))
	}

	if key == "" {
		fmt.Fprintf(&b, "%s: —（待控制平面注册）\n", padCell("设备识别码", 13))
	} else if cfg.DeviceID != "" {
		fmt.Fprintf(&b, "%s: %s\n", padCell("设备识别码", 13), FormatDeviceID(cfg.DeviceID))
	} else {
		fmt.Fprintf(&b, "%s: —\n", padCell("设备识别码", 13))
	}
	// Keep this in sync with runAgentStatus: on Windows (and Linux system mode) this delegated renderer is what
	// `vialync status` actually prints, so an automatic identity change must be visible here too.
	if n := agent.LoadIdentityChange(); n != nil && cfg.DeviceID != "" && n.NewDeviceID == cfg.DeviceID {
		why := "识别码冲突"
		if n.Reason == agent.IdentityChangeReasonMismatch {
			why = "身份密钥不匹配"
		}
		fmt.Fprintf(&b, "%s: 旧码 %s → 新码 %s（%s，%s；旧识别码可在 Web 设备管理器删除）\n",
			padCell("身份变更", 13),
			FormatDeviceID(n.OldDeviceID),
			FormatDeviceID(n.NewDeviceID),
			time.Unix(n.At, 0).Format("2006-01-02 15:04"),
			why)
	}
	for _, line := range formatAccountStatusLines(collectAccountStatusInfoFor(cfg)) {
		b.WriteString(line + "\n")
	}
	fmt.Fprintf(&b, "%s: %s\n", padCell("临时密码", 13), key)

	exp := agent.KeyExpiry(0)
	switch {
	case exp.HasExpiry:
		when := time.Unix(exp.ExpiresAt, 0).Format("2006-01-02 15:04:05")
		if exp.IsExpired {
			if agentProcessRunning() {
				fmt.Fprintf(&b, "%s: 已于 %s 过期（代理正在运行但无法刷新）\n", padCell("密钥轮换", 13), when)
			} else {
				fmt.Fprintf(&b, "%s: 已于 %s 过期（代理未运行；请运行 `vialync up`）\n", padCell("密钥轮换", 13), when)
			}
		} else {
			rot := exp.Policy
			if rot == "" {
				rot = "rotate_24h"
			}
			fmt.Fprintf(&b, "%s: %s，到期 %s\n", padCell("密钥轮换", 13), rot, when)
		}
	case exp.Policy != "":
		fmt.Fprintf(&b, "%s: %s（不自动轮换）\n", padCell("密钥轮换", 13), exp.Policy)
	default:
		fmt.Fprintf(&b, "%s: 不自动轮换\n", padCell("密钥轮换", 13))
	}

	fmt.Fprintf(&b, "%s: %s\n", padCell("控制平面", 13), cfg.ControlPlane)
	if key == "" {
		if agentProcessRunning() {
			b.WriteString("（代理正在运行但尚未注册：请检查控制平面是否可达，并通过 journalctl -u vialyncd -f 查看日志）\n")
		} else {
			b.WriteString("（代理尚未注册 — 请先运行 `vialync up`）\n")
		}
	}
	return b.String(), nil
}

// renderIdentityJSON returns the machine's device id and current Access Key as JSON
// ({"device_id":"...","access_key":"..."}), for the tray companion's menu rows. Running inside the daemon
// (root) it can read the root-owned machine files that a non-root desktop user cannot — which is the whole
// point: the tray must not depend on config_readable. Read-only (uses LoadAccessKey, so answering a tray query
// never triggers a rotation); the agent process owns rotation.
func renderIdentityJSON() (string, error) {
	cfg, err := config.Load()
	if err != nil {
		return "", fmt.Errorf("加载配置失败：%w", err)
	}
	out, err := json.Marshal(map[string]string{
		"device_id":  cfg.DeviceID,
		"access_key": agent.LoadAccessKey(),
	})
	if err != nil {
		return "", fmt.Errorf("编码身份信息失败：%w", err)
	}
	return string(out), nil
}

// captureStdout runs render (which prints to os.Stdout, like the device-table and connection-listing helpers)
// inside the daemon process and returns whatever it printed. os.Stdout is redirected to an os.Pipe under
// readRenderMu so concurrent IPC clients cannot interleave; the daemon's own stdout is otherwise unused during
// serving (stage/status output goes to stderr or the IPC reply).
func captureStdout(render func() error) (string, error) {
	readRenderMu.Lock()
	defer readRenderMu.Unlock()
	oldStdout := os.Stdout
	pr, pw, perr := os.Pipe()
	if perr != nil {
		return "", fmt.Errorf("捕获输出失败：%w", perr)
	}
	os.Stdout = pw
	defer func() { os.Stdout = oldStdout; _ = pw.Close(); _ = pr.Close() }()

	if rerr := render(); rerr != nil {
		return "", rerr
	}
	_ = pw.Close() // EOF for the reader below once all writes are flushed
	out, rerr := io.ReadAll(pr)
	if rerr != nil {
		return "", fmt.Errorf("读取捕获输出失败：%w", rerr)
	}
	return string(out), nil
}

// syncAccountDevices fetches the account's authoritative device list and reconciles the local (root-owned)
// config against it, running inside the link daemon. It returns the list so the caller that must hand it back to
// the CLI (which alone can write the invoking user's ssh config) can do so. writeSSH is false throughout: this
// process runs as root, so it must never touch the invoking user's ~/.ssh/config.
func syncAccountDevices(cfg *config.Config) (*pb.DeviceList, error) {
	cpConn, err := dialControlPlaneWithFallback(context.Background(), cfg, "", transport.GenerateClientTLSConfig())
	if err != nil {
		return nil, fmt.Errorf("连接控制平面失败：%w", err)
	}
	defer cpConn.Close()

	if _, err := authenticate(cpConn, cfg); err != nil {
		if isNotLoggedIn(err) {
			return nil, errNotLoggedIn
		}
		if isTokenRejected(err) {
			return nil, err
		}
		return nil, fmt.Errorf("获取设备列表时账号认证失败：%w", err)
	}

	full, ferr := fetchAndSyncDeviceList(context.Background(), cpConn, cfg, false)
	if ferr != nil {
		return nil, fmt.Errorf("从控制平面获取设备列表失败：%w", ferr)
	}
	return full, nil
}

// renderReadDevices renders the account's device list, replicating runDevices' grouping/alignment but running
// inside the daemon (root). It also returns the raw list so renderRead can hand it back to the CLI: the daemon
// cannot write the INVOKING user's ~/.ssh/config (it would resolve to /root), so the CLI writes the user-level ssh
// shortcuts itself — including for merely-authorized devices, which have no `bind` step to write them.
func renderReadDevices() (string, *pb.DeviceList, error) {
	cfg, err := config.Load()
	if err != nil {
		return "", nil, fmt.Errorf("加载配置失败：%w", err)
	}
	full, err := syncAccountDevices(cfg)
	if err != nil {
		return "", nil, err
	}

	out, cerr := captureStdout(func() error {
		if len(full.Devices) == 0 {
			fmt.Println("该账号尚未绑定任何设备（运行 `vialync bind <DEVICE_ID>` 添加）")
			return nil
		}
		var own, bound, authz []*pb.DeviceInfo
		for _, d := range full.Devices {
			switch d.BoundBy {
			case "auto":
				own = append(own, d)
			case "authorized":
				authz = append(authz, d)
			default: // "" (legacy) or "manual"
				bound = append(bound, d)
			}
		}
		sortByRecent(own)
		sortByRecent(bound)
		sortByRecent(authz)
		w := computeDeviceWidths(full.Devices)
		collide := deviceNameCollisions(full.Devices)
		printDeviceRows(own, cfg, w, collide)
		if len(bound) > 0 {
			printDeviceRows(bound, cfg, w, collide)
		}
		if len(authz) > 0 {
			printDeviceRows(authz, cfg, w, collide)
		}
		return nil
	})
	return out, full, cerr
}

// renderReadFileRoots renders the authorized browse-root list (replicating runFilesList).
func renderReadFileRoots() (string, error) {
	cfg, err := config.Load()
	if err != nil {
		return "", fmt.Errorf("加载配置失败：%w", err)
	}
	return captureStdout(func() error {
		printFileRoots(cfg)
		return nil
	})
}

// renderReadFileState returns only the non-secret subset of config used by the tray's file-transfer menu.
// Keep this allowlist explicit: config.Config also contains login tokens, device keys, aliases and passwords.
func renderReadFileState() (string, error) {
	cfg, err := config.Load()
	if err != nil {
		return "", fmt.Errorf("加载配置失败：%w", err)
	}
	state := struct {
		FileReadAll         bool              `json:"file_read_all"`
		FileWriteEnabled    bool              `json:"file_write_enabled"`
		FileUploadDir       string            `json:"file_upload_dir,omitempty"`
		FileRoots           []config.FileRoot `json:"file_roots,omitempty"`
		FileTrashDisabled   bool              `json:"file_trash_disabled"`
		PowerControlEnabled bool              `json:"power_control_enabled"`
	}{
		FileReadAll:         cfg.FileReadAllEnabled(),
		FileWriteEnabled:    cfg.FileWriteEnabledOn(),
		FileUploadDir:       cfg.FileUploadDir,
		FileRoots:           cfg.FileRoots,
		FileTrashDisabled:   cfg.FileTrashOff(),
		PowerControlEnabled: cfg.PowerControlEnabled,
	}
	data, err := json.Marshal(state)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// renderReadSessions renders the historical connection audit (replicating runSessions).
func renderReadSessions() (string, error) {
	return captureStdout(func() error {
		sessions := agent.SessionsFromLog()
		if len(sessions) == 0 {
			fmt.Println("暂无会话记录")
			return nil
		}
		fmt.Printf("%s %s %s %s %s\n", padCell("时间", 10), padCell("模式", 6), padCell("类型", 8), padCell("来源", 24), "时长")
		fmt.Println("-----------------------------------------------------------------------")
		for _, s := range sessions {
			kind := s.Kind
			if kind == "" {
				kind = "-"
			}
			fmt.Printf("%-10s %-6s %-8s %-24s %s\n",
				s.Time.Format("15:04:05"), s.Mode, kind, s.Remote, s.Duration.Round(time.Second))
		}
		return nil
	})
}

// renderReadActiveSessionsJSON returns the currently active sessions as a JSON array for the tray companion.
// It is served over the daemon's authenticated local IPC so the unprivileged tray does not need read access
// to the agent-owned sessions directory.
func renderReadActiveSessionsJSON() (string, error) {
	type activeSessionJSON struct {
		ID        string `json:"id"`
		StartedAt int64  `json:"started_at"`
		Mode      string `json:"mode"`
		Remote    string `json:"remote"`
		Peer      string `json:"peer"`
	}
	sessions := agent.ActiveSessions()
	rows := make([]activeSessionJSON, 0, len(sessions))
	for _, s := range sessions {
		rows = append(rows, activeSessionJSON{
			ID:        s.ID,
			StartedAt: s.StartedAt.Unix(),
			Mode:      s.Mode,
			Remote:    s.Remote,
			Peer:      s.Peer,
		})
	}
	data, err := json.Marshal(rows)
	if err != nil {
		return "", fmt.Errorf("编码活动连接失败：%w", err)
	}
	return string(data), nil
}

// renderReadWho renders the currently-connected controllers (replicating runWho).
func renderReadWho() (string, error) {
	return captureStdout(func() error {
		sessions := agent.ActiveSessions()
		if len(sessions) == 0 {
			fmt.Println("暂无活动连接")
			return nil
		}
		for _, s := range sessions {
			ip := s.Remote
			if h, _, err := net.SplitHostPort(s.Remote); err == nil {
				ip = h
			}
			fmt.Printf("%-20s %-6s %s  （已连接 %s）\n",
				ip, s.Mode, s.StartedAt.Format("15:04:05"), time.Since(s.StartedAt).Round(time.Second))
		}
		return nil
	})
}

// renderReadDoctor renders the network diagnostic (replicating runDoctor without the interactive --cp/-v knobs,
// using the config's Control Plane address).
func renderReadDoctor() (string, error) {
	cfg, err := config.Load()
	if err != nil {
		return "", fmt.Errorf("加载配置失败：%w", err)
	}
	return captureStdout(func() error {
		fmt.Println("网络诊断（vialync doctor）")
		fmt.Println("━━━━━━━━━━━━━━━━━━━━━━")

		latencyAddr, latency, perr := probeControlPlaneLatency(context.Background(), cfg, "", 5*time.Second)
		cpOK := perr == nil
		if cpOK {
			fmt.Printf("%s: ✓ %s  （延迟 %s，QUIC/UDP）\n", padCell("控制平面", 8), latencyAddr, latency.Round(time.Millisecond))
		} else {
			fmt.Printf("%s: ✗ %s（QUIC/UDP）\n", padCell("控制平面", 8), latencyAddr)
			fmt.Printf("          %v\n", perr)
		}

		natType, natErr := nat.DetectNAT(context.Background(), nil)
		fmt.Println()
		if natErr != nil && natType == nat.NATBlocked {
			fmt.Println(padCell("NAT 类型", 8) + ": ✗ UDP 被阻断 / 无法访问公网 STUN")
		} else if natErr != nil {
			fmt.Printf("%s: ⚠ 无法确定（%v）\n", padCell("NAT 类型", 8), natErr)
		} else {
			fmt.Printf("%s: %s\n", padCell("NAT 类型", 8), natType)
		}

		fmt.Println()
		switch natType {
		case nat.NATOpen, nat.NATFullCone, nat.NATRestrCone, nat.NATPortRestr, nat.NATCone:
			fmt.Println(padCell("P2P 直连", 8) + ": ✓ 支持（对 NAT 打洞友好）")
		case nat.NATSymmetric:
			fmt.Println(padCell("P2P 直连", 8) + ": ✗ 对称型 NAT，打洞困难")
			fmt.Println("          ↳ 连接将改用加密中继；仍可正常使用")
		default:
			fmt.Println(padCell("P2P 直连", 8) + ": ⚠ 无法确定")
		}

		fmt.Println()
		if cpOK {
			fmt.Println(padCell("加密中继", 8) + ": ✓ 可用")
		} else {
			fmt.Println(padCell("加密中继", 8) + ": ✗ 依赖控制平面，当前不可用")
		}

		if cfg.RelayHint != "" {
			hintAddr, _ := sessionid.SplitRelayHint(cfg.RelayHint)
			fmt.Println(padCell("自建中继", 8) + ": ✓ 已配置（" + hintAddr + "）")
			fmt.Println("          ↳ 在 P2P 失败后尝试，若不可达则回退到官方中继")
		} else {
			fmt.Println(padCell("自建中继", 8) + ": 未配置（使用官方中继；可用 `vialync relay ip:port#token` 设置）")
		}

		fmt.Println()
		fmt.Println("━━━━━━━━━━━━━━━━━━━━━━")
		switch {
		case !cpOK:
			fmt.Println("结果：控制平面不可达 — 请先解决网络问题 ✗")
			fmt.Println()
			fmt.Println("建议：")
			fmt.Println("  • 确认控制平面服务端正在运行，且放行 UDP 4242（控制平面）/4243（中继）")
			fmt.Println("  • 控制平面/中继默认使用 QUIC-over-UDP，并可在相同端口回退到 TCP；请同时放行 UDP 与 TCP 的 4242/4243，以便在 UDP 被过滤的环境下也能新建连接")
			fmt.Println("  • 检查本网络能否访问公网 UDP（或依赖 TCP 回退）")
		case natType == nat.NATSymmetric:
			fmt.Println("结果：网络正常，但对称型 NAT 需要使用加密中继（自动选择）⚠")
		case natErr != nil && natType == nat.NATBlocked:
			fmt.Println("结果：UDP 受限，P2P 直连可能失败；请检查防火墙 ⚠")
		default:
			fmt.Println("结果：一切正常，可正常连接 ✓")
		}
		return nil
	})
}

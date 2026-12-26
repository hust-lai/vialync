package main

// forward_managed.go implements the persistent ("managed") port-forward surface: `vialync forward
// add|rm|list`. Managed forwards are opt-in per device: only devices explicitly added are auto-forwarded
// on startup by the connection-reuse daemon (link), to a FIXED, program-allocated local port → the
// device's SSH. Unlisted devices are never auto-forwarded.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/transport"
)

// Managed-forward tuning.
const (
	// forwardPortStart is the local port handed to the FIRST managed forward — 20022 — when nothing else
	// occupies it. Allocation counts up from here (20022, 20023, …) so the mapping is predictable; a port
	// already claimed by another rule or bound by unrelated software is skipped.
	forwardPortStart     = 20022
	forwardPortEnd       = 29999          // upper bound of the auto-forward local port range
	forwardDefaultRemote = "127.0.0.1:22" // target host:port on the device (device sshd)
)

// isForwardManagedVerb reports whether s is one of the managed-forward subcommand verbs. These verbs
// live in slot 0 (the position that used to hold a device name); the positional short form
// `forward <device> <port>` was removed so slot 0 is never a device name (avoids verb/device collision).
func isForwardManagedVerb(s string) bool {
	return s == "add" || s == "rm" || s == "remove"
}

// runForwardManaged dispatches the managed-forward verbs to their handlers.
func runForwardManaged(cmd *cobra.Command, verb string, rest []string) {
	switch verb {
	case "add":
		runForwardAdd(cmd, managedArg(rest, 0))
	case "rm", "remove":
		runForwardRemove(cmd, managedArg(rest, 0))
	}
}

// managedArg returns rest[i] or "" (the subcommand handlers validate the arg count).
func managedArg(rest []string, i int) string {
	if i < len(rest) {
		return strings.TrimSpace(rest[i])
	}
	return ""
}

// portFree reports whether 127.0.0.1:port can currently be bound (i.e. not taken by another socket).
//
// (P3-45) Accepted tradeoff: this is a check-then-use (TOCTOU) probe — the port could be grabbed by
// another process right after portFree returns true. This is tolerable because the link daemon that
// binds the managed forward reconciles short-cyclically and retries (5s fallback), so a transiently
// stolen port self-heals instead of permanently failing the forward. Kept as-is.
func portFree(port int) bool {
	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

// allocateForwardPort picks the lowest free port in [forwardPortStart, forwardPortEnd] — starting at 20022 and
// counting up — that is neither already claimed by an existing rule nor currently bound by other software.
// Deterministic and sequential (rather than spread randomly across the range) so each managed forward's local
// port is easy to remember and predict: the first device gets 20022, the next free one 20023, and so on. The
// chosen port is persisted, keeping it stable across restarts; rm frees it for reuse.
func allocateForwardPort(rules []config.ForwardRule) (int, error) {
	used := make(map[int]bool, len(rules))
	for _, r := range rules {
		if r.LocalPort > 0 {
			used[r.LocalPort] = true
		}
	}
	for p := forwardPortStart; p <= forwardPortEnd; p++ {
		if used[p] {
			continue // already claimed by another managed forward
		}
		if !portFree(p) {
			continue // taken by another process (e.g. the daemon already bound it, or an unrelated service)
		}
		return p, nil
	}
	return 0, fmt.Errorf("在 %d-%d 范围内没有可自动转发的空闲本地端口；请释放一个或缩小范围", forwardPortStart, forwardPortEnd)
}

// updateForwardConfig applies one forward-config mutation to the machine config. It writes directly when this
// process may (a root/SYSTEM process, or any writer-capable platform), and on failure falls back to delegating
// the identical mutation to the local link daemon over IPC ("fwupdate") — the daemon runs as root/SYSTEM and
// can write the machine config even when the invoking user cannot. This is what makes `vialync forward
// add/rm/allow/deny` work for a non-root user in Linux system mode (config.yaml is root-owned) without sudo;
// on Windows it is the same delegation `vialync bind` and `vialync up`/`down` use against the SYSTEM link
// service. Mirrors persistAccessKey's delegate-on-write-failure pattern. A successfully-applied local write
// never reaches the daemon, so the mutation is never applied twice (a failed Update leaves the file untouched).
//
// Delegating is deliberately preferred over elevating the whole command up front (which the P2-44 hardening
// used to do here): an elevated re-run owns a separate console that closes as soon as it finishes, so the
// user's own terminal only ever saw "正在请求提权" and never the allocated port — `forward add` looked like it
// did nothing. Elevation survives as the LAST resort, for hosts with no link daemon to delegate to: there the
// elevated copy performs the write in-process. It exits the process when it elevates and is a no-op on
// non-Windows / already-elevated runs, so the error below is reported in every other case.
func updateForwardConfig(req ipcRequest) error {
	if err := applyForwardConfigOp(req); err != nil {
		if derr := delegateForwardConfig(req); derr == nil {
			return nil
		}
		elevateMachineWrite()
		return err // report the local failure; the delegation failure is secondary
	}
	return nil
}

// delegateForwardConfig sends one forward-config mutation to the local link daemon, which performs it in its
// (root/SYSTEM) context and writes the machine config.
func delegateForwardConfig(req ipcRequest) error { return delegateConfigIPC("fwupdate", req) }

// delegateConfigIPC sends one config-mutating IPC request (op = "fwupdate" / "filesupdate") to the local link
// daemon, which performs it in its (root/SYSTEM) context and writes the machine config. Shared by every
// delegate-on-write-failure command so the transport/error handling stays identical.
func delegateConfigIPC(op string, req ipcRequest) error {
	info, err := ensureLinkDaemon()
	if err != nil {
		return wrapDaemonUnavailable(err)
	}
	c, err := dialLinkIPC(info)
	if err != nil {
		return fmt.Errorf("连接守护进程不可达：%w", err)
	}
	defer c.Close()
	req.T = op
	req.Token = info.Token
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return err
	}
	_ = c.SetReadDeadline(time.Now().Add(ipcReadTimeout))
	var rep ipcReply
	if err := json.NewDecoder(c).Decode(&rep); err != nil {
		return fmt.Errorf("等待连接守护进程回复：%w", err)
	}
	if rep.T != "ok" {
		return fmt.Errorf("%s", strings.TrimSpace(rep.Msg))
	}
	return nil
}

// validForwardDeviceLiteral bounds a device code/name that the daemon writes into config on behalf of a caller.
// It is deliberately permissive (names may be aliases) but rejects control characters/whitespace that could
// corrupt the YAML or the SSH config.
func validForwardDeviceLiteral(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if r < 0x21 || r == 0x7f {
			return false
		}
	}
	return true
}

// validForwardTargetLiteral validates a host:port forward target exactly like the CLI's `forward allow/deny`
// checks (P2-11): no wildcard, no unspecified IP, a real port.
func validForwardTargetLiteral(s string) bool {
	s = strings.TrimSpace(s)
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return false
	}
	host = strings.Trim(host, "[]")
	if host == "" || host == "*" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		return false
	}
	p, perr := strconv.Atoi(port)
	return perr == nil && p >= 1 && p <= 65535
}

// validAccessKeyInput bounds an opaque Access Key received over IPC before it is verified or persisted.
func validAccessKeyInput(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}

// applyForwardConfigOp performs the config mutation for one `vialync forward add/rm/allow/deny`. The same
// function runs in the CLI (direct write) and inside the root link daemon (delegated write), so both paths
// share one implementation of the validation, dedupe and normalization.
func applyForwardConfigOp(req ipcRequest) error {
	switch req.Op {
	case "add":
		if req.Device == "" {
			return fmt.Errorf("需要指定设备")
		}
		if !validForwardDeviceLiteral(req.Device) {
			return fmt.Errorf("设备参数包含不安全字符")
		}
		// P2-11: same validation the CLI applies, enforced here too because this function also runs inside the
		// root link daemon for delegated writes (untrusted IPC payload).
		if req.Alias != "" && !validSSHAlias(req.Alias) {
			return fmt.Errorf("别名包含不安全字符")
		}
		if req.Port != 0 && (req.Port < 1 || req.Port > 65535) {
			return fmt.Errorf("本地端口超出范围：%d", req.Port)
		}
		remote := req.Fwd
		if remote == "" {
			remote = forwardDefaultRemote
		}
		if !validForwardTargetLiteral(remote) {
			return fmt.Errorf("转发目标无效：%q（应为 host:port）", remote)
		}
		return config.Update(func(c *config.Config) error {
			for _, r := range c.ForwardRules { // idempotent: keep the existing rule/port
				if r.Device == req.Device {
					return nil
				}
			}
			c.ForwardRules = append(c.ForwardRules, config.ForwardRule{
				Device: req.Device, Alias: req.Alias, LocalPort: req.Port, Remote: remote, Enabled: true,
			})
			return nil
		})
	case "rm":
		if req.Device == "" {
			return fmt.Errorf("需要指定设备")
		}
		if !validForwardDeviceLiteral(req.Device) {
			return fmt.Errorf("设备参数包含不安全字符")
		}
		return config.Update(func(c *config.Config) error {
			n := c.ForwardRules[:0]
			for _, r := range c.ForwardRules {
				if r.Device == req.Device {
					continue
				}
				n = append(n, r)
			}
			c.ForwardRules = n
			return nil
		})
	case "allow", "deny":
		if req.Fwd == "" {
			return fmt.Errorf("需要指定目标")
		}
		if !validForwardTargetLiteral(req.Fwd) {
			return fmt.Errorf("目标无效：%q（应为 host:port，且不能是通配符）", req.Fwd)
		}
		norm := normalizeCLITarget(req.Fwd)
		return config.Update(func(c *config.Config) error {
			if req.Op == "deny" {
				n := c.ForwardAllowlist[:0]
				for _, a := range c.ForwardAllowlist {
					if normalizeCLITarget(a) != norm {
						n = append(n, a)
					}
				}
				c.ForwardAllowlist = n
				return nil
			}
			for _, a := range c.ForwardAllowlist { // allow is idempotent
				if normalizeCLITarget(a) == norm {
					return nil
				}
			}
			c.ForwardAllowlist = append(c.ForwardAllowlist, req.Fwd)
			return nil
		})
	}
	return fmt.Errorf("未知的转发操作 %q", req.Op)
}

// forwardCfgSnapshot is the minimal machine-config slice a controller needs to run `forward list/add/rm`: the
// alias→device map (to resolve a name), the current rules (to report them and to allocate a free port), and the
// account-login state.
type forwardCfgSnapshot struct {
	Devices map[string]string    `json:"devices"`
	Rules   []config.ForwardRule `json:"rules"`
	// LoggedIn mirrors cfg.Token != "" (the machine holds an account login token).
	//
	// It must be served from INSIDE the daemon: in delegate mode the CLI cannot read the root/SYSTEM-owned
	// config.yaml itself, so cfg.Token is necessarily empty there and a bare `accountLoggedIn(cfg)` check would
	// wrongly lock a logged-in user out of `forward add` (Windows always delegates once the vialynclink service
	// is installed; Linux system mode delegates for a non-root user). It is a pointer so a daemon too old to
	// report it is distinguishable from "definitely logged out": nil = unknown → the CLI must NOT block.
	LoggedIn *bool `json:"logged_in,omitempty"`
}

// renderForwardCfgJSON renders the forward-relevant config slice as JSON. It runs INSIDE the root link daemon
// (see renderRead) because a non-root controller in Linux system mode cannot read the root-owned config.yaml.
func renderForwardCfgJSON() (string, error) {
	cfg, err := config.Load()
	if err != nil {
		return "", fmt.Errorf("加载配置：%w", err)
	}
	loggedIn := accountLoggedIn(cfg)
	raw, err := json.Marshal(forwardCfgSnapshot{Devices: cfg.Devices, Rules: cfg.ForwardRules, LoggedIn: &loggedIn})
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// loadForwardConfig returns the config a `forward` command should consult. When this user cannot read the
// root-owned machine config itself (Linux system mode), the root link daemon serves just the forward-relevant
// slice over IPC; otherwise read the file directly. Only Devices + ForwardRules are populated in the delegated
// case, which is all that resolveDeviceID / allocateForwardPort / list need — and Token stays empty so the CLI
// never tries to dial the Control Plane for a name lookup it cannot authenticate.
//
// loggedIn is returned alongside the config because in the delegated case cfg.Token is empty BY CONSTRUCTION (the
// snapshot deliberately carries no token), so the caller cannot use accountLoggedIn(cfg) to tell "logged out" from
// "delegated". The daemon serves its own login state for that (snapshot field LoggedIn); a daemon too old to
// report it yields true ("unknown — do not block"), so a version skew can never lock a logged-in user out.
//
// synced additionally refreshes the account device list BEFORE reading the rules, so the reconcile-driven prune
// (stale aliases / forward rules) has already run. `forward list` passes true, so a device removed or renamed on
// the account disappears from the list at once instead of waiting for the next `vialync devices`/login/ssh.
// add/rm pass false (they resolve the single device they act on themselves). The refresh is best-effort: if the
// Control Plane is unreachable or this user is logged out, the command still reports the rules as they are.
func loadForwardConfig(synced bool) (*config.Config, bool, error) {
	if daemonDelegate {
		kind := "forwardcfg"
		if synced {
			kind = "forwardcfg_sync"
		}
		if rep, err := requestRead(kind); err == nil {
			var snap forwardCfgSnapshot
			if json.Unmarshal([]byte(rep.Msg), &snap) == nil {
				loggedIn := true // daemon too old to report it: unknown, so never block
				if snap.LoggedIn != nil {
					loggedIn = *snap.LoggedIn
				}
				return &config.Config{Devices: snap.Devices, ForwardRules: snap.Rules}, loggedIn, nil
			}
		}
		// Daemon unavailable (or an old daemon without the kind): fall back to a direct read, which still works
		// when the config happens to be world-readable.
	} else if synced {
		if cfg, err := config.Load(); err == nil {
			syncDevicesForForwardList(cfg)
			return cfg, accountLoggedIn(cfg), nil
		}
	}
	cfg, err := config.Load()
	return cfg, accountLoggedIn(cfg), err
}

// syncDevicesForForwardList best-effort refreshes the account device list — and therefore prunes stale local
// aliases and forward rules — before `forward list` reads them. It runs in THIS process, used when the config is
// locally readable; the daemon-delegate case syncs inside the root link daemon instead (IPC kind
// "forwardcfg_sync"). Errors are deliberately ignored: a Control Plane outage or a logged-out state must not
// stop the local listing, it just leaves the rules as they are.
func syncDevicesForForwardList(cfg *config.Config) {
	if cfg.Token == "" {
		return
	}
	conn, err := dialControlPlaneWithFallback(context.Background(), cfg, "", transport.GenerateClientTLSConfig())
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := authenticate(conn, cfg); err != nil {
		return
	}
	_, _ = fetchAndSyncDeviceList(context.Background(), conn, cfg, true)
}

// unresolvedDeviceName returns the user-facing error for a device NAME this machine cannot map to any device
// (no local alias for it, and it is not an identity code), or nil when the name is resolvable.
//
// It exists because resolveDeviceID deliberately falls back to returning the raw string: for `ssh`/`sftp` that
// keeps an unreachable target failing at dial time with a readable error, but for a FORWARD rule the fallback
// persists `device: xiaomi` — a bare NAME, not the identity code the rule is keyed by. The link daemon then asks
// the Control Plane for "a device named xiaomi", which it cannot resolve, so the listener binds and looks fine in
// `forward list` while every connection through it fails (see the reported `认证失败：未登录` / unknown-device
// symptom). Both `forward add` and `forward rm` therefore refuse such a name with the same explanation rather than
// silently writing or reading a rule against it. Writing by identity code stays allowed (e.g. a device that is not
// in the local alias map yet).
func unresolvedDeviceName(cfg *config.Config, name string) error {
	if cfg.Devices[name] != "" || isLikelyDeviceCode(name) {
		return nil
	}
	return fmt.Errorf("无法把 %q 解析为设备：本机配置里没有这个名字（可能尚未登录、机器配置已被清除，或名称写错）。\n"+
		"  先 `vialync login` 同步账号设备，再 `vialync devices` 查看可用设备，或直接使用身份识别码。", name)
}

// runForwardAdd persists a ManagedForward rule for the given device (auto-allocating a fixed port).
func runForwardAdd(cmd *cobra.Command, name string) {
	if name == "" {
		failf("用法：vialync forward add <device>\n  例如：vialync forward add xiaomi")
	}
	// Persists a managed-forward rule into machine config. Nothing is elevated up front: the write goes to the
	// link daemon (root/SYSTEM) over IPC when this user cannot write it, so the allocated port is reported in
	// THIS terminal instead of a transient elevated console (see updateForwardConfig).
	cfg, loggedIn, err := loadForwardConfig(false)
	if err != nil {
		failf("加载配置：%v", err)
	}
	// Hard gate: a managed forward only makes sense against a device of the logged-in account — without a login
	// token there is no way to reach any device at all (the link daemon's master connection is rejected by the CP
	// with "未登录"), so the rule would persist and bind a listener that could never carry a connection. Refusing
	// up front (before resolveDeviceID) states the real cause instead of the generic "cannot resolve name".
	if !loggedIn {
		loginRequired(cfg, "vialync forward add")
	}
	devID, err := resolveDeviceID(cmd, cfg, name)
	if err != nil {
		failf("%v", err)
	}
	// Refuse a name that resolves to nothing: persisting it would key the rule by the bare name and produce a
	// forward that can never connect (see unresolvedDeviceName). Placed AFTER the resolve so a logged-in run has
	// already synced the account device list into cfg.Devices, and before the idempotent check so no stale
	// name-keyed rule is ever reported as a working one.
	if err := unresolvedDeviceName(cfg, name); err != nil {
		failf("%v", err)
	}
	// Idempotent: adding an already-listed device reports its existing port.
	for _, r := range cfg.ForwardRules {
		if r.Device == devID {
			fmt.Printf("%s 已自动转发到 127.0.0.1:%d → %s\n", name, r.LocalPort, r.Remote)
			return
		}
	}
	port, err := allocateForwardPort(cfg.ForwardRules)
	if err != nil {
		failf("%v", err)
	}
	// Delegates to the link daemon when this user cannot write the root/SYSTEM-owned machine config.
	if err := updateForwardConfig(ipcRequest{Op: "add", Device: devID, Alias: name, Fwd: forwardDefaultRemote, Port: port}); err != nil {
		failf("保存配置：%v", err)
	}
	// Managed forwards are maintained by the link (connection-reuse) daemon, which reconciles
	// forward_rules on a short ticker. If the daemon is not running (e.g. this machine has no login
	// autostart yet), `add` must pull it up now so the listener actually binds and XShell can connect.
	// The daemon's first reconcile reads the just-written rule and binds the port right away.
	if _, derr := ensureLinkDaemon(); derr != nil {
		fmt.Printf("%s 规则已保存到 127.0.0.1:%d，但连接复用守护进程不可用（%v）— 转发将在其启动后绑定。\n",
			name, port, derr)
	} else {
		fmt.Printf("%s 端口转发就绪，监听 127.0.0.1:%d → %s（托管）\n", name, port, forwardDefaultRemote)
	}
}

// runForwardRemove drops the rule for the given device (stopping its auto-forward).
func runForwardRemove(cmd *cobra.Command, name string) {
	if name == "" {
		failf("用法：vialync forward rm <device>\n  例如：vialync forward rm xiaomi")
	}
	// Mutates the machine config's forward rules; delegated to the link daemon when this user cannot write it
	// (see updateForwardConfig), so the result is printed here rather than in an elevated console.
	cfg, _, err := loadForwardConfig(false)
	if err != nil {
		failf("加载配置：%v", err)
	}
	devID, err := resolveDeviceID(cmd, cfg, name)
	if err != nil {
		failf("%v", err)
	}
	// resolveDeviceID falls back to the raw string when it cannot map the name to a device, which is
	// indistinguishable from a genuine "no rule for it" miss. Report the unresolvable case on its own instead:
	// claiming "不在自动转发列表中" reads as "your device is fine, it just has no rule", while the truth is that
	// this machine cannot map the name to any device at all (logged out, machine config cleared, device removed
	// from the account, or a typo). Checking cfg.Devices AFTER the resolve matters: a logged-in run may have
	// just synced the account's device list into it. Nothing is written in that case either — an rm that
	// resolved nothing must not re-persist a config it could not read meaningfully.
	// Shared with `forward add` (unresolvedDeviceName) so both verbs refuse such a name with the same wording.
	ruleFound := false
	for _, r := range cfg.ForwardRules {
		if r.Device == devID {
			ruleFound = true
			break
		}
	}
	if !ruleFound {
		if err := unresolvedDeviceName(cfg, name); err != nil {
			failf("%v", err)
		}
	}
	// Delegates to the link daemon when this user cannot write the root/SYSTEM-owned machine config.
	if err := updateForwardConfig(ipcRequest{Op: "rm", Device: devID}); err != nil {
		failf("保存配置：%v", err)
	}
	if ruleFound {
		fmt.Printf("已将 %s 从自动转发中移除（本地端口已释放）\n", name)
	} else {
		fmt.Printf("%s 不在自动转发列表中\n", name)
	}
}

// runForwardList prints the current managed-forward rules. Empty list prints nothing (default: no
// device is auto-forwarded). Each line shows BOTH the device's current name and its identity code: a rule is
// keyed by the code (stable across renames), but the code alone is hard to recognise later — and a rule added by
// code has no name at all at add-time. The name is resolved from the synced device map (device id → current name)
// rather than the add-time snapshot, so a device renamed after the rule was added shows its new name.
//
// Logged out, the rules are deliberately NOT listed (see the guard below): they are kept in the config so
// `vialync login` brings them back, but showing them would imply a capability this machine cannot currently use.
func runForwardList(cmd *cobra.Command) {
	// synced=true: refresh the account device list first so rules for devices no longer on the account are
	// pruned before we read them (best-effort; see loadForwardConfig).
	cfg, loggedIn, err := loadForwardConfig(true)
	if err != nil {
		failf("加载配置：%v", err)
	}
	// Logged out: show NOTHING but the reason. A managed forward cannot work without an account — the link
	// daemon's master connection is rejected by the Control Plane with "未登录" — so listing the saved rules would
	// advertise a capability this machine does not have right now, which is exactly the confusion the guard on
	// `forward add` exists to prevent. The rules are NOT discarded: they stay in the machine config and reappear
	// after `vialync login` (which also prunes the ones that went stale in the meantime). `forward rm` still works
	// while logged out, so cleaning up a leftover rule is not blocked either.
	//
	// Printed on stderr (not stdout) so a script capturing the list sees a genuinely empty result; exit status
	// stays 0 because `list` is informational, not a refusal.
	if !loggedIn {
		statusf("提示：本机尚未登录，端口转发规则暂不显示（登录后会自动恢复）；请执行 `vialync login` 后再使用。")
		return
	}
	nameByID := make(map[string]string, len(cfg.Devices))
	for name, id := range cfg.Devices {
		if _, ok := nameByID[id]; !ok {
			nameByID[id] = name
		}
	}
	for _, r := range cfg.ForwardRules {
		name := nameByID[r.Device]
		if name == "" {
			// Not in the local synced map yet (e.g. the account list has not been synced since the rule was
			// added): fall back to the add-time alias snapshot.
			name = r.Alias
		}
		remote := r.Remote
		if remote == "" {
			remote = forwardDefaultRemote
		}
		if name == "" || name == r.Device {
			// No name resolved (or the name IS the code, e.g. the rule was added by identity code): print the
			// code once rather than showing it twice.
			fmt.Printf("%s  127.0.0.1:%d → %s\n", r.Device, r.LocalPort, remote)
			continue
		}
		fmt.Printf("%s  %s  127.0.0.1:%d → %s\n", name, r.Device, r.LocalPort, remote)
	}
}

// runForwardAllowCmd manages the CONTROLLED-END forward allowlist (P2-54): the destinations this machine
// (running the agent) permits a controlling end to forward to through it. `allow <host:port>` adds a
// destination; `deny <host:port>` removes one. Run on the machine whose access you want to restrict.
// The allowlist is enforced by this machine's agent when it dials a forward (-L / multiplex forward:
// substream) target; empty = allow any (backward compatible). See core/config.Config.ForwardAllowlist.
func runForwardAllowCmd(cmd *cobra.Command, verb string, rest []string) {
	target := managedArg(rest, 0)
	if target == "" {
		failf("用法：vialync forward %s <host:port>\n  例如：vialync forward allow 127.0.0.1:3000", verb)
	}
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		failf("无效的目标 %q：应为 <host:port>", target)
	}
	host = strings.Trim(host, "[]")
	if host == "" || host == "*" || net.ParseIP(host) != nil && net.ParseIP(host).IsUnspecified() {
		failf("无效的目标 %q：请指定具体的 host:port（回环/IP），而非通配符", target)
	}
	// Mutates the machine config; delegated to the link daemon when this user cannot write it (see
	// updateForwardConfig), so the confirmation below is printed here rather than in an elevated console.
	if err := updateForwardConfig(ipcRequest{Op: verb, Fwd: target}); err != nil {
		failf("保存配置：%v", err)
	}
	if verb == "deny" {
		fmt.Printf("本设备不再允许转发到 %s\n", target)
	} else {
		fmt.Printf("本设备现已允许转发到 %s\n", target)
	}
}

// normalizeCLITarget mirrors the agent-side normalization so `forward allow`/`deny` dedupe and match the
// same literals the agent compares at dial time (trim, strip IPv6 brackets, lowercase DNS host).
func normalizeCLITarget(s string) string {
	s = strings.TrimSpace(s)
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return s
	}
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip == nil {
		host = strings.ToLower(host)
	}
	return net.JoinHostPort(host, port)
}

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"github.com/hust-lai/vialync/agent/internal/agent"
	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/cperr"
	"github.com/hust-lai/vialync/core/log"
	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"
	"github.com/spf13/cobra"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func aliasForDevice(cfg *config.Config, deviceID string) string {
	for alias, id := range cfg.Devices {
		if id == deviceID {
			return alias
		}
	}
	return ""
}

func newLoginCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "login",
		Short: "登录你的 vialync 账号（还没有账号可先在网页上注册）",
		Long: "登录你的 vialync 账号。\n" +
			"还没有账号？打开下面的网址即可注册（注册页无需先登录）：\n" +
			"  https://vialync.cn/register\n" +
			"注册完成后再回到终端登录。\n" +
			"直接登录（输入邮箱与密码）：\n" +
			"  vialync login\n" +
			"免密登录（在浏览器里批准，终端不用输密码）：\n" +
			"  vialync login --device\n" +
			"非交互式（便于脚本使用）：\n" +
			"  vialync login -email you@example.com -password xxx",
		Run: runLogin,
	}
	cmd.Flags().String("cp", "", "控制平面地址（默认：从配置文件读取）")
	cmd.Flags().String("email", "", "邮箱（留空则交互式输入）")
	cmd.Flags().String("password", "", "密码（留空则交互式输入）。建议用 --password-stdin，以免出现在进程列表中")
	cmd.Flags().Bool("password-stdin", false, "从 stdin 读取密码（单行），而非通过 -password/参数，避免其出现在 ps/argv 中")
	cmd.Flags().Bool("device", false, "免密登录：终端显示一个验证码与网页地址，在浏览器里用你的账号批准即可（无需在终端输入密码）")
	cmd.Flags().Bool("no-link", false, "登录后不自动注册用于登录自启的连接复用守护进程（link）")
	return cmd
}

func newBindCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "bind <device-id>",
		Short: "将设备绑定到当前登录的账号",
		Long: "将指定设备（设备识别码）绑定到你当前登录的账号。\n" +
			"绑定后该设备才会出现在 `vialync devices` 中。\n" +
			"绑定成功后，会引导你设置设备名，并写入 ~/.ssh/config，之后可用 `ssh <user>@<name>` 连接。\n" +
			"该设备也会以其身份识别码为键写入 ~/.ssh/config，因此 `ssh <user>@<code>` 同样可用（无论你是否重命名）。\n" +
			"请先登录：`vialync login`",
		Args: cobra.ExactArgs(1),
		Run:  runBind,
	}
	cmd.Flags().String("cp", "", "控制平面地址（默认：从配置文件读取）")
	cmd.Flags().BoolP("verbose", "v", false, "输出详细调试日志（默认：静默）")
	return cmd
}

func runBind(cmd *cobra.Command, args []string) {
	// In Linux system single-identity mode a non-root controller can't read the root-owned config (login token) or
	// write the machine alias/key map, so a standalone bind here would fail (or, on a root-managed host, re-exec via
	// sudo). Delegate to the root link daemon instead: it performs the CP/`bindDevice`/provision and persists into the
	// root config, while the CLI keeps the interactive prompts and the user-level ~/.ssh/config write.
	if daemonDelegate {
		runBindDelegate(cmd, args)
		return
	}

	// Persists the device alias + verified Key into machine config; non-admin writers re-run elevated on
	// Windows (P2-44), so the machine-wide device map stays consistent.
	elevateMachineWrite()

	// consistent with other connection commands: quiet by default (ERROR only), add -v to show tunnel-building debug logs
	applyVerbose(cmd)
	cfg, err := config.Load()
	if err != nil {
		failf("加载配置：%v", err)
	}
	cpAddr, _ := cmd.Flags().GetString("cp")
	cpAddr = pickControlPlaneAddr(cmd.Context(), cfg, cpAddr)

	deviceID := NormalizeDeviceID(args[0])

	// Block binding YOUR OWN device to yourself. Binding this machine to your own account is redundant (the
	// agent auto-binds it on startup), and entering the Access-Key round-trip for it is confusing. Fail early
	// with a clear message instead of prompting for an Access Key.
	if cfg.DeviceID != "" && deviceID == NormalizeDeviceID(cfg.DeviceID) {
		fmt.Println("你正尝试把自己的设备绑定到自己的账号，这没有必要：")
		fmt.Println("你的当前设备已自动绑定到你的账号。运行 `vialync devices` 确认。")
		return
	}

	// P3-51: open ONE authenticated Control Plane connection and reuse it for the whole bind (verify key,
	// bind device, fetch existing alias, provision key/alias), instead of dialing + handshaking 4-5 times.
	bs, err := newBindSession(cmd.Context(), cpAddr, cfg)
	if err != nil {
		log.Fatal("connect to control plane", zap.Error(err))
	}
	defer bs.close()

	// Key-free online pre-check: if the target is offline/not found on the CP, no Access Key will verify.
	// Tell the user and stop before making them enter a key. (Non-offline errors are left to the verify below.)
	if ioerr := bs.onlineCheck(deviceID); ioerr != nil && isOfflineOrNotFound(ioerr.Error()) {
		fmt.Printf("设备 %s 离线或未找到，因此无法绑定。\n", FormatDeviceID(deviceID))
		fmt.Println("请在目标上启动代理（`vialync up`）并确认其已注册，然后重新运行此命令。")
		return
	}

	// Atomic bind: verify the Access Key BEFORE binding the device to the account. We only claim a device
	// once we hold a Key that actually works — three consecutive wrong keys usually mean a wrong device or a
	// stale Key, so nothing is bound and nothing is written.
	reader := bufio.NewReader(os.Stdin)
	verifiedKey, verified, abort := promptAndVerifyAccessKey(deviceID, reader, bs)
	if abort {
		fmt.Println("临时密码验证连续失败 3 次。设备未绑定，也未写入任何内容。")
		fmt.Println("请用正确的临时密码重新运行 `vialync bind <device-id>`（可在目标上通过 `vialync status` 获取）。")
		return
	}

	deviceName, err := bs.bindDevice(args[0], false)
	if err != nil {
		log.Fatal("bind failed", zap.String("error", err.Error()))
	}

	// final confirmation "device bound to current account" is printed only after the alias + ~/.ssh/config
	// are written (see finalizeBind), so we never announce binding success prematurely.
	finalizeBind(cfg, deviceID, deviceName, verifiedKey, verified, reader, bs)
}

// promptAndVerifyAccessKey interactively asks for the target's Access Key and verifies it against the CP.
// Interactive flow (when stdin is closed in non-interactive environments, the read returns "" → treated as skip, no error):
//  1. Access Key (optional paste): only after verification passes do we proceed to bind; the key check happens
//     before any device is claimed, so three wrong keys leave nothing bound.
//
// Verification uses the CP's lightweight KEY_VERIFY — the CP checks the Key hash and confirms the device is
// online; a single round-trip is enough, no hole punching/relay is scheduled, so it is fast.
//
// Returns (verifiedKey, verified, abort):
//   - (key, true, false)  after a successful verification;
//   - ("", false, false)  when the user presses Enter to skip verification (the device may still be bound
//     lazily; the Key is then captured on first connection);
//   - ("", false, true)   after three consecutive wrong keys — the caller must NOT bind or claim the device.
func promptAndVerifyAccessKey(deviceID string, reader *bufio.Reader, bs *bindSession) (string, bool, bool) {
	fmt.Println()
	fmt.Println("—— 验证临时密码（可选；按回车跳过）——")
	for attempt := 0; attempt < 3; attempt++ {
		fmt.Print("临时密码（在目标上运行 `vialync status` 查看；回车跳过验证）：")
		key := strings.TrimSpace(readLine(reader))
		if key == "" {
			return "", false, false // user chose to skip verification
		}

		fmt.Println("正在验证临时密码和设备在线状态……")
		if err := bs.verifyKey(deviceID, key); err != nil {
			if isOfflineOrNotFound(err.Error()) {
				fmt.Printf("设备 %s 离线或未找到，因此无法验证其临时密码。\n", FormatDeviceID(deviceID))
				fmt.Println("请在目标上启动代理（`vialync up`）并确认其已注册，然后重新运行此命令。")
				return "", false, true
			}
			if cperr.CodeOf(err.Error()) == cperr.CredTempDisabled {
				// No temporary password can ever verify here: skip verification (the device is still bound,
				// the alias is written) and tell the user how to connect.
				fmt.Println("该设备已设置为仅固定密码连接，临时密码（临时密码）不可用。")
				fmt.Println("已跳过密钥验证；连接时请使用固定密码：vialync ssh -p <user>@<名称>")
				return "", false, false
			}
			fmt.Printf("验证失败：%v\n", err)
			if attempt < 2 {
				fmt.Println("请重新输入，或按回车跳过（首次连接时可用 --key 或环境变量）。")
				continue
			}
			fmt.Println("连续 3 次验证失败。")
			return "", false, true
		}

		fmt.Println("临时密码已验证，设备可达。")
		return key, true, false
	}
	// unreachable
	return "", false, true
}

// isOfflineOrNotFound reports whether an Access-Key verification error means the TARGET device is offline
// or not found on the Control Plane — a device-side problem, not a key problem. No Access Key can verify
// against an unreachable device, so re-entering the key is futile; the caller should tell the user the
// device is off and stop rather than loop the key prompt.
func isOfflineOrNotFound(msg string) bool {
	m := strings.ToLower(msg)
	return strings.Contains(m, "not found") || strings.Contains(m, "offline") ||
		strings.Contains(msg, "未找到") || strings.Contains(msg, "离线")
}

// finalizeBind sets the device's name, persists the verified Key/alias, and writes ~/.ssh/config.
// It runs only AFTER the device has been successfully bound to the account (and, when a Key was entered,
// verified); the final "device bound to current account" is announced here, at the very end.
//
// The name is written to ~/.vialync/config.yaml (devices mapping), and a Host section is appended/updated in ~/.ssh/config.
// No User line is written — the username is always given as `ssh user@<name>` / `sftp user@<name>` at connection time.
func finalizeBind(cfg *config.Config, deviceID, deviceName, verifiedKey string, verified bool, reader *bufio.Reader, bs *bindSession) {
	// name: defaults to an existing device name if already set; otherwise the device code (machine ID).
	// The device code is uniform/short and globally unique; only fall back to it when there is no stored name.
	// device_name is NOT used as the default — it can be long/mixed-case and need not be unique across agents.
	fmt.Println()
	fmt.Println("—— 为此设备设置名称 ——")
	defaultAlias := bs.existingAlias(deviceID)
	if defaultAlias == "" {
		defaultAlias = FormatDeviceID(deviceID)
	}
	// Name uniqueness: the account-level name must be unique within the account. If the user picks a name that
	// another device already uses, we reject it and re-prompt with a numeric-suffix suggestion (<name>-<n>),
	// so a manually typed duplicate never silently shadows the other device (the CP would reject it anyway).
	used, _ := accountUsedNames(bs, NormalizeDeviceID(deviceID))
	alias := ""
	for attempt := 0; attempt < 3; attempt++ {
		fmt.Printf("名称（回车使用默认值 \"%s\"）：", defaultAlias)
		candidate := strings.TrimSpace(readLine(reader))
		if candidate == "" {
			candidate = defaultAlias
		}
		if !validSSHAlias(candidate) {
			fmt.Printf("名称无效（不允许空格/通配符），改用默认值 \"%s\"\n", defaultAlias)
			candidate = defaultAlias
		}
		if used[candidate] {
			suggested := nextUniqueName(candidate, used)
			fmt.Printf("错误：名称 \"%s\" 已被此账号中的另一台设备使用。\n", candidate)
			fmt.Printf("  请重新输入唯一名称（回车使用 \"%s\"）：", suggested)
			defaultAlias = suggested
			continue
		}
		alias = candidate
		break
	}
	if alias == "" {
		alias = defaultAlias
	}
	if alias != "" {
		cfg.SetDeviceAlias(alias, deviceID)
	}
	if verified && verifiedKey != "" {
		cfg.SetDeviceKey(deviceID, verifiedKey)
	}
	if err := cfg.Save(); err != nil {
		log.Warn("failed to save ~/.vialync/config.yaml", zap.Error(err))
	}

	// Account-level trust: persist the verified plaintext Key to the CP so other machines of the same
	// account can connect with zero config (old agents also benefit).
	if verified && verifiedKey != "" {
		bs.provisionKey(deviceID, verifiedKey)
	}
	// Account-level name: persist the connection name decided at bind time to the CP, so it is uniform,
	// unique, and pullable across devices.
	bs.provisionAlias(deviceID, alias)

	// write ~/.ssh/config (no User line; the username is given as user@name at connection time).
	// Both the name and the device-code Host entries are written, so the device stays reachable by either.
	if err := writeDeviceSSHHosts(alias, deviceID); err != nil {
		log.Warn("failed to write ~/.ssh/config", zap.Error(err))
		return
	}
	fmt.Printf("已写入 ~/.ssh/config：\n  Host %s\n      HostName %s\n      ProxyCommand vialync ssh %s\n",
		alias, deviceID, alias)
	if alias != deviceID {
		fmt.Printf("  Host %s\n      HostName %s\n      ProxyCommand vialync ssh %s\n",
			deviceID, deviceID, deviceID)
	}
	if !verified {
		fmt.Println("注意：本次未验证临时密码；首次连接时请使用 `vialync ssh --key <key> <name>` 或设置环境变量 VIALYNC_ACCESS_KEY。连接成功后密钥会自动保存，之后便无需再次提供。")
	}

	// only after the whole flow (optional verification, name set, SSH config written) succeeds do we announce binding complete
	fmt.Printf("\n设备 %s 现已绑定到你的账号\n", FormatDeviceID(deviceID))
	if deviceName != "" {
		fmt.Printf("目标主机名：%s\n", deviceName)
	}
	fmt.Printf("现在可以连接：ssh <user>@%s\n", alias)
	if alias != deviceID {
		fmt.Printf("  或使用设备识别码：ssh <user>@%s\n", deviceID)
	}
}

func readLine(r *bufio.Reader) string {
	line, err := r.ReadString('\n')
	if err != nil && line == "" {
		return ""
	}
	return strings.TrimRight(line, "\r\n")
}

// requestBindStep sends one bind-delegation IPC request to the local link daemon and reads the single reply. It
// mirrors requestRead (link_read.go): ensure the daemon, dial its loopback IPC, authenticate with the token, send
// the request, read the reply. Returns the reply plus a non-nil error when the daemon rejected the operation.
func requestBindStep(kind string, req ipcRequest) (ipcReply, error) {
	info, err := ensureLinkDaemon()
	if err != nil {
		return ipcReply{}, wrapDaemonUnavailable(err)
	}
	ipcConn, err := dialLinkIPC(info)
	if err != nil {
		return ipcReply{}, fmt.Errorf("连接守护进程不可达：%w", err)
	}
	defer ipcConn.Close()
	req.T = kind
	req.Token = info.Token
	if err := json.NewEncoder(ipcConn).Encode(req); err != nil {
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

// runBindDelegate is the delegated render of `vialync bind` for a non-root controller on a system-mode host. The
// daemon performs the CP/`bindDevice`/provision and persists alias+key into the root config (bindinfo/bindcommit);
// this side keeps the interactive Access-Key and device-name prompts plus the user-level ~/.ssh/config write.
func runBindDelegate(cmd *cobra.Command, args []string) {
	deviceID := NormalizeDeviceID(args[0])

	// 1. Ask the daemon for existing/default alias + the account's used-name set (also lets it reject binding our own
	// device). A not-logged-in error is surfaced with the standard login guidance.
	info, ierr := requestBindStep("bindinfo", ipcRequest{Device: deviceID})
	if ierr != nil {
		if strings.Contains(strings.ToLower(ierr.Error()), "not logged in") || strings.Contains(ierr.Error(), "未登录") {
			loginRequired(nil, "vialync bind")
		}
		failf("绑定：%v", ierr)
	}
	defaultAlias := info.Alias
	if defaultAlias == "" {
		defaultAlias = FormatDeviceID(deviceID)
	}
	used := map[string]bool{}
	if info.Used != "" {
		_ = json.Unmarshal([]byte(info.Used), &used)
	}

	reader := bufio.NewReader(os.Stdin)

	// 2. Key-free online pre-check: is the target device known & online on the CP? If it is offline or
	//    not found, no Access Key will ever verify, so tell the user and stop BEFORE making them type a key.
	//    Non-offline failures (transient/CP) are ignored here and surface at the actual bind below.
	if _, onerr := requestBindStep("bindonline", ipcRequest{Device: deviceID}); onerr != nil && isOfflineOrNotFound(onerr.Error()) {
		fmt.Printf("设备 %s 离线或未找到，因此无法绑定。\n", FormatDeviceID(deviceID))
		fmt.Println("请在目标上启动代理（`vialync up`）并确认其已注册，然后重新运行此命令。")
		return
	}

	// 3. Collect AND verify the Access Key BEFORE asking for a name. A wrong key is rejected here (up to
	//    3 tries) via the daemon's KEY_VERIFY, so the user never gets halfway through naming only to be
	//    bounced back to the key prompt. An empty key skips verification (the device is still bound; the
	//    key is captured on first connection). Mirrors a standalone bind's promptAndVerifyAccessKey.
	fmt.Println()
	fmt.Println("—— 验证临时密码（可选；按回车跳过）——")
	verified := false
	key := ""
	for attempt := 0; ; attempt++ {
		fmt.Print("临时密码（在目标上运行 `vialync status` 查看；回车跳过验证）：")
		key = strings.TrimSpace(readLine(reader))
		if key == "" {
			break // skip verification
		}
		if _, kerr := requestBindStep("bindkey", ipcRequest{Device: deviceID, AccessKey: key}); kerr != nil {
			// Device-side problem, not a key problem: the target is offline / not found on the CP, so no
			// Access Key will ever verify. Re-entering the key is futile — tell the user and stop instead
			// of burning their time on up-to-3 pointless prompts.
			if isOfflineOrNotFound(kerr.Error()) {
				fmt.Printf("设备 %s 离线或未找到，因此无法验证其临时密码。\n", FormatDeviceID(deviceID))
				fmt.Println("请在目标上启动代理（`vialync up`）并确认其已注册，然后重新运行此命令。")
				return
			}
			// A wrong/stale key (or a device already enrolled by another account whose key this account
			// cannot validate) is re-prompted, then abandoned with a clear message. A fixed-password-only
			// device has no temporary password at all, so stop asking and explain the working path.
			if cperr.CodeOf(kerr.Error()) == cperr.CredTempDisabled {
				fmt.Println("该设备已设置为仅固定密码连接，临时密码（临时密码）不可用。")
				fmt.Println("已跳过密钥验证；连接时请使用固定密码：vialync ssh -p <user>@<名称>")
				break
			}
			fmt.Printf("验证失败：%v\n", kerr)
			if attempt < 2 {
				fmt.Println("请重新输入，或按回车跳过（首次连接时可用 --key 或环境变量）。")
				continue
			}
			fmt.Println("连续 3 次验证失败。")
			fmt.Println("设备未绑定，也未写入任何内容。")
			return
		}
		verified = true
		break
	}

	// 3. Prompt for the device name with account-uniqueness checks (client-side, using the Used set
	//    from bindinfo). The key was already verified above, so the name is only ever asked once.
	alias := promptBindNameFromUsed(reader, defaultAlias, used, deviceID)

	// 4. Bind via the daemon. The key was verified in step 2 (or deliberately skipped), so bindcommit does
	//    not run the user through another key prompt; it binds and provisions alias+key in one go.
	var deviceName string
	rep, cerr := requestBindStep("bindcommit", ipcRequest{Device: deviceID, AccessKey: key, Alias: alias})
	if cerr != nil {
		// Unexpected after a successful keyverify (or a skipped key); a genuine bind/commit failure.
		failf("绑定失败：%v", cerr)
	}
	deviceName = rep.Msg

	// 5. Write the user-level ~/.ssh/config (both the name and the device-code Host entries).
	if err := writeDeviceSSHHosts(alias, deviceID); err != nil {
		failf("绑定成功，但写入 ~/.ssh/config 失败：%v", err)
	}
	fmt.Printf("已写入 ~/.ssh/config：\n  Host %s\n      HostName %s\n      ProxyCommand vialync ssh %s\n",
		alias, deviceID, alias)
	if alias != deviceID {
		fmt.Printf("  Host %s\n      HostName %s\n      ProxyCommand vialync ssh %s\n",
			deviceID, deviceID, deviceID)
	}
	if !verified {
		fmt.Println("注意：本次未验证临时密码；首次连接时请使用 `vialync ssh --key <key> <name>` 或设置环境变量 VIALYNC_ACCESS_KEY。连接成功后密钥会自动保存，之后便无需再次提供。")
	}

	fmt.Printf("\n设备 %s 现已绑定到你的账号\n", FormatDeviceID(deviceID))
	if deviceName != "" {
		fmt.Printf("目标主机名：%s\n", deviceName)
	}
	fmt.Printf("现在可以连接：ssh <user>@%s\n", alias)
	if alias != deviceID {
		fmt.Printf("  或使用设备识别码：ssh <user>@%s\n", deviceID)
	}
}

// promptBindNameFromUsed interactively picks the device's connection name, validating uniqueness against the given
// account-used-names set (mirrors finalizeBind's prompt). Returns "" only if no alias could be chosen (rare).
func promptBindNameFromUsed(reader *bufio.Reader, defaultAlias string, used map[string]bool, deviceID string) string {
	deviceID = FormatDeviceID(deviceID)
	fmt.Println()
	fmt.Println("—— 为此设备设置名称 ——")
	if defaultAlias == "" {
		defaultAlias = deviceID
	}
	alias := ""
	for attempt := 0; attempt < 3; attempt++ {
		fmt.Printf("名称（回车使用默认值 \"%s\"）：", defaultAlias)
		candidate := strings.TrimSpace(readLine(reader))
		if candidate == "" {
			candidate = defaultAlias
		}
		if !validSSHAlias(candidate) {
			fmt.Printf("名称无效（不允许空格/通配符），改用默认值 \"%s\"\n", defaultAlias)
			candidate = defaultAlias
		}
		if used[candidate] {
			suggested := nextUniqueName(candidate, used)
			fmt.Printf("错误：名称 \"%s\" 已被此账号中的另一台设备使用。\n", candidate)
			fmt.Printf("  请重新输入唯一名称（回车使用 \"%s\"）：", suggested)
			defaultAlias = suggested
			continue
		}
		alias = candidate
		break
	}
	if alias == "" {
		alias = defaultAlias
	}
	return alias
}

func validSSHAlias(s string) bool {
	// Same whitelist as safeProxyDevice, so an alias that passes the interactive check is not rejected
	// again when written to ~/.ssh/config.
	return safeProxyDevice(s) != ""
}

// sshConfigUserHome returns the home of the user who actually invoked the CLI. On a root-managed (Linux
// system-level) host, read commands like `vialync devices`/`login` re-exec via sudo when the config is
// root-only, so os.UserHomeDir() there resolves to /root — yet ssh aliases must land in the INVOKING user's
// ~/.ssh/config (not root's), and be owned by that user. sudo sets SUDO_USER to the caller, so resolve that
// user's home when present (and the caller is not already root); otherwise fall back to os.UserHomeDir().
// This keeps per-user ssh config distinct from the root-owned machine config/identity under /var/lib/vialync.
func sshConfigUserHome() (string, error) {
	if du := strings.TrimSpace(os.Getenv("SUDO_USER")); du != "" && du != "root" {
		if u, err := user.Lookup(du); err == nil && u.HomeDir != "" {
			return u.HomeDir, nil
		}
	}
	return os.UserHomeDir()
}

func sshConfigPath() (string, error) {
	home, err := sshConfigUserHome()
	if err != nil {
		return "", fmt.Errorf("获取用户主目录：%w", err)
	}
	return filepath.Join(home, ".ssh", "config"), nil
}

// chownSSHConfigToInvoker restores user ownership of the just-written ssh config (and its .ssh dir). When a
// root-managed command wrote the invoking user's ~/.ssh/config while running as root (via sudo), the file
// lands root:root 0600 and the user can no longer read/write their own config — the "system handled my user
// config" bug. sudo stdouts io.Copy to the file is done; here we chown back to SUDO_USER (best-effort; no
// effect when not elevated or no SUDO_USER).
func chownSSHConfigToInvoker(path string) {
	du := strings.TrimSpace(os.Getenv("SUDO_USER"))
	if du == "" || du == "root" || os.Geteuid() != 0 {
		return
	}
	u, err := user.Lookup(du)
	if err != nil {
		return
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	_ = os.Chown(filepath.Dir(path), uid, gid) // ~/.ssh (was MkdirAll 0700 by root, blocking traversal)
	_ = os.Chown(path, uid, gid)
}

func mustSSHConfigPath() string {
	p, err := sshConfigPath()
	if err != nil {
		return ""
	}
	return p
}

// atomicWriteSSHConfig writes the ssh config atomically (temp + rename): a crash mid-write must never leave
// ~/.ssh/config truncated/corrupt, which would break every `ssh` on the machine. P2-43.
func atomicWriteSSHConfig(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".ssh-config-*")
	if err != nil {
		return fmt.Errorf("创建临时 ssh 配置：%w", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("写入临时 ssh 配置：%w", err)
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("设置临时 ssh 配置权限：%w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("关闭临时 ssh 配置：%w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("重命名 ssh 配置：%w", err)
	}
	chownSSHConfigToInvoker(path) // an elevated (sudo) run must not leave the user's ~/.ssh/config root-owned
	return nil
}

// writeSSHHost writes/updates a Host section in ~/.ssh/config.
// Replaces the whole block if an alias with the same name exists, otherwise appends to the end of the file.
// No User line — the login username is always given as `ssh user@<alias>` at connection time.
// ProxyCommand uses the bare command `vialync ssh <alias>`, assuming vialync is on PATH
func writeSSHHost(alias, deviceID string) error {
	// The Host name and HostName are both written into ~/.ssh/config and parsed by ssh; ProxyCommand
	// also invokes `vialync ssh <alias>` through a shell. Malicious characters (space / semicolon /
	// backtick / newline, etc.) would pollute the config or inject commands, so both are whitelist-validated
	// before being written (P0-5).
	if safeProxyDevice(alias) == "" {
		return fmt.Errorf("无效的 ssh Host 名称：%q", alias)
	}
	if safeProxyDevice(deviceID) == "" {
		return fmt.Errorf("无效的 HostName：%q", deviceID)
	}
	path, err := sshConfigPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("创建 ~/.ssh 失败：%w", err)
	}

	// HostKeyAlias pins the host key to ONE stable name (the alias), set BEFORE ProxyCommand. With HostKeyAlias
	// set, OpenSSH disables its per-IP CheckHostIP recording: the same device key is no longer stored under every
	// ephemeral relay/source IP, which is what used to make ~/.ssh/known_hosts accumulate one line per route and
	// re-prompt "authenticity of host <ip> can't be established?" on each new IP.
	block := fmt.Sprintf("Host %s\n    HostName %s\n    HostKeyAlias %s\n    ProxyCommand vialync ssh %s\n",
		alias, deviceID, alias, alias)

	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("读取 ssh 配置：%w", err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		// file doesn't exist or is empty: write directly
		return atomicWriteSSHConfig(path, []byte(block), 0600)
	}

	// normalize newlines, locate existing Host sections line by line
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	var hostIdx []int
	for i, ln := range lines {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(strings.ToLower(t), "host ") {
			hostIdx = append(hostIdx, i)
		}
	}

	// find the Host section with the same alias
	foundIdx := -1
	for _, idx := range hostIdx {
		fields := strings.Fields(strings.ToLower(lines[idx]))
		matched := false
		for _, name := range fields[1:] {
			if name == strings.ToLower(alias) {
				matched = true
				break
			}
		}
		if matched {
			foundIdx = idx
			break
		}
	}

	if foundIdx >= 0 {
		// same-alias section exists: replace from that Host line up to the next Host line
		end := len(lines)
		for _, idx := range hostIdx {
			if idx > foundIdx {
				end = idx
				break
			}
		}
		prefix := lines[:foundIdx]
		suffix := lines[end:]
		// (P3-64) block carries a trailing '\n' (it is also written standalone for an empty file), so trim it
		// here before joining: strings.Join inserts its own '\n' separators, and keeping block's trailing '\n'
		// would double up into a stray blank line between the replaced section and the next Host block.
		merged := append(prefix, strings.TrimSuffix(block, "\n"))
		merged = append(merged, suffix...)
		return atomicWriteSSHConfig(path, []byte(strings.Join(merged, "\n")), 0600)
	}

	// no same-alias section found: append to the end
	appended := strings.TrimRight(string(data), "\n") + "\n\n" + block
	return atomicWriteSSHConfig(path, []byte(appended), 0600)
}

// writeDeviceSSHHosts writes BOTH ~/.ssh/config Host entries for a device so it stays reachable by its device
// name AND by its identity code, regardless of whether/when the user renamed it:
//   - `Host <alias>`     → ProxyCommand `vialync ssh <alias>`
//   - `Host <deviceID>`  → ProxyCommand `vialync ssh <deviceID>`  (the device code; skipped when it equals the name)
//
// A user who forgets they renamed a device can still `ssh user@<code>`; also, a device with no custom name
// stays reachable by its code. writeSSHHost emits one block; this calls it for both identifiers.
func writeDeviceSSHHosts(alias, deviceID string) error {
	if err := writeSSHHost(alias, deviceID); err != nil {
		return err
	}
	if alias != deviceID {
		if err := writeSSHHost(deviceID, deviceID); err != nil {
			return err
		}
	}
	// ~/.ssh/known_hosts cleanup: previous versions (and direct LAN/Tailscale/relay reaches) recorded the same
	// device host key under many IPs. Dedupe by key value (safe: identical key == the same server) so the file
	// keeps one canonical line per identity instead of growing unboundedly. Best-effort — a failure to clean it
	// is never fatal to the bind itself.
	_ = dedupeKnownHostsByKey()
	return nil
}

// syncSSHConfigFromDevices writes ~/.ssh/config Host entries for every device in the account list (canonical name
// plus identity code) after pruning stale vialync blocks, and returns the number of failed writes (0 = fully
// synced). It is the ONE implementation shared by two callers:
//   - the in-process path (reconcileDeviceList), running as the invoking user on a standalone host;
//   - the delegate CLI path, which receives the account device list over IPC because the root link daemon cannot
//     write the INVOKING user's ~/.ssh/config — it would resolve to /root and silently do nothing for the user.
//
// Including merely-authorized devices here is what makes them appear in the user's ssh config at all: unlike
// owned/bound devices they have no `bind` step, so this sync is their only writer.
func syncSSHConfigFromDevices(devices []*pb.DeviceInfo) int {
	authCanon := make(map[string]string, len(devices))
	nameCount := make(map[string]int, len(devices))
	for _, d := range devices {
		if d.DeviceId == "" {
			continue
		}
		if c := deviceCanonicalName(d.Alias, d.DeviceName); c != "" {
			authCanon[d.DeviceId] = c
			nameCount[c]++
		}
	}
	// A name mapping to MORE THAN ONE device is ambiguous: `ssh user@<name>` cannot tell them apart and two
	// `Host <name>` blocks would shadow each other, so such devices get only their identity-code entry.
	collideNames := make(map[string]bool)
	for name, n := range nameCount {
		if n > 1 {
			collideNames[name] = true
		}
	}
	dedupSSHHosts(mustSSHConfigPath(), authCanon)
	failures := 0
	for _, d := range devices {
		name := deviceCanonicalName(d.Alias, d.DeviceName)
		if name == "" {
			continue
		}
		if collideNames[name] {
			if err := writeSSHHost(d.DeviceId, d.DeviceId); err != nil {
				failures++
				log.Debug("sync ~/.ssh/config failed", zap.String("id", d.DeviceId), zap.Error(err))
			}
			continue
		}
		if err := writeDeviceSSHHosts(name, d.DeviceId); err != nil {
			failures++
			log.Debug("sync ~/.ssh/config failed", zap.String("name", name), zap.Error(err))
		}
	}
	return failures
}

// dedupeKnownHostsByKey rewrites ~/.ssh/known_hosts keeping only the first line per unique host key
// (the key type + base64 blob). Every line sharing a key blob identifies the same server, so collapsing them is
// safe — it drops the per-route IP duplicates vialync used to accumulate (each relay/source IP recorded the
// device key once) while leaving unrelated hosts (github.com, etc., which have their own distinct keys) untouched.
// Hashed (|1|addr|hash) and plain forms are distinct lines; both survive, but all plain lines that carry the same
// key collapse to one. Best-effort: any read/parse failure leaves the file unmodified.
func dedupeKnownHostsByKey() error {
	home, err := sshConfigUserHome()
	if err != nil {
		return err
	}
	path := filepath.Join(home, ".ssh", "known_hosts")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	seen := make(map[string]bool)
	var out []string
	for _, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			out = append(out, ln)
			continue
		}
		fields := strings.Fields(ln)
		if len(fields) < 3 {
			out = append(out, ln)
			continue
		}
		key := fields[1] + " " + fields[2] // key-type + base64 blob; trailing comment is elided
		if seen[key] {
			continue // duplicate of an earlier already-kept identity → drop
		}
		seen[key] = true
		out = append(out, ln)
	}
	joined := strings.Join(out, "\n")
	if joined == string(data) {
		return nil
	}
	return atomicWriteSSHConfig(path, []byte(joined), 0600)
}

// removeVialyncSSHHostsIn removes every vialync-written Host block from the ssh config at path — that is, any
// block whose ProxyCommand runs `vialync ssh`. Called at uninstall: once the binary is gone these entries are
// dead (`ssh user@<alias>` would hang invoking a missing `vialync`), and keeping them reads as leftover junk.
// Non-vialync entries are always preserved. Returns the number of blocks removed; a missing/unreadable file
// returns 0.
func removeVialyncSSHHostsIn(path string) int {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	var out []string
	removed := 0
	i := 0
	for i < len(lines) {
		if !isSSHHostLine(lines[i]) {
			out = append(out, lines[i])
			i++
			continue
		}
		// gather this Host block
		j := i
		content := []string{}
		for j < len(lines) {
			if j != i && isSSHHostLine(lines[j]) {
				break
			}
			content = append(content, lines[j])
			j++
		}
		if isVialyncSSHBlock(content) != "" {
			removed++
			// drop the block and tidy the blank line that usually precedes it
			for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
				out = out[:len(out)-1]
			}
		} else {
			out = append(out, content...)
		}
		i = j
	}
	if removed > 0 {
		_ = atomicWriteSSHConfig(path, []byte(strings.Join(out, "\n")), 0600)
	}
	return removed
}

func isSSHHostLine(line string) bool {
	t := strings.TrimSpace(line)
	if len(t) < 5 {
		return false
	}
	return (t[0] == 'H' || t[0] == 'h') &&
		(t[1] == 'o' || t[1] == 'O') &&
		(t[2] == 's' || t[2] == 'S') &&
		(t[3] == 't' || t[3] == 'T') &&
		(t[4] == ' ' || t[4] == '\t')
}

// isVialyncSSHBlock reports whether a Host block was written by vialync: it must both carry a ProxyCommand
// that actually invokes `vialync ssh` AND have a HostName that is a valid device code. Returns the device code.
func isVialyncSSHBlock(content []string) (deviceID string) {
	proxyIsVialync := false
	for _, ln := range content {
		lt := strings.TrimSpace(ln)
		low := strings.ToLower(lt)
		if strings.HasPrefix(low, "proxycommand ") {
			rest := strings.TrimSpace(lt[len("proxycommand "):])
			lowRest := strings.ToLower(rest)
			if lowRest == "vialync ssh" || strings.HasPrefix(lowRest, "vialync ssh ") {
				proxyIsVialync = true
			}
		} else if strings.HasPrefix(low, "hostname ") {
			deviceID = strings.TrimSpace(lt[len("hostname "):])
		}
	}
	// P2-15: previously any block merely *containing* the text "vialync ssh" was treated as managed, so a
	// user's own Host block that mentioned it (or that used a real hostname/IP rather than a device code)
	// could be silently deleted by dedupSSHHosts. Require an exact ProxyCommand invocation AND a valid device
	// code; anything else is left untouched.
	if !proxyIsVialync || !isDeviceCode(deviceID) {
		return ""
	}
	return deviceID
}

// isDeviceCode reports whether s is a plausible vialync device code: 9 characters of [A-Za-z0-9].
// Device codes are base-encoded machine identities (e.g. TESTCODE1), so a hostname/IP/label is excluded.
func isDeviceCode(s string) bool {
	if len(s) != 9 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// dedupSSHHosts normalizes vialync-managed Host blocks in ~/.ssh/config:
//   - drops entries whose HostName deviceID is no longer on the account (stale),
//   - keeps at most ONE entry per device — the one whose alias equals the device's cloud NAME
//     (canonical name), removing leftover aliases from repeated binds to the same device.
//
// Non-vialync entries are always preserved. Called before re-syncing cloud entries, so each device
func dedupSSHHosts(path string, canonicalName map[string]string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return // missing/unreadable config: nothing to do
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")

	var out []string
	i := 0
	for i < len(lines) {
		if !isSSHHostLine(lines[i]) {
			out = append(out, lines[i])
			i++
			continue
		}
		// gather this Host block
		j := i
		content := []string{}
		for j < len(lines) {
			if j != i && isSSHHostLine(lines[j]) {
				break
			}
			content = append(content, lines[j])
			j++
		}
		// decide whether to keep/drop this block
		alias := sshHostAlias(lines[i])
		devID := isVialyncSSHBlock(content)
		drop := false
		if devID != "" {
			canon, ok := canonicalName[devID]
			if !ok {
				drop = true // device no longer on this account → stale
			} else if alias != "" && alias != canon && alias != devID {
				drop = true // keep only the cloud name and the device code (identity) entries; drop other stale alias blocks
			}
		}
		if !drop {
			out = append(out, content...)
		} else {
			// drop the block and tidy the blank line that usually precedes the next block
			for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
				out = out[:len(out)-1]
			}
		}
		i = j
	}

	// only rewrite when something was actually removed
	if len(out) != len(lines) {
		_ = atomicWriteSSHConfig(path, []byte(strings.Join(out, "\n")), 0600)
	}
}

func sshHostAlias(line string) string {
	t := strings.TrimSpace(line)
	if len(t) < 5 {
		return ""
	}
	fields := strings.Fields(t[5:])
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// bindSession reuses ONE authenticated Control Plane connection across the several sequential CP requests
// of a bind (verify key / bind device / fetch existing alias / provision key & alias), collapsing what used
// to be 4-5 independent dial+handshake round-trips into one (P3-51). Requests on the connection are strictly
// sequential (write→read each), matching how the CP serves them in order.
// bindCPStepTimeout bounds one bind Control Plane request/reply round-trip (bindinfo/
// bindcommit), so an unresponsive CP — e.g. a KEY_VERIFY online check against an offline
// peer — times out in the daemon instead of blocking the bind handler forever. The client's
// own pipe read deadline (ipcReadTimeout) is a secondary backstop on the CLI side.
const bindCPStepTimeout = 30 * time.Second

type bindSession struct {
	conn *transport.SecureConn
}

// newBindSession dials the Control Plane and authenticates the session identity in a single step,
// returning a session ready for requests (and closed on error, so a leaking conn is never left behind).
func newBindSession(ctx context.Context, cpAddr string, cfg *config.Config) (*bindSession, error) {
	// The Windows SYSTEM link service builds the daemon with a bare, never-Executed cobra root command
	// (newRootCommandForService), so d.cmd.Context() there returns a nil context. context.WithTimeout on a
	// nil ctx panics, which is exactly what crashed (or was swallowed-and-deprived-of-reply) the bindinfo
	// handler under the service. Fall back to Background so we always have a valid base to bound.
	if ctx == nil {
		ctx = context.Background()
	}
	// Bound the whole dial + authenticate with one explicit budget. The link daemon (esp. the Windows
	// SYSTEM service) passes its long-lived context, which carries no deadline: transport.Dial sets per-
	// attempt QUIC/TCP timeouts, but a black-holed/half-open path can still stall well past them inside
	// quic.DialAddr/OpenStreamSync (or the Noise handshake, which has its own 20s cap). A single deadline
	// here guarantees the daemon's bind handler fails fast instead of blocking forever.
	dctx, cancel := context.WithTimeout(ctx, bindCPStepTimeout)
	defer cancel()
	conn, err := transport.Dial(dctx, cpAddr, transport.GenerateClientTLSConfig())
	if err != nil {
		return nil, fmt.Errorf("连接控制平面：%w", err)
	}
	defer func() {
		if err != nil {
			conn.Close()
		}
	}()
	// The Control Plane dial + AUTH_TOKEN handshake is ALSO a plain blocking read (no per-step
	// deadline in authenticate), so bound it here: an unresponsive CP (e.g. a KEY_VERIFY online
	// check against an offline peer happening right after) must fail fast, not block the daemon's
	// bind handler past the roundTrip timeout. The same per-step budget is used for requests.
	clear := conn.SetReadDeadline(bindCPStepTimeout)
	_, aerr := authenticate(conn, cfg)
	clear()
	if aerr != nil {
		if isNotLoggedIn(aerr) {
			loginRequired(cfg, "vialync bind")
		}
		return nil, aerr
	}
	return &bindSession{conn: conn}, nil
}

func (bs *bindSession) close() { bs.conn.Close() }

// roundTrip sends one request and reads+unmarshals its ack on the shared connection.
func (bs *bindSession) roundTrip(msg pb.MessageType, req proto.Message, ackOut proto.Message) error {
	if err := wire.WriteMessage(bs.conn, wire.NewEnvelope(msg, req)); err != nil {
		return err
	}
	// Bound the reply wait per-request so an unresponsive Control Plane (e.g. a KEY_VERIFY
	// online check against an offline peer) fails fast instead of blocking the daemon's
	// bind handler indefinitely. SetReadDeadline is honored on TCP and QUIC streams.
	clear := bs.conn.SetReadDeadline(bindCPStepTimeout)
	defer clear()
	var env pb.Envelope
	if err := wire.ReadMessage(bs.conn, &env); err != nil {
		if os.IsTimeout(err) {
			return fmt.Errorf("控制平面响应过慢：%w", err)
		}
		return err
	}
	return proto.Unmarshal(env.Payload, ackOut)
}

// onlineCheck does a key-free presence/online check for deviceID against the CP (KEY_VERIFY with no
// AccessKey), so `vialync bind` can tell the user the target is offline/not found BEFORE they enter an
// Access Key — no point asking for a key against an unreachable device. The CP serves key-free checks only
// to authenticated sessions.
func (bs *bindSession) onlineCheck(deviceID string) error {
	var ack pb.KeyVerifyAck
	if err := bs.roundTrip(pb.MessageType_KEY_VERIFY, &pb.KeyVerify{DeviceId: deviceID}, &ack); err != nil {
		return err
	}
	if !ack.Success {
		return fmt.Errorf("%s", ack.Error)
	}
	return nil
}

// verifyKey checks the Access Key is valid and the target device is online via the CP's lightweight
// KEY_VERIFY (Key-hash verification + online check only; no hole punching, no audit record).
func (bs *bindSession) verifyKey(deviceID, accessKey string) error {
	var ack pb.KeyVerifyAck
	if err := bs.roundTrip(pb.MessageType_KEY_VERIFY, &pb.KeyVerify{DeviceId: deviceID, AccessKey: accessKey}, &ack); err != nil {
		return err
	}
	if !ack.Success {
		return fmt.Errorf("临时密码验证失败：%s", ack.Error)
	}
	return nil
}

// bindDevice binds the (possibly dashed) device code to the account; returns the controlled end's hostname.
func (bs *bindSession) bindDevice(deviceID string, autoBind bool) (string, error) {
	return bs.bindDeviceReq(&pb.BindDevice{DeviceId: NormalizeDeviceID(deviceID), AutoBind: autoBind})
}

// bindDeviceReq sends one BIND_DEVICE request on this session; auto-bind callers attach the device signature proof.
func (bs *bindSession) bindDeviceReq(req *pb.BindDevice) (string, error) {
	var ack pb.BindDeviceAck
	if err := bs.roundTrip(pb.MessageType_BIND_DEVICE, req, &ack); err != nil {
		return "", err
	}
	if !ack.Success {
		return "", fmt.Errorf("%s", ack.Error)
	}
	return ack.DeviceName, nil
}

// existingAlias returns the device's current account-level alias ("" when unset or unreachable), used as
// the default name when binding, so a previously chosen friendly name is reused.
func (bs *bindSession) existingAlias(deviceID string) string {
	var list pb.DeviceList
	if err := bs.roundTrip(pb.MessageType_LIST_DEVICES, &pb.ListDevicesRequest{}, &list); err != nil {
		return ""
	}
	for _, d := range list.Devices {
		if d.DeviceId == deviceID {
			return d.Alias
		}
	}
	return ""
}

// accountUsedNames returns the set of account-level effective names (alias || hostname) of all devices EXCEPT
// deviceID, via the shared bind session. Used to validate that a name chosen at bind/login is unique.
func accountUsedNames(bs *bindSession, exceptDeviceID string) (map[string]bool, *pb.DeviceList) {
	var list pb.DeviceList
	if err := bs.roundTrip(pb.MessageType_LIST_DEVICES, &pb.ListDevicesRequest{}, &list); err != nil {
		return nil, nil
	}
	byID, _ := accountEffectiveNames(&list)
	used := make(map[string]bool, len(byID))
	for id, n := range byID {
		if id == exceptDeviceID {
			continue
		}
		used[n] = true
	}
	return used, &list
}

// provisionKey persists the bind-verified plaintext Access Key to the Control Plane (KEY_PROVISION) so other
// machines of the account can connect with zero config. Best-effort: silent on failure (local use keeps working).
func (bs *bindSession) provisionKey(deviceID, accessKey string) {
	if deviceID == "" || accessKey == "" {
		return
	}
	var ack pb.KeyProvisionAck
	if err := bs.roundTrip(pb.MessageType_KEY_PROVISION, &pb.KeyProvision{DeviceId: deviceID, AccessKey: accessKey}, &ack); err == nil && cliVerbose {
		if ack.Success {
			statusf("已将此设备的临时密码同步到控制平面，以便跨设备访问。")
		} else {
			statusf("注意：无法将临时密码同步到控制平面：%s", ack.Error)
		}
	}
}

// provisionAlias persists the account-level alias chosen during bind to the Control Plane. Best-effort: the
// alias is already stored locally and written to ~/.ssh/config, and the CP's uniqueness check is the backstop;
// a rejection (e.g. the name is already used by another device) is surfaced in verbose mode so the local/remote
// state never diverges silently.
func (bs *bindSession) provisionAlias(deviceID, alias string) {
	if deviceID == "" {
		return
	}
	var ack pb.AliasSetAck
	err := bs.roundTrip(pb.MessageType_DEVICE_ALIAS_SET, &pb.AliasSet{DeviceId: NormalizeDeviceID(deviceID), Alias: alias}, &ack)
	if cliVerbose && err != nil {
		statusf("注意：无法将设备名保存到控制平面：%v", err)
	} else if cliVerbose && !ack.Success {
		statusf("注意：控制平面拒绝了设备名 %q：%s", alias, ack.Error)
	}
}

// bindDevice dials a dedicated Control Plane connection for a single BIND_DEVICE (used by the agent's
// caller-side auto-bind on startup/login, which is a one-shot op — no need to reuse the interactive session).
func bindDevice(cpAddr, deviceID string, autoBind bool) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cfg, err := config.Load()
	if err != nil {
		return "", err
	}
	bs, err := newBindSession(ctx, cpAddr, cfg)
	if err != nil {
		return "", err
	}
	defer bs.close()
	req := &pb.BindDevice{DeviceId: NormalizeDeviceID(deviceID), AutoBind: autoBind}
	if autoBind {
		// The CP accepts an auto-bind from the device's own registered link or with a signature made by this
		// device's pinned signing key. This one-shot session is not the device link, so attach the signed proof.
		// The shared Temporary Access Key is deliberately NOT used as ownership proof.
		pub, signedAt, sig, perr := agent.SignAutoBindProof(req.DeviceId, cfg.Email)
		if perr != nil {
			// An already-owned device can still re-assert without the signature (server-side deviceOwnedBy);
			// log and let the CP decide so existing devices keep working if the proof cannot be produced.
			log.Warn("auto-bind signing proof unavailable; attempting unsigned re-assert", zap.Error(perr))
		} else {
			req.SigningPubkey = pub
			req.AccountEmail = strings.ToLower(strings.TrimSpace(cfg.Email))
			req.SignedAt = signedAt
			req.Signature = sig
		}
	}
	return bs.bindDeviceReq(req)
}

func newUnbindCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "unbind <device-id>",
		Short: "解绑设备（仅限手动绑定的设备）",
		Long: "将指定设备（设备识别码或名称）从你的账号中解绑。\n" +
			"只有\"手动绑定\"的设备才能解绑；由代理自动绑定的设备（你自己账号的设备）\n" +
			"无法在此解绑 — 请在该设备上运行 `vialync logout`，或通过 Web 设备管理器移除。\n" +
			"请先登录：`vialync login`",
		Args: cobra.ExactArgs(1),
		Run:  runUnbind,
	}
	cmd.Flags().String("cp", "", "控制平面地址（默认：从配置文件读取）")
	return cmd
}

func runUnbind(cmd *cobra.Command, args []string) {
	// Persists the device-map change into machine config; non-admin writers re-run elevated on Windows (P2-44).
	elevateMachineWrite()

	cfg, err := config.Load()
	if err != nil {
		failf("加载配置：%v", err)
	}
	cpAddr, _ := cmd.Flags().GetString("cp")
	cpAddr = pickControlPlaneAddr(cmd.Context(), cfg, cpAddr)

	// resolve the device alias (devices mapping in the config), also accepting dashed device codes;
	// unknown names are resolved through the CP so unbind accepts a device name/ID from the device list
	deviceID, err := resolveDeviceID(cmd, cfg, args[0])
	if err != nil {
		failf("%v", err)
	}

	conn, err := transport.Dial(cmd.Context(), cpAddr, transport.GenerateClientTLSConfig())
	if err != nil {
		log.Fatal("connect to control plane", zap.Error(err))
	}
	defer conn.Close()

	// establish the session identity (guide to login/registration if not logged in)
	if _, err := authenticate(conn, cfg); err != nil {
		if isNotLoggedIn(err) {
			loginRequired(cfg, "vialync unbind")
		}
		log.Fatal("auth failed", zap.Error(err))
	}

	req := &pb.UnbindDevice{DeviceId: deviceID}
	if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_UNBIND_DEVICE, req)); err != nil {
		log.Fatal("send unbind request", zap.Error(err))
	}

	var env pb.Envelope
	if err := wire.ReadMessage(conn, &env); err != nil {
		log.Fatal("read unbind ack", zap.Error(err))
	}
	var ack pb.UnbindDeviceAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		log.Fatal("unmarshal unbind ack", zap.Error(err))
	}
	if !ack.Success {
		log.Fatal("unbind failed", zap.String("error", ack.Error))
	}
	fmt.Printf("设备 %s 已解绑\n", FormatDeviceID(deviceID))

	// also clean up the local alias/Key config for this machine (the local shortcut no longer makes sense after unbinding)
	removed := false
	for alias, id := range cfg.Devices {
		if id == deviceID {
			delete(cfg.Devices, alias)
			removed = true
		}
	}
	if _, ok := cfg.DeviceKeys[deviceID]; ok {
		delete(cfg.DeviceKeys, deviceID)
		removed = true
	}
	if removed {
		if err := cfg.Save(); err != nil {
			log.Warn("failed to save config", zap.Error(err))
		}
		fmt.Println("已清理本地 config.yaml 中对应的名称/密钥条目")
	}
}

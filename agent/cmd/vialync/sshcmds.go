package main

import (
	"bufio"
	"errors"
	"fmt"
	"github.com/spf13/cobra"
	"go.uber.org/zap"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"github.com/hust-lai/vialync/agent/internal/agent"
	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/cperr"
	"github.com/hust-lai/vialync/core/log"
	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/transport"
)

// daemonDelegateUpHint returns an OS-appropriate recovery hint for when the delegate dialer (the only way to
// connect) is unavailable. It deliberately points at `vialync up` rather than at the internal `link` command:
// the connection daemon is a component the user should never have to know about, and `vialync up` now starts
// (and `vialync down` stops) it as part of the normal lifecycle.
func daemonDelegateUpHint() string {
	if runtime.GOOS == "windows" {
		return "连接守护进程未运行；请运行 `vialync up` 重新拉起它，然后重试"
	}
	return "本地连接守护进程未运行；请运行 `vialync up` 重新拉起它（会自动启动连接守护进程），然后重试"
}

// runSecPWviaDaemon serves a fixed-password session through the connection daemon, which is the only dialer in
// system mode (Windows with vialynclink, Linux system mode as a non-root user). The password prompt and the
// challenge proof stay in this process: the daemon receives only the one-time proof, never the plaintext.
// Returns after the session ends; exits the process on failure.
func runSecPWviaDaemon(deviceID, kind string) {
	// One IPC call performs prompt → challenge → admission on one CP connection (see secPWExchange).
	stream, via, _, err := requestStreamSecPW(deviceID, kind)
	if err != nil {
		if daemonUnavailable(err) {
			failf("连接失败：%s", daemonDelegateUpHint())
		}
		if strings.Contains(err.Error(), "无效请求") {
			// An older link daemon does not know this request type (e.g. the service was not restarted after
			// an in-place update).
			failf("连接失败：连接守护进程版本过旧（不支持固定密码会话）；请重启该服务后重试，或改用临时密码。")
		}
		failf("连接失败：%v", err)
	}
	defer stream.Close()
	recordDiagSession(deviceID, "mux", via)
	// Same stdin→sub bridge as the Access-Key reuse path: P3-62 deliberately does NOT join the stdin goroutine
	// (the process exits immediately after the sub→stdout copy returns).
	go io.Copy(stream, os.Stdin)
	io.Copy(os.Stdout, stream)
	_ = stream.Close()
}

// daemonUnavailable reports whether a requestStream error means the connection daemon could not be reached at
// all, as opposed to being reachable and answering with its own failure reason. requestStream tags the two cases
// differently: an unusable daemon yields "连接守护进程未运行/不可达", while a reachable daemon's reason is relayed
// verbatim after "连接守护进程：".
func daemonUnavailable(err error) bool {
	if err == nil || isAdminRequiredErr(err) {
		// An authorization refusal means the daemon IS running; the caller must elevate instead of retrying
		// a spawn that cannot change the outcome.
		return false
	}
	s := err.Error()
	return strings.Contains(s, "连接守护进程未运行") || strings.Contains(s, "连接守护进程不可达")
}

// notLoggedInText reports whether an IPC-relayed error is the "this machine holds no login token" case. The
// daemon carries its failures back as text, so errors.Is against the in-process errNotLoggedIn sentinel cannot
// apply here (it only matches the standalone paths).
func notLoggedInText(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(strings.ToLower(err.Error()), "not logged in") ||
		strings.Contains(err.Error(), "未登录")
}

// firstByteTimeout bounds how long a freshly-established tunnel may stay silent before the caller gives up.
// sshd ALWAYS writes its version banner first, so a healthy tunnel yields its first byte almost immediately;
// a tunnel that sends nothing for this long (a relay/P2P data-plane that is half-dead on a flaky link) is dead
// on arrival. Without a bound, the stdio bridge below blocks indefinitely (up to QUIC's multi-minute idle
// timeout), leaving the user staring at a hung "Connecting via P2P..." with no message.
const firstByteTimeout = 20 * time.Second

// bridgeTunnelToStdio streams the established tunnel to the process stdio, gated by a first-byte deadline:
// the moment the tunnel produces its first byte (the SSH banner) the deadline is cleared so later interactive
// idle is unaffected (QUIC keepalive keeps the path honest after that); if nothing arrives within
// firstByteTimeout, it fails fast with a concrete error instead of hanging. The first read may return a full
// decrypted frame (SecureConn buffers the remainder), so we emit the consumed prefix before copying the rest.
func bridgeTunnelToStdio(tcp *transport.SecureConn) error {
	clearFirst := tcp.SetReadDeadline(firstByteTimeout)
	var first [1]byte
	n, err := tcp.Read(first[:])
	clearFirst()
	if err != nil {
		return describeTunnelFirstByteError(err)
	}
	if n > 0 {
		if _, werr := os.Stdout.Write(first[:n]); werr != nil {
			return werr
		}
	}
	go io.Copy(tcp, os.Stdin)
	_, cerr := io.Copy(os.Stdout, tcp)
	return cerr
}

func newSSHCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ssh [user@]<device>",
		Short: "通过 SSH 连接到远程设备（按设备名或设备识别码）",
		Long: "建立加密隧道并通过 SSH 连接到远程设备。两种模式：\n" +
			"  1) 独立交互式 SSH（推荐直接使用）：\n" +
			"        vialync ssh user@<device>      # 完整 SSH 会话（委托给系统 ssh）\n" +
			"  2) 作为外层 ssh 的 ProxyCommand（仅隧道层，不做握手）：\n" +
			"        ssh -o ProxyCommand='vialync ssh <device>' user@device",
		Args: cobra.ExactArgs(1),
		Run:  runSSH,
	}
	cmd.Flags().String("cp", "", "控制平面地址（默认：从配置文件读取）")
	cmd.Flags().String("key", "", "临时密码（设备识别码 + 密钥；留空则交互式输入；更安全的方式是 --key-stdin 或 VIALYNC_ACCESS_KEY）")
	cmd.Flags().Bool("key-stdin", false, "从标准输入读取一行作为临时密码（避免密钥出现在 ps/argv；与 --key 同时给出时以 --key 为准）")
	cmd.Flags().BoolP("verbose", "v", false, "输出详细调试日志（默认：静默）")
	cmd.Flags().Bool("no-mux", false, "不复用守护进程的主连接；独立打洞 / 走中继")
	cmd.Flags().BoolP("password", "p", false, "使用设备的固定密码连接（挑战-响应；无需登录）")
	return cmd
}

// dialViaRelay connects to the Agent via a Relay (fallback when P2P hole punching fails).
// Flow: send RELAY_REQUEST to the CP → receive RELAY_GRANTED → connect to the Relay → write session_id → Noise XX handshake.
// The Relay only forwards byte streams, does not participate in the Noise handshake; data is end-to-end encrypted.
// sshUnresolvedTargetName reports whether `target` is a bare device NAME (not an explicit device code) that
// could not be resolved to a device, printing an accurate one-line reason on stderr. `deviceID` is the result of
// resolveDeviceID(target). Both ssh prompt sites use it so they never misleadingly ask for an Access Key when
// the target resolves to nothing (not logged in, or simply not in the account).
//
// Critical subtlety: resolveDeviceID passes an unresolvable bare name back **unchanged** (not logged in, or not a
// name known to the account) rather than returning an error or an empty id — in the not-logged-in case there is
// no alias map at all, so `deviceID == target` is indistinguishable-normalized. The only reliable way to tell a
// name that "resolved to nothing" from an explicit device is that a REAL device code is always
// digits/hyphens-only (isLikelyDeviceCode), while a passed-through bare name never is.
func sshUnresolvedTargetName(target string, cfg *config.Config, deviceID string) bool {
	// An explicit device code (digits/hyphens) is a concrete target even when not logged in / not in the
	// account: reaching it can genuinely require an Access Key paste, so never intercept codes.
	if isLikelyDeviceCode(target) {
		return false
	}
	// deviceID == normalized target means the bare NAME was passed through unresolved (not an alias mapped
	// to a code). That is exactly the case that must not trigger the misleading Access-Key prompt.
	if deviceID != NormalizeDeviceID(target) {
		return false // the name actually resolved to a real device code; normal flow
	}
	if cfg == nil || cfg.Token == "" {
		fmt.Fprintf(os.Stderr,
			"%q 不是设备识别码，且你尚未登录，因此无法解析为你账号中的设备。\n", target)
		fmt.Fprintf(os.Stderr, "运行 `vialync login`（再运行 `vialync devices`）即可查看你账号下的设备。\n")
	} else {
		fmt.Fprintf(os.Stderr,
			"你的账号中没有名为 %q 的设备，且未为其保存临时密码。\n", target)
		fmt.Fprintf(os.Stderr, "运行 `vialync devices` 查看你账号下的设备。\n")
	}
	return true
}

func runSSH(cmd *cobra.Command, args []string) {
	applyVerbose(cmd)
	// In Linux system mode a non-root controller (daemonDelegate) can't read the root-owned config/identity; it
	// dials ONLY through the root link daemon, which resolves the device + access key from ITS own (root-readable)
	// config. So we skip config/identity loading here (cfg/identity stay nil) and let the daemon resolve below.
	var cfg *config.Config
	if !daemonDelegate {
		c, err := config.Load()
		if err != nil {
			failf("加载配置：%v", err)
		}
		cfg = c
	}
	var identity *transport.Identity
	if !daemonDelegate {
		id, err := transport.LoadIdentity()
		if err != nil {
			failf("加载本地身份失败：%v", err)
		}
		identity = id
	}

	// Support both `vialync ssh [user@]<device>` forms:
	//  - device-only (e.g. `vialync ssh my-device`) / ProxyCommand: only build the tunnel, as the transport layer of ssh.
	//  - user@device (e.g. `vialync ssh user@my-device`): treat as a standalone interactive SSH (see runSSHDelegate).
	userPart := ""
	target := args[0]
	if at := strings.LastIndexByte(target, '@'); at >= 0 {
		userPart, target = target[:at], target[at+1:]
	}

	// Resolve the device alias and Access Key. When delegating, send the RAW target to the daemon (which resolves
	// it from its own config and pulls the saved Key); only an explicit --key/VIALYNC_ACCESS_KEY override is
	// honored locally. Otherwise resolve as before (alias map → CP), reading the local config.
	var deviceID string
	var accessKey string
	if daemonDelegate {
		deviceID = target
		accessKey = readKeyFlag(cmd)
		if accessKey == "" {
			accessKey = os.Getenv("VIALYNC_ACCESS_KEY")
		}
	} else {
		id, rerr := resolveDeviceID(cmd, cfg, target)
		if rerr != nil {
			failf("%v", rerr)
		}
		deviceID = id
		accessKey = resolveAccessKey(cmd, cfg, deviceID)
	}
	tty := isTTY(os.Stdin)
	useSecPw, _ := cmd.Flags().GetBool("password")
	// inner ProxyCommand (`vialync ssh <device>`) inherits the intent via env when the outer
	// `vialync ssh user@<device> --password` delegated it (runSSHDelegate sets VIALYNC_SECPW=1).
	if !useSecPw && os.Getenv("VIALYNC_SECPW") == "1" {
		useSecPw = true
	}
	// promptAccessKey interactively reads the Access Key: prefers stdin (standalone CLI, stdin = terminal);
	// when stdin is not a TTY (stdin is a data pipe, e.g. invoked by the system ssh as a ProxyCommand), switches to interact
	// through the controlling terminal (CONIN$/CONOUT$ on Windows, /dev/tty elsewhere) — the background child process is still
	// attached to the user's foreground console, so it can pop up an input, letting `ssh user@device` re-enter the Key
	// through the inner ProxyCommand.
	// Returns empty when there is no reachable console (script/headless), meaning no interaction is possible; the caller
	// exits with a non-interactive error.
	promptAccessKey := func(prompt string) string {
		var r io.Reader
		var w io.Writer
		closeF := func() error { return nil }
		if tty {
			r, w = os.Stdin, os.Stderr
		} else {
			cr, cw, cf, cErr := openControlConsole()
			if cErr != nil {
				return ""
			}
			r, w, closeF = cr, cw, cf
		}
		defer closeF()
		fmt.Fprintf(w, "%s", prompt)
		line, _ := bufio.NewReader(r).ReadString('\n')
		return strings.TrimSpace(line)
	}
	if useSecPw {
		// A security-password session does not depend on a locally saved Access Key and does not require a
		// login; the credential is collected via the challenge-response interaction when the session is
		// built (see openSession), so we skip the existing "no key → error" branch here.
		accessKey = ""
	} else if accessKey == "" && !daemonDelegate && !accountLoggedIn(cfg) {
		// Only a machine with NO login token is prompted here: with no token there is no authorization to lean
		// on, so an explicit Access Key is the sole way in. A logged-in account is deliberately NOT stopped —
		// the device's root may have AUTHORIZED this account, in which case the CP admits the session with no
		// credential at all (see handleSessionRequest). It tries first and only prompts if the CP really
		// rejects (the access-denied retry path below).
		//
		// A bare NAME (not a device code) that didn't resolve to any device must not trigger the misleading
		// "paste an Access Key" prompt — there is no such device to reach by name. Explain, and only offer the
		// Key-paste as an explicit escape for an access-key-authorized device.
		if sshUnresolvedTargetName(target, cfg, deviceID) {
			fmt.Fprintf(os.Stderr, "如果这是你仅通过临时密码获得授权的设备，请在下方粘贴；或按回车取消。\n")
			accessKey = promptAccessKey("粘贴临时密码（回车取消）：")
			if accessKey == "" {
				failf("连接已取消（无此设备 / 未登录，且未提供临时密码）。")
			}
		} else {
			// No Key saved on this machine and none came back from the Control Plane: ask the user instead of
			// bailing out. Even under ProxyCommand (where stdin carries the SSH data stream) promptAccessKey falls
			// back to the controlling terminal, so the user can paste the Key and continue — friendlier than
			// forcing a re-run with --key. This branch intentionally no longer gates on tty: for the system ssh
			// ProxyCommand path (stdin not a TTY) we want the same interactive recovery, matching the "Access Key
			// rejected → re-enter and retry" behavior below.
			fmt.Fprintf(os.Stderr, "未为设备（%s）保存临时密码。请在目标上运行 `vialync status` 查看最新密钥。\n", deviceID)
			accessKey = promptAccessKey("粘贴临时密码（回车取消）：")
			if accessKey == "" {
				failf("连接已取消（未提供临时密码）。")
			}
		}
	}

	// Kind: usually ssh; but if invoked by vialync sftp as a ProxyCommand,
	// the upper layer sets VIALYNC_SESSION_KIND=sftp, and we respect that (so the agent audit distinguishes sftp/ssh).
	kind := agent.SessionKindSSH
	if k := os.Getenv("VIALYNC_SESSION_KIND"); k != "" {
		kind = k
	}

	// user@ form: treat as a standalone interactive SSH, delegating the handshake/auth to the system ssh client.
	// The tunnel is still built by the inner device-only ProxyCommand (`vialync ssh <device>`),
	// so no duplicate tunnel is built here and recursion is avoided (the inner one has no user@, goes through the raw bridge below).
	if userPart != "" {
		if useSecPw {
			// Propagate the security-password intent to the inner device-only ProxyCommand
			// (`vialync ssh <device>`), which performs the challenge-response.
			os.Setenv("VIALYNC_SECPW", "1")
		}
		runSSHDelegate(args[0], deviceID, accessKey)
		return
	}

	// Reuse the main connection (Stage M3): if the link daemon is running, request a sub-stream for the device from it,
	// avoiding a full "hole punch → relay" re-run (best for terminal switching/VSCode). Automatically fall back to
	// standalone punch/relay below when the daemon is unavailable; --no-mux disables it explicitly.
	// Security-password sessions (§5.3) never reuse the main connection: each carries an independent
	// one-time challenge, so they must build their own tunnel below.
	// Shared by the daemon-reuse retry below and the standalone retry loop further down.
	const maxKeyAttempts = 3

	// P3-63: one shared helper for both the daemon-reuse and standalone paths. After the target rejects the
	// current Access Key, try to obtain a newer one — silently from the Control Plane for same-account devices
	// (the 24h auto-rotation may have superseded our cached copy), else interactively. Updates accessKey and
	// returns whether to retry the connection with the freshened Key.
	refreshKeyAndRetry := func(note string) bool {
		// In delegate mode cfg is nil (unreadable) — can't refresh from the CP locally; fall straight to the
		// interactive paste so a stale Key is still recoverable.
		if cfg != nil {
			if newKey := refreshAccessKeyFromCP(cmd.Context(), cfg, deviceID, accessKey); newKey != "" {
				accessKey = newKey
				return true
			}
		}
		statusf("注意：目标拒绝了当前临时密码 — %s", note)
		if newKey := promptAccessKey("粘贴目标的最新临时密码（在该设备上运行 `vialync status` 查看；回车取消）："); newKey != "" {
			accessKey = newKey
			return true
		}
		return false
	}
	if !useSecPw {
		if noMux, _ := cmd.Flags().GetBool("no-mux"); !noMux {
			// Reuse the connection daemon's main connection (relay-first + background direct upgrade, substream
			// reuse for terminal switching/VSCode). When the daemon rejects the Access Key (stale after the 24h
			// auto-rotation), prompt for the latest Key and RETRY through the daemon — the daemon rebuilds its
			// main connection with the new Key — rather than dropping straight to a one-shot standalone session.
			var lastDaemonErr error
			for keyAttempt := 1; ; keyAttempt++ {
				sub, via, _, merr := requestStream(deviceID, kind, "", accessKey)
				if merr == nil {
					if cfg != nil {
						persistAccessKey(cfg, deviceID, accessKey)
					}
					recordDiagSession(deviceID, "mux", via)
					// The reused main connection is established silently (relay-first, sub-second), so no route
					// hint (shared/self-hosted relay vs direct) is printed here — the user just gets the SSH session.
					// P3-62: stdin→sub is intentionally NOT joined here. The process exits immediately after the
					// sub→stdout copy below returns, so a stuck stdin goroutine never lingers. Do not "improve"
					// this into a synchronized pair without also handling the concurrent-close teardown.
					go io.Copy(sub, os.Stdin)
					io.Copy(os.Stdout, sub)
					_ = sub.Close()
					return
				}
				lastDaemonErr = merr
				// The device disabled its temporary password: no Access Key can ever pass, so do not
				// re-prompt for one. Fall through; the standalone path below switches to the fixed password.
				if credTempDisabled(merr) {
					statusf("该设备已设置为仅固定密码连接，将改用固定密码连接……")
					break
				}
				keyDenied := isAccessDenied(merr) || strings.Contains(strings.ToLower(merr.Error()), "access key") || strings.Contains(merr.Error(), "临时密码")
				if keyDenied && keyAttempt < maxKeyAttempts {
					// Rejected Key: pull the latest from the CP first, else paste interactively (shared helper P3-63).
					if refreshKeyAndRetry("输入最新密钥以继续通过连接守护进程连接。") {
						continue
					}
				}
				// Daemon genuinely unavailable/unreachable, the Key wasn't re-handed over, or retries exhausted:
				// fall through to the standalone punch/relay path below (which reuses the latest Key first try).
				break
			}
			if !daemonDelegate {
				if cliVerbose {
					statusf("注意：连接守护进程不可用（%v），回退到独立打洞/中继。", lastDaemonErr)
				} else {
					// non-verbose: not fully silent when the daemon is unavailable either, let the user know it will fall back to a standalone channel.
					statusf("注意：连接守护进程不可用，回退到独立打洞/中继……")
				}
			}
			// In delegate mode the daemon is the ONLY dialer (no standalone fallback), so we must report the right
			// reason: the daemon's own error when it answered, and the "not running" hint only when it truly could
			// not be reached. Blaming a missing daemon for a business failure sent the user chasing a service that
			// was running all along (e.g. the CP rejecting this machine's expired/revoked login token).
			if daemonDelegate {
				switch {
				case notLoggedInText(lastDaemonErr):
					// No login token at all on this machine: guide to log in (and to the web console to register)
					// instead of echoing raw text.
					loginRequired(cfg, "vialync ssh")
					return // loginRequired already exits (1); defensive.
				case credTempDisabled(lastDaemonErr):
					// The device only accepts the fixed password, which the connection daemon cannot supply
					// (it forwards temporary-password sessions only). Point at the working path.
					statusf("连接失败：该设备已设置为仅固定密码连接，而连接守护进程只能转发临时密码会话。")
					statusf("请在系统模式下用 `sudo vialync ssh ...` 以固定密码连接，或在目标网页控制台切回「临时密码 + 固定密码」。")
					os.Exit(1)
				case lastDaemonErr != nil && !daemonUnavailable(lastDaemonErr):
					// The daemon answered with its own reason (e.g. "登录状态无效：invalid or expired token", or a
					// device that could not be reached): surface it verbatim — it is the actionable message.
					statusf("连接失败：%s", strings.TrimSpace(lastDaemonErr.Error()))
					os.Exit(1)
				default:
					statusf("连接失败：%s", daemonDelegateUpHint())
					os.Exit(1)
				}
			}
		}
	}

	// Build the tunnel (SSH session, no forward target). When the Access Key is rejected (expired/wrong, see isAccessDenied),
	// don't exit directly; instead show the specific reason and let the user re-enter the latest Key and retry (up to 3 times),
	// which is friendlier (a saved old Key often expires after the 24h auto-rotation, without needing to look up the docs).
	// Reaching here with daemonDelegate means --no-mux bypassed the daemon block, which is impossible for a non-root
	// controller in system mode (it cannot dial standalone without the identity).
	if daemonDelegate {
		if useSecPw {
			// The daemon is the only dialer here, and it now supports fixed-password sessions: it asks the CP
			// for the one-time challenge and builds a dedicated connection from the proof computed locally.
			if noMux, _ := cmd.Flags().GetBool("no-mux"); !noMux {
				runSecPWviaDaemon(deviceID, kind)
				return
			}
			// --no-mux forbids the daemon, but a standalone fixed-password session needs the machine identity
			// this non-admin/non-root controller cannot read.
			statusf("连接失败：固定密码会话在系统模式下必须经由连接守护进程；请去掉 --no-mux 后重试。")
			os.Exit(1)
		}
		if runtime.GOOS == "windows" {
			statusf("连接失败：连接必须经由连接守护进程服务；请去掉 --no-mux 后重试。")
		} else {
			statusf("连接失败：在系统模式下，非 root 用户只能通过本地连接守护进程连接；请去掉 --no-mux 后重试。")
		}
		os.Exit(1)
	}

	for attempt := 1; ; attempt++ {
		// Security-password sessions: the credential is handled inside openSession via
		// challenge-response (prompts for the password there); no Access Key retry loop.
		if useSecPw {
			// Reaching here means we are NOT in daemon-delegate mode (that case returned above by routing the
			// fixed-password session through the daemon), so this builds the tunnel directly with the local
			// identity. The prompt + challenge happen inside openSession.
			tr, err := establishTunnel(cmd, cfg, deviceID, accessKey, identity, "", kind, false, false, false, &secPWMode{})
			if err != nil {
				statusf("连接失败：%v", err)
				if errors.Is(err, errNoSecurityPassword) {
					statusf("此设备未设置固定密码；请在 Web 控制台设置，或使用 --key 连接。")
				} else if isNotLoggedIn(err) {
					loginRequired(cfg, "vialync ssh "+args[0])
				}
				statusf("运行 `vialync doctor` 诊断网络，或加 -v 查看详细日志。")
				os.Exit(1)
			}
			defer tr.conn.Close()
			defer tr.cliUDP.Close()
			recordDiagSession(deviceID, "standalone", tr.route)
			if berr := bridgeTunnelToStdio(tr.conn); berr != nil {
				statusf("连接会话已结束：%v", berr)
			}
			return
		}

		if accessKey == "" {
			if attempt == 1 && sshUnresolvedTargetName(target, cfg, deviceID) {
				// A bare name that resolved to no device (not logged in, or not in the account): bail with the
				// accurate reason instead of asking for an Access Key for a target that doesn't exist by name.
				failf("连接已取消（无此设备 / 未登录）。请先运行 `vialync devices` 或 `vialync login`。")
			}
			// First attempt as a logged-in account: try admission with an empty Key — the CP admits a device this
			// account has been AUTHORIZED to (device_authorizations) with no credential at all. Only ask once the
			// CP has actually rejected (attempt > 1 lands back here via the access-denied retry path) or when we
			// hold no login token (no authorization-based admission is possible).
			if attempt > 1 || !accountLoggedIn(cfg) {
				// TTY scenario, no Key saved on this machine (or re-entering after a cancelled interaction earlier): ask once.
				fmt.Fprintf(os.Stderr, "未为设备（%s）保存临时密码。请在目标上运行 `vialync status` 查看最新密钥。\n", deviceID)
				accessKey = promptAccessKey("粘贴临时密码（回车取消）：")
				if accessKey == "" {
					failf("连接已取消（未提供临时密码）。")
				}
			}
		}

		// On Access-Key revalidation retries (attempt > 1, i.e. after the target rejected the Key and the user
		// re-entered the latest one), prefer the relay: get onto the session immediately over the reliable relay
		// instead of gambling several seconds on hole punching again. P2P is still attempted, but only as a
		// last-resort fallback when the relay is unreachable (the relayFirst path inside establishTunnel).
		relayFirst := attempt > 1
		tr, err := establishTunnel(cmd, cfg, deviceID, accessKey, identity, "", kind, false, false, relayFirst)
		if err == nil {
			defer tr.conn.Close()
			defer tr.cliUDP.Close()
			tunnelConn := tr.conn
			// after a successful connection, auto-save the Access Key used this time, so --key/env are no longer needed later
			persistAccessKey(cfg, deviceID, accessKey)
			recordDiagSession(deviceID, "standalone", tr.route)
			if berr := bridgeTunnelToStdio(tunnelConn); berr != nil {
				statusf("连接会话已结束：%v", berr)
			}
			return
		}

		if isNotLoggedIn(err) {
			loginRequired(cfg, "vialync ssh "+args[0])
		}

		accessDenied := isAccessDenied(err)
		if credTempDisabled(err) && attempt <= maxKeyAttempts {
			// The device is fixed-password-only: the temporary password is inert, so switch to the
			// challenge-response path (prompts for the fixed password) instead of re-entering the Key.
			statusf("该设备已设置为仅固定密码连接，请输入其固定密码。")
			useSecPw = true
			continue
		}
		if accessDenied && attempt <= maxKeyAttempts {
			// Rejected Key: pull the latest from the CP first, else paste interactively (shared helper P3-63).
			// A cancelled interaction falls through to the unified non-interactive error exit below.
			if refreshKeyAndRetry("通常是已过期或错误（临时密码每 24 小时自动轮换）。") {
				continue
			}
		}

		// Concurrent relay limit (free accounts) has a precise, actionable cause: replace the CP's long
		// message with a concise one and give a direct, clickable link to the web console's active sessions,
		// instead of the generic "possible causes / run doctor" noise that only confuses.
		concurrentLimit := isConcurrentRelayLimit(err)
		if concurrentLimit {
			statusf("连接失败：已达并发设备上限（免费账号：经中继的设备连接为 10 个；直连 P2P 连接不限量）。")
			statusf("断开某个设备连接或升级套餐 — 管理活动连接：%s", sessionsWebURL(cfg))
		} else {
			statusf("连接失败：%v", err)
			switch {
			case accessDenied:
				statusf("注意：目标拒绝了该临时密码 — 通常是旧密钥在 24 小时自动轮换后过期了。")
				statusf("在目标上运行 `vialync status` 获取最新密钥，然后用 --key <key> 重新连接。")
				statusf("运行 `vialync doctor` 诊断网络，或加 -v 查看详细日志。")
			case isExplainedFailure(err):
				// the reason printed above already states a concrete cause; nothing generic to add.
			default:
				statusf("可能原因：设备离线 / 控制平面不可达 / UDP 被网络或防火墙拦截。")
				statusf("运行 `vialync doctor` 诊断网络，或加 -v 查看详细日志。")
			}
		}
		os.Exit(1)
	}
}

// isConcurrentRelayLimit reports whether the failure is the free-account concurrent device/relay cap.
func isConcurrentRelayLimit(err error) bool {
	if err == nil {
		return false
	}
	// P3-61: prefer the structured error code, then the cperr prefix token, then legacy wording (older CPs).
	if rejectCode(err) == pb.ErrorCode_ERR_CONCURRENT_RELAY_LIMIT {
		return true
	}
	if cperr.Is(err, cperr.ConcurrentRelayLimit) {
		return true
	}
	s := strings.ToLower(err.Error())
	// matches both the legacy "concurrent relay session limit reached" and the current
	// "concurrent relay limit reached ... 10 concurrent device connections over relay".
	return strings.Contains(s, "relay") && strings.Contains(s, "limit reached")
}

// isExplainedFailure reports whether the error already states a concrete, actionable cause, so the generic
// "possible causes / run doctor" diagnosis would only be noise.
func isExplainedFailure(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	for _, needle := range []string{"denied", "refused", "limit", "banned", "suspended", "revoked", "expired", "quota"} {
		if strings.Contains(s, needle) {
			return true
		}
	}
	return false
}

// webConsoleURL builds an absolute URL for a page of the web console. The console is served over HTTPS at the
// same host as the Control Plane, so the CP address is reduced to its bare host and the page path appended.
// Returns "" when no CP address is configured — the caller decides the fallback wording.
func webConsoleURL(cpAddr, path string) string {
	host := cpAddr
	if host == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
		host = h
	} else if i := strings.IndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	return "https://" + host + path
}

// sessionsWebURL returns the web console's "active sessions" URL derived from the Control Plane the CLI is
// configured to use.
func sessionsWebURL(cfg *config.Config) string {
	cp := ""
	if cfg != nil {
		cp = cfg.ControlPlane
	}
	if u := webConsoleURL(cp, "/sessions"); u != "" {
		return u
	}
	return "https://vialync.cn/sessions"
}

// runSSHDelegate handles the `vialync ssh user@<device>` "standalone interactive SSH" invocation.
// vialync ssh itself is the tunnel transport layer (ProxyCommand), and does not perform the SSH handshake;
// here the full handshake/auth is delegated to the system ssh client: it runs the inner `vialync ssh <device>`
func runSSHDelegate(fullTarget, deviceID, accessKey string) {
	if accessKey != "" {
		// hand the inner `vialync ssh <device>` the tunnel admission credential (avoiding command-line quoting issues)
		os.Setenv("VIALYNC_ACCESS_KEY", accessKey)
	}
	// deviceID is the resolved device code (user@/alias stripped); the inner tunnel only recognizes device.
	// Validate it contains no shell metacharacters to prevent ProxyCommand injection (P0-5: ProxyCommand
	// is executed through a shell).
	if safeProxyDevice(deviceID) == "" {
		failf("无效的设备：%s", deviceID)
	}
	proxy := "vialync ssh " + deviceID
	log.Info("delegate to system ssh", zap.String("target", fullTarget), zap.String("proxy", proxy))

	// Note: compression is intentionally left off here for interactive SSH. Interactive traffic is
	// sparse, latency-sensitive, and compresses poorly, so enabling it would only add delay without
	// meaningful bandwidth savings (file transfers enable it separately in runSftp).
	sshCmd := exec.Command("ssh", "-o", "ProxyCommand="+proxy, fullTarget)
	sshCmd.Stdin = os.Stdin
	sshCmd.Stdout = os.Stdout
	sshCmd.Stderr = os.Stderr
	sshCmd.Env = append(os.Environ(), "VIALYNC_SESSION_KIND="+agent.SessionKindSSH)
	if err := sshCmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		failf("ssh 执行失败：%v", err)
	}
}
func newSftpCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sftp <user@device>",
		Short: "通过 SFTP 向远程设备传输文件",
		Long: "复用与 ssh 相同的加密隧道，调用系统 sftp 客户端进行交互式传输。\n" +
			"用法：\n" +
			"  vialync sftp user@my-device\n" +
			"  vialync sftp root@my-device",
		Args: cobra.ExactArgs(1),
		Run:  runSftp,
	}
	cmd.Flags().String("cp", "", "控制平面地址（默认：从配置文件读取）")
	cmd.Flags().String("key", "", "临时密码（设备识别码 + 密钥；留空则从环境变量 / 本地配置读取）")
	cmd.Flags().BoolP("verbose", "v", false, "输出详细调试日志（默认：静默）")
	cmd.Flags().Bool("no-mux", false, "不复用守护进程的主连接；独立打洞 / 走中继")
	cmd.Flags().BoolP("password", "p", false, "使用设备的固定密码连接（挑战-响应；无需登录）")
	return cmd
}
func runSftp(cmd *cobra.Command, args []string) {
	applyVerbose(cmd)
	target := args[0]
	at := strings.LastIndex(target, "@")
	if at <= 0 || at == len(target)-1 {
		failf("sftp 参数必须为 user@device，例如：vialync sftp user@my-device")
	}
	user, device := target[:at], target[at+1:]

	// validate the device is valid (resolve alias/device code). In Linux system mode a non-root controller
	// (daemonDelegate) cannot read the root-owned config; the raw name/code is passed on to the inner
	// `vialync ssh <device>` ProxyCommand below, which resolves it inside the root link daemon. Skip the load
	// here rather than failing on permission denied — mirrors runSSH.
	var cfg *config.Config
	if !daemonDelegate {
		c, err := config.Load()
		if err != nil {
			failf("加载配置：%v", err)
		}
		cfg = c
	}
	deviceID := device
	if !daemonDelegate {
		id, rerr := resolveDeviceID(cmd, cfg, device)
		if rerr != nil {
			failf("%v", rerr)
		}
		if id == "" {
			failf("无效的设备：%s", device)
		}
		deviceID = id
	}
	// Validate the normalized deviceID contains no shell metacharacters to prevent ProxyCommand injection
	// (P0-5).
	if safeProxyDevice(deviceID) == "" {
		failf("无效的设备：%s", device)
	}

	// ProxyCommand reuses `vialync ssh <device>` (same binary, reads the same config/Key).
	// Reuse the main connection (disabled with --no-mux): the inner device-only automatically tries the link daemon for a sub-stream.
	noMux := ""
	if nm, _ := cmd.Flags().GetBool("no-mux"); nm {
		noMux = "--no-mux "
	}
	secPwFlag := ""
	useSecPw, _ := cmd.Flags().GetBool("password")
	if useSecPw {
		secPwFlag = "--password "
	}
	proxy := "vialync ssh " + noMux + secPwFlag + deviceID
	log.Info("sftp via proxy", zap.String("user", user), zap.String("device", deviceID))

	// Enable SSH compression for sftp: plaintext file data is shrunk in the SSH protocol layer (before
	// SSH2 encryption) before entering our SecureConn tunnel, saving relay bandwidth on file transfers.
	sftpCmd := exec.Command("sftp", "-o", "Compression=yes", "-o", "ProxyCommand="+proxy, target)
	sftpCmd.Stdin = os.Stdin
	sftpCmd.Stdout = os.Stdout
	sftpCmd.Stderr = os.Stderr
	// Pass the Kind flag to the inner ProxyCommand process via env, so vialync ssh knows this is an sftp session.
	// This lets the controlled-end audit correctly distinguish ssh / sftp.
	sftpCmd.Env = append(os.Environ(), "VIALYNC_SESSION_KIND="+agent.SessionKindSFTP)
	if err := sftpCmd.Run(); err != nil {
		// non-zero exit (e.g. user Ctrl-C or a connection failure): pass through the exit code
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		failf("sftp 执行失败：%v", err)
	}
}

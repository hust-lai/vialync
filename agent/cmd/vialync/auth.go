// auth.go CLI account authentication (V2 stage A).
//
// Responsibilities:
//   - vialync login: authenticate an existing account with SCRAM-SHA-256 (with a grace-mode AUTH_LOGIN
//     fallback for bcrypt accounts), obtain the token and persist it to ~/.vialync/config.yaml
//     (account creation is web-only — see registerWebURL)
//   - authenticate: after connecting to CP, send AUTH_TOKEN to establish a session identity (used by devices/ssh)
//
// Login state: token is stored in config.yaml's token field, a plain-text local file (0600).

package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"golang.org/x/term"

	"github.com/hust-lai/vialync/agent/clientcore"
	"github.com/hust-lai/vialync/agent/internal/agent"
	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/keysig"
	"github.com/hust-lai/vialync/core/log"
	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"
)

// readPasswordHidden reads a password from the terminal (no echo).
// It uses x/term to set stdin to noecho; when stdin is not a terminal (redirected) it degrades to a plain
// read, to avoid blocking or erroring in a pipe/script environment.
func readPasswordHidden(prompt string) (string, error) {
	fmt.Print(prompt)
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		reader := bufio.NewReader(os.Stdin)
		pw, err := reader.ReadString('\n')
		// P3-47: strip only the line-ending, not surrounding whitespace — a password with a legitimate
		// leading/trailing space must not be silently truncated.
		return strings.TrimRight(pw, "\r\n"), err
	}
	pw, err := term.ReadPassword(int(os.Stdin.Fd()))
	// Print a trailing newline (ReadPassword neither echoes nor prints a newline)
	fmt.Println()
	return strings.TrimRight(string(pw), "\r\n"), err
}

// runLogin handles the vialync login command: it AUTHENTICATES an existing account only — registration is a
// web-console flow (see registerWebURL), so there is deliberately no `--register` here.
//   - vialync login                          # interactive (email + password)
//   - vialync login --device                 # approve in the browser instead of typing a password here
//   - vialync login --email x --password y   # non-interactive (script-friendly)
func runLogin(cmd *cobra.Command, args []string) {
	cpAddr, _ := cmd.Flags().GetString("cp")
	email, _ := cmd.Flags().GetString("email")
	password, _ := cmd.Flags().GetString("password")
	device, _ := cmd.Flags().GetBool("device")

	// P2-39: support --password-stdin so the password is piped on stdin instead of being an argv/ps-visible
	// -password argument. Only consulted when no explicit -password is given (explicit wins).
	passwordStdin, _ := cmd.Flags().GetBool("password-stdin")
	// A Windows standard (non-admin) login re-runs the whole process elevated via UAC (P2-44), and the elevated
	// child gets a fresh console with NO pipeline — a piped password would be lost and the login would fail with
	// an empty password. Detect this BEFORE elevating and fall back to the interactive read (or --password)
	// instead of failing silently (三审 P3).
	if runtime.GOOS == "windows" && !isWindowsAdmin() && passwordStdin {
		fmt.Println("注意：标准用户登录会通过 UAC 提权，管道输入无法传递给提权后的进程；将在提权窗口中改为交互式输入密码（或先使用 --password）。")
		// The elevated child gets a fresh console with no pipe. Mark it so elevateToRoot removes the flag from
		// the re-exec argv; the child then falls through to the interactive prompt instead of reading EOF (P1-9).
		stripPasswordStdinOnElevate = true
		passwordStdin = false
	}
	// Persists the login token + email into machine config, so on Windows (where standard users get read-only
	// access to %ProgramData%\Vialync) a non-admin login must re-run elevated (P2-44).
	elevateMachineWrite()

	if passwordStdin && password == "" {
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		password = strings.TrimSpace(line)
	}

	cfg, err := config.Load()
	if err != nil {
		failf("加载配置失败：%v", err)
	}
	if cpAddr == "" {
		cpAddr = cfg.ControlPlane
	}

	var token, loginEmail string
	if device {
		// Browser-assisted login: no password is typed in the terminal. The CLI shows a short code + a web-console
		// URL and polls until the user approves it there (see loginViaDevice).
		token, loginEmail = loginViaDevice(cpAddr)
		if token == "" {
			os.Exit(1)
		}
	} else {
		// Interactively collect the email/password
		if email == "" || password == "" {
			reader := bufio.NewReader(os.Stdin)
			if email == "" {
				fmt.Print("邮箱：")
				email, _ = reader.ReadString('\n')
				email = strings.TrimSpace(email)
			}
			if password == "" {
				password, _ = readPasswordHidden("密码：")
			}
		}

		if email == "" || password == "" {
			log.Fatal("email and password are required")
		}

		// Connect to CP
		conn, err := transport.Dial(context.Background(), cpAddr, transport.GenerateClientTLSConfig())
		if err != nil {
			log.Fatal("connect to control plane", zap.Error(err))
		}
		defer conn.Close()

		token = doLogin(conn, email, password)
		if token == "" {
			// Registration is web-only now, so a terminal user who has no account yet has no way to create one here:
			// print the concrete registration URL (copyable / Ctrl-clickable) instead of naming the Control Plane,
			// a term an end user does not know. Phrased as a hint (not an assertion) so a mistyped password on an
			// existing account is not misread as "you have no account". Falls back to the built-in production CP.
			u := registerWebURL(cpAddr)
			if u == "" {
				u = registerWebURL(config.Default().ControlPlane)
			}
			fmt.Fprintf(os.Stderr, "登录失败。若还没有账号，请打开下面的网址注册：%s\n", u)
			os.Exit(1)
		}
		loginEmail = email
	}

	// Persist the token
	cfg.Token = token
	cfg.Email = loginEmail
	if err := cfg.Save(); err != nil {
		log.Fatal("save login state failed", zap.Error(err))
	}

	// Ensure THIS machine is bound to the account right now, so the very first `vialync devices` after login
	// already shows the current device (marked "*"). A device appears in the account list once it has been
	// registered (agent) AND bound (auto-bind). The agent auto-binds on startup, but if the agent was already
	// running WITHOUT a token when login happened, that startup-time auto-bind was skipped; doing it here,
	// idempotently, closes the gap. Requires the device id, which exists once the agent has registered.
	if cfg.DeviceID != "" {
		if _, berr := bindDevice(cpAddr, NormalizeDeviceID(cfg.DeviceID), true); berr == nil {
			// The agent auto-binds on startup; if it was running logged-out, the old identity's record was never
			// retired. Do it here now that this machine is confirmed as the account's own (the CP still decides).
			if n := agent.LoadIdentityChange(); n != nil && n.OldDeviceID != "" &&
				NormalizeDeviceID(n.NewDeviceID) == NormalizeDeviceID(cfg.DeviceID) {
				_, _ = retireOldDevice(cfg, n.OldDeviceID, NormalizeDeviceID(cfg.DeviceID))
			}
		}
	}

	fmt.Println("已登录；登录状态已保存")
	// Login/own and root authorization are mutually exclusive; clear any cached authorization immediately
	// (the next register/heartbeat ack confirms the authoritative state from the CP).
	_ = agent.SaveAuthorizationCache("", 0)

	// Out of the box: logging in automatically registers the user-level login autostart of the
	// connection-reuse daemon (link) and ensures it is running right now. Most users do not need to run
	// `vialync link install` by hand; use --no-link to disable this.
	if noLink, _ := cmd.Flags().GetBool("no-link"); !noLink {
		fmt.Println("→ " + ensureLinkAutostart())
	}

	// Device-name uniqueness: this machine just joined the account. Its account-level connection name
	// (hostname by default, since no alias is set yet) may collide with another device already on the account —
	// `ssh user@<name>` would then be ambiguous. Detect it and prompt for a unique alias (auto-offering a
	// <name>-2 numeric suffix), instead of silently letting the name collide.
	if cfg.DeviceID != "" {
		ensureUniqueSelfAlias(cmd, cfg, NormalizeDeviceID(cfg.DeviceID), cpAddr)
	}

	// Out of the box: after login, sync the account's device names into the local alias map and
	// ~/.ssh/config, so `ssh user@<deviceName>` works right away on this machine.
	list := syncDevicesFromCP(cmd, cfg)
	fmt.Println("→ 已将设备列表同步到 ~/.ssh/config，可直接 ssh 访问")
	// Report the device's ACTUAL reachable connection name (alias || hostname) — not the raw hostname, which can
	// differ when a duplicate hostname forced a unique alias (e.g. this device may appear as `xiaomi-3` while its
	// hostname is `my-laptop`). This is what the user types after `ssh user@`, so it must be accurate; only show
	// it when the name is unique within the account, otherwise `ssh user@<name>` would be ambiguous.
	boundHint := "此设备现已绑定到你的账号"
	if cfg.DeviceID != "" && list != nil {
		if byID, used := accountEffectiveNames(list); byID != nil {
			if name := byID[NormalizeDeviceID(cfg.DeviceID)]; name != "" && used[name] == 1 {
				boundHint = fmt.Sprintf("此设备现在可通过 `ssh user@%s` 访问", name)
			}
		}
	}
	fmt.Printf("→ %s；运行 `vialync devices` 查看\n", boundHint)
}

// ensureUniqueSelfAlias checks whether this machine's account-level connection name (alias || hostname) is
// shared by another device in the account, and if so asks the user to pick a unique alias, defaulting to a
// numeric-suffix suggestion (e.g. ubuntu-server → ubuntu-server-2). Pressing Enter accepts the default; when
// stdin is not interactive (EOF) the default is applied silently. The chosen alias is pushed to the Control
// Plane via DEVICE_ALIAS_SET, whose server-side uniqueness check is the final backstop. Best-effort: on any
// failure it returns quietly, and reconcileDeviceList's collision exclusion keeps the ambiguous name out of
// both the alias map and ~/.ssh/config.
func ensureUniqueSelfAlias(cmd *cobra.Command, cfg *config.Config, deviceID, cpAddr string) {
	if deviceID == "" || cfg == nil || cfg.Token == "" {
		return
	}
	if cpAddr == "" {
		cpAddr = cfg.ControlPlane
	}
	bs, err := newBindSession(cmd.Context(), cpAddr, cfg)
	if err != nil {
		return
	}
	defer bs.close()

	var list pb.DeviceList
	if err := bs.roundTrip(pb.MessageType_LIST_DEVICES, &pb.ListDevicesRequest{}, &list); err != nil {
		return
	}
	byID, usedCount := accountEffectiveNames(&list)
	effective, ok := byID[deviceID]
	if !ok || effective == "" || usedCount[effective] <= 1 {
		return // this device is not named ambiguously
	}

	used := make(map[string]bool, len(byID))
	for _, n := range byID {
		used[n] = true
	}

	statusf("注意：设备名 %q 已被账号中的另一台设备使用。", effective)
	// Loop until a UNIQUE alias is accepted by the Control Plane. If the name the user types collides with an
	// existing device, keep re-prompting (advancing the suggested <name>-N default each round) instead of
	// silently giving up and leaving this device under its original (now-duplicated) name. Bounded so a
	// non-duplication server rejection cannot loop forever.
	const maxRenameAttempts = 10
	for attempt := 0; attempt < maxRenameAttempts; attempt++ {
		suggested := nextUniqueName(effective, used)
		fmt.Printf("为此设备设置一个唯一名称（回车使用 \"%s\"）：", suggested)
		alias := ""
		if inp := readLine(bufio.NewReader(os.Stdin)); inp != "" {
			alias = strings.TrimSpace(inp)
			if !validSSHAlias(alias) {
				statusf("名称无效（不允许空格/通配符），改用 \"%s\"", suggested)
				alias = ""
			}
		}
		if alias == "" {
			alias = suggested
		}

		var ack pb.AliasSetAck
		if err := bs.roundTrip(pb.MessageType_DEVICE_ALIAS_SET, &pb.AliasSet{DeviceId: NormalizeDeviceID(deviceID), Alias: alias}, &ack); err != nil {
			statusf("注意：无法保存唯一名称（%q）：%v", alias, err)
			return // transport error: nothing more we can do
		}
		if ack.Success {
			return // a unique alias is now set
		}
		// The server rejected the alias — almost always because it is already used by another device. Add it to
		// the used set (so the next suggested default advances) and re-prompt, instead of reverting to hostname.
		reason := ack.Error
		if reason == "" {
			reason = "未知错误"
		}
		statusf("注意：名称 %q 已被此账号中的另一台设备使用；请换一个名称（最近的错误：%s）。", alias, reason)
		used[alias] = true
	}
	// Exhausted attempts without an accepted alias (should be unreachable in practice). Fall back to leaving this
	// device under its original (possibly duplicated) device name rather than forcing an unwanted name.
	statusf("注意：无法为此设备设置唯一名称；它将保留其设备名（之后可用 `vialync device rename` 重命名）。")
}

// newLogoutCmd returns the `vialync logout` command: clears this machine's saved account login (token + email)
// from the local config, so it no longer operates as that account (auto-bind of new devices, and the link
// daemon's account-authenticated Control-Plane session both stop on next use). Agent/device registration is
// kept; logging in again re-establishes account membership.
func newLogoutCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "登出此机器上的账号",
		Args:  cobra.NoArgs,
		Run:   runLogout,
	}
}

// runLogout clears the persisted login identity and tells a running link daemon to re-read the config so it
// drops the account session now rather than at next restart.
func runLogout(cmd *cobra.Command, args []string) {
	// Writes the machine-level config (token + email) back to disk, so a Windows standard-user logout must
	// re-run elevated exactly like login (P2-44).
	elevateMachineWrite()

	cfg, err := config.Load()
	if err != nil {
		failf("加载配置失败：%v", err)
	}
	if cfg.Token == "" && cfg.Email == "" {
		fmt.Println("未登录。")
		return
	}

	// Release this device from the account on the provider BEFORE wiping the local credential (the CP needs the
	// still-valid token to authenticate the release). Without this a logout only blanked the local config while
	// the CP kept the device's owner + binding, so the machine stayed listed under — and reachable by — the old
	// account indefinitely (the still-running agent even kept the stale token in memory and re-asserted ownership
	// on every reconnect, so the CP's stale-owner reconcile could never fire either).
	notifyCPLeaveAccount(cmd.Context(), cfg, "", cpLeaveByUnbind)

	cfg.Token = ""
	cfg.Email = ""
	if err := cfg.Save(); err != nil {
		failf("保存配置失败：%v", err)
	}
	// A running link daemon keeps its own config snapshot; re-read it so its account-authenticated CP session
	// is torn down now (mirrors the cleared-config path in devices.go).
	notifyLinkReload()
	_ = agent.SaveAuthorizationCache("", 0)
	fmt.Println("已登出；登录状态已清除")
}

// cpLeaveDeviceOp selects how "this machine is leaving the account" is expressed to the provider.
type cpLeaveDeviceOp int

const (
	// cpLeaveByUnbind is `vialync logout`: release only this account's binding/ownership of the device. The device
	// row and its Access Key stay, so the machine remains online on the provider as an unowned device — exactly as
	// if it had never been bound — and can be bound again immediately, with no agent reconnect involved.
	cpLeaveByUnbind cpLeaveDeviceOp = iota
	// cpLeaveByDelete is `vialync uninstall`: remove the device from the provider entirely (its row plus every
	// referencing row), since uninstall takes the machine out of service.
	cpLeaveByDelete
)

// notifyCPLeaveAccount best-effort tells the Control Plane, over one connection, that this machine is leaving the
// account, then revokes the login token. See cpLeaveDeviceOp for what "leaving" means for each caller. Any step's
// failure only logs at Debug — the local change proceeds regardless, so this works offline.
func notifyCPLeaveAccount(ctx context.Context, cfg *config.Config, cpAddr string, op cpLeaveDeviceOp) {
	if cfg == nil || (cfg.Token == "" && cfg.DeviceID == "") {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	conn, err := dialControlPlaneWithFallback(ctx, cfg, cpAddr, transport.GenerateClientTLSConfig())
	if err != nil {
		log.Debug("best-effort CP cleanup skipped (dial failed)", zap.Error(err))
		return
	}
	defer conn.Close()

	// roundTrip sends one request and decodes its ack; every failure stays best-effort (logged, never fatal).
	roundTrip := func(mt pb.MessageType, req, ack proto.Message) error {
		if err := wire.WriteMessage(conn, wire.NewEnvelope(mt, req)); err != nil {
			return err
		}
		var env pb.Envelope
		if err := wire.ReadMessage(conn, &env); err != nil {
			return err
		}
		return proto.Unmarshal(env.Payload, ack)
	}

	// 1. Release/remove this device on the provider.
	deviceID := NormalizeDeviceID(cfg.DeviceID)
	if cfg.Token != "" && deviceID != "" {
		// Logged-in account: both ops need an authenticated account session (authenticate establishes it).
		if _, err := authenticate(conn, cfg); err != nil {
			log.Debug("best-effort CP cleanup skipped (auth failed)", zap.Error(err))
		} else if op == cpLeaveByDelete {
			var ack pb.DeleteDeviceAck
			if err := roundTrip(pb.MessageType_DELETE_DEVICE, &pb.DeleteDevice{DeviceId: deviceID}, &ack); err != nil {
				log.Debug("best-effort CP cleanup skipped (delete device failed)", zap.Error(err))
			} else if ack.Success {
				statusf("已从服务商的账号中移除此设备")
			} else {
				log.Debug("CP remove device failed", zap.String("error", ack.Error))
			}
		} else {
			// SelfLogout: this IS `vialync logout` running on the device itself, which is exactly how the CP
			// expects an auto-bound device to release itself (a plain CLI unbind of your own device is refused).
			var ack pb.UnbindDeviceAck
			if err := roundTrip(pb.MessageType_UNBIND_DEVICE, &pb.UnbindDevice{DeviceId: deviceID, SelfLogout: true}, &ack); err != nil {
				log.Debug("best-effort CP unbind skipped", zap.Error(err))
			} else if ack.Success {
				statusf("已释放此设备（服务商侧你的账号）")
			} else {
				log.Debug("CP unbind device failed", zap.String("error", ack.Error))
			}
		}
	} else if op == cpLeaveByDelete && deviceID != "" {
		// No account session — the "authorized" state (root ran `vialync authorize <email>`) is not logged in and
		// has no token. Remove the device with a device-key signature instead, which needs neither a token nor the
		// device to be online. This is the path that was missing: the account-token gate above skipped the whole
		// cleanup, so the authorizing account kept seeing the device after uninstall — and after reinstall, since
		// the device code is a pure function of the hardware OS install id.
		if err := selfDeleteDevice(conn, deviceID); err != nil {
			log.Debug("best-effort CP self-delete skipped", zap.Error(err))
		} else {
			statusf("已从服务商移除此设备（含其对账号的授权）")
		}
	}

	// 2. Revoke the login token on the provider.
	if cfg.Token != "" {
		req := &pb.AuthLogout{Token: cfg.Token}
		if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_AUTH_LOGOUT, req)); err != nil {
			log.Debug("best-effort CP logout skipped (send failed)", zap.Error(err))
			return
		}
		var env pb.Envelope
		if err := wire.ReadMessage(conn, &env); err != nil {
			log.Debug("best-effort CP logout skipped (read failed)", zap.Error(err))
			return
		}
		var ack pb.AuthLogoutAck
		if err := proto.Unmarshal(env.Payload, &ack); err != nil {
			log.Debug("best-effort CP logout skipped (bad ack)", zap.Error(err))
			return
		}
		if ack.Success {
			statusf("已撤销服务商侧的账号登录")
		} else {
			log.Debug("CP login revocation failed", zap.String("error", ack.Error))
		}
	}
}

// selfDeleteDevice sends a device-identity-signed DEVICE_SELF_DELETE, removing this device from the provider
// with no account token (the "authorized" state has none) and without the device being online (uninstall has
// already stopped the agent). The signature is over keysig.DeviceSelfDeleteInput(device_id, signed_at) using
// this device's pinned signing key — the same trust anchor `vialync authorize` uses — so the CP accepts it from
// a one-shot CLI connection that is not the device's registered link.
func selfDeleteDevice(conn *transport.SecureConn, deviceID string) error {
	pub, signedAt, sig, err := signDeviceRootOp(func(at int64) string {
		return keysig.DeviceSelfDeleteInput(deviceID, at)
	})
	if err != nil {
		return err
	}
	req := &pb.DeviceSelfDelete{DeviceId: deviceID, SigningPubkey: pub, SignedAt: signedAt, Signature: sig}
	if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_DEVICE_SELF_DELETE, req)); err != nil {
		return err
	}
	var env pb.Envelope
	if err := wire.ReadMessage(conn, &env); err != nil {
		return err
	}
	var ack pb.DeviceSelfDeleteAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		return err
	}
	if !ack.Success {
		return fmt.Errorf("CP refused self-delete: %s", ack.Error)
	}
	return nil
}

// registerWebURL returns the web console's registration page URL for the given Control Plane address.
// Registration is a web-only flow, so terminal hints that used to advertise `vialync login --register` now point
// here instead.
func registerWebURL(cpAddr string) string {
	return webConsoleURL(cpAddr, "/register")
}

// loginViaDevice runs the terminal "device code" login: it asks the CP for a code, shows the user the short code
// and the web-console URL, then polls until the user approves it in the browser and receives a login token.
// Returns (token, email); an empty token means the flow failed, was denied, or expired.
func loginViaDevice(cpAddr string) (string, string) {
	conn, err := transport.Dial(context.Background(), cpAddr, transport.GenerateClientTLSConfig())
	if err != nil {
		log.Fatal("connect to control plane", zap.Error(err))
	}
	defer conn.Close()

	if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_DEVICE_CODE_REQUEST, &pb.DeviceCodeRequest{})); err != nil {
		log.Error("send device code request", zap.Error(err))
		return "", ""
	}
	var env pb.Envelope
	if err := wire.ReadMessage(conn, &env); err != nil {
		log.Error("read device code ack", zap.Error(err))
		return "", ""
	}
	var ack pb.DeviceCodeAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil || !ack.Success {
		log.Error("device code request failed", zap.String("error", ack.Error))
		return "", ""
	}

	url := webConsoleURL(cpAddr, ack.VerificationPath)
	if url == "" {
		url = ack.VerificationPath
	}
	fmt.Println("为终端登录，请在浏览器打开下面的地址，并用你的账号批准：")
	fmt.Printf("  %s\n", url)
	fmt.Printf("  验证码：%s\n", ack.UserCode)
	fmt.Println("等待你在网页上批准……（按 Ctrl+C 取消）")

	interval := time.Duration(ack.Interval) * time.Second
	if interval <= 0 {
		interval = 3 * time.Second
	}
	deadline := time.Now().Add(time.Duration(ack.ExpiresIn) * time.Second)

	for time.Now().Before(deadline) {
		time.Sleep(interval)
		if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_DEVICE_CODE_POLL, &pb.DeviceCodePoll{DeviceCode: ack.DeviceCode})); err != nil {
			log.Error("send device code poll", zap.Error(err))
			return "", ""
		}
		var penv pb.Envelope
		if err := wire.ReadMessage(conn, &penv); err != nil {
			log.Error("read device code poll ack", zap.Error(err))
			return "", ""
		}
		var pack pb.DeviceCodePollAck
		if err := proto.Unmarshal(penv.Payload, &pack); err != nil || !pack.Success {
			log.Error("device code poll failed", zap.String("error", pack.Error))
			return "", ""
		}
		switch pack.Status {
		case "approved":
			fmt.Println("已批准，登录成功")
			return pack.Token, pack.Email
		case "denied":
			fmt.Fprintln(os.Stderr, "该登录请求已被拒绝。")
			return "", ""
		case "expired":
			fmt.Fprintln(os.Stderr, "验证码已过期，请重新执行 `vialync login --device`。")
			return "", ""
		}
		// status == "pending": keep polling until approved or the deadline passes
	}
	fmt.Fprintln(os.Stderr, "等待超时，请重新执行 `vialync login --device`。")
	return "", ""
}

// doLogin performs an account SCRAM-SHA-256 login (PRIVATE-P1-05 B4) and returns the token.
// The plaintext password never leaves this process: AUTH_SCRAM_INIT only carries the email and a client
// nonce, and AUTH_SCRAM_PROVE carries a proof derived from the server's salt.
func doLogin(conn *transport.SecureConn, email, password string) string {
	// SCRAM binds the username into the transcript. The CP stores/looks up a canonical lowercase email, so the
	// client must use the same form or a mixed-case input derives a different ClientProof and fails.
	email = strings.ToLower(strings.TrimSpace(email))
	clientNonce := make([]byte, 18)
	if _, err := rand.Read(clientNonce); err != nil {
		log.Error("generate SCRAM client nonce failed", zap.Error(err))
		return ""
	}
	_ = conn.SetReadDeadline(20 * time.Second)
	defer conn.SetReadDeadline(0)

	if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_AUTH_SCRAM_INIT, &pb.AuthScramInit{
		Email: email, ClientNonce: clientNonce,
	})); err != nil {
		log.Error("send SCRAM init failed", zap.Error(err))
		return ""
	}
	var env pb.Envelope
	if err := wire.ReadMessage(conn, &env); err != nil {
		log.Error("read SCRAM challenge failed; the control plane may be too old to support SCRAM", zap.Error(err))
		return ""
	}
	if env.Type != pb.MessageType_AUTH_SCRAM_CHALLENGE {
		log.Error("unexpected SCRAM challenge reply", zap.String("type", env.Type.String()))
		return ""
	}
	var ch pb.AuthScramChallenge
	if err := proto.Unmarshal(env.Payload, &ch); err != nil {
		log.Error("unmarshal SCRAM challenge failed", zap.Error(err))
		return ""
	}
	if !ch.Success {
		// Only the server's explicit legacy-bcrypt signal permits the plaintext AUTH_LOGIN upgrade path. A rate
		// limit, lock, internal error or legacy-off deployment must NOT send the password.
		if shouldUseLegacyBcryptLogin(&ch) {
			return legacyLogin(conn, email, password)
		}
		log.Error("SCRAM login unavailable", zap.String("error", ch.Error))
		return ""
	}
	clientFinal, proof, serverSig, err := clientcore.AccountSCRAMExchange(email, password, ch.Salt, ch.Iterations, clientNonce, ch.ServerNonce)
	if err != nil {
		log.Error("SCRAM exchange failed", zap.Error(err))
		return ""
	}

	if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_AUTH_SCRAM_PROVE, &pb.AuthScramProve{
		Email: email, ClientFinalWithoutProof: clientFinal, Proof: proof,
	})); err != nil {
		log.Error("send SCRAM proof failed", zap.Error(err))
		return ""
	}
	if err := wire.ReadMessage(conn, &env); err != nil {
		log.Error("read SCRAM ack failed", zap.Error(err))
		return ""
	}
	if env.Type != pb.MessageType_AUTH_SCRAM_ACK {
		log.Error("unexpected SCRAM ack reply", zap.String("type", env.Type.String()))
		return ""
	}
	var ack pb.AuthScramAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		log.Error("unmarshal SCRAM ack failed", zap.Error(err))
		return ""
	}
	if !ack.Success {
		log.Error("login failed", zap.String("error", ack.Error))
		return ""
	}
	if !clientcore.VerifyAccountSCRAMServerSignature(ack.ServerSignature, serverSig) {
		log.Error("server SCRAM signature verification failed; refusing to trust this login")
		return ""
	}
	return ack.Token
}

// shouldUseLegacyBcryptLogin is the CLI's single downgrade gate. Only an unsuccessful challenge carrying the
// explicit structured grace-upgrade flag may trigger AUTH_LOGIN; error text must never infer permission.
func shouldUseLegacyBcryptLogin(ch *pb.AuthScramChallenge) bool {
	return ch != nil && !ch.GetSuccess() && ch.GetLegacyBcrypt()
}

// legacyLogin is the pre-SCRAM AUTH_LOGIN exchange, kept only for grace-mode upgrade of bcrypt accounts.
// It is never reached once the CP refuses AUTH_LOGIN (--legacy-auth=off).
func legacyLogin(conn *transport.SecureConn, email, password string) string {
	if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_AUTH_LOGIN, &pb.AuthLogin{Email: email, Password: password})); err != nil {
		log.Error("send login request", zap.Error(err))
		return ""
	}
	var env pb.Envelope
	if err := wire.ReadMessage(conn, &env); err != nil {
		log.Error("read login ack", zap.Error(err))
		return ""
	}
	var ack pb.AuthLoginAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		log.Error("unmarshal login ack", zap.Error(err))
		return ""
	}
	if !ack.Success {
		log.Error("login failed", zap.String("error", ack.Error))
		return ""
	}
	return ack.Token
}

// errNotLoggedIn is the user-facing "not logged in" sentinel. The value lives in clientcore so the mobile
// layer reports the same condition; the CLI aliases it to keep every errors.Is check working.
var errNotLoggedIn = clientcore.ErrNotLoggedIn

// errTokenRejected classifies an existing token that the CP rejected (expired/revoked/invalid).
var errTokenRejected = clientcore.ErrTokenRejected

// isNotLoggedIn reports whether the error is the "not logged in" scenario.
func isNotLoggedIn(err error) bool { return errors.Is(err, errNotLoggedIn) }

// isTokenRejected reports whether a token was presented but rejected, as opposed to being absent.
func isTokenRejected(err error) bool { return errors.Is(err, errTokenRejected) }

// loginRequired prints a friendly "not logged in" hint (without the word "error" and
// without printing a stack) and exits (exit 1).
// It prints the concrete registration URL instead of the old "(控制平面地址 + /register)" formula: that wording
// named the Control Plane — a term end users do not know — and made them assemble a URL by hand. A real link can
// be copied or Ctrl-clicked straight from the terminal.
// usage: the usage of the triggering command, e.g. "vialync devices"; cfg supplies the Control Plane the URL is
// derived from (nil/empty — e.g. the link-daemon delegation path, which cannot read the root-owned config —
// falls back to the built-in production CP so the hint still shows a working link).
func loginRequired(cfg *config.Config, usage string) {
	cp := ""
	if cfg != nil {
		cp = cfg.ControlPlane
	}
	if cp == "" {
		cp = config.Default().ControlPlane
	}
	regURL := webConsoleURL(cp, "/register")
	host := cp
	if h, _, err := net.SplitHostPort(cp); err == nil && h != "" {
		host = h
	} else if i := strings.IndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	statusf("")
	statusf("你尚未登录。使用 `%s` 需要一个 vialync 账号（登录或注册）。", usage)
	statusf("  已有账号，直接登录：  vialync login")
	statusf("  还没有账号？打开下面的网址注册（可直接复制，或按住 Ctrl 点击）：")
	statusf("      %s", regURL)
	if strings.ContainsAny(host, "abcdefghijklmnopqrstuvwxyz") {
		statusf("  了解更多并下载：      https://%s", host)
	}
	statusf("")
	statusf("登录后，重新运行 `%s` 继续。", usage)
	os.Exit(1)
}

// reloginRequired explains that an existing login is no longer accepted. Unlike loginRequired it does not
// suggest registering a new account; the wrapped CP/daemon reason is printed through the same redacting status
// path as other CLI errors.
func reloginRequired(usage string, reason error) {
	statusf("")
	statusf("登录状态已失效，无法继续使用 `%s`。", usage)
	if reason != nil {
		statusf("原因：%v", reason)
	}
	statusf("请在本机交互式终端重新执行 `vialync login`；如提示需要管理员权限，请按提示完成授权。")
	statusf("重新登录后，再次运行 `%s`。", usage)
	os.Exit(1)
}

// authenticate establishes the session identity with the local account token (delegates to clientcore so the
// CLI and the Android AAR share one implementation). The CLI's helper carries no per-command context, so the
// ack read uses clientcore's 45s default bound (ANDROID-P1-11) instead of blocking forever.
func authenticate(conn *transport.SecureConn, cfg *config.Config) (string, error) {
	return authenticateWithContext(context.Background(), conn, cfg)
}

// authenticateWithContext is authenticate with a caller context budget, so a dying process's crash
// reporting (and other short-lived CLI operations) cannot hang forever on a silent CP.
func authenticateWithContext(ctx context.Context, conn *transport.SecureConn, cfg *config.Config) (string, error) {
	if cfg == nil {
		return "", errNotLoggedIn
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return clientcore.Authenticate(ctx, conn, cfg.Token)
}

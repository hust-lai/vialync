// keypush.go `vialync key push/agent/reset`: SSH public-key management for passwordless login (stage K).
//
// Plan B (peer-to-peer): push this machine's public key over an encrypted tunnel into the target's
// authorized_keys (CP never participates in writing); the private key always stays on this machine and is
// loaded into this machine's ssh-agent so subsequent `ssh user@alias` is passwordless. To avoid re-punching,
// it first reuses the main connection already established by the link daemon (keyinstall collection
// substream); when the daemon is absent, it opens a standalone reused main connection.
package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"go.uber.org/zap"

	"github.com/hust-lai/vialync/agent/internal/agent"
	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/log"
	"github.com/hust-lai/vialync/core/transport"
)

// ===== SSH key pair selection/generation =====

// selectKeyPair picks the public key to push along with the matching local private key.
// It reuses an existing default identity key of this machine (id_ed25519/id_rsa) if present; otherwise
// it generates a dedicated vialync_ed25519. Returns (private key path, public key content).
func selectKeyPair() (privPath, pubKey string, err error) {
	home, herr := os.UserHomeDir()
	if herr != nil {
		return "", "", fmt.Errorf("无法确定用户主目录：%w", herr)
	}
	sshDir := filepath.Join(home, ".ssh")
	candidates := []string{
		filepath.Join(sshDir, "id_ed25519"),
		filepath.Join(sshDir, "id_rsa"),
		filepath.Join(sshDir, "vialync_ed25519"),
	}
	for _, priv := range candidates {
		pub := priv + ".pub"
		if fileExists(pub) && fileExists(priv) {
			data, rerr := os.ReadFile(pub)
			if rerr == nil && strings.TrimSpace(string(data)) != "" {
				return priv, strings.TrimSpace(string(data)), nil
			}
		}
	}

	// All missing: generate a dedicated key for this machine (no passphrase, so it can be loaded
	// passwordlessly).
	priv := filepath.Join(sshDir, "vialync_ed25519")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		return "", "", fmt.Errorf("创建 %s 失败：%w", sshDir, err)
	}
	if err := sshGenKey(priv); err != nil {
		return "", "", err
	}
	data, err := os.ReadFile(priv + ".pub")
	if err != nil {
		return "", "", fmt.Errorf("读取新公钥失败：%w", err)
	}
	return priv, strings.TrimSpace(string(data)), nil
}

// sshGenKey generates an ed25519 key pair without a passphrase (overwriting an existing file would make
// ssh-keygen prompt, so a random value is generated beforehand to skip it).
func sshGenKey(priv string) error {
	out, err := exec.Command("ssh-keygen", "-t", "ed25519", "-N", "", "-C", "vialync@"+hostnameOr("machine"), "-f", priv).CombinedOutput()
	if err != nil {
		return fmt.Errorf("生成密钥失败：%s（%w）", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func hostnameOr(fallback string) string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return fallback
	}
	return h
}

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

// ===== ssh-agent management =====

// sshAgentAdd loads the private key into ssh-agent (key to being passwordless: ssh must hold the private
// key to log in with an installed public key). On failure (common when the Windows ssh-agent service is not
// running) it automatically tries to start the agent service and retries once; if it still fails it returns
// an error with clear guidance on how to escalate privileges and enable the service.
func sshAgentAdd(privPath string) error {
	add := func() error {
		out, err := exec.Command("ssh-add", privPath).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s", strings.TrimSpace(string(out)))
		}
		return nil
	}
	addErr := add()
	if addErr == nil {
		return nil
	}
	if runtime.GOOS == "windows" {
		if serr := startWinSSHAgent(); serr == nil {
			// The agent service just started; retry the load once.
			if err2 := add(); err2 == nil {
				return nil
			}
		}
		return fmt.Errorf("ssh-add 失败（%v）；请以管理员身份启动系统 ssh-agent 并重试：\n"+
			"  PowerShell（管理员）：Set-Service ssh-agent -StartupType Automatic\n"+
			"                       Start-Service ssh-agent\n"+
			"然后再次运行 `vialync key agent add`。", addErr)
	}
	return fmt.Errorf("ssh-add 失败：%v", addErr)
}

// startWinSSHAgent tries to start the OpenSSH ssh-agent service on Windows and set it to auto-start.
// Needs administrator privileges; on failure it fails silently (priority first; the caller falls back to
// the privilege-escalation guidance).
func startWinSSHAgent() error {
	_ = exec.Command("sc", "config", "ssh-agent", "start=", "auto").Run()
	out, err := exec.Command("net", "start", "ssh-agent").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s", strings.TrimSpace(string(out)))
	}
	return nil
}

func sshAgentRemoveAll() error {
	return exec.Command("ssh-add", "-D").Run()
}

func sshAgentList() (string, error) {
	out, err := exec.Command("ssh-add", "-L").CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// ===== key push command =====

func newKeyPushCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "push <device>",
		Short: "将 SSH 公钥推送到设备（免密登录）",
		Long: "通过加密隧道将本机的 SSH 公钥安装到目标的 authorized_keys，并将\n" +
			"对应的私钥加载到本机的 ssh-agent，这样之后即可 `ssh <user>@<alias>` 免密登录（控制平面从不接触公钥/私钥）。\n" +
			"尽可能复用 `vialync link` 已建立的主连接；否则会自动打开独立隧道。",
		Args: cobra.ExactArgs(1),
		Run:  runKeyPush,
	}
	cmd.Flags().String("cp", "", "控制平面地址（默认：从配置文件读取）")
	cmd.Flags().String("user", "", "目标系统用户名（留空则交互式提示，默认使用本地用户名）")
	cmd.Flags().String("key", "", "临时密码（默认：本地保存的值或 VIALYNC_ACCESS_KEY 环境变量；更安全的方式是 --key-stdin）")
	cmd.Flags().Bool("key-stdin", false, "从标准输入读取一行作为临时密码（避免密钥出现在 ps/argv；与 --key 同时给出时以 --key 为准）")
	cmd.Flags().Bool("mux", false, "优先复用连接守护进程的主连接进行推送（默认：为速度直接经中继推送，无需守护进程）")
	cmd.Flags().Bool("verbose", false, "显示详细日志")
	return cmd
}

func runKeyPush(cmd *cobra.Command, args []string) {
	applyVerbose(cmd)
	cfg, err := config.Load()
	if err != nil {
		failf("加载配置：%v", err)
	}
	deviceID := NormalizeDeviceID(cfg.ResolveDevice(args[0]))
	accessKey := resolveAccessKey(cmd, cfg, deviceID)
	if accessKey == "" {
		failf("本机未保存设备（%s）的临时密码。\n"+
			"  · 使用 --key <key> 指定，或用 `vialync ssh <device>` 连接一次，会自动保存。\n"+
			"  · 在目标上运行 `vialync status` 查看最新密钥。", deviceID)
	}
	if err := runKeyPushFor(cmd, cfg, deviceID, accessKey); err != nil {
		failf("公钥推送失败：%v", err)
	}
}

// promptTargetUser interactively asks for the target system username, using def as the default
// (empty lets the user type it). It reads from stdin when that is a terminal, otherwise from the
// controlling console (the same pattern `vialync ssh` uses to prompt under a ProxyCommand);
// returns "" when no interactable console is reachable (script/headless) so the caller can fall
// back to a non-interactive error.
func promptTargetUser(def string) string {
	var r io.Reader
	var w io.Writer
	closeF := func() error { return nil }
	if isTTY(os.Stdin) {
		r, w = os.Stdin, os.Stderr
	} else {
		cr, cw, cf, cErr := openControlConsole()
		if cErr != nil {
			return def // no console to interact with; keep the deduced local username as-is
		}
		r, w, closeF = cr, cw, cf
	}
	defer closeF()
	if def != "" {
		fmt.Fprintf(w, "设备上的目标系统用户（回车使用 %q）：", def)
	} else {
		fmt.Fprintf(w, "设备上的目标系统用户：")
	}
	line, _ := bufio.NewReader(r).ReadString('\n')
	line = strings.TrimSpace(line)
	if line == "" {
		return def
	}
	return line
}

// validTargetUsername reports whether s is a plausible POSIX system username: 1-32 chars, the first a
// lowercase letter or underscore, the rest lowercase letters, digits, '_', '.', '-' and an optional terminal
// '$' (Samba machine-account convention). This is defense-in-depth for P2-42 so an odd `--user` value is never
// concatenated into the `keyinstall:<user>` framing identifier before the target's own user lookup runs.
func validTargetUsername(s string) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	first := s[0]
	if !(first >= 'a' && first <= 'z') && first != '_' {
		return false
	}
	for i := 1; i < len(s)-1; i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_', c == '.', c == '-':
		default:
			return false
		}
	}
	last := s[len(s)-1]
	if last == '$' { // optional Samba machine-account suffix; excluded from the body loop above
		last = s[len(s)-2]
	}
	return (last >= 'a' && last <= 'z') || (last >= '0' && last <= '9') || last == '_' || last == '.' || last == '-'
}

// runKeyPushFor implements the push workflow: select key -> push -> load ssh-agent -> update state.
func runKeyPushFor(cmd *cobra.Command, cfg *config.Config, deviceID, accessKey string) error {
	priv, pub, err := selectKeyPair()
	if err != nil {
		return err
	}
	systemUser, _ := cmd.Flags().GetString("user")
	if systemUser == "" {
		def := ""
		if cu, cerr := user.Current(); cerr == nil && cu.Username != "" {
			def = cu.Username
		}
		// Cross-machine pushes frequently target a different username than this host's, so confirm
		// it interactively (with the local username as the default) instead of silently assuming it.
		systemUser = promptTargetUser(def)
	}
	if systemUser == "" {
		return fmt.Errorf("无法确定目标系统用户名；请用 --user 指定")
	}
	// P2-42 (defense-in-depth): validate the username before it is concatenated into the `keyinstall:<user>`
	// stream identifier. The target agent already checks the user actually exists, but rejecting malformed
	// input client-side prevents odd characters (slashes, control bytes, spaces) from ever reaching the
	// framing protocol or misleading the target's lookup.
	if !validTargetUsername(systemUser) {
		return fmt.Errorf("无效的目标系统用户名 %q：必须为 1-32 个 [a-z_][a-z0-9_.-] 字符（可选以 $ 结尾）", systemUser)
	}

	fmt.Printf("将把公钥推送到用户 %s（设备 %s）：\n  %s\n", systemUser, deviceID, pub)
	// (P3-55) If we are reusing this machine's general-purpose default identity key (id_ed25519/id_rsa)
	// rather than a dedicated vialync_ed25519, installing it on the target means anyone holding that default
	// private key can now log in there — including other machines that share the same key. Surface that
	// explicitly before pushing so the user can opt to generate a dedicated key instead.
	if !strings.HasSuffix(priv, "vialync_ed25519") {
		fmt.Printf("注意：正在复用你的默认 SSH 密钥 %s。它的一份副本将被安装到 %s，因此任何持有该私钥的主机都会获得访问权。如果你不想扩大该密钥的适用范围，请改为生成一个专用的 `vialync` 密钥。\n", priv, deviceID)
	}

	// Passwordless public-key push is a light one-shot operation: by default it opens a standalone tunnel
	// directly through the relay (quick there and back, no connection daemon involved); only when --mux is
	// passed explicitly does it prefer reusing the connection daemon's main connection, falling back to a
	// standalone tunnel if the daemon is unavailable/fails.
	useMux, _ := cmd.Flags().GetBool("mux")
	if useMux {
		if s, serr := requestKeyInstallStream(deviceID, systemUser, accessKey); serr == nil {
			if cliVerbose {
				statusf("注意：正在复用连接守护进程的主连接来推送公钥。")
			}
			pushErr := keyInstallOverConn(s, pub)
			_ = s.Close()
			if pushErr == nil {
				finishInstallResult(cfg, priv, deviceID)
				return nil
			}
			// AGENT-P3-01: a protocol rejection is final — never retried through another tunnel.
			var rej *keyInstallRejectedError
			if errors.As(pushErr, &rej) {
				return pushErr
			}
			if cliVerbose {
				statusf("注意：子流推送失败（%v），回退到独立隧道。", pushErr)
			}
		} else if errors.Is(serr, errDaemonUnavailable) {
			// Only "daemon not available" justifies the standalone fallback; a substream authentication/protocol
			// failure is surfaced instead of being masked by opening a second tunnel.
			if cliVerbose {
				statusf("注意：连接守护进程不可用（%v），为推送打开独立主连接。", serr)
			}
		} else {
			return serr
		}
	}

	// Open a standalone reused main connection and use the keyinstall framing protocol.
	identity, ierr := transport.LoadIdentity()
	if ierr != nil {
		return fmt.Errorf("加载本地身份失败：%w", ierr)
	}
	ktr, terr := establishTunnel(cmd, cfg, deviceID, accessKey, identity, "", agent.SessionKindKeyInstall, true, true, false)
	if terr != nil {
		return terr
	}
	conn := ktr.conn
	cliUDP := ktr.cliUDP
	defer conn.Close()
	defer cliUDP.Close()

	if err := keyInstallViaFrames(conn, ktr.capabilityID, systemUser, pub); err != nil {
		return err
	}
	finishInstallResult(cfg, priv, deviceID)
	return nil
}

// finishInstallResult wraps up after a successful passwordless push: update state + load the private key
// into ssh-agent.
func finishInstallResult(cfg *config.Config, priv, deviceID string) {
	cfg.SetDeviceKeyState(deviceID, config.KeyStatePushed)
	if err := cfg.Save(); err != nil {
		log.Warn("failed to save configuration", zap.Error(err))
	}
	fmt.Println("✓ 公钥已安装到目标的 authorized_keys。")
	if err := sshAgentAdd(priv); err != nil {
		fmt.Printf("注意：无法将私钥自动加载到 ssh-agent（%v）。若需要免密登录，请运行 `vialync key agent add`。\n", err)
		return
	}
	fmt.Println("✓ 私钥已加载到 ssh-agent。现在可以免密 `ssh <user>@<alias>`。")
}

// keyInstallOverConn uses a raw byte stream (the loopback substream returned by the connection daemon):
// write the public-key line, read the receipt.
func keyInstallOverConn(c net.Conn, pubKey string) error {
	if _, err := fmt.Fprintf(c, "%s\n", pubKey); err != nil {
		return fmt.Errorf("发送公钥失败：%w", err)
	}
	// Reading the receipt has a timeout fallback so an unresponsive agent does not hang the CLI.
	_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
	r := bufio.NewReader(c)
	var sb strings.Builder
	buf := make([]byte, 512)
	// P3-56: read until the newline-terminated single-line receipt (the agent writes "OK\n" or
	// "ERR: <detail>\n"). The previous `Contains(sb,"OK")` check matched the substring in "BROKEN",
	// stopping the read early and truncating the error detail.
	for {
		n, err := r.Read(buf)
		if n > 0 {
			sb.Write(buf[:n])
			if strings.ContainsRune(sb.String(), '\n') {
				break
			}
		}
		if err != nil {
			break
		}
	}
	msg := strings.TrimSpace(sb.String())
	if msg == "OK" {
		return nil
	}
	// AGENT-P3-01: a well-formed non-OK reply is a protocol-level rejection; the caller must not retry it on a
	// fresh standalone tunnel (that would hide the target's answer and duplicate the attempt).
	return &keyInstallRejectedError{msg: msg}
}

// keyInstallRejectedError is a non-OK receipt from the target (e.g. authorization denied, unknown user).
type keyInstallRejectedError struct{ msg string }

func (e *keyInstallRejectedError) Error() string { return "目标回复：" + e.msg }

// keyInstallViaFrames uses the framing protocol (standalone main connection): OPEN keyinstall:<user> ->
// send the public-key line -> read the receipt. capID (when the CP issued one) is prefixed so the Agent
// re-checks the per-OPEN capability.
func keyInstallViaFrames(conn *transport.SecureConn, capID, systemUser, pubKey string) error {
	id := uint16(streamIDCLIBase)
	meta := "keyinstall:" + systemUser
	if capID != "" {
		meta = muxCapabilityPrefix + capID + ":" + meta
	}
	if err := writeForwardFrame(conn, &forwardFrame{Kind: frameOpen, StreamID: id, Data: []byte(meta)}); err != nil {
		return fmt.Errorf("打开 keyinstall 子流失败：%w", err)
	}
	if err := writeForwardFrame(conn, &forwardFrame{Kind: frameData, StreamID: id, Data: []byte(pubKey + "\n")}); err != nil {
		return fmt.Errorf("发送公钥失败：%w", err)
	}
	for {
		f, err := readForwardFrameTimeout(conn, 30*time.Second)
		if err != nil {
			return fmt.Errorf("读取回执失败：%w", err)
		}
		switch f.Kind {
		case frameData:
			if f.StreamID == id {
				msg := strings.TrimSpace(string(f.Data))
				if msg == "OK" {
					return nil
				}
				return fmt.Errorf("目标回复：%s", msg)
			}
		case frameClose:
			if f.StreamID == id {
				return fmt.Errorf("对端提前关闭了连接（未收到回执）")
			}
		}
	}
}

// readForwardFrameTimeout reads a frame with a timeout (SecureConn has no deadline, implemented with a
// goroutine + timer).
func readForwardFrameTimeout(r io.Reader, to time.Duration) (*forwardFrame, error) {
	fch := make(chan *forwardFrame, 1)
	ech := make(chan error, 1)
	go func() {
		f, err := readForwardFrame(r)
		if err != nil {
			ech <- err
			return
		}
		fch <- f
	}()
	select {
	case f := <-fch:
		return f, nil
	case err := <-ech:
		return nil, err
	case <-time.After(to):
		return nil, fmt.Errorf("等待目标回执超时")
	}
}

// ===== key agent command =====

func newKeyAgentCmd() *cobra.Command {
	agentCmd := &cobra.Command{
		Use:   "agent",
		Short: "管理 ssh-agent（加载/移除 SSH 私钥以启用免密登录）",
		Long: "管理本机的 OpenSSH ssh-agent：推送公钥后必须将匹配的私钥加载到其中，\n" +
			"这样 ssh 才能用已安装的密钥免密登录。子命令：add / remove / list。",
	}
	addCmd := &cobra.Command{
		Use:   "add",
		Short: "将本机私钥（id_ed25519/id_rsa/vialync_ed25519）加载到 ssh-agent",
		Run: func(cmd *cobra.Command, args []string) {
			priv, _, err := selectKeyPair()
			if err != nil {
				failf("%v", err)
			}
			if err := sshAgentAdd(priv); err != nil {
				failf("加载失败：%v", err)
			}
			fmt.Printf("✓ 已将 %s 加载到 ssh-agent。\n", priv)
		},
	}
	rmCmd := &cobra.Command{
		Use:   "remove",
		Short: "从 ssh-agent 移除所有私钥（禁用免密登录）",
		Run: func(cmd *cobra.Command, args []string) {
			if err := sshAgentRemoveAll(); err != nil {
				failf("移除失败：%v", err)
			}
			fmt.Println("✓ 已从 ssh-agent 移除所有私钥。")
		},
	}
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "列出当前已加载到 ssh-agent 的私钥指纹",
		Run: func(cmd *cobra.Command, args []string) {
			out, _ := sshAgentList()
			if out == "" {
				fmt.Println("（ssh-agent 中未加载任何私钥）")
				return
			}
			fmt.Println(out)
		},
	}
	agentCmd.AddCommand(addCmd, rmCmd, listCmd)
	return agentCmd
}

// ===== key reset command =====

func newKeyResetCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "reset <device>",
		Short: "重置设备已记录的免密登录状态",
		Long: "将本机为该设备记录的免密登录状态重置为未配置。它不会卸载已安装的公钥；\n" +
			"主要用于在停止对该设备使用免密登录后做记录清理。",
		Args: cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			cfg, err := config.Load()
			if err != nil {
				failf("加载配置：%v", err)
			}
			deviceID := NormalizeDeviceID(cfg.ResolveDevice(args[0]))
			cfg.SetDeviceKeyState(deviceID, config.KeyStateUnset)
			if err := cfg.Save(); err != nil {
				log.Warn("failed to save configuration", zap.Error(err))
			}
			fmt.Printf("已将设备 %s 的免密登录状态重置为“未配置”。\n", deviceID)
		},
	}
}

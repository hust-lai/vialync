// authorize.go `vialync authorize` / `vialync unauthorize` — authorization management of the device's
// root gate.
//
// Scenario: several employees remotely maintain an unattended industrial machine at a customer site.
// Daily-rotating short credentials are a burden to coordinate; employees want a long-lived password,
// but setting one requires login, and sharing a common account is undesirable.
//
// Approach: the device's local root
// authorizes this device with a personal account. Once authorized, that account can set/rotate a
// long-lived (security) password for the device from the web UI, and the team connects with that
// password. Login and authorization are mutually exclusive (an "own"-state device cannot be authorized
// again); any authorization change forces a security-password rotation.
//
// Trust anchor: the command requires root (the controlled device's highest privilege), and the CP side
// requires the device to be currently online (authorization is issued by this machine's local root, which
// runs the agent), so it can be executed safely without an account login. Because this CLI dials a fresh
// connection (it is never the agent's own registered control link), the request additionally carries an
// Ed25519 signature by this device's identity key — see signDeviceRootOp.
package main

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/protobuf/proto"
	"gopkg.in/yaml.v3"

	"github.com/hust-lai/vialync/agent/internal/agent"
	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/keysig"
	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"
)

// newAuthorizeCmd returns the authorize subcommand: authorize this device to an account (root gate).
// The target account then gains long(security) password management for this device on the web console.
func newAuthorizeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "authorize <account-email>",
		Short: "授权某账号管理此设备的固定密码（需要 root）",
		Long: "授权指定账号管理此设备的长效（安全）密码。\n" +
			"这适用于由多名工程师维护的共享/带界面设备（例如客户现场的工业 PC）：\n" +
			"被授权的账号可在 Web 控制台设置/轮换固定密码，团队即可使用稳定的长期密码连接。\n" +
			"需要 root：请用 `sudo` 运行。\n" +
			"登录与授权互斥：处于登录（own）状态的设备无法被授权。",
		Args: cobra.ExactArgs(1),
		Run:  runAuthorize,
	}
	cmd.Flags().String("cp", "", "控制平面地址（默认：从配置文件读取）")
	return cmd
}

// newUnauthorizeCmd returns the unauthorize subcommand: revoke the current authorization (root gate).
func newUnauthorizeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "unauthorize",
		Short: "撤销此设备当前的授权（需要 root）",
		Long: "撤销此设备当前被授权的账号。该账号将失去对\n" +
			"设备固定密码的管理权，且密码会被强制轮换（旧密码失效）。\n" +
			"需要 root：请用 `sudo` 运行。",
		Args: cobra.NoArgs,
		Run:  runUnauthorize,
	}
	cmd.Flags().String("cp", "", "控制平面地址（默认：从配置文件读取）")
	return cmd
}

// requireRoot ensures the current process runs as root; if not, it auto re-executes itself as root via
// sudo, and sudo prompts for the root (or user) password in the terminal. Root is the controlled
// device's natural trust anchor, so both authorize/unauthorize gate on this privilege.
//
// This way the user simply runs `vialync authorize <email>` (or `vialync unauthorize`) and the program
// elevates on their behalf; after elevation HOME points to the root home directory, so the config.yaml
// read matches the systemd agent exactly, avoiding the "joined but said not joined" split caused by the
// CLI and the agent reading different configurations.
func requireRoot() error {
	if runtime.GOOS == "windows" {
		// P1-1: on Windows there is no geteuid, so the root gate cannot just be skipped — otherwise any local
		// user could run `vialync authorize <email>` and hand over this device's security-password management to
		// an arbitrary account (the Windows half of the P0-2 trust chain). Enforce the same elevation used by the
		// admin install/uninstall flows: non-admin processes re-run themselves elevated via ShellExecute(runas).
		if !isWindowsAdmin() {
			elevateToRoot(elevateVisible) // re-runs this command elevated; never returns on success
		}
		return nil
	}
	if os.Geteuid() == 0 {
		return nil
	}

	// Not root: re-exec ourselves as root. sudo prompts for the root password in the current terminal.
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("解析可执行文件路径失败：%w", err)
	}
	if _, err := exec.LookPath("sudo"); err != nil {
		return fmt.Errorf("需要 root：在 PATH 中未找到 `sudo`；请用 `sudo` 重新运行")
	}
	cmd := exec.Command("sudo", append([]string{exe}, os.Args[1:]...)...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		return fmt.Errorf("sudo 执行失败：%w", err)
	}
	os.Exit(0)
	return nil
}

// runningAgentHome returns the HOME directory of the currently running agent process.
// It locates the agent main PID (systemd service, then the PID file) and reads HOME from
// that process's /proc/<pid>/environ.  Requires root to read another user's 0700 config,
// which requireRoot already guarantees — this makes the CLI read the *agent's* authoritative
// config regardless of which account the agent service runs under, instead of guessing from
// the current user's own home directory (the root cause of the "joined but said not joined" split).
func runningAgentHome() string {
	pid := 0
	if runtime.GOOS == "linux" {
		if out, err := exec.Command("systemctl", "show", "-p", "MainPID", "--value", "vialyncd").Output(); err == nil {
			if n, e := strconv.Atoi(strings.TrimSpace(string(out))); e == nil && n > 0 {
				pid = n
			}
		}
	}
	if pid <= 0 {
		if p, err := readAgentPID(); err == nil {
			pid = p
		}
	}
	if pid <= 0 {
		return ""
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
	if err != nil {
		return ""
	}
	for _, kv := range strings.Split(string(data), "\x00") {
		if strings.HasPrefix(kv, "HOME=") {
			return strings.TrimPrefix(kv, "HOME=")
		}
	}
	return ""
}

// loadAgentConfig loads the device config while preferring the running agent's own config file,
// so that DeviceID/Token always match the currently active daemon (no cross-account mismatch).
func loadAgentConfig() *config.Config {
	cfg, err := config.Load()
	if err != nil {
		failf("加载配置失败：%v", err)
	}
	if cfg.DeviceID != "" {
		return cfg
	}
	if home := runningAgentHome(); home != "" {
		data, err := os.ReadFile(filepath.Join(home, ".vialync", "config.yaml"))
		if err == nil {
			var c config.Config
			if yaml.Unmarshal(data, &c) == nil && c.DeviceID != "" {
				// (P3-49) No localhost:4242 guessing here: a joined agent always persists the Control Plane
				// addresses (control_plane_candidates) it was told at registration, so an agent config with a
				// DeviceID but no CP is abnormal. Leaving ControlPlane empty lets pickControlPlaneAddr resolve
				// via the persisted route cache / configured candidates instead of a dev-only hardcoded guess.
				return &c
			}
		}
	}
	return cfg
}

// signDeviceRootOp signs a device-root operation with this device's Ed25519 signing key, returning the values
// to fill into the request's signing_pubkey / signed_at / signature fields.
//
// The CP admits a device-root op (DEVICE_AUTHORIZE / DEVICE_UNAUTHORIZE) either from the device's own
// registered control link or with this signature (see controlplane.verifyDeviceIdentitySignature). These
// commands are one-shot CLIs on a fresh connection, so they can never be that link — and they cannot simply
// register as the device either, because the CP's clone guard refuses a second registration while the agent
// holds a live one. The key is the very one the agent pins as its signing anchor at DEVICE_REGISTER, and only
// root can read it (both commands already require root), so this preserves the "root on the local machine"
// trust anchor while keeping an anonymous socket unable to flip a victim device's ownership.
//
// domain receives the chosen signed_at so it can build the exact keysig input for that timestamp.
func signDeviceRootOp(domain func(signedAt int64) string) (pub []byte, signedAt int64, sig []byte, err error) {
	priv, pub, err := agent.LoadOrCreateDeviceSigningKey()
	if err != nil {
		return nil, 0, nil, err
	}
	signedAt = time.Now().Unix()
	return pub, signedAt, ed25519.Sign(priv, []byte(domain(signedAt))), nil
}

// runAuthorize handles `vialync authorize <email>`.
func runAuthorize(cmd *cobra.Command, args []string) {
	if err := requireRoot(); err != nil {
		failf("%v", err)
	}
	cfg := loadAgentConfig()
	if cfg.DeviceID == "" {
		failf("此设备尚未加入网络（请先运行 `vialync up`）")
	}
	// D9 mutual exclusion: a device already in the "own" (logged-in) state cannot be authorized again.
	if cfg.Token != "" {
		failf("此设备已登录（已自动绑定到某个所有者）；请先登出或解绑再授权")
	}
	cpAddr, _ := cmd.Flags().GetString("cp")
	cpAddr = pickControlPlaneAddr(cmd.Context(), cfg, cpAddr)

	// Sign the request with this device's identity key (see signDeviceRootOp): this CLI dials a fresh
	// connection, so the signature is what satisfies the CP's device-root gate.
	account := strings.TrimSpace(args[0])
	pub, signedAt, sig, serr := signDeviceRootOp(func(at int64) string {
		return keysig.DeviceAuthorizeInput(cfg.DeviceID, account, at)
	})
	if serr != nil {
		failf("加载此设备的签名密钥失败：%v", serr)
	}

	conn, err := transport.Dial(cmd.Context(), cpAddr, transport.GenerateClientTLSConfig())
	if err != nil {
		failf("连接控制平面失败：%v", err)
	}
	defer conn.Close()

	req := &pb.DeviceAuthorize{
		DeviceId: cfg.DeviceID, AccountEmail: account,
		SigningPubkey: pub, SignedAt: signedAt, Signature: sig,
	}
	if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_DEVICE_AUTHORIZE, req)); err != nil {
		failf("发送授权请求失败：%v", err)
	}

	var env pb.Envelope
	if err := wire.ReadMessage(conn, &env); err != nil {
		failf("读取授权结果失败：%v", err)
	}
	var ack pb.DeviceAuthorizeAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		failf("解析授权结果失败：%v", err)
	}
	if !ack.Success {
		failf("授权失败：%s", ack.Error)
	}

	// Update the local cache immediately so `vialync status` reflects the authorization without waiting for
	// the next heartbeat ack (which will confirm the CP's exact created_at timestamp shortly).
	_ = agent.SaveAuthorizationCache(account, time.Now().Unix())
	fmt.Printf("设备已授权给 %s\n", account)
	if ack.CurrentAccount != "" && ack.CurrentAccount != account {
		fmt.Printf("注意：先前对 %s 的授权已被移除，且设备的固定密码已轮换。\n", ack.CurrentAccount)
	}
	fmt.Println("被授权的账号现在可在 Web 控制台设置/轮换设备的固定密码。")
}

// runUnauthorize handles `vialync unauthorize`.
func runUnauthorize(cmd *cobra.Command, args []string) {
	if err := requireRoot(); err != nil {
		failf("%v", err)
	}
	cfg := loadAgentConfig()
	if cfg.DeviceID == "" {
		failf("此设备尚未加入网络（请先运行 `vialync up`）")
	}
	cpAddr, _ := cmd.Flags().GetString("cp")
	cpAddr = pickControlPlaneAddr(cmd.Context(), cfg, cpAddr)

	// Same device-identity signature as authorize: a one-shot CLI is never the device's own registered link.
	pub, signedAt, sig, serr := signDeviceRootOp(func(at int64) string {
		return keysig.DeviceUnauthorizeInput(cfg.DeviceID, at)
	})
	if serr != nil {
		failf("加载此设备的签名密钥失败：%v", serr)
	}

	conn, err := transport.Dial(cmd.Context(), cpAddr, transport.GenerateClientTLSConfig())
	if err != nil {
		failf("连接控制平面失败：%v", err)
	}
	defer conn.Close()

	req := &pb.DeviceUnauthorize{DeviceId: cfg.DeviceID, SigningPubkey: pub, SignedAt: signedAt, Signature: sig}
	if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_DEVICE_UNAUTHORIZE, req)); err != nil {
		failf("发送取消授权请求失败：%v", err)
	}

	var env pb.Envelope
	if err := wire.ReadMessage(conn, &env); err != nil {
		failf("读取取消授权结果失败：%v", err)
	}
	var ack pb.DeviceUnauthorizeAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		failf("解析取消授权结果失败：%v", err)
	}
	if !ack.Success {
		failf("取消授权失败：%s", ack.Error)
	}

	_ = agent.SaveAuthorizationCache("", 0)
	fmt.Println("已撤销授权。")
	fmt.Println("设备的固定密码已轮换；先前被授权的账号已无法再管理它。")
}

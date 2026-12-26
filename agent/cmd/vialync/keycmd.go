package main

import (
	"fmt"
	"github.com/spf13/cobra"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"github.com/hust-lai/vialync/agent/internal/agent"
	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/log"
	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"
)

func newKeyCmd() *cobra.Command {
	keyCmd := &cobra.Command{
		Use:   "key",
		Short: "管理设备临时密码",
	}

	revokeCmd := &cobra.Command{
		Use:   "revoke <device-id>",
		Short: "撤销设备的临时密码（立即失效、不可用）",
		Long: "撤销指定设备（设备识别码）的临时密码。一旦撤销，即使已知该密钥也不可用。\n" +
			"请先登录：`vialync login`，且只能撤销绑定到自己账号的设备。",
		Args: cobra.ExactArgs(1),
		Run:  runKeyRevoke,
	}
	revokeCmd.Flags().String("cp", "", "控制平面地址（默认：从配置文件读取）")

	rotateCmd := &cobra.Command{
		Use:   "rotate [device-id]",
		Short: "立即执行一次临时密码轮换",
		Long: "立即为设备执行一次临时密码轮换；新密钥立即生效，旧密钥失效。\n" +
			"不指定 device-id 时，轮换的是本设备自己的临时密码：它无需 vialync 账号 — 你会被提示\n" +
			"内联输入本机管理员（root/sudo）密码作为授权，机器所有者始终应能这样做（例如把设备从\n" +
			"曾调试它的人手中收回后）。\n" +
			"指定 device-id 时，改为轮换远程设备：该路径需要先登录，且只能轮换绑定到自己账号的\n" +
			"在线设备。两者都不会改变当前策略（rotate_24h / one_time）。\n" +
			"轮换后，在目标上运行 `vialync status` 查看新密钥。",
		Args: cobra.MaximumNArgs(1),
		Run:  runKeyRotate,
	}
	rotateCmd.Flags().String("cp", "", "控制平面地址（默认：从配置文件读取）")

	keyCmd.AddCommand(revokeCmd, rotateCmd)
	// Stage K: SSH passwordless public-key management (alongside the Access Key, both under `vialync key`).
	keyCmd.AddCommand(newKeyPushCmd(), newKeyAgentCmd(), newKeyResetCmd())
	return keyCmd
}

// runKeyRotate immediately rotates a device's Access Key once manually (keeping the current policy unchanged).
func runKeyRotate(cmd *cobra.Command, args []string) {
	cfg, err := config.Load()
	if err != nil {
		failf("加载配置：%v", err)
	}

	// No device-id → rotate THIS device's own Access Key. Authorized by root/sudo password (not a
	// vialync account), because the machine's admin must always be able to rotate the key it owns —
	// e.g. after taking a device back from someone who was debugging it. The running agent does the
	// actual rotation. This intentionally does NOT go through the account-verified CP push.
	if len(args) == 0 {
		runLocalKeyRotate()
		return
	}

	cpAddr, _ := cmd.Flags().GetString("cp")
	cpAddr = pickControlPlaneAddr(cmd.Context(), cfg, cpAddr)
	deviceID := NormalizeDeviceID(args[0])

	conn, err := transport.Dial(cmd.Context(), cpAddr, transport.GenerateClientTLSConfig())
	if err != nil {
		failf("连接控制平面失败：%v", err)
	}
	defer conn.Close()

	// establish the session identity (guide to login/registration if not logged in)
	if _, err := authenticate(conn, cfg); err != nil {
		if isNotLoggedIn(err) {
			loginRequired(cfg, "vialync key rotate")
		}
		failf("校验登录状态失败：%v", err)
	}

	// empty policy string = "trigger a single rotation, don't change the policy"
	req := &pb.KeyPolicySet{DeviceId: deviceID, Policy: ""}
	if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_KEY_POLICY_SET, req)); err != nil {
		failf("发送轮换请求失败：%v", err)
	}

	var env pb.Envelope
	if err := wire.ReadMessage(conn, &env); err != nil {
		failf("读取轮换响应失败：%v", err)
	}
	var ack pb.KeyPolicySetAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		failf("解析轮换响应失败：%v", err)
	}
	if !ack.Success {
		failf("轮换失败：%s", ack.Error)
	}
	fmt.Printf("设备 %s 的临时密码已轮换；新密钥现已生效（旧密钥失效）\n", deviceID)
	fmt.Println("在目标上运行 `vialync status` 查看新密钥。")
}

// runLocalKeyRotate rotates THIS device's own Access Key immediately and unconditionally.
// Authorization is the machine's admin password, requested inline — NOT by re-running the whole
// command under sudo, so the user never needs to know to prefix `vialync` with `sudo`. The rotation
// is performed by the running agent (the process that holds the device's CP connection); this command
// only signals it by writing a force-rotate marker into the agent's runtime directory. A privileged
// write is needed because the agent (headless service) usually runs as root and watches /root/.vialync,
// so the same sudo call that validates the password also places the marker (root home) and the local
func runLocalKeyRotate() {
	if !agentProcessRunning() {
		failf("本地代理未运行，因此现在无法轮换临时密码")
	}
	// The forced-rotation marker is written into the machine state dir the agent watches; under the P2-44
	// Users-RX hardening a standard user cannot write there, so non-admin invocations re-run elevated.
	elevateMachineWrite()

	marker := []byte("rotate-now")

	// 1) Write the marker into the dedicated control directory the running agent actually watches (P1-14,
	//    P3-88): %ProgramData%\vialync\control on Windows (machine layout), ~/.vialync/control on Unix.
	//    Previously this used the state root directly, which diverged after control IPCs moved to a
	//    dedicated subdirectory. ControlRequestDir ensures the dir exists (with the Users-write ACL on Windows).
	dir := agent.ControlRequestDir()
	if dir == "" {
		failf("无法解析用于轮换的代理控制目录")
	}
	if err := os.WriteFile(filepath.Join(dir, "rotate-key-now"), marker, 0600); err != nil {
		failf("请求轮换失败：%v", err)
	}

	// 2) Root-managed daemon (headless service watching /root/.vialync/control): the control dir resolved
	//    above is the invoker's, but a root agent watches /root/.vialync/control, so also place a marker
	//    there. `sudo` prompts on the controlling terminal — this is the "enter your password" step; the
	//    command is NOT re-run as `sudo vialync`.
	//    Known limitation (三审 P3): /root is the convention for a root-managed daemon. If the service runs
	//    with a custom HOME, its watch dir differs and this second marker mis-drops; both common layouts
	//    (user-level and /root) are covered. Probing the real agent state dir from its PID is left to a future
	//    enhancement (pidprobe already has process-identity discovery to reuse).
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		// Let sudo decide whether a password prompt is needed (it filters on cached credentials or tty);
		// we don't pre-print a prompt so the user isn't misled when sudo already has valid credentials.
		cmd := exec.Command("sudo", "sh", "-c",
			"mkdir -p /root/.vialync/control && printf 'rotate-now' > /root/.vialync/control/rotate-key-now && chmod 600 /root/.vialync/control/rotate-key-now")
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if cmd.Run() != nil {
			// The same-user marker above may still take effect; if the agent runs as root and this
			// failed, sudo's own message explains why. No extra error noise is printed here.
			fmt.Println("无法完全确认轮换；若代理以当前用户身份运行，则已在轮换中。")
		}
	}

	fmt.Println("已请求临时密码轮换；新密钥将很快生效（旧密钥失效）。")
	fmt.Println("运行 `vialync status` 查看新密钥。")
}

func runKeyRevoke(cmd *cobra.Command, args []string) {
	cfg, err := config.Load()
	if err != nil {
		failf("加载配置：%v", err)
	}
	cpAddr, _ := cmd.Flags().GetString("cp")
	cpAddr = pickControlPlaneAddr(cmd.Context(), cfg, cpAddr)

	deviceID := NormalizeDeviceID(args[0])

	conn, err := transport.Dial(cmd.Context(), cpAddr, transport.GenerateClientTLSConfig())
	if err != nil {
		log.Fatal("connect to control plane", zap.Error(err))
	}
	defer conn.Close()

	// establish the session identity (guide to login/registration if not logged in)
	if _, err := authenticate(conn, cfg); err != nil {
		if isNotLoggedIn(err) {
			loginRequired(cfg, "vialync key-revoke")
		}
		log.Fatal("auth failed", zap.Error(err))
	}

	req := &pb.KeyRevoke{DeviceId: deviceID}
	if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_KEY_REVOKE, req)); err != nil {
		log.Fatal("send revoke request", zap.Error(err))
	}

	var env pb.Envelope
	if err := wire.ReadMessage(conn, &env); err != nil {
		log.Fatal("read revoke ack", zap.Error(err))
	}
	var ack pb.KeyRevokeAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		log.Fatal("unmarshal revoke ack", zap.Error(err))
	}
	if !ack.Success {
		log.Fatal("revoke failed", zap.String("error", ack.Error))
	}
	fmt.Printf("设备 %s 的临时密码已撤销\n", deviceID)
}

package main

import (
	"context"
	"fmt"
	"github.com/spf13/cobra"
	"time"
	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/nat"
	"github.com/hust-lai/vialync/core/sessionid"
)

func newDoctorCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "诊断网络连接问题（NAT 类型/P2P/中继）",
		Long: "运行网络诊断，检查控制平面可达性、NAT 类型与 P2P 支持，帮助排查连接问题。\n" +
			"用法：\n" +
			"  vialync doctor\n" +
			"  vialync doctor -v   # 打印详细日志",
		Run: runDoctor,
	}
	cmd.Flags().String("cp", "", "控制平面地址（默认：从配置文件读取）")
	cmd.Flags().BoolP("verbose", "v", false, "打印详细调试日志（默认：静默）")
	return cmd
}

// runDoctor runs the network diagnostic: Control Plane reachability → NAT type → P2P support → relay availability.
func runDoctor(cmd *cobra.Command, args []string) {
	// In Linux system mode a non-root user can't read the root-owned config; delegate the whole diagnostic to the
	// root link daemon (it dials/pings the Control Plane as root and renders the report) so no sudo is needed.
	if daemonDelegate {
		readReadDelegated("doctor")
		return
	}
	applyVerbose(cmd)
	cfg, err := config.Load()
	if err != nil {
		failf("加载配置：%v", err)
	}

	cpAddr, _ := cmd.Flags().GetString("cp") // raw --cp; empty = auto via the candidate list

	fmt.Println("网络诊断（vialync doctor）")
	fmt.Println("━━━━━━━━━━━━━━━━━━━━━━")

	// 1. Control Plane reachability (QUIC/UDP handshake) + latency.
	//    Tries the candidate front-ends in order and reports the first reachable one, so a single down
	//    front-end doesn't cause a misleading "Control Plane unreachable" (mirrors how ssh/devices connect).
	latencyAddr, latency, err := probeControlPlaneLatency(cmd.Context(), cfg, cpAddr, 5*time.Second)
	cpOK := err == nil
	if cpOK {
		fmt.Printf("%s: ✓ %s  （延迟 %s，QUIC/UDP）\n", padCell("控制平面", 8), latencyAddr, latency.Round(time.Millisecond))
	} else {
		fmt.Printf("%s: ✗ %s（QUIC/UDP）\n", padCell("控制平面", 8), latencyAddr)
		fmt.Printf("          %v\n", err)
	}

	// 2. NAT type (STUN)
	natType, natErr := nat.DetectNAT(context.Background(), nil)
	fmt.Println()
	if natErr != nil && natType == nat.NATBlocked {
		fmt.Println(padCell("NAT 类型", 8) + ": ✗ UDP 被封 / 无法到达公共 STUN")
	} else if natErr != nil {
		fmt.Printf("%s: ⚠ 无法确定（%v）\n", padCell("NAT 类型", 8), natErr)
	} else {
		fmt.Printf("%s: %s\n", padCell("NAT 类型", 8), natType)
	}

	// 3. P2P support (based on NAT type)
	fmt.Println()
	switch natType {
	case nat.NATOpen, nat.NATFullCone, nat.NATRestrCone, nat.NATPortRestr, nat.NATCone:
		fmt.Println(padCell("P2P 直连", 8) + ": ✓ 支持（对 NAT 打洞友好）")
	case nat.NATSymmetric:
		fmt.Println(padCell("P2P 直连", 8) + ": ✗ 对称型 NAT，打洞困难")
		fmt.Println("          ↳ 连接将改用加密中继；仍可正常工作")
	default:
		fmt.Println(padCell("P2P 直连", 8) + ": ⚠ 无法确定")
	}

	// 4. Encrypted relay (co-deployed with the Control Plane; reachable if the CP is reachable)
	fmt.Println()
	if cpOK {
		fmt.Println(padCell("加密中继", 8) + ": ✓ 可用")
	} else {
		fmt.Println(padCell("加密中继", 8) + ": ✗ 依赖控制平面，当前不可用")
	}

	// 4.5 Self-hosted relay (local RelayHint config; tried first after a P2P failure, then falls back to the official relay)
	if cfg.RelayHint != "" {
		hintAddr, _ := sessionid.SplitRelayHint(cfg.RelayHint)
		fmt.Println(padCell("自建中继", 8) + ": ✓ 已配置（" + hintAddr + "）")
		fmt.Println("          ↳ P2P 失败后尝试，若不可达则回退到官方中继")
	} else {
		fmt.Println(padCell("自建中继", 8) + ": 未配置（使用官方中继；可用 `vialync relay ip:port#token` 设置一个）")
	}

	// 4.6 Local SSH server: the agent forwards tunnel traffic to this address. A healthy network cannot make
	// `vialync ssh` work if nothing is listening here (Windows does not enable OpenSSH Server by default).
	fmt.Println()
	sshdAddr := sshdAddrFromConfig(cfg)
	sshdOK := probeSSHD(sshdAddr) == nil
	if sshdOK {
		fmt.Printf("%s: ✓ %s\n", padCell("本机 SSH", 8), sshdAddr)
	} else {
		fmt.Printf("%s: ✗ %s（未监听）\n", padCell("本机 SSH", 8), sshdAddr)
		fmt.Println("          ↳ 隧道可用但 ssh 无法登录；运行 `vialync status` 查看开启步骤")
	}

	// result summary
	fmt.Println()
	fmt.Println("━━━━━━━━━━━━━━━━━━━━━━")
	switch {
	case !cpOK:
		fmt.Println("结果：控制平面不可达 — 请先解决网络问题 ✗")
		fmt.Println()
		fmt.Println("建议：")
		fmt.Println("  • 确认控制平面服务正在运行，且允许 UDP 4242（CP）/4243（中继）")
		fmt.Println("  • 控制平面/中继默认使用基于 UDP 的 QUIC，并在相同端口上提供 TCP 回退；请同时放行 UDP 与 TCP 4242/4243，以便在 UDP 被过滤的环境下新连接也能建立")
		fmt.Println("  • 检查该网络能否访问公共 UDP（或依赖 TCP 回退）")
	case natType == nat.NATSymmetric:
		fmt.Println("结果：网络正常，但对称型 NAT 需要加密中继（自动选择）⚠")
	case natErr != nil && natType == nat.NATBlocked:
		fmt.Println("结果：UDP 受限，P2P 直连可能失败；请检查防火墙 ⚠")
	case !sshdOK:
		fmt.Println("结果：网络正常，但本机未运行 SSH 服务；远端 `vialync ssh` 连接后将无法登录 ⚠")
	default:
		fmt.Println("结果：一切正常，可以正常连接 ✓")
	}
}

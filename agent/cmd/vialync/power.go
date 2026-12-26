package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/hust-lai/vialync/agent/internal/agent"
	"github.com/hust-lai/vialync/core/config"
)

// newPowerCmd exposes the remote-power switch. The switch is OFF by default: a bound controller (phone) can only
// reboot/shutdown this machine after the user explicitly enables it here or from the tray. When on, the agent
// advertises the power.reboot / power.shutdown capabilities so the phone shows the two actions; when off, a stale
// client that still asks is refused with error code 3.
func newPowerCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "power [on|off]",
		Short: "允许手机/控制端重启或关机本机（默认关闭）",
		Long: "开启或关闭远程电源操作。开启后，已绑定账号的手机可以通过已认证的 P2P/中继通道\n" +
			"重启或关机本机；关闭时本机不广播电源能力，手机端相应入口不可用。\n" +
			"不带参数时显示当前状态。",
		Args: cobra.MaximumNArgs(1),
		Run:  runPower,
	}
}

func runPower(cmd *cobra.Command, args []string) {
	if len(args) == 0 {
		showPowerState()
		return
	}
	on, ok := parseOnOff(args[0])
	if !ok {
		failf("用法：vialync power <on|off>")
	}
	if err := updatePowerConfig(ipcRequest{Op: "set", Enabled: on}); err != nil {
		failf("保存电源操作设置失败：%v", err)
	}
	if on {
		if !agent.PowerPlatformSupported() {
			fmt.Println("注意：本平台暂不支持执行重启/关机，开启后手机端仍会显示入口但操作会失败。")
		}
		fmt.Println("电源操作已开启：已绑定账号的手机可以重启或关机本机。")
	} else {
		fmt.Println("电源操作已关闭：手机端不再显示重启/关机入口，已有请求会被拒绝。")
	}
	fmt.Println("代理运行中时数秒内生效（会自动重新注册设备能力）；本机代理未运行则在下次启动后生效。")
}

// showPowerState prints the persisted switch, the live agent state and platform support in one place.
func showPowerState() {
	cfg, err := config.Load()
	if err != nil {
		failf("加载配置失败：%v", err)
	}
	state := "已关闭"
	if cfg != nil && cfg.PowerControlEnabled {
		state = "已开启"
	}
	fmt.Printf("%s %s\n", padCell("电源操作：", 16), state)
	if !agent.PowerPlatformSupported() {
		fmt.Printf("%s 本平台不支持\n", padCell("平台支持：", 16))
		return
	}
	fmt.Printf("%s 重启 / 关机（power.reboot / power.shutdown）\n", padCell("可用动作：", 16))
	fmt.Println("运行 `vialync power on` 开启，`vialync power off` 关闭。")
}

// updatePowerConfig uses the same write/delegate/elevate ladder as `vialync files`: write directly when this
// process may, delegate the identical mutation to the root/SYSTEM link daemon when it may not, and elevate only
// when there is no daemon to delegate to.
func updatePowerConfig(req ipcRequest) error {
	if err := applyPowerConfigOp(req); err != nil {
		if derr := delegateConfigIPC("powerupdate", req); derr == nil {
			return nil
		}
		elevateMachineWrite()
		return err // report the local failure; the delegation failure is secondary
	}
	return nil
}

// applyPowerConfigOp performs the config mutation for `vialync power on|off`. The same function runs in the CLI
// (direct write) and inside the root link daemon (delegated write), so the untrusted IPC payload is validated
// identically on both paths.
func applyPowerConfigOp(req ipcRequest) error {
	if req.Op != "set" {
		return fmt.Errorf("未知的电源操作：%q", req.Op)
	}
	on := req.Enabled
	return config.Update(func(c *config.Config) error {
		c.PowerControlEnabled = on
		return nil
	})
}

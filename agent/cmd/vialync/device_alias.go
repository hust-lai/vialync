// device_alias.go `vialync device alias` — unified account-level connection alias management.
//
// The account-level alias ("what you want to call this device") is stored on the Control Plane per account
// (the device_aliases table, keyed by account + device), managed uniformly from the CLI and the web. It takes
// precedence over the agent-reported device_name as the ssh Host name, and is account-scoped: renaming never
// affects how other accounts see the same device. Same-account uniqueness is enforced server-side.

package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"google.golang.org/protobuf/proto"

	"github.com/hust-lai/vialync/core/config"
	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"
)

// newDeviceCmd returns the `vialync device` command group (now: device-name management).
// To the user there is a single "device name" concept: the friendly name used for
// `ssh <user>@<name>`. It is stored on the Control Plane, shared across machines of the account.
func newDeviceCmd() *cobra.Command {
	renameCmd := &cobra.Command{
		Use:   "rename <device> [<new-name>]",
		Short: "重命名设备（或查看其设备名）",
		Long: "重命名设备 —— 设置用于 `ssh <user>@<name>` 的设备友好名。\n" +
			"该名称存储于控制平面，并在你账号的所有机器间共享。\n" +
			"  · 提供新的名称进行设置。\n" +
			"  · 传入空字符串 \"\" 以清除自定义名称（回退到上报的主机名）。\n" +
			"  · 省略新名称则查看当前名称。\n" +
			"请先登录：`vialync login`",
		Args: cobra.RangeArgs(1, 2),
		Run:  runDeviceAlias,
	}
	delCmd := &cobra.Command{
		Use:   "device",
		Short: "管理设备的连接名",
	}
	renameCmd.Flags().String("cp", "", "控制平面地址（默认：从配置文件读取）")
	delCmd.AddCommand(renameCmd)
	return delCmd
}

// runDeviceAlias handles `vialync device rename <device> [<new-name>]`.
func runDeviceAlias(cmd *cobra.Command, args []string) {
	cfg, err := config.Load()
	if err != nil {
		failf("加载配置失败：%v", err)
	}
	deviceID, err := resolveDeviceID(cmd, cfg, args[0])
	if err != nil {
		failf("%v", err)
	}
	if deviceID == "" {
		failf("无效的设备：%s", args[0])
	}

	if len(args) == 2 {
		// Rename writes to the machine-level config (~/.vialync config.yaml) via syncDevicesFromCP; on
		// Windows a standard user gets read-only access there, so re-run elevated like login/bind/logout
		// (P2-44). View mode below only reads, so it does not elevate.
		elevateMachineWrite()
		setDeviceAlias(cmd, cfg, deviceID, args[1])
		return
	}

	// view mode: show the current device name (fallback to the reported hostname for display)
	info, err := fetchDeviceFromCP(cmd.Context(), cfg, deviceID)
	if err != nil {
		failf("获取设备信息失败：%v", err)
	}
	if info == nil {
		failf("未找到设备 %s（或未绑定到此账号）", FormatDeviceID(deviceID))
	}
	if info.Alias == "" {
		fmt.Printf("设备 %s 的设备名：（未设置；使用主机名 \"%s\"）\n", FormatDeviceID(deviceID), info.DeviceName)
		fmt.Printf("可通过以下命令设置：vialync device rename %s <name>\n", args[0])
	} else {
		fmt.Printf("设备 %s 的设备名：%s\n", FormatDeviceID(deviceID), info.Alias)
	}
}

// setDeviceAlias sets the device's name via DEVICE_ALIAS_SET, then propagates the new name to the local
// name map and ~/.ssh/config so the change takes effect on this machine immediately.
func setDeviceAlias(cmd *cobra.Command, cfg *config.Config, deviceID, alias string) {
	alias = strings.TrimSpace(alias)
	if alias != "" && !validSSHAlias(alias) {
		failf("名称无效：不允许空格/通配符/路径分隔符")
	}

	conn, err := transport.Dial(cmd.Context(), pickControlPlaneAddr(cmd.Context(), cfg, ""), transport.GenerateClientTLSConfig())
	if err != nil {
		failf("连接控制平面失败：%v", err)
	}
	defer conn.Close()
	if _, err := authenticate(conn, cfg); err != nil {
		if isNotLoggedIn(err) {
			loginRequired(cfg, "vialync device rename")
		}
		failf("重命名设备需要先登录：%v", err)
	}

	req := &pb.AliasSet{DeviceId: NormalizeDeviceID(deviceID), Alias: alias}
	if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_DEVICE_ALIAS_SET, req)); err != nil {
		failf("发送名称请求失败：%v", err)
	}
	var env pb.Envelope
	if err := wire.ReadMessage(conn, &env); err != nil {
		failf("读取名称结果失败：%v", err)
	}
	var ack pb.AliasSetAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		failf("解析名称结果失败：%v", err)
	}
	if !ack.Success {
		failf("重命名失败：%s", ack.Error)
	}

	effective := ack.Alias
	if effective == "" {
		effective = ack.DeviceName
	}
	name := ack.DeviceName
	if name == "" {
		name = FormatDeviceID(deviceID)
	}
	if ack.Alias == "" {
		fmt.Printf("已清除 %s 的自定义名称（回退到主机名 \"%s\"）\n", name, effective)
	} else {
		fmt.Printf("设备 %s 的设备名现在为：%s（ssh Host = %s）\n", name, ack.Alias, effective)
	}

	// propagate to local cfg.Devices + ~/.ssh/config (canonical dedup applied inside)
	syncDevicesFromCP(cmd, cfg)
}

// fetchDeviceFromCP returns the CP DeviceInfo for the given device (nil if absent / not owned).
func fetchDeviceFromCP(ctx context.Context, cfg *config.Config, deviceID string) (*pb.DeviceInfo, error) {
	conn, err := transport.Dial(ctx, pickControlPlaneAddr(ctx, cfg, ""), transport.GenerateClientTLSConfig())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if _, err := authenticate(conn, cfg); err != nil {
		return nil, err
	}
	if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_LIST_DEVICES, &pb.ListDevicesRequest{})); err != nil {
		return nil, err
	}
	var env pb.Envelope
	if err := wire.ReadMessage(conn, &env); err != nil {
		return nil, err
	}
	var list pb.DeviceList
	if err := proto.Unmarshal(env.Payload, &list); err != nil {
		return nil, err
	}
	for _, d := range list.Devices {
		if d.DeviceId == deviceID {
			return d, nil
		}
	}
	return nil, nil
}

// account-level alias provisioning at bind time is now done on the shared bind session
// (bindSession.provisionAlias), so no standalone dialing helper is needed (P3-51).

// tray.go `vialync tray` companion tray process (two-process architecture, stage D, stage F0 extended cross-platform).
//
// The core agent runs as a system-level service (starts at boot, no login needed, can be SSH'd to even
// without login); this command is an independent user-level companion process that starts at login and
// only handles the graphical display (tray icon, Device ID/Access Key, current connection groupings,
// connection notifications). It does not participate in any connection.
//
// Autostart method: Linux is configured by install.sh (XDG autostart / systemctl --user);
// Windows/macOS register the login autostart automatically on first run (Registry Run key / LaunchAgent plist).
//
// Usage: called by the user-level service; normally it does not need to be run by hand.
package main

import (
	"github.com/spf13/cobra"

	"github.com/hust-lai/vialync/agent/internal/agent"
)

// newTrayCmd returns the tray subcommand.
func newTrayCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "tray",
		Short: "配套托盘进程（登录后显示图标与连接通知）",
		Long: "将目标侧托盘作为独立进程运行：显示设备识别码 / 临时密码 / 当前连接，\n" +
			"并在有新会话时发送桌面通知。核心代理（系统级服务）负责保持连接存活；\n" +
			"本命令只处理界面。Linux 开机自启动见部署指南；\n" +
			"在 Windows/macOS 上它会在首次运行时自动注册登录自启动。",
		Run: func(cmd *cobra.Command, args []string) {
			agent.RunTrayCompanion()
		},
	}
}

// newTrayAutostartCmd returns the login-autostart hidden launcher (Windows): relaunches `vialync tray` with
// CREATE_NO_WINDOW so no console window is ever allocated, then exits. The HKCU Run key points here.
func newTrayAutostartCmd() *cobra.Command {
	return &cobra.Command{
		Use:    "tray-autostart",
		Short:  "托盘的隐藏式登录自启动启动器（Windows）",
		Hidden: true,
		Run: func(cmd *cobra.Command, args []string) {
			agent.RunTrayAutostart()
		},
	}
}

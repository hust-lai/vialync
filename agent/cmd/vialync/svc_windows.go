//go:build windows

// svc_windows.go implements the `vialync svc` subcommand: manage the Windows system service (install/remove/status).
//
// Purpose: register the core agent as a boot-start Windows service so the machine is reachable over
// SSH without requiring a user login. The tray (a unified entry point) "install service / autostart"
// also calls the functions implemented by this command.

package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

// newSvcCmd returns the svc subcommand (Windows only; see svc_other.go for other platforms).
func newSvcCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "svc <install|uninstall|status>",
		Short: "管理 Windows 系统服务（开机自启，无需登录即可连接）",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			switch args[0] {
			case "install":
				if err := InstallService(); err != nil {
					fmt.Fprintln(os.Stderr, "错误:", err)
					os.Exit(1)
				}
				fmt.Println("系统服务已安装并启动；它随系统启动，允许无需登录的 SSH。")
			case "uninstall":
				if err := RemoveService(); err != nil {
					fmt.Fprintln(os.Stderr, "错误:", err)
					os.Exit(1)
				}
				fmt.Println("系统服务已移除。")
			case "start":
				if err := StartService(); err != nil {
					fmt.Fprintln(os.Stderr, "错误:", err)
					os.Exit(1)
				}
				fmt.Println("系统服务已启动。")
			case "stop":
				if err := StopService(); err != nil {
					fmt.Fprintln(os.Stderr, "错误:", err)
					os.Exit(1)
				}
				fmt.Println("系统服务已停止。")
			case "status":
				installed, err := ServiceInstalled()
				if err != nil {
					fmt.Fprintln(os.Stderr, "错误:", err)
					os.Exit(1)
				}
				fmt.Printf("系统服务：%s\n", map[bool]string{true: "已安装", false: "未安装"}[installed])
			default:
				fmt.Fprintln(os.Stderr, "未知子命令:", args[0])
				os.Exit(1)
			}
		},
	}
}

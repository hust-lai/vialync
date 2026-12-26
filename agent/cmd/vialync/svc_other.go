//go:build !windows

// svc_other.go is the non-Windows implementation of `vialync svc`: it points the user to system service management.
// Linux uses systemd (registered by install.sh), macOS uses LaunchAgent.

package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

// newSvcCmd points non-Windows platforms to system service management.
func newSvcCmd() *cobra.Command {
	return &cobra.Command{
		Use:    "svc",
		Short:  "服务管理（仅 Windows）",
		Hidden: true,
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Fprintln(os.Stderr, "svc 命令仅在 Windows 上可用；Linux 请使用 systemd，macOS 请使用 launchctl。")
			os.Exit(1)
		},
	}
}

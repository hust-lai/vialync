//go:build !windows

package agent

// revealKeyFromTray is Windows-only; elsewhere the tray points the user at the sudo command.
func revealKeyFromTray() string {
	return "请在终端运行 `sudo vialync status --reveal` 查看临时密码"
}

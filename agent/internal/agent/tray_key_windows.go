//go:build windows

package agent

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// revealKeyFromTray starts `vialync status --key-ui` elevated (one UAC confirmation). The elevated child
// shows the Access Key in a message box and copies it to the clipboard; the tray itself never reads the
// Administrator-only key file.
func revealKeyFromTray() string {
	exe, err := os.Executable()
	if err != nil {
		return "无法定位 vialync 可执行文件：" + err.Error()
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	args, _ := windows.UTF16PtrFromString("status --key-ui")
	dir, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	if err := windows.ShellExecute(0, verb, file, args, dir, int32(windows.SW_HIDE)); err != nil {
		return "无法请求管理员权限：" + err.Error()
	}
	return ""
}

//go:build windows

// open_folder_windows.go Opens a directory in Explorer on Windows.
package agent

import (
	"fmt"
	"os/exec"
	"syscall"
)

// openFolder opens dir in Explorer. The console window is hidden, and explorer.exe is only started (never
// waited on) because it hands the request to the already-running shell and may return a non-zero code.
func openFolder(dir string) error {
	cmd := exec.Command("explorer.exe", dir)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("无法打开 %s：%v", dir, err)
	}
	_ = cmd.Process.Release()
	return nil
}

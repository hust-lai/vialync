//go:build linux

// open_folder_linux.go Opens a directory in the desktop file manager on Linux via xdg-open.
package agent

import (
	"fmt"
	"os/exec"
)

// openFolder opens dir in the user's file manager using xdg-open.
func openFolder(dir string) error {
	cmd := exec.Command("xdg-open", dir)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("无法打开 %s：%v", dir, err)
	}
	_ = cmd.Process.Release()
	return nil
}

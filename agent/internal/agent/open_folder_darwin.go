//go:build darwin

// open_folder_darwin.go Opens a directory in Finder on macOS via `open`.
package agent

import (
	"fmt"
	"os/exec"
)

// openFolder opens dir in Finder using `open`.
func openFolder(dir string) error {
	cmd := exec.Command("open", dir)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("无法打开 %s：%v", dir, err)
	}
	_ = cmd.Process.Release()
	return nil
}

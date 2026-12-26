//go:build windows

package agent

import (
	"fmt"
	"os/exec"
	"strings"
	"syscall"
)

// hiddenCommand builds a child process that never flashes a console window. The tray is a console-subsystem
// binary launched at login, so every child it spawns must hide its window.
func hiddenCommand(exe string, args ...string) *exec.Cmd {
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd
}

// folderPickerScript opens the standard Windows folder picker. A Go process without a message pump cannot host
// the shell dialog itself, so the picker runs in Windows PowerShell (always present as powershell.exe) with
// WinForms loaded; -STA is required by FolderBrowserDialog.
const folderPickerScript = "Add-Type -AssemblyName System.Windows.Forms;" +
	"$d = New-Object System.Windows.Forms.FolderBrowserDialog;" +
	"$d.Description = '选择文件夹';" +
	"$d.ShowNewFolderButton = $false;" +
	"if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write($d.SelectedPath) }"

// pickBrowseFolder shows the folder picker and returns the chosen path, or "" when the user cancelled.
func pickBrowseFolder() (string, error) {
	out, err := hiddenCommand("powershell.exe", "-NoProfile", "-STA", "-Command", folderPickerScript).Output()
	if err != nil {
		return "", fmt.Errorf("无法打开文件夹选择窗口：%v", err)
	}
	return strings.TrimSpace(string(out)), nil
}

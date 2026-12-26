//go:build windows

// selfdelete_windows.go Windows self-delete of the running vialync.exe.
//
// A running exe is locked, so it cannot be removed in place; a detached, no-window PowerShell deletes
// it a moment after this process exits. The deleter is launched with CREATE_NO_WINDOW and detached from
// the parent console: launching a nested console app from inside Windows Terminal would otherwise make
// WT minimize to the taskbar to show the flash/console hand-off when the parent exits — which reads as
// "the terminal auto-minimized after uninstall".
package main

import (
	"fmt"
	"os/exec"
	"strings"

	"golang.org/x/sys/windows"
)

func removeOwnBinary(exe string) {
	// Not using cmd nested quotes (error-prone); use -LiteralPath with single-quoted paths instead.
	ps := fmt.Sprintf("Start-Sleep -Seconds 3; Remove-Item -Force -LiteralPath '%s'",
		strings.ReplaceAll(exe, "'", "''"))
	del := exec.Command("powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps)
	del.SysProcAttr = &windows.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	if del.Start() == nil {
		fmt.Println("vialync.exe 将在本进程退出后自行删除")
	} else {
		fmt.Printf("请手动删除：%s\n", exe)
	}
}

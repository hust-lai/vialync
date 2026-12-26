//go:build windows

package agent

import "syscall"

var (
	modkernel32          = syscall.NewLazyDLL("kernel32.dll")
	moduser32            = syscall.NewLazyDLL("user32.dll")
	procGetConsoleWindow = modkernel32.NewProc("GetConsoleWindow")
	procShowWindow       = moduser32.NewProc("ShowWindow")
)

// swHide is the SW_HIDE value for the Win32 ShowWindow API.
const swHide = 0

// hideTrayConsole hides the tray companion process's console window on Windows.
// `vialync.exe` is a console-subsystem binary, and the tray is launched by the login autostart
// (HKCU Run registry value `"<exe>" tray`); without hiding, a black console window pops up and stays
// on every user login. The tray is a long-lived UI companion, so we hide its console at startup.
func hideTrayConsole() {
	hwnd, _, _ := procGetConsoleWindow.Call()
	if hwnd == 0 {
		return
	}
	procShowWindow.Call(hwnd, uintptr(swHide))
}

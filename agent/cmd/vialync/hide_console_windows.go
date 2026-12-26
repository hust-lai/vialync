//go:build windows

// hide_console_windows.go hides this process's console window on Windows.
//
// `vialync.exe` is compiled as a console-subsystem binary so that CLI usage (ssh/forward/doctor/…) gets
// terminal output. But link (the connection-reuse daemon) and the tray are also launched by the login
// autostart (HKCU Run registry key) as background companions; if they keep their console, a black
// PowerShell/console window pops up and stays on every user login. These two commands therefore hide
// their own console window at startup, so login is clean while the CLI still works normally in a terminal.

package main

import "syscall"

var (
	modkernel32          = syscall.NewLazyDLL("kernel32.dll")
	moduser32            = syscall.NewLazyDLL("user32.dll")
	procGetConsoleWindow = modkernel32.NewProc("GetConsoleWindow")
	procShowWindow       = moduser32.NewProc("ShowWindow")
)

// swHide is the SW_HIDE value for the Win32 ShowWindow API.
const swHide = 0

// hideConsoleWindow hides this process's attached console window, if any.
// Windows login-autostart launches console-subsystem processes with a visible console; for the long-lived
// link/tray companion processes we hide that console so the user never sees a stray window on boot.
func hideConsoleWindow() {
	hwnd, _, _ := procGetConsoleWindow.Call()
	if hwnd == 0 {
		return
	}
	procShowWindow.Call(hwnd, uintptr(swHide))
}

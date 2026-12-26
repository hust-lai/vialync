//go:build windows

package agent

import "golang.org/x/sys/windows"

// trayIconSize returns the target pixel size of the system tray small icon (DPI adaptive).
// It is 16 at 100% DPI and 32 at 200%. Used with a multi-size ICO to pick a matching bitmap,
// so CreateIconFromResourceEx barely scales, eliminating gray edges. Falls back to 16 on failure.
func trayIconSize() int {
	smCXSMICON := uintptr(49)
	r, _, _ := windows.NewLazySystemDLL("user32.dll").NewProc("GetSystemMetrics").Call(smCXSMICON)
	if r == 0 {
		return 16
	}
	if r < 16 {
		return 16
	}
	if r > 256 {
		return 256
	}
	return int(r)
}

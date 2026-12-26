//go:build windows

// open_url_windows.go Opens a URL in the default browser on Windows.
package agent

import (
	"os/exec"
	"syscall"
)

// openURL opens the given URL in the user's default browser via the
// `rundll32 url.dll,FileProtocolHandler` mechanism (a clean way to launch the
// default Windows browser without spawning a visible console window).
func openURL(url string) {
	cmd := exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", url)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Start(); err != nil {
		return // best-effort: never dereference a nil *os.Process (P2-59)
	}
	_ = cmd.Process.Release()
}

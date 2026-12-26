//go:build linux

// open_url_linux.go Opens a URL in the default browser on Linux via xdg-open.
package agent

import (
	"os/exec"
)

// openURL opens the given URL in the user's default browser using xdg-open.
// Best-effort: if xdg-open cannot be started (no desktop session, missing binary), fail silently instead of
// panicking on a nil *os.Process (P2-59).
func openURL(url string) {
	cmd := exec.Command("xdg-open", url)
	if err := cmd.Start(); err != nil {
		return
	}
	_ = cmd.Process.Release()
}

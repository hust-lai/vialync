//go:build darwin

// open_url_darwin.go Opens a URL in the default browser on macOS via `open`.
package agent

import (
	"os/exec"
)

// openURL opens the given URL in the user's default browser using `open`.
// Best-effort: guard Start() so a nil *os.Process is never dereferenced (P2-59).
func openURL(url string) {
	cmd := exec.Command("open", url)
	if err := cmd.Start(); err != nil {
		return
	}
	_ = cmd.Process.Release()
}

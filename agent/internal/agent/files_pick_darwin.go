//go:build darwin

package agent

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
)

// hiddenCommand builds a child process. macOS already has no console window to hide.
func hiddenCommand(exe string, args ...string) *exec.Cmd { return exec.Command(exe, args...) }

// pickBrowseFolder shows the native folder chooser via AppleScript and returns the chosen path, or "" when the
// user cancelled (osascript exits non-zero with -128 for a dismissed dialog).
func pickBrowseFolder() (string, error) {
	var stderr bytes.Buffer
	cmd := hiddenCommand("osascript", "-e",
		`POSIX path of (choose folder with prompt "选择文件夹")`)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := stderr.String()
		if strings.Contains(msg, "-128") || strings.Contains(msg, "User canceled") {
			return "", nil // dismissed by the user: a normal cancellation, not a failure
		}
		return "", fmt.Errorf("无法打开文件夹选择窗口：%v", err)
	}
	return strings.TrimSpace(string(out)), nil
}

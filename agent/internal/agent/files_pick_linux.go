//go:build linux

package agent

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// hiddenCommand builds a child process. Linux already has no console window to hide.
func hiddenCommand(exe string, args ...string) *exec.Cmd { return exec.Command(exe, args...) }

// pickBrowseFolder shows a desktop folder chooser through whichever dialog tool the desktop ships (zenity for
// GTK/GNOME, kdialog for KDE) and returns the chosen path. "" means the user cancelled. A plain Go program has
// no native file dialog, so these helpers are the portable way to reuse the desktop's own picker.
func pickBrowseFolder() (string, error) {
	pickers := [][]string{
		{"zenity", "--file-selection", "--directory", "--title=选择文件夹"},
		{"kdialog", "--getexistingdirectory", "."},
	}
	for _, p := range pickers {
		out, err := hiddenCommand(p[0], p[1:]...).Output()
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				return "", nil // the tool ran and the dialog was dismissed
			}
			continue // this picker is not installed: try the next one
		}
		return strings.TrimSpace(string(out)), nil
	}
	return "", fmt.Errorf("未找到可用的文件夹选择器（请安装 zenity 或 kdialog）")
}

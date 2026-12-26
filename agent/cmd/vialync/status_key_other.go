//go:build !windows

// status_key_other.go is the non-Windows half of the elevated-key paths. `status --reveal` runs through
// sudo (see elevateToRoot); the tray's message-box variant is Windows-only, so here it just points the
// user at the sudo command.

package main

import (
	"fmt"
	"os"
)

// statusElevated reports whether this process already runs as root.
func statusElevated() bool { return os.Geteuid() == 0 }

// runStatusKeyUI is Windows-only; on other platforms `sudo vialync status --reveal` is the supported path.
func runStatusKeyUI() {
	fmt.Println("请运行 `sudo vialync status --reveal` 查看临时密码。")
	os.Exit(1)
}

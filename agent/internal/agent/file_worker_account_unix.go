//go:build !windows

// file_worker_account_unix.go Unix account probes for privilege separation.
//
// On Linux the agent runs as the root systemd service, so reads must be delegated to the logged-in user's
// worker. macOS keeps the per-user in-process backend, so no separation is required there.

package agent

import (
	"os"
	"runtime"
)

// requiresPrivilegeSeparation reports whether this process runs as root on Linux.
func requiresPrivilegeSeparation() bool {
	return runtime.GOOS == "linux" && os.Geteuid() == 0
}

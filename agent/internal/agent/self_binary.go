// self_binary.go detects that the executable on disk was replaced while this process kept running.
//
// Long-lived, user-session processes cannot be restarted by `vialync update`: it replaces /usr/local/bin/vialync and
// restarts the root agent service, which is all a system service can do from outside a desktop session. The desktop
// tray and the user-context file-worker therefore watch their own binary and hand over on their own:
//   - the worker exits, so the tray stops dialing an old worker and spawns the new one (ensureFileWorkerRunning),
//   - the tray re-executes itself, so its menu/labels are the new build rather than the one loaded at login.
//
// Without this, an update leaves an old worker serving uploads until logout — the failure that made a fixed release
// look unfixed on a machine that has already upgraded.
package agent

import (
	"os"
	"strings"
	"time"
)

// selfBinary returns the installed path of the running executable plus a snapshot of it. On Linux (and macOS) the
// readlink behind os.Executable() appends " (deleted)" once the file has been replaced underneath a running process,
// so the suffix is trimmed to keep a path that can be re-stat'ed; the snapshot is nil when it cannot be read.
func selfBinary() (string, os.FileInfo) {
	exe, err := os.Executable()
	if err != nil {
		return "", nil
	}
	exe = strings.TrimSuffix(exe, " (deleted)")
	st, err := os.Stat(exe)
	if err != nil {
		return exe, nil
	}
	return exe, st
}

// installedBinaryChanged reports whether the file at exe no longer matches the snapshot taken at startup, i.e. an
// update (or install.sh) has replaced it and this process is running stale code. Size + modification time are enough:
// updaters always write a fresh file (the CLI stages a temp file and renames it), so neither stays the same.
func installedBinaryChanged(exe string, snap os.FileInfo) bool {
	if exe == "" || snap == nil {
		return false
	}
	st, err := os.Stat(exe)
	if err != nil {
		return true // gone or being replaced: treat as changed and hand over on the next spawn
	}
	return st.Size() != snap.Size() || !st.ModTime().Equal(snap.ModTime())
}

// binaryWatchInterval is how often the worker/tray re-stat their executable. It only costs one stat, so it can be
// frequent: the sooner the stale worker exits, the sooner a fresh upload attempt succeeds after an update.
const binaryWatchInterval = 10 * time.Second

//go:build windows

package agent

// pidProcessAlive reports whether the process for the given PID is truly alive (Windows).
// It reuses processAlive from tray_manage_windows.go (real liveness check via tasklist), fixing the
// "pid file exists → falsely reported as running" case where the tray reported permanently after the
// agent crashed (P2-21). os.FindProcess/ signal probing do not determine liveness on Windows.
func pidProcessAlive(pid int) bool {
	return processAlive(pid)
}

//go:build !windows

package agent

// RunTrayAutostart is only used by the Windows login autostart (CREATE_NO_WINDOW relaunch). On other platforms
// the tray is started by the distro autostart (systemd --user / XDG / LaunchAgent), so this falls through to the
// normal in-process tray.
func RunTrayAutostart() {
	RunTrayCompanion()
}

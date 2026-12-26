//go:build linux || windows || darwin

// tray_power.go: the tray-side "电源操作" switch, the graphical counterpart of `vialync power on|off`.
//
// Like the file switches, the tray never edits config.yaml itself: it shells out to the same CLI verb through a
// hidden child process, so the write/delegate/elevate ladder (and the elevation fallback) stays in one place.

package agent

// setPowerControlFromTray toggles remote reboot/shutdown (`vialync power on|off`).
func setPowerControlFromTray(on bool) string {
	state := "off"
	if on {
		state = "on"
	}
	out, err := runVialyncHidden("power", state)
	if err != nil {
		return "切换失败：" + cliFailureMessage(out, err)
	}
	if on {
		return "电源操作已开启：手机可以重启或关机本机"
	}
	return "电源操作已关闭：手机端重启/关机入口已隐藏"
}

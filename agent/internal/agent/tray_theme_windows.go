//go:build windows

package agent

import "golang.org/x/sys/windows/registry"

// trayPrefersLightIcon reports whether the Windows notification area is LIGHT, in which case the tray must
// draw the dark-core mark. Windows 10/11 expose the app theme under Personalize\AppsUseLightTheme, and the
// taskbar follows it (including the Windows 11 "light taskbar" option); a missing key is treated as light,
// which keeps the historical black icon as the default.
func trayPrefersLightIcon() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`, registry.QUERY_VALUE)
	if err != nil {
		return true
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("AppsUseLightTheme")
	if err != nil {
		return true
	}
	return v != 0
}

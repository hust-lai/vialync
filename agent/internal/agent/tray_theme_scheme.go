package agent

import "strings"

// Theme mapping shared by platform detectors (pure helpers so they are unit-testable on any OS).

// lightFromColorScheme maps the XDG desktop portal's org.freedesktop.appearance/color-scheme value:
// 0 = no preference, 1 = prefer dark, 2 = prefer light. known=false means the portal has no opinion (or
// returned a value this build does not know), so the caller should try the next signal.
func lightFromColorScheme(scheme uint32) (light bool, known bool) {
	switch scheme {
	case 1:
		return false, true
	case 2:
		return true, true
	default:
		return false, false
	}
}

// lightFromGTKTheme derives the preference from GTK_THEME (for example "Adwaita:dark"). An unset/empty value is
// not an opinion; any other value counts as light, matching GTK's default theme.
func lightFromGTKTheme(theme string) (light bool, known bool) {
	theme = strings.TrimSpace(theme)
	if theme == "" {
		return false, false
	}
	return !strings.Contains(strings.ToLower(theme), "dark"), true
}

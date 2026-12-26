//go:build darwin

package agent

// trayPrefersLightIcon keeps the historical dark-core mark on macOS: the menu-bar tinting of our bitmap icon is
// not exposed by the systray library, so there is no reliable signal to switch on.
func trayPrefersLightIcon() bool { return true }

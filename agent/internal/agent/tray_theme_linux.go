//go:build linux

package agent

import (
	"context"
	"os"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
)

// Linux panels can be light or dark, and the tray icon is a bitmap the panel renders as-is — it does not tint
// symbolic icons for us. The XDG desktop portal exposes the system colour scheme (GNOME, KDE and other portal
// backends), so the mark can follow the panel instead of staying black-core and disappearing on a dark bar.
const (
	portalBus      = "org.freedesktop.portal.Desktop"
	portalPath     = "/org/freedesktop/portal/desktop"
	portalIface    = "org.freedesktop.portal.Settings"
	appearanceNS   = "org.freedesktop.appearance"
	colorSchemeKey = "color-scheme"

	// The tray polling loop asks once per tick; a short cache keeps that from becoming a D-Bus round-trip every
	// two seconds while still reflecting a theme change within a few seconds.
	themeCacheTTL = 5 * time.Second
	portalTimeout = 800 * time.Millisecond
)

var themeCache struct {
	sync.Mutex
	light bool
	at    time.Time
	valid bool
}

// trayPrefersLightIcon reports whether the panel behind the tray is LIGHT (i.e. the dark-core mark is readable).
// Signal order: XDG portal colour-scheme, then GTK_THEME, then the historical light default.
func trayPrefersLightIcon() bool {
	themeCache.Lock()
	defer themeCache.Unlock()
	if themeCache.valid && time.Since(themeCache.at) < themeCacheTTL {
		return themeCache.light
	}
	light := detectLightPanel()
	themeCache.light, themeCache.at, themeCache.valid = light, time.Now(), true
	return light
}

func detectLightPanel() bool {
	if light, known := lightFromColorScheme(portalColorScheme()); known {
		return light
	}
	if light, known := lightFromGTKTheme(os.Getenv("GTK_THEME")); known {
		return light
	}
	return true
}

// portalColorScheme reads org.freedesktop.appearance/color-scheme (0 unknown, 1 dark, 2 light). Any failure
// (no session bus, portal absent, timeout) returns 0 so the caller falls back to another signal.
func portalColorScheme() uint32 {
	conn, err := dbus.SessionBus()
	if err != nil {
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), portalTimeout)
	defer cancel()
	obj := conn.Object(portalBus, dbus.ObjectPath(portalPath))
	var v dbus.Variant
	if err := obj.CallWithContext(ctx, portalIface+".Read", 0, appearanceNS, colorSchemeKey).Store(&v); err != nil {
		return 0
	}
	scheme, ok := v.Value().(uint32)
	if !ok {
		return 0
	}
	return scheme
}

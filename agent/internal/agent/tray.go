//go:build linux || windows || darwin

// tray.go System tray + desktop notification shared utilities (phase D, phase F0 expanded to Windows/macOS).
//
// Under the two-process architecture, the core agent runs as a system-level service (headless)
// and no longer embeds the tray. The tray is started by a separate companion process
// `vialync tray` (RunTrayCompanion, see tray_companion.go) at the user level after login.
//
// This file only keeps the cross-platform shared facilities:
//   - Tray state atomic variables (trayRunning/currentTray), used by notify.go for notification routing
//   - Icon generation, identification code formatting helpers
//
// Headless fallback: without a graphical session (Linux without DISPLAY/WAYLAND_DISPLAY) the tray
// does not start, only logs, and does not affect the core agent's connectivity.

package agent

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"sync/atomic"

	"github.com/gogpu/systray"
)

var (
	// trayRunning marks whether the tray is running (used by notify.go for notification routing).
	trayRunning atomic.Bool
	// currentTray holds the current tray instance.
	currentTray atomic.Value // *systray.SystemTray
)

// getTray returns the current tray instance (may be nil).
func getTray() *systray.SystemTray {
	v := currentTray.Load()
	if v == nil {
		return nil
	}
	return v.(*systray.SystemTray)
}

// formatDeviceID returns the display form of the device identification code: returns it as-is, without any dashes/grouping.
// The identification code is uniformly a 9-digit pure number, easy to say aloud/type.
func formatDeviceID(id string) string { return id }

// trayIconConnBadge generates the "connected" badge: a solid red disc (circle) with NO number — the active-
// connection count is shown in the tray menu ("Active Connections (n)"), not on the icon. The bitmap stays
// square (system tray icons are), but the circle leaves the corners transparent so it reads as a round dot on
// the tray. The input color alpha drives the breathing animation: pass 255 for a steady full-opacity dot, or
// portion from breatheAlpha for a pulsing "breathing lamp" glow.
func trayIconConnBadge(c color.RGBA, alpha byte) []byte {
	c.A = alpha
	size := trayIconSize()
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	center := size / 2
	// radius ~45% of the size so the dot reads as a circle within the square tray slot (not filling it edge
	// to edge, which would look like a square).
	r := int(float64(size) * 0.45)
	r2 := r * r
	for y := 0; y < size; y++ {
		dy := y - center
		for x := 0; x < size; x++ {
			dx := x - center
			if dx*dx+dy*dy <= r2 {
				img.Set(x, y, c)
			} else {
				img.Set(x, y, color.RGBA{0, 0, 0, 0})
			}
		}
	}
	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}

// trayIconEmpty returns a fully transparent (empty) PNG of the tray size. It is the "disappeared" half of the
// active-connection appear/disappear loop, so the red dot toggles against nothing rather than against the logo.
func trayIconEmpty() []byte {
	size := trayIconSize()
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	// image.NewRGBA zeroes every pixel (alpha 0), so the icon renders as nothing.
	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}

// trayIconBytes returns the brand icon matching the current OS theme (dark taskbar -> light-core mark) and
// the system tray small-icon size, for use with SetIcon.
//   - Picks the ICO variant whose core contrasts with the taskbar: black core on a light bar, light core on a
//     dark one. A single black asset disappears on the dark bar, leaving only the grey satellites.
//   - Prefers the PNG closest to trayIconSize() (DPI adaptive) among the embedded .ico sizes;
//     the small sizes in the .ico are "hard-edge bitmaps", which Windows barely scales, avoiding gray edges.
//   - On decode failure falls back to the old logic (icon.png nearest-neighbor scaled to target size).
func trayIconBytes() []byte {
	ico := trayIconICODark
	if trayPrefersLightIcon() {
		ico = trayIconICO
	}
	if b := pickIconForSize(ico, trayIconSize()); len(b) > 0 {
		return b
	}
	return resizePNG(trayIconPNG, trayIconSize())
}

// resizePNG decodes the PNG and scales it to target x target (nearest neighbor), returning re-encoded PNG bytes.
func resizePNG(data []byte, target int) []byte {
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return data
	}
	return resizePNGImg(img, target)
}

// resizePNGImg scales an image.Image to target x target (nearest neighbor), returning PNG bytes.
func resizePNGImg(img image.Image, target int) []byte {
	b := img.Bounds()
	sw, sh := b.Dx(), b.Dy()
	out := image.NewRGBA(image.Rect(0, 0, target, target))
	if sw > 0 && sh > 0 {
		for y := 0; y < target; y++ {
			sy := b.Min.Y + y*sh/target
			for x := 0; x < target; x++ {
				sx := b.Min.X + x*sw/target
				out.Set(x, y, img.At(sx, sy))
			}
		}
	}
	var buf bytes.Buffer
	_ = png.Encode(&buf, out)
	return buf.Bytes()
}

package agent

import (
	"bytes"
	"image/png"
	"testing"
)

// TestIconICO verifies that every embedded icon.ico can be parsed and that the entries selected for a
// target size are valid PNGs. Both variants are checked: the dark-core mark for light taskbars and the
// light-core mark for dark ones.
func TestIconICO(t *testing.T) {
	for name, ico := range map[string][]byte{"icon.ico": trayIconICO, "icon-dark.ico": trayIconICODark} {
		entries := icoEntries(ico)
		if len(entries) == 0 {
			t.Fatalf("%s has no parseable entries", name)
		}

		have := map[int]bool{}
		for _, e := range entries {
			have[e.size] = true
		}
		for _, want := range []int{16, 20, 24, 32, 48, 64, 128, 256} {
			if !have[want] {
				t.Errorf("%s missing %dpx size", name, want)
			}
		}

		for _, target := range []int{16, 32, 256} {
			b := pickIconForSize(ico, target)
			if len(b) == 0 {
				t.Fatalf("%s: pickIconForSize(%d) returned nothing", name, target)
			}
			if _, err := png.Decode(bytes.NewReader(b)); err != nil {
				t.Fatalf("%s: selected %dpx entry is not a valid PNG: %v", name, target, err)
			}
		}
	}
}

// TestTrayIconBytesFollowsTheme checks that the face actually changes with the theme: the two variants
// differ in their core pixels, so "theme detection works" must be observable in the emitted bytes.
func TestTrayIconBytesFollowsTheme(t *testing.T) {
	light := pickIconForSize(trayIconICO, trayIconSize())
	dark := pickIconForSize(trayIconICODark, trayIconSize())
	if len(light) == 0 || len(dark) == 0 {
		t.Fatal("both icon variants must provide a frame for the tray size")
	}
	if bytes.Equal(light, dark) {
		t.Fatal("light and dark tray icons are identical; the theme switch would have no visible effect")
	}
}

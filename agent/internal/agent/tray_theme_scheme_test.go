package agent

import "testing"

func TestLightFromColorScheme(t *testing.T) {
	cases := []struct {
		scheme      uint32
		wantLight   bool
		wantKnown   bool
		description string
	}{
		{0, false, false, "no preference"},
		{1, false, true, "prefer dark"},
		{2, true, true, "prefer light"},
		{7, false, false, "unknown value"},
	}
	for _, c := range cases {
		light, known := lightFromColorScheme(c.scheme)
		if light != c.wantLight || known != c.wantKnown {
			t.Errorf("%s: lightFromColorScheme(%d) = (%v,%v), want (%v,%v)",
				c.description, c.scheme, light, known, c.wantLight, c.wantKnown)
		}
	}
}

func TestLightFromGTKTheme(t *testing.T) {
	cases := []struct {
		theme       string
		wantLight   bool
		wantKnown   bool
		description string
	}{
		{"", false, false, "unset"},
		{"   ", false, false, "blank"},
		{"Adwaita", true, true, "default light theme"},
		{"Adwaita:dark", false, true, "explicit dark variant"},
		{"  Breeze-Dark  ", false, true, "dark theme with surrounding space"},
		{"HighContrast", true, true, "other theme"},
	}
	for _, c := range cases {
		light, known := lightFromGTKTheme(c.theme)
		if light != c.wantLight || known != c.wantKnown {
			t.Errorf("%s: lightFromGTKTheme(%q) = (%v,%v), want (%v,%v)",
				c.description, c.theme, light, known, c.wantLight, c.wantKnown)
		}
	}
}

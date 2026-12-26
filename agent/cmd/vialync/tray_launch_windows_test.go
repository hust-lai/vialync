//go:build windows

package main

import "testing"

// TestParseDesktopSessions covers the desktop/tray probe parsing that the service watchdog relies on. It must
// pair a tray with the session it actually runs in, so another logged-on user's tray cannot mask a missing one.
func TestParseDesktopSessions(t *testing.T) {
	out := "" +
		"explorer.exe|1|DESKTOP-NTLSRN5\\lai|0\r\n" +
		"explorer.exe|1|DESKTOP-NTLSRN5\\lai|0\r\n" + // second explorer (shell restart) must not duplicate
		"vialync.exe|1|DESKTOP-NTLSRN5\\lai|1\r\n" + // tray in session 1
		"explorer.exe|2|DESKTOP-NTLSRN5\\bob|0\r\n" + // a second logged-on user
		"vialync.exe|2|DESKTOP-NTLSRN5\\bob|1\r\n" + // tray in session 2
		"vialync.exe|0|NT AUTHORITY\\SYSTEM|0\r\n" + // agent service: not a tray
		"garbage line\r\n"

	got := parseDesktopSessions(out)
	if len(got) != 2 {
		t.Fatalf("sessions = %+v, want 2", got)
	}
	bySession := map[uint32]desktopSession{}
	for _, s := range got {
		bySession[s.session] = s
	}
	if s := bySession[1]; s.user != `DESKTOP-NTLSRN5\lai` || !s.tray {
		t.Errorf("session 1 = %+v, want lai with tray", s)
	}
	if s := bySession[2]; s.user != `DESKTOP-NTLSRN5\bob` || !s.tray {
		t.Errorf("session 2 = %+v, want bob with tray", s)
	}
}

// TestParseDesktopSessionsMissingTray: an explorer session with no tray in it must be reported as tray=false,
// which is exactly the signal the watchdog acts on.
func TestParseDesktopSessionsMissingTray(t *testing.T) {
	got := parseDesktopSessions("explorer.exe|1|DESKTOP-X\\lai|0\r\nvialync.exe|0|NT AUTHORITY\\SYSTEM|0\r\n")
	if len(got) != 1 || got[0].tray {
		t.Fatalf("sessions = %+v, want one tray-less desktop session", got)
	}
}

func TestSanitizeTaskName(t *testing.T) {
	if got := sanitizeTaskName(`DESKTOP-X\lai`); got != "DESKTOP-X-lai" {
		t.Fatalf("sanitizeTaskName = %q", got)
	}
}

// TestTrayTaskCommandUsesHiddenAutostart guards against Task Scheduler launching the console-subsystem tray
// directly, which pops a visible console window whose closure kills the tray.
func TestTrayTaskCommandUsesHiddenAutostart(t *testing.T) {
	const exe = `C:\Program Files\Vialync\vialync.exe`
	got := trayTaskCommand(exe)
	want := `"` + exe + `" tray-autostart`
	if got != want {
		t.Fatalf("trayTaskCommand = %q, want %q", got, want)
	}
}

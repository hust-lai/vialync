//go:build windows

// tray_companion_windows.go Platform-specific parts of the Windows tray companion process (phase F0).
//
// It reuses the same menu/polling logic as Linux (see tray_companion.go); it only provides:
//   - hasGUI: the companion process in a Windows user session always has a desktop, so always true
//     (see notify_gui.go)
//   - ensureAutostart: writes the HKCU\...\CurrentVersion\Run registry value for login autostart
//     (idempotent)
//
// Desktop notifications always go through the tray ShowNotification; without a tray, notifyViaCommand
// stays silent (see notify_gui.go).

package agent

import (
	"os"
	"path/filepath"

	"go.uber.org/zap"
	"golang.org/x/sys/windows/registry"

	"github.com/hust-lai/vialync/core/log"
	"github.com/hust-lai/vialync/core/transport"
)

// autostartValueName name of the login-autostart registry value (under the HKCU Run key).
const autostartValueName = "vialync-tray"

// trayVbsName is the hidden-launcher script that Windows login autostart runs via wscript.exe. wscript is a
// GUI-subsystem host (it allocates no console), and it starts `vialync.exe tray` with the window hidden (the
// 2nd `intWindowStyle` arg is 0 = SW_HIDE). Launching the console-subsystem tray exe directly from the Run key
// would make Windows allocate a visible console window on every login; going through wscript keeps NO terminal
// window at all — not even a flash.
const trayVbsName = "tray-launch-hidden.vbs"

// trayHiddenLauncherVbs returns the path of the hidden-launcher script, creating its parent dir if needed.
// It reuses the machine config dir (%ProgramData%\Vialync) which the tray already writes config/runtime files
// to, so on an installed box standard Users can write it and uninstall can find it again.
func trayHiddenLauncherVbs() string {
	dir, err := transport.MachineConfigDir()
	if err != nil || dir == "" {
		return ""
	}
	return filepath.Join(dir, trayVbsName)
}

// ensureAutostart registers login autostart that launches the tray with its console hidden natively at
// startup (hideTrayConsole). It deliberately does NOT route through the wscript/VBS hidden-launcher: that
// script lived under %ProgramData%\Vialync and could go missing (cleared during an upgrade/reinstall) while
// the HKCU Run key still pointed at it — wscript then failed with "Cannot find script file ...tray-launch-
// hidden.vbs" on EVERY login, and because the tray itself boots from that Run entry, nothing ever recreated it
// (a chicken-and-egg deadlock). A direct hidden native launch has no external-file dependency, so the missing-
// file error is impossible and autostart is self-healing. Idempotent: re-running only overwrites the same value.
func ensureAutostart() {
	// Also inject the PowerShell ssh-alias tab-completion (idempotent) so native PowerShell can
	// complete `ssh user@<alias><TAB>` from ~/.ssh/config, matching bash/zsh out of the box.
	ensureSSHCompleter()

	exe, err := os.Executable()
	if err != nil {
		log.Warn("autostart: get executable path failed", zap.Error(err))
		return
	}

	value := `"` + exe + `" tray-autostart`

	k, _, err := registry.CreateKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Run`, registry.SET_VALUE)
	if err != nil {
		log.Warn("autostart: create registry key failed", zap.Error(err))
		return
	}
	defer k.Close()

	if err := k.SetStringValue(autostartValueName, value); err != nil {
		log.Warn("autostart: set registry value failed", zap.Error(err))
	}
}

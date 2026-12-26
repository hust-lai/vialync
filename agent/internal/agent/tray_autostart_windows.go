//go:build windows

package agent

import (
	"os"
	"os/exec"
	"syscall"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/log"
)

// createNoWindow is the Win32 CREATE_NO_WINDOW process-creation flag: the child process gets NO console window
// allocated at all (as opposed to STARTF_USESHOWWINDOW/SW_HIDE, which creates then hides one).
const createNoWindow = 0x08000000

// RunTrayAutostart is the hidden-launch entry point used by login autostart (HKCU Run) and the service's
// interactive Task Scheduler fallback. It relaunches `vialync tray` with CREATE_NO_WINDOW so the
// console-subsystem tray runs with NO console window whatsoever.
// Direct `"<exe>" tray` from the Run key allocates a console that hideTrayConsole cannot always dismiss, and
// closing that window kills the tray — this launcher avoids allocating a console in the first place. It is
// native and self-healing (no .vbs / external file to go missing, unlike the old wscript hidden-launcher):
// this launcher hides its own short-lived console, spawns the detached window-less tray, and exits.
func RunTrayAutostart() {
	// This launcher itself is launched by the Run key as a console-subsystem exe; hide its own console for the
	// brief moment until it spawns the tray and exits.
	hideTrayConsole()
	exe, err := os.Executable()
	if err != nil {
		return
	}
	cmd := exec.Command(exe, "tray")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: createNoWindow, // child gets no console window allocated
		HideWindow:    true,
	}
	if err := cmd.Start(); err != nil {
		log.Warn("tray autostart: spawn hidden tray failed", zap.Error(err))
		return
	}
	// Detach and exit: the spawned tray runs independently; this short-lived launcher is done.
	os.Exit(0)
}

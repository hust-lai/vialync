package main

import (
	"os"
	"path/filepath"

	"golang.org/x/term"

	"github.com/hust-lai/vialync/core/transport"
)

// terminalStdin reports whether standard input is a real terminal. This must be a proper TTY check (not a
// mode-char-device check): under a systemd service, stdin is /dev/null — a character device that
// isTTY() would mistake for a terminal, which would send the service itself into the interactive branch.
func terminalStdin() bool {
	return term.IsTerminal(int(os.Stdin.Fd()))
}

// openAgentLog opens (append) the background agent's log file under ~/.vialync, so a detached `vialync up`
// keeps its diagnostics even though stdout/stderr are redirected away from the originating terminal.
func openAgentLog() (*os.File, error) {
	dir, err := transport.MachineLogDir()
	if err != nil {
		return nil, err
	}
	return os.OpenFile(filepath.Join(dir, "log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
}

package main

import (
	"path/filepath"
	"strings"
)

// isVialyncAgentArgs reports whether argv belongs to a vialync CORE agent process
// (the `vialync up` / `vialync agent` process, including the systemd/SCM managed service).
// Companion processes (`vialync tray`, `vialync link`) and unrelated processes that merely
// mention "vialync" in their arguments must NOT be treated as a running agent.
func isVialyncAgentArgs(args []string) bool {
	if len(args) < 2 {
		return false
	}
	if args[0] == "" || !strings.Contains(filepath.Base(args[0]), "vialync") {
		return false
	}
	sub := strings.ToLower(args[1]) // cobra subcommand: "up"/"agent" = core agent
	return sub == "up" || sub == "agent"
}

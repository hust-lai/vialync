//go:build windows

package main

import (
	"bytes"
	"os/exec"
	"strconv"
	"strings"
)

// processIsVialyncAgentName reports whether the process for pid is a vialync agent process (P2-14).
// Use tasklist to look up the image name of pid and accept it when it names a vialync binary (the
// core ships as vialync.exe / vialyncd.exe / vialync-agent.exe). This prevents a stale PID-file entry
// whose PID has been reused by an unrelated process from being taskkill'd.
func processIsVialyncAgentName(pid int) bool {
	if pid <= 0 {
		return false
	}
	out, err := exec.Command("tasklist", "/FI", "PID eq "+strconv.Itoa(pid), "/NH", "/FO", "CSV").Output()
	if err != nil {
		return false
	}
	// tasklist CSV: "image.exe","pid","session",... — find the image token and match it.
	line := bytes.ToLower(bytes.TrimSpace(out))
	if !bytes.Contains(line, []byte(strconv.Itoa(pid))) {
		return false
	}
	if i := bytes.Index(line, []byte("\"")); i >= 0 {
		if j := bytes.IndexByte(line[i+1:], '"'); j >= 0 {
			img := string(line[i+1 : i+1+j])
			return strings.Contains(img, "vialync")
		}
	}
	return false
}

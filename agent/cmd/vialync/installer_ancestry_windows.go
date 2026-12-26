//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// startedByInstallerUninstaller reports whether this process was launched (directly or through a short
// intermediate process) by an Inno Setup uninstaller, whose image is unins000.exe / uninsNNN.exe.
//
// Why this exists: installers built before the --installer-managed flag existed call
// `vialync uninstall -y [--keep]` with no marker. When such an old uninstaller runs a newer CLI, the CLI
// would see unins000.exe next to itself and delegate right back to the uninstaller — a loop that never
// removes anything (Inno's uninstaller refuses a second concurrent instance). Detecting the ancestry
// makes the newer CLI fall back to the built-in cleanup instead, so mixed installer/CLI versions work.
func startedByInstallerUninstaller() bool {
	// One PowerShell call walks the whole parent chain and prints each image name; `$pid` is a reserved
	// automatic variable in PowerShell, hence `$cur`.
	script := fmt.Sprintf(
		"$cur = %d; for ($i = 0; $i -lt 16 -and $cur -gt 0; $i++) { "+
			"$x = Get-CimInstance Win32_Process -Filter \"ProcessId=$cur\"; "+
			"if (-not $x) { break }; $x.Name; $cur = $x.ParentProcessId }",
		os.Getpid())
	// Use an ABSOLUTE system path: resolving "powershell" through %PATH% let a same-user attacker drop a
	// malicious powershell.exe earlier in PATH and forge the ancestry result (P3).
	ps := `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	if root := os.Getenv("SystemRoot"); root != "" {
		ps = root + `\System32\WindowsPowerShell\v1.0\powershell.exe`
	}
	out, err := exec.Command(ps, "-NoProfile", "-NonInteractive", "-Command", script).Output()
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(out), "\n") {
		name := strings.ToLower(strings.TrimSpace(line))
		if strings.HasPrefix(name, "unins") && strings.HasSuffix(name, ".exe") {
			return true
		}
	}
	return false
}

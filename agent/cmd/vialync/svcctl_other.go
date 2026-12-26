//go:build !windows

// svcctl_other.go runs the system service controller (`systemctl`) for the non-Windows platforms.
// Because the link daemon runs as root there, `vialync up` / `vialync down` can delegate the
// start/stop to it and stay elevation-free for a normal user.
package main

import (
	"fmt"
	"os/exec"
	"strings"
)

// serviceControlAsSystem starts ("start") or stops ("stop") a systemd service as root and returns
// the raw `systemctl` output. The link daemon calls this from handleIPC for the svcstart/svcstop
// guardian-mediator ops.
func serviceControlAsSystem(action, serviceName string) (string, error) {
	out, err := exec.Command("systemctl", action, serviceName).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("systemctl %s %s: %w: %s", action, serviceName, err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

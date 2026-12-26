//go:build windows

// svcctl_windows.go runs the system service controller (`sc`) as the SYSTEM account, so that
// `vialync up` / `vialync down` can start/stop the agent service through the link daemon without
// requiring UAC on the CLI side. The daemon itself runs as LocalSystem, so sc needs no elevation here.
package main

import (
	"fmt"
	"os/exec"
	"strings"
)

// serviceControlAsSystem starts ("start") or stops ("stop") an SCM service as the SYSTEM account
// and returns the raw `sc` output. The link daemon calls this from handleIPC for the svcstart/svcstop
// guardian-mediator ops.
func serviceControlAsSystem(action, serviceName string) (string, error) {
	out, err := exec.Command("sc", action, serviceName).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("sc %s %s: %w: %s", action, serviceName, err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

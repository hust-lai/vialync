//go:build darwin

package agent

import (
	"fmt"
	"os/exec"
)

// powerSupported reports whether this build can reboot/shut down the machine.
func powerSupported() bool { return true }

// powerPrecheck is a no-op: /sbin/shutdown reports the permission failure itself, and there is no cheap local
// test that is accurate for an agent running as root.
func powerPrecheck() error { return nil }

// executePowerAction runs /sbin/shutdown (requires root; the agent runs as a root daemon there).
func executePowerAction(action string) error {
	flag := "-r"
	if action == powerActionShutdown {
		flag = "-h"
	}
	if err := exec.Command("/sbin/shutdown", flag, "now").Run(); err != nil {
		return fmt.Errorf("shutdown %s: %w", flag, err)
	}
	return nil
}

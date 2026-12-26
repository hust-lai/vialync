//go:build linux

package agent

import (
	"fmt"
	"os/exec"
)

// powerSupported reports whether this build can reboot/shut down the machine.
func powerSupported() bool { return true }

// powerPrecheck is a no-op: systemctl needs root while loginctl+polkit can serve a non-root caller, so there is no
// cheap local test that would not produce false "permission denied" replies.
func powerPrecheck() error { return nil }

// executePowerAction runs `systemctl reboot|poweroff`, falling back to `loginctl` for non-root callers whose
// polkit rules allow it (a user service cannot call systemctl's power verbs directly).
func executePowerAction(action string) error {
	verb := powerActionReboot
	if action == powerActionShutdown {
		verb = "poweroff"
	}
	if err := exec.Command("systemctl", verb).Run(); err == nil {
		return nil
	} else if lerr := exec.Command("loginctl", verb).Run(); lerr == nil {
		return nil
	} else {
		return fmt.Errorf("%s failed: systemctl: %v; loginctl: %v", action, err, lerr)
	}
}

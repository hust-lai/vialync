//go:build windows

package agent

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// powerSupported reports whether this build can reboot/shut down the machine.
func powerSupported() bool { return true }

// powerPrecheck enables SeShutdownPrivilege before the ACK is written, so a token that cannot shut the machine
// down is reported as error code 4 instead of a failure that could only be logged after the client got "ok".
func powerPrecheck() error { return enableShutdownPrivilege() }

// enableShutdownPrivilege turns on SeShutdownPrivilege for this process token. A SYSTEM service already holds the
// privilege; an interactive user normally receives it too (it is granted to Users by default), so a refusal means
// the token was deliberately restricted.
func enableShutdownPrivilege() error {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(),
		windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token); err != nil {
		return fmt.Errorf("open process token: %w", err)
	}
	defer token.Close()

	name, err := windows.UTF16PtrFromString("SeShutdownPrivilege")
	if err != nil {
		return fmt.Errorf("encode privilege name: %w", err)
	}
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, name, &luid); err != nil {
		return fmt.Errorf("lookup SeShutdownPrivilege: %w", err)
	}
	state := windows.Tokenprivileges{
		PrivilegeCount: 1,
		Privileges: [1]windows.LUIDAndAttributes{{
			Luid:       luid,
			Attributes: windows.SE_PRIVILEGE_ENABLED,
		}},
	}
	if err := windows.AdjustTokenPrivileges(token, false, &state, 0, nil, nil); err != nil {
		return fmt.Errorf("enable SeShutdownPrivilege: %w", err)
	}
	return nil
}

// executePowerAction asks Windows to reboot or power off (the privilege is already enabled by powerPrecheck).
func executePowerAction(action string) error {
	if err := enableShutdownPrivilege(); err != nil {
		return err
	}

	flags := uint32(windows.EWX_FORCEIFHUNG)
	switch action {
	case powerActionShutdown:
		flags |= windows.EWX_POWEROFF
	default:
		flags |= windows.EWX_REBOOT
	}
	reason := uint32(windows.SHTDN_REASON_MAJOR_APPLICATION | windows.SHTDN_REASON_MINOR_OTHER | windows.SHTDN_REASON_FLAG_PLANNED)
	if err := windows.ExitWindowsEx(flags, reason); err != nil {
		return fmt.Errorf("ExitWindowsEx: %w", err)
	}
	return nil
}

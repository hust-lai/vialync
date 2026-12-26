//go:build windows

// file_worker_account_windows.go Windows account probes for privilege separation.
//
// The core agent can run either as the SCM service (LocalSystem) or as the logged-in user (portable install).
// Only the former must delegate reads to a user-context file worker; the latter already runs as the desktop
// user it serves.

package agent

import (
	"golang.org/x/sys/windows"
)

// requiresPrivilegeSeparation reports whether this process runs as LocalSystem, i.e. reads would otherwise
// cross user accounts.
func requiresPrivilegeSeparation() bool {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return false
	}
	return u.User.Sid.Equals(system)
}

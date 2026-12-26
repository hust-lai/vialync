//go:build !linux && !darwin && !windows

package agent

// reexecSelf is a no-op on platforms without a user-session tray build: the caller keeps serving with the code it
// already loaded, and the next launch picks up the new binary.
func reexecSelf(string) {}

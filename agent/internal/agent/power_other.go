//go:build !windows && !linux && !darwin

package agent

import "errors"

// powerSupported reports that this platform has no power-control implementation; the agent then advertises no
// power capability and answers code 2 (unsupported platform) to a stale client that still asks.
func powerSupported() bool { return false }

func powerPrecheck() error { return errors.New("power control is not supported on this platform") }

func executePowerAction(string) error {
	return errors.New("power control is not supported on this platform")
}

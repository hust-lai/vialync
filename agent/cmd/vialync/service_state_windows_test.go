//go:build windows

package main

import "testing"

// TestParseServiceState locks in the state parsing used by waitForServiceStopped / waitForServiceRunning.
// The distinction matters: treating STOP_PENDING as "stopped" made `vialync update` restart the service while
// the old agent was still exiting, so the `sc start` hit 1056 (swallowed as success) and the pending stop then
// completed — leaving vialyncd STOPPED after a "successful" upgrade.
func TestParseServiceState(t *testing.T) {
	cases := []struct {
		name string
		out  string
		want int
	}{
		{"running", "SERVICE_NAME: vialyncd \n        TYPE               : 10  WIN32_OWN_PROCESS \n        STATE              : 4  RUNNING \n", 4},
		{"stop pending", "        STATE              : 3  STOP_PENDING \n", 3},
		{"stopped", "        STATE              : 1  STOPPED \n", 1},
		{"start pending", "        STATE              : 2  START_PENDING \n", 2},
		{"garbage", "no state here", 0},
	}
	for _, c := range cases {
		if got := parseServiceState(c.out); got != c.want {
			t.Errorf("%s: parseServiceState = %d, want %d", c.name, got, c.want)
		}
	}
}

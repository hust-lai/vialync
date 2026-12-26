package agent

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"testing"
	"time"

	"github.com/hust-lai/vialync/core/transport"
)

// resetPowerTestState enables/disables the switch and clears the device-wide rate-limit slot so tests do not leak
// into each other, restoring both on cleanup.
func resetPowerTestState(t *testing.T, enabled bool) {
	t.Helper()
	SetPowerControlEnabled(enabled)
	lastPowerAction.Store(0)
	t.Cleanup(func() {
		SetPowerControlEnabled(false)
		lastPowerAction.Store(0)
	})
}

// stubPowerExecutor replaces the platform executor so a test can never reboot the host.
func stubPowerExecutor(t *testing.T) <-chan string {
	t.Helper()
	orig := runPowerAction
	executed := make(chan string, 4)
	runPowerAction = func(action string) error {
		executed <- action
		return nil
	}
	t.Cleanup(func() { runPowerAction = orig })
	return executed
}

func writePowerRequest(t *testing.T, conn *transport.SecureConn, req powerRequest) {
	t.Helper()
	if err := writePowerFrame(conn, req); err != nil {
		t.Fatalf("write request: %v", err)
	}
}

func readPowerReply(t *testing.T, conn *transport.SecureConn) powerReply {
	t.Helper()
	clear := conn.SetReadDeadline(5 * time.Second)
	defer clear()
	payload, err := readPowerFrame(conn)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	var reply powerReply
	if err := json.Unmarshal(payload, &reply); err != nil {
		t.Fatalf("unmarshal reply: %v", err)
	}
	return reply
}

// TestPowerSessionRebootAcknowledgesThenExecutes pins the contract: a valid request is ACKed with ok/scheduled_at
// BEFORE the command runs (a reboot would otherwise tear the link down first), and the action then executes.
func TestPowerSessionRebootAcknowledgesThenExecutes(t *testing.T) {
	if !PowerPlatformSupported() {
		t.Skip("power control unsupported on this platform")
	}
	resetPowerTestState(t, true)
	executed := stubPowerExecutor(t)

	cli, agentConn, cleanup := newTestTunnelTCP(t)
	defer cleanup()

	before := time.Now().Unix()
	go handlePowerSession(agentConn, "p2p", "", "198.51.100.7:4444", time.Now())
	writePowerRequest(t, cli, powerRequest{Version: 1, Action: powerActionReboot, DelaySec: 1})
	reply := readPowerReply(t, cli)

	if !reply.Ok {
		t.Fatalf("reply not ok: %+v", reply)
	}
	if reply.Action != powerActionReboot || reply.DelaySec != 1 {
		t.Errorf("reply action/delay = %q/%d, want reboot/1", reply.Action, reply.DelaySec)
	}
	if reply.ScheduledAt < before+1 {
		t.Errorf("scheduled_at = %d, want >= %d", reply.ScheduledAt, before+1)
	}

	select {
	case got := <-executed:
		if got != powerActionReboot {
			t.Errorf("executed %q, want %q", got, powerActionReboot)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("power action was not executed after the acknowledged delay")
	}
}

// TestPowerSessionRejectsWhenDisabled: with the switch off the agent answers error code 3 and never executes.
func TestPowerSessionRejectsWhenDisabled(t *testing.T) {
	resetPowerTestState(t, false)
	executed := stubPowerExecutor(t)

	cli, agentConn, cleanup := newTestTunnelTCP(t)
	defer cleanup()

	go handlePowerSession(agentConn, "p2p", "", "198.51.100.7:4444", time.Now())
	writePowerRequest(t, cli, powerRequest{Version: 1, Action: powerActionShutdown, DelaySec: 1})
	reply := readPowerReply(t, cli)

	if reply.Ok || reply.ErrorCode != powerErrDisabled {
		t.Fatalf("reply = %+v, want ok=false error_code=%d", reply, powerErrDisabled)
	}
	select {
	case got := <-executed:
		t.Fatalf("power action %q executed while the switch was off", got)
	case <-time.After(200 * time.Millisecond):
	}
}

// TestPowerSessionRejectsUnknownAction: anything outside reboot/shutdown is code 2 (unsupported).
func TestPowerSessionRejectsUnknownAction(t *testing.T) {
	resetPowerTestState(t, true)
	stubPowerExecutor(t)

	cli, agentConn, cleanup := newTestTunnelTCP(t)
	defer cleanup()

	go handlePowerSession(agentConn, "p2p", "", "198.51.100.7:4444", time.Now())
	writePowerRequest(t, cli, powerRequest{Version: 1, Action: "halt", DelaySec: 1})
	reply := readPowerReply(t, cli)

	if reply.Ok || reply.ErrorCode != powerErrUnsupported {
		t.Fatalf("reply = %+v, want ok=false error_code=%d", reply, powerErrUnsupported)
	}
}

// TestPowerSessionRateLimited: a second accepted action within 60s is refused with code 5.
func TestPowerSessionRateLimited(t *testing.T) {
	if !PowerPlatformSupported() {
		t.Skip("power control unsupported on this platform")
	}
	resetPowerTestState(t, true)
	executed := stubPowerExecutor(t)

	first, firstAgent, cleanupFirst := newTestTunnelTCP(t)
	defer cleanupFirst()
	go handlePowerSession(firstAgent, "p2p", "", "198.51.100.7:4444", time.Now())
	writePowerRequest(t, first, powerRequest{Version: 1, Action: powerActionReboot, DelaySec: 1})
	if reply := readPowerReply(t, first); !reply.Ok {
		t.Fatalf("first action rejected: %+v", reply)
	}

	second, secondAgent, cleanupSecond := newTestTunnelTCP(t)
	defer cleanupSecond()
	go handlePowerSession(secondAgent, "p2p", "", "198.51.100.7:5555", time.Now())
	writePowerRequest(t, second, powerRequest{Version: 1, Action: powerActionShutdown, DelaySec: 1})
	reply := readPowerReply(t, second)
	if reply.Ok || reply.ErrorCode != powerErrInternal {
		t.Fatalf("second reply = %+v, want ok=false error_code=%d", reply, powerErrInternal)
	}
	select {
	case got := <-executed:
		if got != powerActionReboot {
			t.Errorf("executed %q, want only the first reboot", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("first power action never executed")
	}
}

// TestPowerCapsGatedBySwitch: the capabilities are advertised only while the switch is on (and supported).
func TestPowerCapsGatedBySwitch(t *testing.T) {
	resetPowerTestState(t, false)
	if caps := powerCaps(); len(caps) != 0 {
		t.Fatalf("power caps advertised while off: %v", caps)
	}
	SetPowerControlEnabled(true)
	caps := powerCaps()
	if !PowerPlatformSupported() {
		if len(caps) != 0 {
			t.Fatalf("power caps advertised on an unsupported platform: %v", caps)
		}
		return
	}
	want := map[string]bool{CapabilityPowerReboot: false, CapabilityPowerShutdown: false}
	for _, c := range caps {
		if _, ok := want[c]; ok {
			want[c] = true
		}
	}
	for c, seen := range want {
		if !seen {
			t.Errorf("capability %q missing while the switch is on: %v", c, caps)
		}
	}
}

func TestClampPowerDelay(t *testing.T) {
	cases := map[int]int{-5: powerMinDelaySec, 0: powerMinDelaySec, 1: 1, 30: 30, 60: 60, 61: powerMaxDelaySec, 9999: powerMaxDelaySec}
	for in, want := range cases {
		if got := clampPowerDelay(in); got != want {
			t.Errorf("clampPowerDelay(%d) = %d, want %d", in, got, want)
		}
	}
}

// TestReadPowerFrameRejectsOversize guards the 4 KB frame cap: a bogus (or hostile) length must not allocate.
func TestReadPowerFrameRejectsOversize(t *testing.T) {
	var buf bytes.Buffer
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], powerMaxFrame+1)
	buf.Write(hdr[:])
	if _, err := readPowerFrame(&buf); err == nil {
		t.Fatal("oversize frame accepted")
	}
}

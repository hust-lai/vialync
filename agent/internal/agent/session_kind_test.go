package agent

import (
	"crypto/rand"
	"net"
	"testing"
	"time"

	"github.com/flynn/noise"
	"golang.org/x/crypto/curve25519"
	"google.golang.org/protobuf/proto"

	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"
)

// TestRelayDialTarget: a relayed ssh/sftp session carries no forward target, so the relay path must fall back to
// this device's sshd instead of dialing an empty address; a port mapping keeps its explicit target.
func TestRelayDialTarget(t *testing.T) {
	cases := []struct{ forward, sshd, want string }{
		{"", "localhost:22", "localhost:22"},
		{"", "127.0.0.1:2222", "127.0.0.1:2222"},
		{"", "", "localhost:22"},
		{"10.0.0.5:3306", "localhost:22", "10.0.0.5:3306"},
	}
	for _, c := range cases {
		if got := relayDialTarget(c.forward, c.sshd); got != c.want {
			t.Errorf("relayDialTarget(%q, %q) = %q, want %q", c.forward, c.sshd, got, c.want)
		}
	}
}

// TestSupportedSessionKind pins the set of session kinds this build can serve. Anything else must be refused,
// because the refusal path is what keeps an unknown kind from falling through to sshd.
func TestSupportedSessionKind(t *testing.T) {
	cases := map[string]bool{
		SessionKindSSH:     true,
		SessionKindSFTP:    true,
		SessionKindSCP:     true,
		SessionKindRSync:   true,
		SessionKindForward: true,
		SessionKindFile:    true,
		SessionKindPower:   true,
		"bogus":            false,
		"":                 false,
	}
	for kind, want := range cases {
		if got := supportedSessionKind(kind); got != want {
			t.Errorf("supportedSessionKind(%q) = %v, want %v", kind, got, want)
		}
	}
}

// TestCapabilitiesMatchSupportedKinds keeps the advertised capability set honest: every capability must
// correspond to something this build can actually serve, otherwise clients would expose a feature that ends
// in a rejection.
func TestCapabilitiesMatchSupportedKinds(t *testing.T) {
	ConfigureFileService(FileServiceConfig{Enabled: false})
	defer ConfigureFileService(FileServiceConfig{Enabled: false})
	SetPowerControlEnabled(false)
	defer SetPowerControlEnabled(false)
	for _, enabled := range []bool{false, true} {
		if enabled {
			ConfigureFileService(FileServiceConfig{Enabled: true, InboxDir: t.TempDir()})
		} else {
			ConfigureFileService(FileServiceConfig{Enabled: false})
		}
		caps := Capabilities()
		if len(caps) == 0 {
			t.Fatal("agent must advertise at least one capability")
		}
		seen := make(map[string]bool, len(caps))
		for _, c := range caps {
			if seen[c] {
				t.Errorf("capability %q advertised more than once", c)
			}
			seen[c] = true
			if c == CapabilityInboxWrite {
				if !enabled {
					t.Error("inbox.write advertised while file access is disabled")
				}
				continue
			}
			if c == CapabilityFileRO {
				// Asserted separately: advertised only when browse roots are configured.
				continue
			}
			if c == CapabilityPowerReboot || c == CapabilityPowerShutdown {
				// Asserted separately: advertised only while the power switch is on and the platform supports it.
				t.Errorf("capability %q advertised while the power switch is off", c)
				continue
			}
			if !supportedSessionKind(c) {
				t.Errorf("capability %q has no matching supported session kind", c)
			}
		}
		if got := seen[CapabilityInboxWrite]; got != enabled {
			t.Errorf("inbox.write advertised = %v, want %v", got, enabled)
		}
	}
}

// TestHandleTunnelConnRejectsUnsupportedKind drives one real (in-memory) Noise XX tunnel with an unknown
// kind: the agent must answer with a structured SESSION_REJECT and must never dial sshd.
func TestHandleTunnelConnRejectsUnsupportedKind(t *testing.T) {
	cli, agentConn, cleanup := newTestTunnel(t)
	defer cleanup()

	// A live listener stands in for sshd: if the agent dials it, the test fails. This is the property the
	// rejection path exists for — an unknown kind must never reach the SSH daemon.
	sshd, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer sshd.Close()
	dialed := make(chan struct{}, 1)
	go func() {
		c, aerr := sshd.Accept()
		if aerr == nil {
			dialed <- struct{}{}
			_ = c.Close()
		}
	}()

	go handleTunnelConn(agentConn, sshd.Addr().String(), &peerIntroContext{sessionKind: "bogus"})

	_ = cli.SetReadDeadline(5 * time.Second)
	var env pb.Envelope
	if err := wire.ReadMessage(cli, &env); err != nil {
		t.Fatalf("read rejection: %v", err)
	}
	if env.Type != pb.MessageType_SESSION_REJECT {
		t.Fatalf("message type = %s, want SESSION_REJECT", env.Type)
	}
	var rej pb.SessionReject
	if err := proto.Unmarshal(env.Payload, &rej); err != nil {
		t.Fatalf("unmarshal rejection: %v", err)
	}
	if rej.SessionKind != "bogus" {
		t.Errorf("rejected kind = %q, want %q", rej.SessionKind, "bogus")
	}
	if rej.ErrorCode != pb.ErrorCode_ERR_UNSUPPORTED_KIND {
		t.Errorf("error code = %s, want ERR_UNSUPPORTED_KIND", rej.ErrorCode)
	}

	select {
	case <-dialed:
		t.Fatal("agent dialed sshd for an unsupported session kind")
	default:
	}
}

// TestHandleTunnelConnRoutesPowerDespiteForeignTarget is the regression test for a "power" session that carries a
// non-sshd target (the CP relays whatever forward_target the controller sent). The old kind inference rewrote any
// non-sshd target to SessionKindForward, so a reboot request was treated as a port mapping, denied by the
// allowlist and closed with no reply — the client only saw a bare disconnect ("bye"). An explicit kind must win.
func TestHandleTunnelConnRoutesPowerDespiteForeignTarget(t *testing.T) {
	resetPowerTestState(t, false)
	cli, agentConn, cleanup := newTestTunnelTCP(t)
	defer cleanup()

	// A live listener stands in for sshd: if the agent dials it, the session was misrouted.
	sshd, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer sshd.Close()
	dialed := make(chan struct{}, 1)
	go func() {
		c, aerr := sshd.Accept()
		if aerr == nil {
			dialed <- struct{}{}
			_ = c.Close()
		}
	}()

	go handleTunnelConn(agentConn, sshd.Addr().String(), &peerIntroContext{
		sessionKind:   SessionKindPower,
		forwardTarget: "203.0.113.9:9999",
	})

	// Switch is off: the agent must answer error code 3 (not close the tunnel without a reply).
	writePowerRequest(t, cli, powerRequest{Version: 1, Action: powerActionReboot, DelaySec: 1})
	reply := readPowerReply(t, cli)
	if reply.Ok || reply.ErrorCode != powerErrDisabled {
		t.Fatalf("reply = %+v, want ok=false error_code=%d", reply, powerErrDisabled)
	}

	select {
	case <-dialed:
		t.Fatal("power session with a foreign target was dialed as a port forward")
	default:
	}
}

// newTestTunnel establishes a real Noise XX tunnel over an in-memory pipe and returns the initiator
// (client-side) SecureConn plus the responder connection handed to the agent handler under test.
func newTestTunnel(t *testing.T) (cli, agent *transport.SecureConn, cleanup func()) {
	t.Helper()
	cliKp := testDHKey(t)
	agentKp := testDHKey(t)

	cliSide, agentSide := net.Pipe()
	agentCh := make(chan *transport.SecureConn, 1)
	agentErr := make(chan error, 1)
	go func() {
		sc, err := transport.HandshakeAsResponder(agentSide, agentSide.RemoteAddr(),
			func() error { return agentSide.Close() }, agentKp, cliKp.Public)
		if err != nil {
			agentErr <- err
			return
		}
		agentCh <- sc
	}()

	cli, err := transport.HandshakeAsInitiator(cliSide, cliSide.RemoteAddr(),
		func() error { return cliSide.Close() }, cliKp, agentKp.Public)
	if err != nil {
		t.Fatalf("initiator handshake: %v", err)
	}
	select {
	case agent = <-agentCh:
	case err := <-agentErr:
		t.Fatalf("responder handshake: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("handshake timed out")
	}
	return cli, agent, func() {
		_ = cli.Close()
		_ = agent.Close()
	}
}

// newTestTunnelTCP is the buffered variant of newTestTunnel used for protocol tests that pipeline messages:
// net.Pipe is synchronous (one write blocks until the peer reads), which can deadlock a windowed sender whose
// peer is writing an ACK back; a loopback TCP socket gives both directions independent buffers, like QUIC.
func newTestTunnelTCP(t *testing.T) (cli, agent *transport.SecureConn, cleanup func()) {
	t.Helper()
	cliKp := testDHKey(t)
	agentKp := testDHKey(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	agentCh := make(chan *transport.SecureConn, 1)
	agentErr := make(chan error, 1)
	go func() {
		raw, aerr := ln.Accept()
		if aerr != nil {
			agentErr <- aerr
			return
		}
		sc, herr := transport.HandshakeAsResponder(raw, raw.RemoteAddr(),
			func() error { return raw.Close() }, agentKp, cliKp.Public)
		if herr != nil {
			agentErr <- herr
			return
		}
		agentCh <- sc
	}()

	rawCli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	cli, err = transport.HandshakeAsInitiator(rawCli, rawCli.RemoteAddr(),
		func() error { return rawCli.Close() }, cliKp, agentKp.Public)
	if err != nil {
		t.Fatalf("initiator handshake: %v", err)
	}
	select {
	case agent = <-agentCh:
	case err := <-agentErr:
		t.Fatalf("responder handshake: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("handshake timed out")
	}
	_ = ln.Close()
	return cli, agent, func() {
		_ = cli.Close()
		_ = agent.Close()
	}
}

// testDHKey builds a random X25519 static keypair for the Noise handshake.
func testDHKey(t *testing.T) noise.DHKey {
	t.Helper()
	priv := make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		t.Fatalf("generate private key: %v", err)
	}
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		t.Fatalf("derive public key: %v", err)
	}
	return noise.DHKey{Private: priv, Public: pub}
}

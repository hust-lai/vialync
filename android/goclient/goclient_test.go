// goclient_test.go: end-to-end integration test with an in-process mock Control Plane (wire-level)
// and a mock agent data channel (real QUIC + Noise XX transport), verifying the full client path:
// login → list devices → StartForward → local 127.0.0.1:<port> reaches the agent-side "sshd".
//
// The mock agent answers every accepted tunnel like an sshd would: it writes an SSH banner, then
// echoes. The test dials the loopback port and asserts the banner round-trips through the Noise
// tunnel, proving the io.Copy bridge in both directions.
package goclient

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/flynn/noise"
	"github.com/pion/stun/v3"
	"google.golang.org/protobuf/proto"

	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/nat"
	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"
)

// TestMain starts a local mock STUN server and registers it as the self-hosted STUN list, so every
// tunnel establishment inside tests resolves its reflexive address instantly instead of burning up
// to 9s (3 servers × 3s timeout) on unreachable public STUN servers.
func TestMain(m *testing.M) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, "mock stun listen:", err)
		os.Exit(1)
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, client, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			req := new(stun.Message)
			req.Raw = buf[:n]
			if err := req.Decode(); err != nil {
				continue
			}
			resp := new(stun.Message)
			resp.TransactionID = req.TransactionID
			resp.Type = stun.BindingSuccess
			if ua, ok := client.(*net.UDPAddr); ok {
				_ = (&stun.XORMappedAddress{IP: ua.IP, Port: ua.Port}).AddTo(resp)
			}
			resp.Encode()
			_, _ = pc.WriteTo(resp.Raw, client)
		}
	}()
	nat.DefaultSelfSTUNServers = []string{pc.LocalAddr().String()}
	code := m.Run()
	_ = pc.Close()
	os.Exit(code)
}

const (
	mockEmail     = "user@example.com"
	mockPassword  = "secret-pw"
	mockToken     = "mock-token-123"
	mockDeviceID  = "dev-0001"
	mockAccessKey = "mock-access-key"
)

// mustTLSConfig builds a self-signed TLS config or fails the test.
func mustTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	conf, err := transport.GenerateSelfSignedTLSConfig()
	if err != nil {
		t.Fatalf("tls config: %v", err)
	}
	return conf
}

// startMockCP runs a wire-level Control Plane: one token, one online device, and a SESSION_REQUEST
// handler that answers with the mock agent's public key + endpoint. Returns its listen address.
func startMockCP(t *testing.T, agentKeypair noise.DHKey, agentEndpoint string) string {
	t.Helper()
	kp, err := randomKeypair()
	if err != nil {
		t.Fatalf("cp keypair: %v", err)
	}
	ln, err := transport.Listen("127.0.0.1:0", mustTLSConfig(t), kp)
	if err != nil {
		t.Fatalf("cp listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveCPConn(conn, agentKeypair, agentEndpoint)
		}
	}()
	return ln.Addr().String()
}

// testSCRAM is a minimal server-side SCRAM-SHA-256 exchange for the mock CP.
type testSCRAM struct {
	salt            []byte
	iterations      int
	serverNonce     []byte
	clientFirstBare string
	serverFirst     string
}

func newTestSCRAM() *testSCRAM {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	return &testSCRAM{salt: salt, iterations: 4096}
}

func scramEscape(s string) string {
	return strings.NewReplacer("=", "=3D", ",", "=2C").Replace(s)
}

func (s *testSCRAM) challenge(email string, req *pb.AuthScramInit) *pb.AuthScramChallenge {
	s.serverNonce = make([]byte, 18)
	_, _ = rand.Read(s.serverNonce)
	clientB64 := base64.RawStdEncoding.EncodeToString(req.ClientNonce)
	serverB64 := base64.RawStdEncoding.EncodeToString(s.serverNonce)
	combined := clientB64 + serverB64
	s.clientFirstBare = "n=" + scramEscape(email) + ",r=" + clientB64
	s.serverFirst = "r=" + combined + ",s=" + base64.StdEncoding.EncodeToString(s.salt) + ",i=" + strconv.Itoa(s.iterations)
	return &pb.AuthScramChallenge{
		Success: true, Salt: s.salt, Iterations: int64(s.iterations), ServerNonce: s.serverNonce,
	}
}

func (s *testSCRAM) proof(email, password string, req *pb.AuthScramProve) *pb.AuthScramAck {
	authMessage := s.clientFirstBare + "," + s.serverFirst + "," + req.ClientFinalWithoutProof
	salted, err := pbkdf2.Key(sha256.New, password, s.salt, s.iterations, sha256.Size)
	if err != nil {
		return &pb.AuthScramAck{Success: false, Error: "mock scram failure"}
	}
	hm := func(key []byte, msg string) []byte {
		m := hmac.New(sha256.New, key)
		m.Write([]byte(msg))
		return m.Sum(nil)
	}
	clientKey := hm(salted, "Client Key")
	stored := sha256.Sum256(clientKey)
	clientSig := hm(stored[:], authMessage)
	wantProof := make([]byte, len(clientKey))
	for i := range clientKey {
		wantProof[i] = clientKey[i] ^ clientSig[i]
	}
	serverSig := hm(hm(salted, "Server Key"), authMessage)
	if req.Email != email || !hmac.Equal(wantProof, req.Proof) {
		return &pb.AuthScramAck{Success: false, Error: "invalid email or password"}
	}
	return &pb.AuthScramAck{
		Success: true, Token: mockToken, Email: email, UserId: "u1",
		ServerSignature: []byte("v=" + base64.StdEncoding.EncodeToString(serverSig)),
	}
}

// serveCPConn handles every message round on one CP connection.
func serveCPConn(conn *transport.SecureConn, agentKeypair noise.DHKey, agentEndpoint string) {
	defer conn.Close()
	scram := newTestSCRAM()
	for {
		var env pb.Envelope
		if err := wire.ReadMessage(conn, &env); err != nil {
			return
		}
		switch env.Type {
		case pb.MessageType_AUTH_SCRAM_INIT:
			var req pb.AuthScramInit
			_ = proto.Unmarshal(env.Payload, &req)
			_ = wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_AUTH_SCRAM_CHALLENGE, scram.challenge(req.Email, &req)))

		case pb.MessageType_AUTH_SCRAM_PROVE:
			var req pb.AuthScramProve
			_ = proto.Unmarshal(env.Payload, &req)
			_ = wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_AUTH_SCRAM_ACK, scram.proof(mockEmail, mockPassword, &req)))

		case pb.MessageType_AUTH_TOKEN:
			var req pb.AuthToken
			_ = proto.Unmarshal(env.Payload, &req)
			ack := &pb.AuthTokenAck{Success: req.Token == mockToken, UserId: "u1", Email: mockEmail}
			if !ack.Success {
				ack.Error = "invalid token"
			}
			_ = wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_AUTH_TOKEN_ACK, ack))

		case pb.MessageType_LIST_DEVICES:
			list := &pb.DeviceList{Devices: []*pb.DeviceInfo{{
				DeviceId: mockDeviceID, DeviceName: "mock-host", Os: "linux", Arch: "amd64",
				Online: true, BoundBy: "manual", Alias: "mock-alias", LastSeenAt: time.Now().Unix(),
			}}}
			_ = wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_DEVICE_LIST, list))

		case pb.MessageType_SESSION_REQUEST:
			var req pb.SessionRequest
			_ = proto.Unmarshal(env.Payload, &req)
			resp := &pb.SessionResponse{
				Success:          true,
				TargetDeviceId:   mockDeviceID,
				TargetEndpoint:   agentEndpoint,
				TargetPublicKey:  agentKeypair.Public,
				TargetCandidates: []string{agentEndpoint},
				AuditSessionId:   "audit-1",
			}
			if req.TargetDeviceId != mockDeviceID || req.AccessKey != mockAccessKey {
				resp.Success = false
				resp.Error = "access denied"
				resp.ErrorCode = pb.ErrorCode_ERR_ACCESS_DENIED
			}
			_ = wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_SESSION_RESPONSE, resp))

		case pb.MessageType_KEY_FETCH:
			ack := &pb.KeyFetchAck{Success: true, Key: mockAccessKey, Policy: "rotate_24h"}
			_ = wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_KEY_FETCH_ACK, ack))

		default:
			return
		}
	}
}

// startMockAgent runs the agent-side data channel: a real QUIC + Noise XX responder that, for
// every accepted tunnel, writes an sshd-style banner and then echoes (standing in for the agent's
// bridge to its sshd). Returns its listen address and static keypair.
func startMockAgent(t *testing.T) (string, noise.DHKey) {
	t.Helper()
	kp, err := randomKeypair()
	if err != nil {
		t.Fatalf("agent keypair: %v", err)
	}
	ln, err := transport.Listen("127.0.0.1:0", mustTLSConfig(t), kp)
	if err != nil {
		t.Fatalf("agent listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				// Accept reports per-connection handshake/stream failures (for example, a client that
				// closes right after the XX handshake during forward validation). Keep serving.
				continue
			}
			go func() {
				defer conn.Close()
				// sshd banner, then echo both directions.
				if _, err := conn.Write([]byte("SSH-2.0-MockSSH\r\n")); err != nil {
					return
				}
				buf := make([]byte, 4096)
				for {
					n, err := conn.Read(buf)
					if err != nil {
						return
					}
					if _, err := conn.Write(buf[:n]); err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String(), kp
}

// randomKeypair generates a Noise Curve25519 static keypair.
func randomKeypair() (noise.DHKey, error) {
	cs := noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)
	return cs.GenerateKeypair(nil)
}

// stateRecorder collects callback events.
type stateRecorder struct {
	mu     sync.Mutex
	states map[string]string // device → latest state
}

func (r *stateRecorder) OnTunnelState(deviceID, state, mode, errMsg string) {
	r.mu.Lock()
	r.states[deviceID] = state
	r.mu.Unlock()
}

func (r *stateRecorder) latest(deviceID string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.states[deviceID]
}

// waitState polls until the device reaches want (or the timeout fails the test).
func waitState(t *testing.T, r *stateRecorder, deviceID, want string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if r.latest(deviceID) == want {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("device %s never reached state %q (last: %q)", deviceID, want, r.latest(deviceID))
}

type approveAllForwards struct{}

func (approveAllForwards) AuthorizeForward(_, _ string, _ int, _ string) bool { return true }

func TestEndToEndForward(t *testing.T) {
	agentEndpoint, agentKP := startMockAgent(t)
	cpAddr := startMockCP(t, agentKP, agentEndpoint)

	dataDir := t.TempDir()
	rec := &stateRecorder{states: map[string]string{}}
	c, err := NewClient(filepath.Join(dataDir, "app"), rec)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := c.SetControlPlane(cpAddr); err != nil {
		t.Fatalf("SetControlPlane: %v", err)
	}

	// Login + token persisted.
	if err := c.Login(mockEmail, mockPassword, false); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if !c.IsLoggedIn() || c.Email() != mockEmail {
		t.Fatalf("login state not persisted: loggedIn=%v email=%q", c.IsLoggedIn(), c.Email())
	}
	if err := c.CheckToken(); err != nil {
		t.Fatalf("CheckToken: %v", err)
	}

	// Device list with alias-over-hostname resolution.
	devices, err := c.ListDevices()
	if err != nil {
		t.Fatalf("ListDevices: %v", err)
	}
	if len(devices) != 1 || devices[0].ID != mockDeviceID || devices[0].Name != "mock-alias" || !devices[0].Online {
		t.Fatalf("unexpected device list: %+v", devices)
	}

	// Wrong credentials are rejected.
	if err := c.Login(mockEmail, "wrong", false); err == nil {
		t.Fatalf("login with wrong password should fail")
	}

	// Raw SSH clients wait for the server banner, so approve the compatibility path explicitly.
	c.SetForwardAuthorizer(approveAllForwards{})
	// StartForward: auto port, validation tunnel, connected state.
	port, err := c.StartForward(mockDeviceID, 0)
	if err != nil {
		t.Fatalf("StartForward: %v", err)
	}
	waitState(t, rec, mockDeviceID, StateConnected)

	// The loopback port carries the agent-side banner through the tunnel.
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		t.Fatalf("dial loopback: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	banner := make([]byte, 64)
	n, err := conn.Read(banner)
	if err != nil {
		t.Fatalf("read banner: %v", err)
	}
	if !strings.HasPrefix(string(banner[:n]), "SSH-2.0-MockSSH") {
		t.Fatalf("unexpected banner: %q", banner[:n])
	}
	// Echo round-trip proves the reverse direction too.
	if _, err := conn.Write([]byte("hello-vialync")); err != nil {
		t.Fatalf("write: %v", err)
	}
	echo := make([]byte, 64)
	n, err = conn.Read(echo)
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(echo[:n]) != "hello-vialync" {
		t.Fatalf("unexpected echo: %q", echo[:n])
	}

	// Forward listing reflects the running forward.
	infos := c.ListForwards()
	if len(infos) != 1 || infos[0].DeviceID != mockDeviceID || infos[0].LocalPort != port {
		t.Fatalf("unexpected forwards: %+v", infos)
	}

	// Stop closes the port.
	if err := c.StopForward(mockDeviceID); err != nil {
		t.Fatalf("StopForward: %v", err)
	}
	waitState(t, rec, mockDeviceID, StateStopped)
	if _, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second); err == nil {
		t.Fatalf("loopback port should be closed after StopForward")
	}
}

// TestPersistence verifies the forward store: assigned ports stay stable across client restarts
// and the persistent set survives.
func TestPersistence(t *testing.T) {
	agentEndpoint, agentKP := startMockAgent(t)
	cpAddr := startMockCP(t, agentKP, agentEndpoint)
	dataDir := t.TempDir()

	c, err := NewClient(filepath.Join(dataDir, "app"), nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := c.SetControlPlane(cpAddr); err != nil {
		t.Fatalf("SetControlPlane: %v", err)
	}
	if err := c.Login(mockEmail, mockPassword, false); err != nil {
		t.Fatalf("Login: %v", err)
	}

	port, err := c.StartForward(mockDeviceID, 0)
	if err != nil {
		t.Fatalf("StartForward: %v", err)
	}
	if err := c.SetPersistent(mockDeviceID, true); err != nil {
		t.Fatalf("SetPersistent: %v", err)
	}
	ids := c.PersistentDevices()
	if len(ids) != 1 || ids[0] != mockDeviceID {
		t.Fatalf("persistent set: %v", ids)
	}
	c.StopAllForwards()

	// Fresh client over the same data dir: same port reused, persistent set restored.
	c2, err := NewClient(filepath.Join(dataDir, "app"), nil)
	if err != nil {
		t.Fatalf("NewClient(2): %v", err)
	}
	if err := c2.SetControlPlane(cpAddr); err != nil {
		t.Fatalf("SetControlPlane(2): %v", err)
	}
	if err := c2.Login(mockEmail, mockPassword, false); err != nil {
		t.Fatalf("Login(2): %v", err)
	}
	if got := c2.PersistentDevices(); len(got) != 1 || got[0] != mockDeviceID {
		t.Fatalf("persistent set lost: %v", got)
	}
	if p, ok := c2.fwdState.portOf(mockDeviceID); !ok || p != port {
		t.Fatalf("port assignment lost: %d (want %d)", p, port)
	}
	restored := c2.RestorePersistent()
	if restored != 1 {
		t.Fatalf("RestorePersistent = %d, want 1", restored)
	}
	infos := c2.ListForwards()
	if len(infos) != 1 || infos[0].LocalPort != port || !infos[0].Persistent {
		t.Fatalf("restored forward: %+v", infos)
	}
	c2.StopAllForwards()
}

// TestAccessDeniedSurfacesKeyRefresh exercises the reject → KEY_FETCH refresh → retry path: the
// CP grants sessions only with the CURRENT key, the agent key rotates once.
func TestAccessDeniedSurfacesKeyRefresh(t *testing.T) {
	agentEndpoint, agentKP := startMockAgent(t)

	// CP that first answers with the OLD key (stale cache scenario), then the new one.
	current := "rotated-key-2"
	kp, _ := randomKeypair()
	ln, err := transport.Listen("127.0.0.1:0", mustTLSConfig(t), kp)
	if err != nil {
		t.Fatalf("cp listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn *transport.SecureConn) {
				defer conn.Close()
				scram := newTestSCRAM()
				for {
					var env pb.Envelope
					if err := wire.ReadMessage(conn, &env); err != nil {
						return
					}
					switch env.Type {
					case pb.MessageType_AUTH_SCRAM_INIT:
						var req pb.AuthScramInit
						_ = proto.Unmarshal(env.Payload, &req)
						_ = wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_AUTH_SCRAM_CHALLENGE, scram.challenge(mockEmail, &req)))
					case pb.MessageType_AUTH_SCRAM_PROVE:
						var req pb.AuthScramProve
						_ = proto.Unmarshal(env.Payload, &req)
						_ = wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_AUTH_SCRAM_ACK, scram.proof(mockEmail, mockPassword, &req)))
					case pb.MessageType_AUTH_TOKEN:
						_ = wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_AUTH_TOKEN_ACK, &pb.AuthTokenAck{Success: true, UserId: "u1", Email: mockEmail}))
					case pb.MessageType_KEY_FETCH:
						_ = wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_KEY_FETCH_ACK, &pb.KeyFetchAck{Success: true, Key: current, Policy: "rotate_24h"}))
					case pb.MessageType_SESSION_REQUEST:
						var req pb.SessionRequest
						_ = proto.Unmarshal(env.Payload, &req)
						resp := &pb.SessionResponse{
							Success: true, TargetDeviceId: mockDeviceID,
							TargetEndpoint: agentEndpoint, TargetPublicKey: agentKP.Public,
							TargetCandidates: []string{agentEndpoint},
						}
						if req.AccessKey != current {
							resp.Success = false
							resp.Error = "access denied"
							resp.ErrorCode = pb.ErrorCode_ERR_ACCESS_DENIED
						}
						_ = wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_SESSION_RESPONSE, resp))
					default:
						return
					}
				}
			}(conn)
		}
	}()

	dataDir := t.TempDir()
	rec := &stateRecorder{states: map[string]string{}}
	c, err := NewClient(filepath.Join(dataDir, "app"), rec)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := c.SetControlPlane(ln.Addr().String()); err != nil {
		t.Fatalf("SetControlPlane: %v", err)
	}
	if err := c.Login(mockEmail, mockPassword, false); err != nil {
		t.Fatalf("Login: %v", err)
	}
	// Seed a STALE cached key; the first SESSION_REQUEST is denied, establishTunnel must refresh
	// via KEY_FETCH and succeed on the retry.
	if err := c.updateConfig(func(cfg *config.Config) error {
		cfg.SetDeviceKey(mockDeviceID, "stale-key-1")
		return nil
	}); err != nil {
		t.Fatalf("seed stale key: %v", err)
	}

	if _, err := c.StartForward(mockDeviceID, 0); err != nil {
		t.Fatalf("StartForward: %v", err)
	}
	waitState(t, rec, mockDeviceID, StateConnected)
}

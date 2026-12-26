package goclient

import (
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"
)

// revokeCPState is a scripted Control Plane for offline-revocation and Access-Key race tests.
type revokeCPState struct {
	mu            sync.Mutex
	offline       bool
	revoked       bool
	currentKey    string
	keyFetches    int
	sessionReqs   int
	fetchGate     *keyFetchGate
	agentEndpoint string
	agentKeypair  []byte
}

type keyFetchGate struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (s *revokeCPState) setOffline(v bool) {
	s.mu.Lock()
	s.offline = v
	s.mu.Unlock()
}

func (s *revokeCPState) setRevoked(v bool) {
	s.mu.Lock()
	s.revoked = v
	s.mu.Unlock()
}

func (s *revokeCPState) setCurrentKey(key string) {
	s.mu.Lock()
	s.currentKey = key
	s.mu.Unlock()
}

func (s *revokeCPState) keyFetchCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keyFetches
}

func (s *revokeCPState) sessionRequestCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessionReqs
}

func (s *revokeCPState) armFetchGate() *keyFetchGate {
	g := &keyFetchGate{started: make(chan struct{}), release: make(chan struct{})}
	s.mu.Lock()
	s.fetchGate = g
	s.mu.Unlock()
	return g
}

func (s *revokeCPState) clearFetchGate() {
	s.mu.Lock()
	s.fetchGate = nil
	s.mu.Unlock()
}

func startRevokeTestCP(t *testing.T, st *revokeCPState, agentEndpoint string, agentKP []byte) string {
	t.Helper()
	st.agentEndpoint = agentEndpoint
	st.agentKeypair = agentKP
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
						st.mu.Lock()
						st.keyFetches++
						gate := st.fetchGate
						revoked := st.revoked
						key := st.currentKey
						st.mu.Unlock()
						if gate != nil {
							gate.once.Do(func() { close(gate.started) })
							<-gate.release
						}
						if revoked {
							_ = wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_KEY_FETCH_ACK,
								&pb.KeyFetchAck{Success: false, Error: "access key revoked or expired"}))
							break
						}
						_ = wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_KEY_FETCH_ACK,
							&pb.KeyFetchAck{Success: true, Key: key, Policy: "rotate_24h", ExpiresAt: time.Now().Add(time.Hour).Unix()}))
					case pb.MessageType_SESSION_REQUEST:
						var req pb.SessionRequest
						_ = proto.Unmarshal(env.Payload, &req)
						st.mu.Lock()
						st.sessionReqs++
						offline, revoked := st.offline, st.revoked
						current := st.currentKey
						ep, kp := st.agentEndpoint, st.agentKeypair
						st.mu.Unlock()
						resp := &pb.SessionResponse{
							Success: true, TargetDeviceId: mockDeviceID,
							TargetEndpoint: ep, TargetPublicKey: kp,
							TargetCandidates: []string{ep},
						}
						switch {
						case offline:
							resp.Success = false
							resp.Error = "目标设备不在线或不存在"
						case revoked:
							resp.Success = false
							resp.Error = "access denied: device access key revoked"
							resp.ErrorCode = pb.ErrorCode_ERR_ACCESS_DENIED
						case req.AccessKey != current:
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
	return ln.Addr().String()
}

func newRevokeTestClient(t *testing.T, cpAddr string, rec EventListener) *Client {
	t.Helper()
	c, err := NewClient(filepath.Join(t.TempDir(), "app"), rec)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := c.SetControlPlane(cpAddr); err != nil {
		t.Fatalf("SetControlPlane: %v", err)
	}
	if err := c.Login(mockEmail, mockPassword, false); err != nil {
		t.Fatalf("Login: %v", err)
	}
	return c
}

func (c *Client) cachedDeviceKeyForTest(deviceID string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfg.DeviceKey(deviceID)
}

// TestOfflineRevokeRejectsCachedKeyAndRecoversAfterRotation covers the offline revocation path end to end
// on the Android client: a target goes offline, its Access Key is revoked while offline, the client still
// holds a fresh cached Key and must be denied without reusing it; the CP KEY_FETCH also fails closed; only a
// genuinely rotated Key fetched from the CP restores access.
func TestOfflineRevokeRejectsCachedKeyAndRecoversAfterRotation(t *testing.T) {
	agentEndpoint, agentKP := startMockAgent(t)
	st := &revokeCPState{currentKey: "key-1"}
	cpAddr := startRevokeTestCP(t, st, agentEndpoint, agentKP.Public)
	rec := &stateRecorder{states: map[string]string{}}
	c := newRevokeTestClient(t, cpAddr, rec)
	c.rememberDeviceKey(mockDeviceID, "key-1", time.Now().Add(time.Hour).Unix())

	// Baseline: cached key works while the device is online and not revoked.
	if _, err := c.StartForward(mockDeviceID, 0); err != nil {
		t.Fatalf("StartForward online: %v", err)
	}
	waitState(t, rec, mockDeviceID, StateConnected)
	_ = c.StopForward(mockDeviceID)

	// Target offline: cached key is still fresh, so no Key refresh should happen; the request must fail.
	st.setOffline(true)
	beforeFetch := st.keyFetchCount()
	fs := c.NewFileSessionForDevice(mockDeviceID)
	if err := fs.Connect(); err == nil {
		_ = fs.Close()
		t.Fatal("offline device must not yield a file session")
	}
	_ = fs.Close()
	if got := st.keyFetchCount() - beforeFetch; got != 0 {
		t.Fatalf("offline error triggered %d key refresh(es), want 0", got)
	}

	// Revoked while offline; device returns online but CP still rejects the old cached Key and KEY_FETCH.
	st.setOffline(false)
	st.setRevoked(true)
	beforeFetch = st.keyFetchCount()
	beforeSessions := st.sessionRequestCount()
	fs2 := c.NewFileSessionForDevice(mockDeviceID)
	err := fs2.Connect()
	if err == nil {
		_ = fs2.Close()
		t.Fatal("revoked device must not yield a file session with the cached key")
	}
	_ = fs2.Close()
	if !strings.Contains(strings.ToLower(err.Error()), "access denied") {
		t.Fatalf("revoked error = %v, want access denied", err)
	}
	if got := st.keyFetchCount() - beforeFetch; got != 1 {
		t.Fatalf("revoked attempt performed %d KEY_FETCH, want exactly 1", got)
	}
	if got := st.sessionRequestCount() - beforeSessions; got != 1 {
		t.Fatalf("revoked attempt sent %d session request(s), want 1 (no stale-key retry)", got)
	}
	if got := c.cachedDeviceKeyForTest(mockDeviceID); got != "key-1" {
		t.Fatalf("cached key changed to %q while refresh was rejected, want key-1", got)
	}

	// Re-authorize with a rotated key: the stale cached key is rejected, KEY_FETCH gets key-2, retry succeeds.
	st.setRevoked(false)
	st.setCurrentKey("key-2")
	beforeFetch = st.keyFetchCount()
	if _, err := c.StartForward(mockDeviceID, 0); err != nil {
		t.Fatalf("StartForward after rotation: %v", err)
	}
	waitState(t, rec, mockDeviceID, StateConnected)
	c.StopAllForwards()
	if got := st.keyFetchCount() - beforeFetch; got != 1 {
		t.Fatalf("recovery performed %d KEY_FETCH, want exactly 1", got)
	}
	if got := c.cachedDeviceKeyForTest(mockDeviceID); got != "key-2" {
		t.Fatalf("cached key = %q, want key-2", got)
	}
}

// TestConcurrentAccessKeyRefreshAndRevokeRace pins the single-flight refresh behavior under a real
// rotation and a concurrent revocation: many callers hitting the rotated key share exactly one KEY_FETCH;
// concurrent refreshes while revoked share one failed fetch, return no key, and never fall back to the
// stale cached key for a successful session.
func TestConcurrentAccessKeyRefreshAndRevokeRace(t *testing.T) {
	agentEndpoint, agentKP := startMockAgent(t)
	st := &revokeCPState{currentKey: "key-1"}
	cpAddr := startRevokeTestCP(t, st, agentEndpoint, agentKP.Public)
	rec := &stateRecorder{states: map[string]string{}}
	c := newRevokeTestClient(t, cpAddr, rec)
	c.rememberDeviceKey(mockDeviceID, "key-1", time.Now().Add(time.Hour).Unix())

	const n = 12
	// Rotation while all callers refresh: hold the single CP reply so the calls overlap deterministically.
	st.setCurrentKey("key-2")
	gate := st.armFetchGate()
	results := make([]string, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = c.RefreshAccessKey(mockDeviceID)
		}(i)
	}
	<-gate.started
	close(gate.release)
	wg.Wait()
	st.clearFetchGate()
	if got := st.keyFetchCount(); got != 1 {
		t.Fatalf("concurrent rotated-key refreshes: KEY_FETCH = %d, want 1", got)
	}
	for i, got := range results {
		if got != "key-2" {
			t.Fatalf("caller %d refreshed key = %q, want key-2", i, got)
		}
	}

	// Revocation while callers concurrently refresh: one failed KEY_FETCH, every caller gets no key,
	// and the cached key cannot open a session.
	st.setRevoked(true)
	gate = st.armFetchGate()
	beforeFetch := st.keyFetchCount()
	results = make([]string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = c.RefreshAccessKey(mockDeviceID)
		}(i)
	}
	<-gate.started
	close(gate.release)
	wg.Wait()
	st.clearFetchGate()
	if got := st.keyFetchCount() - beforeFetch; got != 1 {
		t.Fatalf("concurrent revoked refreshes: KEY_FETCH = %d, want 1", got)
	}
	for i, got := range results {
		if got != "" {
			t.Fatalf("revoked refresh caller %d returned %q, want empty", i, got)
		}
	}
	fs := c.NewFileSessionForDevice(mockDeviceID)
	err := fs.Connect()
	if err == nil {
		_ = fs.Close()
		t.Fatal("revoked device must not open a file session with the cached key")
	}
	_ = fs.Close()
	if !strings.Contains(strings.ToLower(err.Error()), "access denied") {
		t.Fatalf("revoked session error = %v, want access denied", err)
	}
}

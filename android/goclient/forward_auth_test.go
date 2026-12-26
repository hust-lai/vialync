package goclient

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type forwardAuthorizerFunc func(connectionID, deviceID string, localPort int, peer string) bool

func (fn forwardAuthorizerFunc) AuthorizeForward(connectionID, deviceID string, localPort int, peer string) bool {
	return fn(connectionID, deviceID, localPort, peer)
}

type approvalRequest struct {
	connectionID string
	deviceID     string
	localPort    int
	peer         string
}

type authForwardHarness struct {
	client      *Client
	forward     *fwd
	port        int
	establishes atomic.Int64
}

// newAuthForwardHarness starts a forward with test timings and an offline establish hook.
//
// Everything the harness (and each test) needs to change on the forward is installed through
// Client.forwardTuning, i.e. BEFORE acceptLoop/validate start: writing those fields after StartForward
// races with the goroutines serving connections (caught by `go test -race`), because a test's later
// dial does not create a happens-before edge with the accept goroutine.
func newAuthForwardHarness(t *testing.T, authorizer ForwardAuthorizer, tune ...func(*authForwardHarness, *fwd)) *authForwardHarness {
	t.Helper()
	client, err := NewClient(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	// Keep the unrelated StartForward validation tunnel offline. Per-connection establishment is
	// replaced below, so the counter includes only connections that passed authentication/approval.
	client.mu.Lock()
	client.safeMode = true
	// ANDROID-P1-06: forwards now require a logged-in account; these tests cover local auth only.
	client.cfg.Token = "test-token"
	client.mu.Unlock()
	client.SetForwardAuthorizer(authorizer)
	h := &authForwardHarness{client: client}
	client.forwardTuning = func(f *fwd) {
		f.authTimeout = time.Second
		f.probeTimeout = 10 * time.Millisecond
		f.approvalTimeout = 100 * time.Millisecond
		f.establishBudget = time.Second
		f.establishRate = 0
		f.establish = h.echoTunnel("", nil)
		for _, fn := range tune {
			fn(h, f)
		}
	}
	port, err := client.StartForward(mockDeviceID, 0)
	if err != nil {
		t.Fatalf("StartForward: %v", err)
	}
	client.mu.Lock()
	forward := client.forwards[mockDeviceID]
	client.mu.Unlock()
	h.forward = forward
	h.port = port
	t.Cleanup(func() { _ = client.StopForward(mockDeviceID) })
	return h
}

// echoTunnel is the establish hook: it counts establishments and serves an in-memory echo with an
// optional banner. Only install it from the pre-start tuning hook (see newAuthForwardHarness).
func (h *authForwardHarness) echoTunnel(banner string, established chan<- struct{}) func(context.Context) (*forwardTunnel, error) {
	return func(ctx context.Context) (*forwardTunnel, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		h.establishes.Add(1)
		local, remote := net.Pipe()
		if established != nil {
			established <- struct{}{}
		}
		go func() {
			defer remote.Close()
			if banner != "" {
				if err := writeAll(remote, []byte(banner)); err != nil {
					return
				}
			}
			buffer := make([]byte, 4096)
			for {
				n, err := remote.Read(buffer)
				if err != nil {
					return
				}
				if err := writeAll(remote, buffer[:n]); err != nil {
					return
				}
			}
		}()
		return &forwardTunnel{Conn: local, Route: "test", close: func() { _ = local.Close() }}, nil
	}
}

func (h *authForwardHarness) issueCredential(t *testing.T) forwardCredential {
	t.Helper()
	nonce := rawURL.EncodeToString([]byte("0123456789abcdef"))
	raw, err := h.client.IssueForwardCredential(mockDeviceID, nonce)
	if err != nil {
		t.Fatalf("IssueForwardCredential: %v", err)
	}
	var credential forwardCredential
	if err := json.Unmarshal([]byte(raw), &credential); err != nil {
		t.Fatalf("decode credential: %v", err)
	}
	return credential
}

func (h *authForwardHarness) dial(t *testing.T) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", h.port), time.Second)
	if err != nil {
		t.Fatalf("dial forward: %v", err)
	}
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		conn.Close()
		t.Fatalf("SetDeadline: %v", err)
	}
	return conn
}

func testResponseMAC(secret []byte, credential forwardCredential, serverNonce string) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = io.WriteString(mac, "vialync-forward-v1\n"+credential.DeviceID+"\n"+strconv.Itoa(credential.LocalPort)+"\n"+credential.SessionID+"\n"+credential.CredentialID+"\n"+credential.ClientNonce+"\n"+serverNonce+"\n"+strconv.FormatInt(credential.ExpiresAt, 10))
	return mac.Sum(nil)
}

// exchangeAuth returns the post-handshake reader as well as the connection. wrongMAC and segmented
// exercise negative authentication and fragmented prefix handling without changing the wire helper.
func exchangeAuth(t *testing.T, h *authForwardHarness, credential forwardCredential, wrongMAC, segmented bool) (net.Conn, *bufio.Reader, error) {
	t.Helper()
	conn := h.dial(t)
	reader := bufio.NewReader(conn)
	hello := forwardProtocol + " HELLO " + credential.SessionID + " " + credential.ClientNonce + "\n"
	if segmented {
		if err := writeAll(conn, []byte(hello[:4])); err != nil {
			return conn, reader, err
		}
		time.Sleep(2 * h.forward.probeTimeout)
		if err := writeAll(conn, []byte(hello[4:])); err != nil {
			return conn, reader, err
		}
	} else if err := writeAll(conn, []byte(hello)); err != nil {
		return conn, reader, err
	}
	challenge, err := reader.ReadString('\n')
	if err != nil {
		return conn, reader, err
	}
	parts := strings.Fields(challenge)
	if len(parts) != 3 || parts[0] != forwardProtocol || parts[1] != "CHALLENGE" {
		return conn, reader, fmt.Errorf("unexpected challenge %q", challenge)
	}
	serverNonce, err := decodeRaw(parts[2])
	if err != nil || len(serverNonce) != 16 {
		return conn, reader, fmt.Errorf("invalid server nonce")
	}
	secret, err := decodeRaw(credential.Secret)
	if err != nil {
		return conn, reader, err
	}
	responseMAC := testResponseMAC(secret, credential, parts[2])
	if wrongMAC {
		responseMAC[0] ^= 0xff
	}
	response := forwardProtocol + " RESPONSE " + credential.CredentialID + " " + strconv.FormatInt(credential.ExpiresAt, 10) + " " + rawURL.EncodeToString(responseMAC) + "\n"
	if err := writeAll(conn, []byte(response)); err != nil {
		return conn, reader, err
	}
	line, err := reader.ReadString('\n')
	if err != nil {
		return conn, reader, err
	}
	if line != forwardProtocol+" OK\n" {
		return conn, reader, fmt.Errorf("unexpected authentication result %q", line)
	}
	return conn, reader, nil
}

func mustExchangeAuth(t *testing.T, h *authForwardHarness, credential forwardCredential, segmented bool) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, reader, err := exchangeAuth(t, h, credential, false, segmented)
	if err != nil {
		conn.Close()
		t.Fatalf("authentication: %v", err)
	}
	return conn, reader
}

func expectClosed(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	var one [1]byte
	if n, err := conn.Read(one[:]); n != 0 || err == nil {
		t.Fatalf("connection remained open: n=%d err=%v", n, err)
	}
}

func TestIssueForwardCredentialValidationAndShape(t *testing.T) {
	issuedAt := time.Unix(1_800_000_000, 0)
	h := newAuthForwardHarness(t, nil, func(_ *authForwardHarness, f *fwd) {
		f.now = func() time.Time { return issuedAt }
	})
	for _, nonce := range []string{"", "not+base64", rawURL.EncodeToString(make([]byte, 15)), rawURL.EncodeToString(make([]byte, 65))} {
		if _, err := h.client.IssueForwardCredential(mockDeviceID, nonce); err == nil {
			t.Fatalf("accepted invalid client nonce %q", nonce)
		}
	}

	credential := h.issueCredential(t)
	raw, err := h.client.IssueForwardCredential(mockDeviceID, credential.ClientNonce)
	if err != nil {
		t.Fatalf("IssueForwardCredential: %v", err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &fields); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"version", "deviceId", "localPort", "sessionId", "credentialId", "clientNonce", "expiresAt", "secret"} {
		if _, ok := fields[name]; !ok {
			t.Errorf("credential lacks %q", name)
		}
	}
	if len(fields) != 8 {
		t.Fatalf("credential fields = %d, want exactly 8", len(fields))
	}
	if credential.Version != 1 || credential.DeviceID != mockDeviceID || credential.LocalPort != h.port {
		t.Fatalf("unexpected binding: %+v", credential)
	}
	if credential.ExpiresAt != issuedAt.Add(forwardCredentialTTL).Unix() {
		t.Fatalf("expiresAt = %d, want %d", credential.ExpiresAt, issuedAt.Add(forwardCredentialTTL).Unix())
	}
	for name, value := range map[string]string{"sessionId": credential.SessionID, "credentialId": credential.CredentialID, "clientNonce": credential.ClientNonce, "secret": credential.Secret} {
		if _, err := decodeRaw(value); err != nil {
			t.Errorf("%s is not RawURLEncoding: %v", name, err)
		}
	}
	sessionID, _ := decodeRaw(credential.SessionID)
	credentialID, _ := decodeRaw(credential.CredentialID)
	secret, _ := decodeRaw(credential.Secret)
	if len(sessionID) != 16 || len(credentialID) != 16 || len(secret) != 32 {
		t.Fatalf("decoded lengths = session %d credential %d secret %d", len(sessionID), len(credentialID), len(secret))
	}

	h.forward.secretMu.Lock()
	forwardKey := append([]byte(nil), h.forward.forwardKey[:]...)
	h.forward.secretMu.Unlock()
	secretMAC := hmac.New(sha256.New, forwardKey)
	_, _ = io.WriteString(secretMAC, "vialync-forward-credential-v1\n"+mockDeviceID+"\n"+strconv.Itoa(h.port)+"\n"+credential.SessionID+"\n"+credential.CredentialID+"\n"+credential.ClientNonce+"\n"+strconv.FormatInt(credential.ExpiresAt, 10))
	expectedSecret := secretMAC.Sum(nil)
	if !hmac.Equal(secret, expectedSecret) {
		t.Fatal("credential secret does not match the specified HMAC derivation")
	}
	if h.establishes.Load() != 0 {
		t.Fatal("issuing a credential established a remote tunnel")
	}
}

func TestForwardAuthenticationNegativeCases(t *testing.T) {
	t.Run("missing credential fields do not fall back to approval", func(t *testing.T) {
		h := newAuthForwardHarness(t, approveAllForwards{})
		credential := h.issueCredential(t)
		conn := h.dial(t)
		defer conn.Close()
		_ = writeAll(conn, []byte(forwardProtocol+" HELLO "+credential.SessionID+"\n"))
		expectClosed(t, conn)
		if h.establishes.Load() != 0 {
			t.Fatal("missing credential reached establish")
		}
	})

	t.Run("wrong MAC", func(t *testing.T) {
		h := newAuthForwardHarness(t, nil)
		credential := h.issueCredential(t)
		conn, _, err := exchangeAuth(t, h, credential, true, false)
		defer conn.Close()
		if err == nil {
			t.Fatal("wrong MAC authenticated")
		}
		if h.establishes.Load() != 0 {
			t.Fatal("wrong MAC reached establish")
		}
	})

	t.Run("expired", func(t *testing.T) {
		var nowMillis atomic.Int64
		h := newAuthForwardHarness(t, nil, func(_ *authForwardHarness, f *fwd) {
			f.now = func() time.Time { return time.UnixMilli(nowMillis.Load()) }
		})
		now := time.Now()
		nowMillis.Store(now.UnixMilli())
		credential := h.issueCredential(t)
		nowMillis.Store(now.Add(forwardCredentialTTL).UnixMilli())
		conn, _, err := exchangeAuth(t, h, credential, false, false)
		defer conn.Close()
		if err == nil {
			t.Fatal("expired credential authenticated")
		}
		if h.establishes.Load() != 0 {
			t.Fatal("expired credential reached establish")
		}
	})

	t.Run("absolute timeout", func(t *testing.T) {
		h := newAuthForwardHarness(t, nil, func(_ *authForwardHarness, f *fwd) {
			f.authTimeout = 20 * time.Millisecond
		})
		credential := h.issueCredential(t)
		conn := h.dial(t)
		defer conn.Close()
		hello := forwardProtocol + " HELLO " + credential.SessionID + " " + credential.ClientNonce + "\n"
		if err := writeAll(conn, []byte(hello)); err != nil {
			t.Fatal(err)
		}
		reader := bufio.NewReader(conn)
		if _, err := reader.ReadString('\n'); err != nil {
			t.Fatalf("read challenge: %v", err)
		}
		expectClosed(t, conn)
		if h.establishes.Load() != 0 {
			t.Fatal("stalled authentication reached establish")
		}
	})

	t.Run("oversized header", func(t *testing.T) {
		h := newAuthForwardHarness(t, nil)
		credential := h.issueCredential(t)
		conn := h.dial(t)
		defer conn.Close()
		line := forwardProtocol + " HELLO " + credential.SessionID + " " + strings.Repeat("A", maxForwardAuthLine) + "\n"
		_ = writeAll(conn, []byte(line))
		expectClosed(t, conn)
		if h.establishes.Load() != 0 {
			t.Fatal("oversized header reached establish")
		}
	})
}

func TestForwardAuthenticationRejectsReplay(t *testing.T) {
	h := newAuthForwardHarness(t, nil, func(h *authForwardHarness, f *fwd) {
		f.establish = h.echoTunnel("SSH-2.0-AuthTest\r\n", nil)
	})
	credential := h.issueCredential(t)
	first, reader := mustExchangeAuth(t, h, credential, false)
	banner := make([]byte, len("SSH-2.0-AuthTest\r\n"))
	if _, err := io.ReadFull(reader, banner); err != nil || string(banner) != "SSH-2.0-AuthTest\r\n" {
		t.Fatalf("first authenticated connection banner=%q err=%v", banner, err)
	}
	first.Close()

	second, _, err := exchangeAuth(t, h, credential, false, false)
	defer second.Close()
	if err == nil {
		t.Fatal("credential replay authenticated")
	}
	if got := h.establishes.Load(); got != 1 {
		t.Fatalf("establish count = %d, want 1", got)
	}
}

func TestForwardAuthenticationSegmentedHandshake(t *testing.T) {
	h := newAuthForwardHarness(t, nil, func(h *authForwardHarness, f *fwd) {
		// Give the initial partial prefix enough time to arrive even on a loaded/race CI runner;
		// if the server's probe expires before hello[:4] is readable it classifies the socket as raw
		// and closes, causing a spurious connection reset during the segmented exchange.
		f.probeTimeout = 200 * time.Millisecond
		f.authTimeout = 3 * time.Second
		f.establish = h.echoTunnel("SSH-2.0-Segmented\r\n", nil)
	})
	credential := h.issueCredential(t)
	conn, reader := mustExchangeAuth(t, h, credential, true)
	defer conn.Close()
	banner := make([]byte, len("SSH-2.0-Segmented\r\n"))
	if _, err := io.ReadFull(reader, banner); err != nil || string(banner) != "SSH-2.0-Segmented\r\n" {
		t.Fatalf("segmented handshake banner=%q err=%v", banner, err)
	}
	if got := h.establishes.Load(); got != 1 {
		t.Fatalf("establish count = %d, want 1", got)
	}
}

func TestRawForwardReplaysSegmentedBanner(t *testing.T) {
	approvals := make(chan approvalRequest, 1)
	h := newAuthForwardHarness(t, forwardAuthorizerFunc(func(connectionID, deviceID string, localPort int, peer string) bool {
		approvals <- approvalRequest{connectionID, deviceID, localPort, peer}
		return true
	}), func(_ *authForwardHarness, f *fwd) {
		f.probeTimeout = time.Second
	})
	conn := h.dial(t)
	defer conn.Close()
	if err := writeAll(conn, []byte("S")); err != nil {
		t.Fatal(err)
	}
	select {
	case approval := <-approvals:
		decoded, err := decodeRaw(approval.connectionID)
		if err != nil || len(decoded) != 16 || approval.deviceID != mockDeviceID || approval.localPort != h.port || approval.peer == "" {
			t.Fatalf("invalid approval request: %+v", approval)
		}
	case <-time.After(time.Second):
		t.Fatal("raw connection did not reach approval")
	}
	remainder := "SH-2.0-Termius\r\n"
	if err := writeAll(conn, []byte(remainder)); err != nil {
		t.Fatal(err)
	}
	want := "S" + remainder
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != want {
		t.Fatalf("replayed banner = %q, want %q (err %v)", got, want, err)
	}
}

func TestRawForwardApprovalOutcomes(t *testing.T) {
	t.Run("approve without initial bytes", func(t *testing.T) {
		h := newAuthForwardHarness(t, approveAllForwards{}, func(h *authForwardHarness, f *fwd) {
			f.establish = h.echoTunnel("SSH-2.0-BannerFirst\r\n", nil)
		})
		conn := h.dial(t)
		defer conn.Close()
		want := "SSH-2.0-BannerFirst\r\n"
		got := make([]byte, len(want))
		if _, err := io.ReadFull(conn, got); err != nil || string(got) != want {
			t.Fatalf("banner = %q err=%v", got, err)
		}
	})

	t.Run("reject", func(t *testing.T) {
		h := newAuthForwardHarness(t, forwardAuthorizerFunc(func(_, _ string, _ int, _ string) bool { return false }))
		conn := h.dial(t)
		defer conn.Close()
		expectClosed(t, conn)
		if h.establishes.Load() != 0 {
			t.Fatal("rejected connection reached establish")
		}
	})

	t.Run("missing authorizer", func(t *testing.T) {
		h := newAuthForwardHarness(t, nil)
		conn := h.dial(t)
		defer conn.Close()
		expectClosed(t, conn)
		if h.establishes.Load() != 0 {
			t.Fatal("unapproved connection reached establish")
		}
	})

	t.Run("timeout", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		h := newAuthForwardHarness(t, forwardAuthorizerFunc(func(_, _ string, _ int, _ string) bool {
			close(entered)
			<-release
			return true
		}), func(_ *authForwardHarness, f *fwd) {
			f.approvalTimeout = 20 * time.Millisecond
		})
		conn := h.dial(t)
		defer conn.Close()
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("approval callback was not called")
		}
		expectClosed(t, conn)
		close(release)
		if h.establishes.Load() != 0 {
			t.Fatal("timed-out approval reached establish")
		}
	})
}

func TestForwardActiveAndEstablishBudgetsAreSeparate(t *testing.T) {
	started := make(chan struct{}, maxActiveConns+1)
	release := make(chan struct{})
	h := newAuthForwardHarness(t, approveAllForwards{}, func(_ *authForwardHarness, f *fwd) {
		base := f.establish
		f.establish = func(ctx context.Context) (*forwardTunnel, error) {
			started <- struct{}{}
			select {
			case <-release:
				return base(ctx)
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	})

	connections := make([]net.Conn, 0, maxActiveConns)
	defer func() {
		for _, conn := range connections {
			conn.Close()
		}
	}()
	for i := 0; i < maxActiveConns; i++ {
		conn := h.dial(t)
		connections = append(connections, conn)
		if err := writeAll(conn, []byte("X")); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < maxConcurrentTunnels; i++ {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatalf("only %d establishments started", i)
		}
	}
	select {
	case <-started:
		t.Fatal("more than two establishments ran concurrently")
	case <-time.After(30 * time.Millisecond):
	}

	ninth := h.dial(t)
	defer ninth.Close()
	if err := writeAll(ninth, []byte("X")); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, ninth)
	close(release)
	for i := maxConcurrentTunnels; i < maxActiveConns; i++ {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatalf("only %d/%d approved connections established", i, maxActiveConns)
		}
	}
	deadline := time.Now().Add(time.Second)
	for len(h.forward.establishSlots) != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := len(h.forward.establishSlots); got != 0 {
		t.Fatalf("establishment slots remained occupied: %d", got)
	}
	if got := len(h.forward.activeSlots); got != maxActiveConns {
		t.Fatalf("active occupancy = %d, want %d", got, maxActiveConns)
	}
	if got := h.establishes.Load(); got != maxActiveConns {
		t.Fatalf("establish count = %d, want %d", got, maxActiveConns)
	}
}

func TestUnauthenticatedFloodNeverEstablishes(t *testing.T) {
	h := newAuthForwardHarness(t, nil, func(_ *authForwardHarness, f *fwd) {
		f.authTimeout = time.Second
	})
	connections := make([]net.Conn, 0, 64)
	defer func() {
		for _, conn := range connections {
			conn.Close()
		}
	}()
	for i := 0; i < 64; i++ {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", h.port), time.Second)
		if err != nil {
			t.Fatalf("flood dial %d: %v", i, err)
		}
		connections = append(connections, conn)
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		_, _ = conn.Write([]byte("VIAL"))
	}
	if got := h.establishes.Load(); got != 0 {
		t.Fatalf("unauthenticated flood established %d tunnels", got)
	}
	if got := len(h.forward.unauthSlots); got > maxUnauthenticatedConns {
		t.Fatalf("unauthenticated occupancy = %d, cap %d", got, maxUnauthenticatedConns)
	}
}

func TestStopForwardClosesActiveConnectionAndClearsSecrets(t *testing.T) {
	established := make(chan struct{}, 1)
	h := newAuthForwardHarness(t, nil, func(h *authForwardHarness, f *fwd) {
		f.establish = h.echoTunnel("", established)
	})
	credential := h.issueCredential(t)
	conn, _ := mustExchangeAuth(t, h, credential, false)
	defer conn.Close()
	select {
	case <-established:
	case <-time.After(time.Second):
		t.Fatal("active tunnel was not established")
	}
	if err := h.client.StopForward(mockDeviceID); err != nil {
		t.Fatalf("StopForward: %v", err)
	}
	expectClosed(t, conn)

	h.forward.secretMu.Lock()
	zeroSession := h.forward.sessionID == [16]byte{}
	zeroKey := h.forward.forwardKey == [32]byte{}
	replays := len(h.forward.replayed)
	h.forward.secretMu.Unlock()
	if !zeroSession || !zeroKey || replays != 0 {
		t.Fatalf("secrets survived Stop: zeroSession=%v zeroKey=%v replays=%d", zeroSession, zeroKey, replays)
	}
	if _, err := h.client.IssueForwardCredential(mockDeviceID, credential.ClientNonce); err == nil {
		t.Fatal("stopped forward issued another credential")
	}
	data, err := os.ReadFile(h.client.fwdState.Path())
	if err != nil {
		t.Fatalf("read forwards.json: %v", err)
	}
	for _, secret := range []string{credential.SessionID, credential.CredentialID, credential.Secret} {
		if bytes.Contains(data, []byte(secret)) {
			t.Fatalf("forwards.json contains session material: %s", data)
		}
	}
}

func TestStopForwardClosesPendingConnections(t *testing.T) {
	t.Run("authentication", func(t *testing.T) {
		h := newAuthForwardHarness(t, nil)
		credential := h.issueCredential(t)
		conn := h.dial(t)
		defer conn.Close()
		if err := writeAll(conn, []byte(forwardProtocol+" HELLO "+credential.SessionID+" "+credential.ClientNonce+"\n")); err != nil {
			t.Fatal(err)
		}
		reader := bufio.NewReader(conn)
		if _, err := reader.ReadString('\n'); err != nil {
			t.Fatalf("read challenge: %v", err)
		}
		if err := h.client.StopForward(mockDeviceID); err != nil {
			t.Fatal(err)
		}
		expectClosed(t, conn)
	})

	t.Run("approval", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		h := newAuthForwardHarness(t, forwardAuthorizerFunc(func(_, _ string, _ int, _ string) bool {
			close(entered)
			<-release
			return true
		}))
		conn := h.dial(t)
		defer conn.Close()
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("approval callback was not called")
		}
		if err := h.client.StopForward(mockDeviceID); err != nil {
			t.Fatal(err)
		}
		expectClosed(t, conn)
		close(release)
	})
}

func TestPendingApprovalBudgetRejectsOverflow(t *testing.T) {
	entered := make(chan struct{}, maxPendingApprovals)
	release := make(chan struct{})
	defer close(release)
	h := newAuthForwardHarness(t, forwardAuthorizerFunc(func(_, _ string, _ int, _ string) bool {
		entered <- struct{}{}
		<-release
		return false
	}), func(_ *authForwardHarness, f *fwd) {
		f.approvalTimeout = 5 * time.Second
	})
	connections := make([]net.Conn, 0, maxPendingApprovals)
	defer func() {
		for _, conn := range connections {
			conn.Close()
		}
	}()
	for i := 0; i < maxPendingApprovals; i++ {
		conn := h.dial(t)
		connections = append(connections, conn)
	}
	for i := 0; i < maxPendingApprovals; i++ {
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatalf("only %d approval requests entered", i)
		}
	}

	overflow := h.dial(t)
	defer overflow.Close()
	if err := writeAll(overflow, []byte("X")); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, overflow)
	if got := len(h.forward.pendingSlots); got != maxPendingApprovals {
		t.Fatalf("pending occupancy = %d, want %d", got, maxPendingApprovals)
	}
	if h.establishes.Load() != 0 {
		t.Fatal("pending-approval flood reached establish")
	}
}

func TestRestartRotatesSessionAndRejectsOldCredential(t *testing.T) {
	h := newAuthForwardHarness(t, nil)
	oldCredential := h.issueCredential(t)
	if err := h.client.StopForward(mockDeviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.client.StartForward(mockDeviceID, h.port); err != nil {
		t.Fatal(err)
	}
	h.client.mu.Lock()
	h.forward = h.client.forwards[mockDeviceID]
	h.client.mu.Unlock()
	newCredential := h.issueCredential(t)
	if oldCredential.SessionID == newCredential.SessionID || oldCredential.Secret == newCredential.Secret {
		t.Fatal("forward restart did not rotate session material")
	}

	conn, _, err := exchangeAuth(t, h, oldCredential, false, false)
	defer conn.Close()
	if err == nil {
		t.Fatal("credential from the stopped forward authenticated after restart")
	}
	if h.establishes.Load() != 0 {
		t.Fatal("old credential reached establish after restart")
	}
}

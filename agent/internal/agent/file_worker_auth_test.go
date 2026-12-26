// file_worker_auth_test.go negative tests for the P1-04 worker IPC: challenge authentication and init_ack
// policy containment.

package agent

import (
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// sentPolicy is a representative agent-side policy used by the containment tests.
func sentPolicy(t *testing.T) workerInit {
	t.Helper()
	root := t.TempDir()
	return workerInit{
		Version:       fileWorkerIPCVersion,
		ClientNonce:   "client-nonce",
		PolicyDigest:  workerPolicyDigest([]FileRootConfig{{RootID: "home", Path: root}}, false, []string{filepath.Join(root, "secret")}, false, 0),
		Roots:         []FileRootConfig{{RootID: "home", Path: root}},
		TrashDisabled: false,
		DenyPaths:     []string{filepath.Join(root, "secret")},
		AllowAnyWrite: false,
	}
}

// TestValidateWorkerInitAckRejectsBroadening covers AGENT-P1-04: the worker may not add roots, move a root to a
// different parent, widen write access, turn on allow_any_write, drop a denied path or flip the trash switch.
func TestValidateWorkerInitAckRejectsBroadening(t *testing.T) {
	sent := sentPolicy(t)
	root := sent.Roots[0].Path

	ackWith := func(mutate func(*workerInit)) workerInit {
		ack := sent
		ack.Roots = append([]FileRootConfig(nil), sent.Roots...)
		ack.DenyPaths = append([]string(nil), sent.DenyPaths...)
		mutate(&ack)
		return ack
	}

	if err := validateWorkerInitAck(sent, ackWith(func(*workerInit) {})); err != nil {
		t.Fatalf("an unchanged ack must be accepted: %v", err)
	}
	// Dropping an unresolvable root is legitimate.
	if err := validateWorkerInitAck(sent, ackWith(func(a *workerInit) { a.Roots = nil })); err != nil {
		t.Fatalf("dropping a root must be accepted: %v", err)
	}
	// The auto-upload root is legitimately re-anchored under the worker's own home.
	reanchorSent := sent
	reanchorSent.Roots = []FileRootConfig{{RootID: "upload", Path: "/root/Downloads/Vialync", Writable: true, AutoUpload: true, FromHome: true}}
	reanchorSent.DenyPaths = nil
	reanchored := workerInit{Version: fileWorkerIPCVersion, Roots: []FileRootConfig{{RootID: "upload", Path: "/home/alice/Downloads/Vialync", Writable: true, AutoUpload: true, FromHome: true}}}
	if err := validateWorkerInitAck(reanchorSent, reanchored); err != nil {
		t.Fatalf("auto-upload re-anchor must be accepted: %v", err)
	}

	cases := []struct {
		name string
		ack  workerInit
		want string
	}{
		{"added root", ackWith(func(a *workerInit) {
			a.Roots = append(a.Roots, FileRootConfig{RootID: "attacker", Path: "/etc"})
		}), "unauthorized root"},
		{"changed path", ackWith(func(a *workerInit) { a.Roots[0].Path = "/etc" }), "changed the path"},
		{"changed parent", ackWith(func(a *workerInit) { a.Roots[0].Path = filepath.Dir(root) }), "changed the path"},
		{"widened write", ackWith(func(a *workerInit) { a.Roots[0].Writable = true }), "broadened write"},
		{"allow_any_write", ackWith(func(a *workerInit) { a.AllowAnyWrite = true }), "allow_any_write"},
		{"dropped deny", ackWith(func(a *workerInit) { a.DenyPaths = nil }), "dropped denied path"},
		{"trash flip", ackWith(func(a *workerInit) { a.TrashDisabled = true }), "trash policy"},
		{"duplicate root", ackWith(func(a *workerInit) { a.Roots = append(a.Roots, a.Roots[0]) }), "duplicate root"},
		{"old protocol", ackWith(func(a *workerInit) { a.Version = 1 }), "协议版本"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := validateWorkerInitAck(sent, c.ack)
			if err == nil {
				t.Fatalf("%s must be rejected", c.name)
			}
			if c.want != "" && !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%s: error %q does not mention %q", c.name, err, c.want)
			}
		})
	}

	rated := sentPolicy(t)
	rated.ReadRate = 4096
	ratedAck := rated
	if err := validateWorkerInitAck(rated, ratedAck); err != nil {
		t.Fatalf("worker echoing read_rate must be accepted: %v", err)
	}
	ratedAck.ReadRate = 0
	if err := validateWorkerInitAck(rated, ratedAck); err == nil || !strings.Contains(err.Error(), "read_rate") {
		t.Fatalf("worker dropping a non-zero read_rate must be rejected, got %v", err)
	}
}

// TestWorkerHandshakeRejectsWrongSecret covers the mutual challenge: an endpoint that does not know the worker's
// per-instance secret cannot complete the handshake, so a squatted socket/pipe is refused before any file op.
func TestWorkerHandshakeRejectsWrongSecret(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "a.txt"), "x")
	roots := resolveFileRoots([]FileRootConfig{{RootID: "home", Path: root}})

	agentConn, workerConn := net.Pipe()
	wrong := []byte("ffffffffffffffffffffffffffffffff")
	go serveFileWorkerConn(workerConn, func() {}, wrong)

	if _, _, err := newWorkerFileOps(agentConn, testWorkerAuth("pipe:test"), roots, false, nil, false); err == nil {
		t.Fatal("a worker that does not hold the secret must be rejected")
	}
	_ = agentConn.Close()
}

// TestWorkerHandshakeRejectsIdentityMismatch covers the OS-identity binding: even with a valid HMAC, the worker's
// declared identity must match what the OS reported for the endpoint.
func TestWorkerHandshakeRejectsIdentityMismatch(t *testing.T) {
	root := t.TempDir()
	roots := resolveFileRoots([]FileRootConfig{{RootID: "home", Path: root}})

	agentConn, workerConn := net.Pipe()
	go serveFileWorkerConn(workerConn, func() {}, testWorkerSecret)

	auth := testWorkerAuth("pipe:test")
	auth.checkIdentity = true
	auth.expect = workerPeerIdentity{UID: 4242, PID: 99}
	if _, _, err := newWorkerFileOps(agentConn, auth, roots, false, nil, false); err == nil {
		t.Fatal("an identity mismatch must be rejected even with a valid authentication tag")
	}
	_ = agentConn.Close()
}

// TestWorkerHandshakeRejectsOldProtocol covers the explicit upgrade path: a worker that replies without the v2
// version/challenge is rejected with the restart/upgrade message instead of being driven insecurely.
func TestWorkerHandshakeRejectsOldProtocol(t *testing.T) {
	root := t.TempDir()
	roots := resolveFileRoots([]FileRootConfig{{RootID: "home", Path: root}})

	agentConn, workerConn := net.Pipe()
	go func() {
		defer workerConn.Close()
		// Old worker: reads init, then answers with the pre-P1-04 ack (no version, nonce or tag).
		if _, op, _, err := readWorkerFrame(workerConn); err != nil || op != "init" {
			return
		}
		_ = writeWorkerFrame(workerConn, 0, "init_ack", []byte(`{"roots":[]}`))
		time.Sleep(50 * time.Millisecond)
	}()

	_, _, err := newWorkerFileOps(agentConn, testWorkerAuth("pipe:test"), roots, false, nil, false)
	if err == nil || !strings.Contains(err.Error(), "协议版本") {
		t.Fatalf("old worker must be rejected with the protocol message, got %v", err)
	}
	_ = agentConn.Close()
}

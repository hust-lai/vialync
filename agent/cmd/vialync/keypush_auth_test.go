package main

import (
	"bufio"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// TestAttachStreamSendsOneShotReplyToken guards AGENT-P3-01: the substream handshake must echo the per-reply
// one-shot token, never the daemon's long-lived IPC token.
func TestAttachStreamSendsOneShotReplyToken(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	got := make(chan string, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer c.Close()
		line, _ := bufio.NewReader(c).ReadString('\n')
		got <- line
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	conn, via, _, err := attachStream(ipcReply{T: "ok", Port: port, StreamToken: "one-shot-token", Via: "relay"})
	if err != nil {
		t.Fatalf("attachStream: %v", err)
	}
	defer conn.Close()
	if via != "relay" {
		t.Fatalf("via = %q, want relay", via)
	}
	select {
	case line := <-got:
		if strings.TrimSpace(line) != "one-shot-token" {
			t.Fatalf("data port received %q, want the one-shot reply token", strings.TrimSpace(line))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("data port received nothing")
	}
}

// TestKeyInstallOverConnClassifiesProtocolRejection guards the fallback rule: a well-formed non-OK receipt is a
// protocol rejection (typed), so the caller does not mask it by opening another tunnel.
func TestKeyInstallOverConnClassifiesProtocolRejection(t *testing.T) {
	server, client := net.Pipe()
	go func() {
		// net.Pipe is unbuffered: consume the public-key line before replying, or the client's write blocks.
		br := bufio.NewReader(server)
		_, _ = br.ReadString('\n')
		_, _ = server.Write([]byte("ERR: 未授权\n"))
		_ = server.Close()
	}()
	err := keyInstallOverConn(client, "ssh-ed25519 AAAA test")
	_ = client.Close()
	var rej *keyInstallRejectedError
	if !errors.As(err, &rej) {
		t.Fatalf("a non-OK receipt must be a keyInstallRejectedError, got %v", err)
	}
	if !strings.Contains(rej.Error(), "未授权") {
		t.Fatalf("the rejection must carry the target's detail, got %q", rej.Error())
	}

	server2, client2 := net.Pipe()
	go func() {
		br := bufio.NewReader(server2)
		_, _ = br.ReadString('\n')
		_, _ = server2.Write([]byte("OK\n"))
		_ = server2.Close()
	}()
	if err := keyInstallOverConn(client2, "ssh-ed25519 AAAA test"); err != nil {
		t.Fatalf("OK receipt must succeed, got %v", err)
	}
	_ = client2.Close()
}

// TestWrapDaemonUnavailableSentinel guards the "fallback only when the daemon is unavailable" classification.
func TestWrapDaemonUnavailableSentinel(t *testing.T) {
	err := wrapDaemonUnavailable(errors.New("dial tcp 127.0.0.1:9: connection refused"))
	if !errors.Is(err, errDaemonUnavailable) {
		t.Fatalf("wrapped error must match errDaemonUnavailable: %v", err)
	}
	if !strings.Contains(err.Error(), "未运行") {
		t.Fatalf("user-facing text changed: %v", err)
	}
	if errors.Is(errors.New("子流认证失败"), errDaemonUnavailable) {
		t.Fatal("an authentication failure must not be classified as daemon-unavailable")
	}
}

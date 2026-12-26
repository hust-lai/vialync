package transport

import (
	"bytes"
	"net"
	"testing"
)

// newNNPair returns two SecureConns connected through an in-process pipe (NN handshake, no static keys).
func newNNPair(t *testing.T) (*SecureConn, *SecureConn) {
	t.Helper()
	a, b := net.Pipe()
	type result struct {
		c   *SecureConn
		err error
	}
	done := make(chan result, 1)
	go func() {
		c, err := doHandshakeNN(a, a.RemoteAddr(), nil, false)
		done <- result{c, err}
	}()

	cli, err := doHandshakeNN(b, b.RemoteAddr(), nil, true)
	if err != nil {
		t.Fatalf("initiator handshake: %v", err)
	}
	res := <-done
	if res.err != nil {
		t.Fatalf("responder handshake: %v", res.err)
	}
	t.Cleanup(func() {
		_ = cli.Close()
		_ = res.c.Close()
	})
	return cli, res.c
}

// TestSecureConnReadBackToBackFramesWithSmallBuffer checks that two consecutive frames survive the pooled
// read path when the caller's buffer is smaller than either frame (so the leftover is served from readBuf).
// A pooled buffer that leaked into readBuf would show up here as cross-frame corruption.
func TestSecureConnReadBackToBackFramesWithSmallBuffer(t *testing.T) {
	cli, srv := newNNPair(t)

	first := bytes.Repeat([]byte("ABCDEFGH"), 37)    // 296 bytes
	second := bytes.Repeat([]byte("0123456789"), 21) // 210 bytes
	want := append(append([]byte{}, first...), second...)

	go func() {
		if _, err := srv.Write(first); err != nil {
			return
		}
		_, _ = srv.Write(second)
	}()

	p := make([]byte, 13)
	got := make([]byte, 0, len(want))
	for len(got) < len(want) {
		n, err := cli.Read(p)
		if err != nil {
			t.Fatalf("read after %d/%d bytes: %v", len(got), len(want), err)
		}
		got = append(got, p[:n]...)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("payload corrupted across frames:\n got %q\nwant %q", got, want)
	}
}

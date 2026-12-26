package transport

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/flynn/noise"
	"github.com/quic-go/quic-go"
)

// TestListenerCloseLeavesCallerPacketConnOpen pins the quic-go contract the agent depends on:
// quic.Listen(conn, ...) does not own a caller-supplied PacketConn, so Listener.Close() leaves the UDP socket
// bound. agent.StartTunnel therefore must close the socket itself on every return path — otherwise the port
// keeps looking "listening" (kernel still queues inbound datagrams) while nobody reads or answers them, and
// P2P peers never receive a QUIC reply.
//
// If quic-go ever starts closing the conn, this test fails and StartTunnel's explicit close becomes redundant
// rather than load-bearing — worth knowing either way.
func TestListenerCloseLeavesCallerPacketConnOpen(t *testing.T) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	tlsConf, err := GenerateSelfSignedTLSConfig()
	if err != nil {
		t.Fatalf("tls config: %v", err)
	}

	ln, _, err := ListenOnConn(conn, tlsConf, noise.DHKey{})
	if err != nil {
		t.Fatalf("listen on conn: %v", err)
	}
	if err := ln.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}

	if _, err := conn.WriteTo([]byte{0}, conn.LocalAddr()); err != nil {
		t.Fatalf("caller-supplied conn was closed by Listener.Close: %v", err)
	}
}

// TestAcceptConnReturnsBeforeFirstStream pins RELAY-P2-08: AcceptConn hands over the QUIC connection without
// waiting for a stream, so the caller can admit/reject the source first. AcceptRaw (the old path) blocks here.
func TestAcceptConnReturnsBeforeFirstStream(t *testing.T) {
	tlsSrv, err := GenerateSelfSignedTLSConfig()
	if err != nil {
		t.Fatalf("tls config: %v", err)
	}
	ln, err := Listen("127.0.0.1:0", tlsSrv, noise.DHKey{})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	qc, err := quic.DialAddr(ctx, ln.Addr().String(), GenerateClientTLSConfig(), quicConfig)
	if err != nil {
		t.Fatalf("quic dial: %v", err)
	}
	defer qc.CloseWithError(0, "done")

	type accepted struct {
		rc  *RawConn
		err error
	}
	ch := make(chan accepted, 1)
	go func() {
		rc, aerr := ln.AcceptConn()
		ch <- accepted{rc: rc, err: aerr}
	}()

	var rc *RawConn
	select {
	case a := <-ch:
		if a.err != nil {
			t.Fatalf("AcceptConn: %v", a.err)
		}
		rc = a.rc
	case <-time.After(3 * time.Second):
		t.Fatal("AcceptConn waited for the peer's first stream")
	}
	defer rc.Close()

	// Only now does the peer open its first stream; quic-go materializes the stream on the first write, so
	// write before waiting for it server-side.
	streamCtx, streamCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer streamCancel()
	stream, err := qc.OpenStreamSync(streamCtx)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if _, err := stream.Write([]byte("hello")); err != nil {
		t.Fatalf("stream write: %v", err)
	}
	peerStream, _, closePeer, err := rc.AcceptStream(streamCtx)
	if err != nil {
		t.Fatalf("AcceptStream: %v", err)
	}
	defer closePeer()
	buf := make([]byte, 5)
	if _, err := io.ReadFull(peerStream, buf); err != nil {
		t.Fatalf("peer read: %v", err)
	}
	if string(buf) != "hello" {
		t.Fatalf("payload = %q", buf)
	}
}

// TestAcceptConnDoesNotBlockOnSilentConnection proves a connection that never opens a stream does not delay
// admission of the next connection (P2-08).
func TestAcceptConnDoesNotBlockOnSilentConnection(t *testing.T) {
	tlsSrv, err := GenerateSelfSignedTLSConfig()
	if err != nil {
		t.Fatalf("tls config: %v", err)
	}
	ln, err := Listen("127.0.0.1:0", tlsSrv, noise.DHKey{})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	quiet, err := quic.DialAddr(ctx, ln.Addr().String(), GenerateClientTLSConfig(), quicConfig)
	if err != nil {
		t.Fatalf("dial quiet: %v", err)
	}
	defer quiet.CloseWithError(0, "done")

	firstCh := make(chan *RawConn, 1)
	go func() {
		rc, aerr := ln.AcceptConn()
		if aerr == nil {
			firstCh <- rc
		}
	}()
	var first *RawConn
	select {
	case first = <-firstCh:
	case <-time.After(3 * time.Second):
		t.Fatal("first AcceptConn blocked")
	}
	defer first.Close()

	second, err := quic.DialAddr(ctx, ln.Addr().String(), GenerateClientTLSConfig(), quicConfig)
	if err != nil {
		t.Fatalf("dial second: %v", err)
	}
	defer second.CloseWithError(0, "done")
	done := make(chan *RawConn, 1)
	go func() {
		rc, aerr := ln.AcceptConn()
		if aerr == nil {
			done <- rc
		}
	}()
	select {
	case rc := <-done:
		_ = rc.Close()
	case <-time.After(3 * time.Second):
		t.Fatal("silent connection blocked admission of the next connection")
	}
}

package agent

import (
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"

	"github.com/quic-go/quic-go"
)

// flakyPacketConn yields the programmed read errors first, then one datagram.
type flakyPacketConn struct {
	net.PacketConn
	errs []error
}

func (c *flakyPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if len(c.errs) > 0 {
		err := c.errs[0]
		c.errs = c.errs[1:]
		return 0, nil, err
	}
	return copy(p, "payload"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, nil
}

// TestICMPResilientConnRetriesTransientErrors pins the fix for the listener dying right after a hole-punch:
// quic-go tears the whole transport down on any PacketConn read error, so an ICMP-induced ECONNREFUSED from a
// dead candidate must be swallowed here instead of being handed to quic-go.
func TestICMPResilientConnRetriesTransientErrors(t *testing.T) {
	inner := &flakyPacketConn{errs: []error{syscall.ECONNREFUSED, syscall.EHOSTUNREACH}}
	conn := &icmpResilientConn{PacketConn: inner}

	buf := make([]byte, 16)
	n, addr, err := conn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom returned %v, want the datagram after retries", err)
	}
	if string(buf[:n]) != "payload" || addr == nil {
		t.Fatalf("ReadFrom = %q, %v; want payload and a source address", buf[:n], addr)
	}
}

// TestIsPeerConnectionError pins the accept-loop classification: quic-go unwraps every peer-side closure to
// net.ErrClosed, so a rejected peer must be recognised by type before the listener treats the error as fatal.
func TestIsPeerConnectionError(t *testing.T) {
	peer := fmt.Errorf("noise handshake: recv msg3: read frame header: %w",
		&quic.ApplicationError{Remote: true, ErrorMessage: "bye"})
	if !isPeerConnectionError(peer) {
		t.Fatal("a remote ApplicationError (peer abort) must be treated as a per-connection failure")
	}
	if isPeerConnectionError(net.ErrClosed) {
		t.Fatal("a closed listener must not be treated as a peer failure")
	}
	if isPeerConnectionError(&net.OpError{Op: "read", Err: syscall.ECONNREFUSED}) {
		t.Fatal("a socket read error must not be treated as a peer failure")
	}
}

// TestICMPResilientConnPassesShutdownSignals makes sure the retry loop never masks the errors used to stop the
// reader (closed socket / deadline), otherwise the supervisor could no longer rebind.
func TestICMPResilientConnPassesShutdownSignals(t *testing.T) {
	for _, want := range []error{net.ErrClosed, syscall.EINVAL} {
		conn := &icmpResilientConn{PacketConn: &flakyPacketConn{errs: []error{want}}}
		if _, _, err := conn.ReadFrom(make([]byte, 8)); !errors.Is(err, want) {
			t.Fatalf("ReadFrom error = %v, want %v", err, want)
		}
	}
}

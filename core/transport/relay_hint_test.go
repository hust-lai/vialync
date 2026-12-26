package transport

import (
	"bytes"
	"net"
	"testing"

	"github.com/hust-lai/vialync/core/relayticket"
)

func TestResolveRelayHintSeparatesDialAddressAndTicketIdentity(t *testing.T) {
	cpConn := &SecureConn{remoteAddr: &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 4242}}
	hint := "VIALYNC.CN:4243#self-hosted-join-token"

	dialAddr, ticketRelay, joinToken := ResolveRelayHint(hint, cpConn)
	if dialAddr != "203.0.113.10:4243" {
		t.Fatalf("dialAddr = %q, want CP IP dial target", dialAddr)
	}
	if ticketRelay != "VIALYNC.CN:4243" {
		t.Fatalf("ticketRelay = %q, want original public relay name without join token", ticketRelay)
	}
	if joinToken != "self-hosted-join-token" {
		t.Fatalf("joinToken = %q", joinToken)
	}

	peerKey := bytes.Repeat([]byte{0x42}, 32)
	ticket := relayticket.Ticket{
		Role:    relayticket.RoleInitiator,
		Session: "bc5cafebc3611be5bb5f9ba8b5bae728",
		Relay:   "vialync.cn:4243",
		PeerKey: peerKey,
	}
	if err := ticket.ValidateLocalBinding(relayticket.RoleInitiator, ticket.Session, ticketRelay, peerKey); err != nil {
		t.Fatalf("original relay identity rejected: %v", err)
	}
	if err := ticket.ValidateLocalBinding(relayticket.RoleInitiator, ticket.Session, dialAddr, peerKey); err == nil {
		t.Fatal("IP dial target must not be accepted as the ticket's public relay identity")
	}
}

func TestResolveRelayHintDoesNotRewriteIPLiteral(t *testing.T) {
	cpConn := &SecureConn{remoteAddr: &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 4242}}
	dialAddr, ticketRelay, joinToken := ResolveRelayHint("203.0.113.10:4243#token", cpConn)
	if dialAddr != "203.0.113.10:4243" || ticketRelay != "203.0.113.10:4243" || joinToken != "token" {
		t.Fatalf("got dial=%q ticket=%q token=%q", dialAddr, ticketRelay, joinToken)
	}
}

func TestResolveRelayHintIPv6DialTarget(t *testing.T) {
	cpConn := &SecureConn{remoteAddr: &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 4242}}
	dialAddr, ticketRelay, _ := ResolveRelayHint("relay.example:4243", cpConn)
	if dialAddr != "[2001:db8::1]:4243" {
		t.Fatalf("dialAddr = %q, want bracketed IPv6 target", dialAddr)
	}
	if ticketRelay != "relay.example:4243" {
		t.Fatalf("ticketRelay = %q", ticketRelay)
	}
}

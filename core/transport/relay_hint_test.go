package transport

import (
	"bytes"
	"net"
	"testing"

	"github.com/hust-lai/vialync/core/relayticket"
)

func TestResolveRelayHintKeepsDomainForSeparateRelayHost(t *testing.T) {
	// CP and relay are on different servers: rewriting the relay domain with the CP connection IP would make
	// the client dial the CP host instead of the relay host.
	cpConn := &SecureConn{remoteAddr: &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 4242}}
	hint := "cn-sh-01.relay.vialync.cn:4243#self-hosted-join-token"

	dialAddr, ticketRelay, joinToken := ResolveRelayHint(hint, cpConn)
	if dialAddr != "cn-sh-01.relay.vialync.cn:4243" {
		t.Fatalf("dialAddr = %q, want original relay domain (not CP IP)", dialAddr)
	}
	if ticketRelay != "cn-sh-01.relay.vialync.cn:4243" {
		t.Fatalf("ticketRelay = %q, want original public relay name without join token", ticketRelay)
	}
	if joinToken != "self-hosted-join-token" {
		t.Fatalf("joinToken = %q", joinToken)
	}

	peerKey := bytes.Repeat([]byte{0x42}, 32)
	ticket := relayticket.Ticket{
		Role:    relayticket.RoleInitiator,
		Session: "bc5cafebc3611be5bb5f9ba8b5bae728",
		Relay:   "cn-sh-01.relay.vialync.cn:4243",
		PeerKey: peerKey,
	}
	if err := ticket.ValidateLocalBinding(relayticket.RoleInitiator, ticket.Session, ticketRelay, peerKey); err != nil {
		t.Fatalf("original relay identity rejected: %v", err)
	}
	if err := ticket.ValidateLocalBinding(relayticket.RoleInitiator, ticket.Session, "203.0.113.10:4243", peerKey); err == nil {
		t.Fatal("CP IP must not be accepted as the ticket's public relay identity")
	}
}

func TestResolveRelayHintDoesNotRewriteIPLiteral(t *testing.T) {
	cpConn := &SecureConn{remoteAddr: &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 4242}}
	dialAddr, ticketRelay, joinToken := ResolveRelayHint("203.0.113.10:4243#token", cpConn)
	if dialAddr != "203.0.113.10:4243" || ticketRelay != "203.0.113.10:4243" || joinToken != "token" {
		t.Fatalf("got dial=%q ticket=%q token=%q", dialAddr, ticketRelay, joinToken)
	}
}

func TestResolveRelayHintPreservesDomainForIPv6CPConnection(t *testing.T) {
	cpConn := &SecureConn{remoteAddr: &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 4242}}
	dialAddr, ticketRelay, _ := ResolveRelayHint("relay.example:4243", cpConn)
	if dialAddr != "relay.example:4243" {
		t.Fatalf("dialAddr = %q, want original domain", dialAddr)
	}
	if ticketRelay != "relay.example:4243" {
		t.Fatalf("ticketRelay = %q", ticketRelay)
	}
}

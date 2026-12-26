// Package main is the transport layer integration test demo.
//
// Verifies the github.com/hust-lai/vialync/core/transport package: two processes communicate
// bidirectionally over QUIC+Noise XX.
// Demonstrates the Noise XX handshake + static-key mutual authentication
// (eliminates MITM).
//
// Usage:
//
//	go run ./examples/transport-demo -mode server   # start server (Responder)
//	go run ./examples/transport-demo -mode client   # start client (Initiator)
package main

import (
	"context"
	"flag"
	"io"
	"log"
	"net"
	"time"

	"github.com/hust-lai/vialync/core/transport"
)

const addr = "localhost:4242"

func main() {
	mode := flag.String("mode", "server", "run mode: server or client")
	flag.Parse()

	switch *mode {
	case "server":
		runServer()
	case "client":
		runClient()
	default:
		log.Fatalf("unknown mode: %s", *mode)
	}
}

// runServer starts an encrypted echo server (XX-mode Responder).
// Loads this device's static identity, proves its identity to the client during
// the handshake, and verifies the client's public key.
func runServer() {
	tlsConf, err := transport.GenerateSelfSignedTLSConfig()
	if err != nil {
		log.Fatalf("tls config: %v", err)
	}
	identity, err := transport.LoadIdentity()
	if err != nil {
		log.Fatalf("load identity: %v", err)
	}
	log.Printf("server static public key fingerprint: %s", identity.Fingerprint())

	ln, err := transport.Listen(addr, tlsConf, identity.Keypair)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	log.Printf("transport server listening on %s (QUIC+Noise XX)", ln.Addr())

	conn, err := ln.Accept() // automatically completes QUIC Accept + Noise XX handshake
	if err != nil {
		log.Fatalf("accept: %v", err)
	}
	defer conn.Close()

	log.Printf("accepted connection: %s (XX handshake done, peer fingerprint=%s)",
		conn.RemoteAddr(), transport.Fingerprint(conn.PeerStatic()))

	// echo loop: read encrypted data -> echo back
	buf := make([]byte, 1024)
	for {
		n, err := conn.Read(buf) // automatically decrypt
		if err != nil {
			log.Printf("connection closed: %v", err)
			return
		}
		log.Printf("  received %d bytes: %q", n, string(buf[:n]))

		if _, err := conn.Write(buf[:n]); err != nil { // automatically encrypt
			log.Printf("echo write failed: %v", err)
			return
		}
	}
}

// runClient connects to the server (XX-mode Initiator), verifies the server's
// public key, then exchanges data.
// Since neither side knows the other's public key in this demo scenario,
// verification is skipped (pass nil).
// Production code (CLI->Agent) will obtain and verify the Agent public key from
// the CP.
func runClient() {
	tlsConf := transport.GenerateClientTLSConfig()
	identity, err := transport.LoadIdentity()
	if err != nil {
		log.Fatalf("load identity: %v", err)
	}
	log.Printf("client static public key fingerprint: %s", identity.Fingerprint())

	log.Printf("connecting to %s ...", addr)
	// note: the demo skips peer verification (pass nil); production code should
	// pass expectedPubKey to eliminate MITM
	conn, err := transport.DialP2P(context.Background(),
		dialUDP(), mustResolve(addr),
		tlsConf, identity.Keypair, nil)
	if err != nil {
		log.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	log.Printf("connected (QUIC+Noise XX handshake done), remote=%s peer fingerprint=%s",
		conn.RemoteAddr(), transport.Fingerprint(conn.PeerStatic()))

	// send multiple messages to verify the stability of the encrypted channel
	messages := []string{"Hello", "Encrypted", "vialync!"}
	for i, msg := range messages {
		if _, err := conn.Write([]byte(msg)); err != nil {
			log.Fatalf("write: %v", err)
		}
		log.Printf("[message%d] sent: %s", i+1, msg)

		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, buf); err != nil {
			log.Fatalf("read: %v", err)
		}
		log.Printf("[message%d] echoed: %s", i+1, string(buf))

		time.Sleep(100 * time.Millisecond)
	}

	log.Println("all messages sent, encrypted channel verified")
}

// dialUDP creates a local UDP socket (required by DialP2P).
func dialUDP() net.PacketConn {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		log.Fatalf("listen udp: %v", err)
	}
	return conn
}

// mustResolve resolves a UDP address, fatal on error.
func mustResolve(a string) net.Addr {
	raddr, err := net.ResolveUDPAddr("udp", a)
	if err != nil {
		log.Fatalf("resolve %s: %v", a, err)
	}
	return raddr
}
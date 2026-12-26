// Package main is a QUIC echo research demo.
//
// Usage:
//
//	go run ./examples/quic-echo -mode server   # start the echo server
//	go run ./examples/quic-echo -mode client   # start the echo client
//
// This demo verifies:
//  1. Basic QUIC server/client connections
//  2. Multiplexing (open multiple independent streams on one connection)
//  3. Built-in TLS 1.3 (mandatory in QUIC)
//  4. Concurrent handling with goroutines
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"time"

	"github.com/quic-go/quic-go"
)

const addr = "localhost:4242"         // listen address
const alpn = "vialync-quic-echo"      // ALPN protocol identifier (QUIC requires TLS, need to agree on the application protocol name)

func main() {
	// The flag package parses command-line arguments, similar to Python's argparse
	mode := flag.String("mode", "server", "run mode: server or client")
	flag.Parse()

	switch *mode {
	case "server":
		log.Fatal(runServer())
	case "client":
		log.Fatal(runClient())
	default:
		log.Fatalf("unknown mode: %s (available: server, client)", *mode)
	}
}

// runServer starts the QUIC echo server.
func runServer() error {
	// QUIC requires TLS 1.3, so even a demo needs a certificate.
	// ed25519 is used here to generate a temporary self-signed certificate (production needs a real certificate).
	tlsConf := generateTLSConfig()

	// ListenAddr listens for QUIC connections on a UDP address.
	// Note: QUIC runs on top of UDP, not TCP.
	listener, err := quic.ListenAddr(addr, tlsConf, nil)
	if err != nil {
		return fmt.Errorf("listen failed: %w", err)
	}
	defer listener.Close()

	log.Printf("QUIC echo server listening on %s (ALPN: %s)", addr, alpn)

	for {
		// Accept blocks waiting for a new QUIC connection (similar to TCP Listener.Accept)
		conn, err := listener.Accept(context.Background())
		if err != nil {
			return fmt.Errorf("accept connection failed: %w", err)
		}
		log.Printf("new connection from: %s", conn.RemoteAddr())

		// Start a goroutine to handle each connection (concurrently).
		// The go keyword starts a goroutine, similar to Python's asyncio.create_task,
		// but goroutines are lightweight threads (starting at ~2KB), so you can easily spawn tens of thousands.
		go handleConn(conn)
	}
}

// handleConn handles one QUIC connection, echoing data on all streams.
func handleConn(conn *quic.Conn) {
	defer conn.CloseWithError(0, "bye")

	for {
		// AcceptStream accepts a new stream.
		// One of QUIC's core features: multiplexing — a single connection can carry multiple independent streams,
		// and streams do not block each other (similar to HTTP/2 multiplexing, but at a lower level).
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			log.Printf("connection %s ended: %v", conn.RemoteAddr(), err)
			return
		}

		// Each stream is handled independently without blocking each other
		go handleStream(stream)
	}
}

// handleStream reads data from a stream and echoes it back.
func handleStream(stream *quic.Stream) {
	defer stream.Close()

	// quic.Stream implements the io.ReadWriteCloser interface,
	// so it can be read/written like a normal file or network connection.
	buf := make([]byte, 1024)
	for {
		n, err := stream.Read(buf)
		if n > 0 {
			log.Printf("  received %d bytes: %q", n, string(buf[:n]))
			// echo back
			if _, werr := stream.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// runClient connects to the QUIC echo server and sends messages.
func runClient() error {
	// Client TLS config:
	//   InsecureSkipVerify: true —— the demo uses a self-signed certificate, so verification is skipped (never do this in production)
	//   NextProtos: the ALPN protocol identifier, must match the server
	// #nosec G402 -- transport-layer demo with a throwaway self-signed cert; not production code.
	tlsConf := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{alpn},
	}

	log.Printf("connecting to %s ...", addr)
	// DialAddr establishes a QUIC connection to the target address.
	// context.Background() is used to control timeout/cancellation; no timeout is set here.
	conn, err := quic.DialAddr(context.Background(), addr, tlsConf, nil)
	if err != nil {
		return fmt.Errorf("connect failed: %w", err)
	}
	defer conn.CloseWithError(0, "bye")
	log.Printf("connected, server addr=%s", conn.RemoteAddr())

	// Demo of multiplexing: open 3 streams on one connection to send messages at the same time.
	// This is a key advantage of QUIC over TCP — concurrent transfer without multiple connections.
	messages := []string{"Hello", "QUIC", "vialync!"}
	for i, msg := range messages {
		// OpenStreamSync opens a new stream (synchronously, waiting for the peer's flow-control allowance)
		stream, err := conn.OpenStreamSync(context.Background())
		if err != nil {
			return fmt.Errorf("open stream failed: %w", err)
		}

		// Each stream sends and receives independently (concurrent)
		go func(stream *quic.Stream, msg string, idx int) {
			defer stream.Close()

			log.Printf("[stream%d] sending: %s", idx, msg)
			if _, err := stream.Write([]byte(msg)); err != nil {
				log.Printf("[stream%d] write failed: %v", idx, err)
				return
			}

			// receive the echo
			buf := make([]byte, len(msg))
			if _, err := io.ReadFull(stream, buf); err != nil {
				log.Printf("[stream%d] read failed: %v", idx, err)
				return
			}
			log.Printf("[stream%d] received echo: %s", idx, string(buf))
		}(stream, msg, i)

		time.Sleep(100 * time.Millisecond) // stagger slightly to make the logs easier to observe
	}

	// wait for all echoes to complete
	time.Sleep(500 * time.Millisecond)
	log.Println("client done")
	return nil
}

// generateTLSConfig generates a self-signed TLS config (demo only; production needs a real certificate).
func generateTLSConfig() *tls.Config {
	// ed25519 is much faster than RSA, and the key is smaller (32 bytes vs 2048+ bytes)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	// create a minimal x509 self-signed certificate
	template := x509.Certificate{SerialNumber: big.NewInt(1)}
	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, pub, priv)
	if err != nil {
		panic(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{certDER},
			PrivateKey:  priv,
		}},
		NextProtos: []string{alpn},
	}
}
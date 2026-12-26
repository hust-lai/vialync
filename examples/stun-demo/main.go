// Package main is a STUN pre-research demo.
//
// Demonstrates a STUN Binding Request to obtain the public reflexive address
// behind NAT (Reflexive Address).
// This is the first step of NAT traversal: once you know "who you appear as on
// the outside", you can tell the peer to send packets to that address for
// hole punching.
//
// The STUN protocol core is simple:
//  1. The client sends a Binding Request to the STUN server (UDP)
//  2. The server returns the client's public IP:port (the source address it sees)
//  3. The client uses that address for UDP hole punching
//
// Run: go run ./examples/stun-demo
package main

import (
	"fmt"
	"log"
	"net"
	"time"

	"github.com/pion/stun/v3"
)

// STUN server list (mix of domestic and international, tried in order)
var stunServers = []string{
	"stun.miwifi.com:3478",     // Xiaomi (domestic)
	"stun.qq.com:3478",         // Tencent (domestic)
	"stun.l.google.com:19302",  // Google (international)
	"stun.cloudflare.com:3478", // Cloudflare (international)
}

func main() {
	log.Println("=== STUN pre-research: get NAT reflexive address ===")
	fmt.Println()

	for _, server := range stunServers {
		log.Printf("Trying STUN server: %s", server)
		addr, err := querySTUN(server)
		if err != nil {
			log.Printf("  Failed: %v", err)
			fmt.Println()
			continue
		}
		log.Printf("  Success! Reflexive address (public): %s", addr.String())
		fmt.Println()
		log.Println("=== STUN demo done ===")
		log.Println("Key takeaways:")
		log.Println("  1. The reflexive address is the public IP:port NAT allocates to you")
		log.Println("  2. The STUN server is just a 'mirror' telling you who you are in its eyes")
		log.Println("  3. After getting the reflexive address, tell the peer, and both sides send packets to each other's reflexive address")
		log.Println("  4. The NAT type determines whether hole punching can succeed:")
		log.Println("     - Full Cone / Restricted Cone: easy to punch holes")
		log.Println("     - Symmetric NAT: hard to punch holes, needs Relay as fallback")
		return
	}

	log.Fatal("all STUN servers unreachable, please check your network")
}

// querySTUN sends a Binding Request to the given STUN server and returns the reflexive address.
func querySTUN(server string) (*net.UDPAddr, error) {
	// Resolve the STUN server address
	serverAddr, err := net.ResolveUDPAddr("udp", server)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve address: %w", err)
	}

	// Create a local UDP socket (random port)
	// Key to NAT traversal: this socket is the very one later used for hole punching
	conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0})
	if err != nil {
		return nil, fmt.Errorf("failed to create UDP socket: %w", err)
	}
	defer conn.Close()

	// Set a timeout (the STUN server may be unreachable)
	conn.SetDeadline(time.Now().Add(3 * time.Second))

	// Build the STUN Binding Request
	// STUN message header: 20 bytes
	//   - Message Type: 0x0001 (Binding Request)
	//   - Magic Cookie: 0x2112A442 (fixed value, distinguishes STUN from other traffic)
	//   - Transaction ID: 12 random bytes (matches request and response)
	// MustBuild fills the Transaction ID automatically
	msg := stun.MustBuild(stun.TransactionID, stun.BindingRequest)

	// Send the Binding Request
	if _, err := conn.WriteToUDP(msg.Raw, serverAddr); err != nil {
		return nil, fmt.Errorf("failed to send request: %w", err)
	}
	log.Printf("  Sent Binding Request (%d bytes)", len(msg.Raw))

	// Read the response
	buf := make([]byte, 1500) // MTU size is sufficient
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		return nil, fmt.Errorf("failed to receive response: %w", err)
	}
	log.Printf("  Received response (%d bytes)", n)

	// Parse the STUN response
	resp := &stun.Message{Raw: buf[:n]}
	if err := resp.Decode(); err != nil {
		return nil, fmt.Errorf("failed to parse response: %w", err)
	}

	// Check whether the message type is Binding Success Response (0x0101)
	if resp.Type != stun.BindingSuccess {
		return nil, fmt.Errorf("non-success response: %s", resp.Type)
	}

	// Extract the XOR-MAPPED-ADDRESS attribute
	// This is our public IP:port as seen by the STUN server
	// XOR encoding prevents NAT devices from doing deep packet inspection on the
	// IP:port (deep inspection may rewrite plaintext IPs)
	var xorAddr stun.XORMappedAddress
	if err := xorAddr.GetFrom(resp); err != nil {
		// Some older STUN servers use MAPPED-ADDRESS (non-XOR); try to remain compatible
		var mappedAddr stun.MappedAddress
		if err2 := mappedAddr.GetFrom(resp); err2 != nil {
			return nil, fmt.Errorf("failed to extract address: XOR(%v) / Mapped(%v)", err, err2)
		}
		return &net.UDPAddr{IP: mappedAddr.IP, Port: mappedAddr.Port}, nil
	}

	return &net.UDPAddr{IP: xorAddr.IP, Port: xorAddr.Port}, nil
}
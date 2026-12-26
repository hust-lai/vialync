// Package main is a Noise Protocol research/prototype demo.
//
// It demonstrates the Noise NN handshake pattern (no static-key authentication,
// the simplest variant):
//  1. Both peers exchange ephemeral keys to complete the handshake
//  2. Derive symmetric encryption keys (ChaCha20-Poly1305)
//  3. Bidirectional encrypted communication
//
// Noise is the cryptographic protocol framework used by WireGuard/Tailscale/Signal.
// It is lighter than TLS and suited to point-to-point encryption (in this project
// it serves as the end-to-end encryption layer for the SSH tunnel).
//
// Run: go run ./examples/noise-demo
package main

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"log"

	"github.com/flynn/noise"
)

func main() {
	log.Println("=== Noise NN handshake demo ===")
	log.Println("Pattern: NN (no static-key auth), CipherSuite: Curve25519 + ChaChaPoly + SHA256")
	fmt.Println()

	// === 1. Initialize both parties' handshake states ===
	// NN pattern: both sides use ephemeral keys only, no identity authentication
	// (suits P2P; use the XX pattern for mutual authentication in production)
	cs := noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)

	// Initiator (the initiating side)
	initiator, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: cs,
		Pattern:     noise.HandshakeNN,
		Initiator:   true,
		Random:      rand.Reader,
	})
	if err != nil {
		log.Fatalf("failed to create initiator: %v", err)
	}

	// Responder (the responding side)
	responder, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: cs,
		Pattern:     noise.HandshakeNN,
		Initiator:   false,
		Random:      rand.Reader,
	})
	if err != nil {
		log.Fatalf("failed to create responder: %v", err)
	}

	// === 2. NN handshake: 2 messages ===
	// NN pattern handshake flow:
	//   Message 1: Initiator → Responder  (e)       initiator ephemeral public key
	//   Message 2: Responder → Initiator  (e, ee)   responder ephemeral key + DH exchange

	// Message 1: Initiator → Responder
	// WriteMessage(output buffer, payload) → (handshake message, send CS, receive CS, error)
	// CS is nil until the handshake completes
	msg1, _, _, err := initiator.WriteMessage(nil, nil)
	if err != nil {
		log.Fatalf("initiator WriteMessage failed: %v", err)
	}
	log.Printf("Message 1: initiator → responder (%d bytes, contains ephemeral public key)", len(msg1))

	// Responder reads Message 1
	if _, _, _, err := responder.ReadMessage(nil, msg1); err != nil {
		log.Fatalf("responder ReadMessage failed: %v", err)
	}

	// Message 2: Responder → Initiator (handshake complete, returns CipherStates for encryption)
	// Note: Split() returns (send, receive) for the Initiator, and (receive, send) for the Responder
	// This follows the Noise protocol spec: cs1 is the send CipherState for the initiator
	// and the receive CipherState for the responder
	msg2, respRecv, respSend, err := responder.WriteMessage(nil, nil)
	if err != nil {
		log.Fatalf("responder WriteMessage failed: %v", err)
	}
	log.Printf("Message 2: responder → initiator (%d bytes, contains ephemeral key + DH)", len(msg2))

	// Initiator reads Message 2 (handshake complete, returns CipherStates for encryption)
	_, initSend, initRecv, err := initiator.ReadMessage(nil, msg2)
	if err != nil {
		log.Fatalf("initiator ReadMessage failed: %v", err)
	}

	fmt.Println()
	log.Println("Handshake complete! Symmetric encryption keys derived")
	log.Println("  initiator: initSend (encrypts outgoing) / initRecv (decrypts incoming)")
	log.Println("  responder: respSend (encrypts outgoing) / respRecv (decrypts incoming)")
	log.Println("  peer pairing: initSend ↔ respRecv, initRecv ↔ respSend")
	fmt.Println()

	// === 3. Encrypted communication: Initiator → Responder ===
	plaintext := []byte("Hello from vialync! This is an encrypted message.")

	// Encrypt(output buffer, associated data AD, plaintext) → ciphertext
	// AD (Authenticated Data): data attached to the message but not encrypted,
	// used for integrity checks (optional; nil is passed here)
	ciphertext, err := initSend.Encrypt(nil, nil, plaintext)
	if err != nil {
		log.Fatalf("encryption failed: %v", err)
	}
	log.Printf("[I→R] encrypt: %q (%d bytes) → %d bytes ciphertext", plaintext, len(plaintext), len(ciphertext))

	// Responder decrypts with respRecv (initSend and respRecv are paired keys)
	decrypted, err := respRecv.Decrypt(nil, nil, ciphertext)
	if err != nil {
		log.Fatalf("decryption failed: %v", err)
	}
	log.Printf("[I→R] decrypt: %q", string(decrypted))

	if !bytes.Equal(plaintext, decrypted) {
		log.Fatal("verification failed: decrypted result does not match the original")
	}
	log.Println("[I→R] verification passed ✓")
	fmt.Println()

	// === 4. Reverse communication: Responder → Initiator ===
	reply := []byte("Received! This is an encrypted reply message.")
	replyCipher, err := respSend.Encrypt(nil, nil, reply)
	if err != nil {
		log.Fatalf("failed to encrypt reply: %v", err)
	}
	log.Printf("[R→I] encrypt: %q (%d bytes) → %d bytes ciphertext", reply, len(reply), len(replyCipher))

	replyDecrypted, err := initRecv.Decrypt(nil, nil, replyCipher)
	if err != nil {
		log.Fatalf("failed to decrypt reply: %v", err)
	}
	log.Printf("[R→I] decrypt: %q", string(replyDecrypted))

	if !bytes.Equal(reply, replyDecrypted) {
		log.Fatal("verification failed: decrypted reply does not match the original")
	}
	log.Println("[R→I] verification passed ✓")

	fmt.Println()
	log.Println("=== Noise NN demo complete ===")
	log.Println("Key observations:")
	log.Println("  1. The handshake needs only 2 messages (fewer round trips than TLS 1.3)")
	log.Println("  2. After the handshake both sides derive independent send/receive keys (forward secrecy)")
	log.Println("  3. Every message carries an authentication tag (tamper-proof); decryption rejects on failure")
	log.Println("  4. A relay cannot decrypt forwarded ciphertext (end-to-end encryption)")
}
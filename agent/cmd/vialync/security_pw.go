// security_pw.go "security password challenge-response" client implementation (lets an E2E authorized
// device connect directly with a security password).
//
// Background:
//   - The security password is a session entry credential with equal standing to the Access Key; the
//     connecting side does not need to log in or hold a token;
//   - Plaintext never leaves the client: the client derives the verification key mac_key from the
//     plaintext pw via HKDF, then returns HMAC(mac_key, nonce) as the proof; the CP stores the mac_key
//     derived through the same HKDF at setup time (a non-invertible one-way hash).
//
// This file depends only on the public core/proto and the existing promptAccessKey/TTY logic; it does
// not couple to any CP-private implementation.

package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/hust-lai/vialync/agent/clientcore"
	"github.com/hust-lai/vialync/core/transport"
)

// errNoSecurityPassword reports that the target device has no (or has revoked) security password.
var errNoSecurityPassword = clientcore.ErrNoSecurityPassword

// secPWMode conveys that "this connection uses a security password" plus the interaction callback. A nil
// value means the existing Access Key path is used. With a security password, the connecting side does not
// need to log in or hold a token; the device security password alone grants access (connect with the
// device's password directly).
type secPWMode struct {
	// prompt collects the security password entered by the user (no echo). When nil, the default TTY
	// prompt is used. Connections are lazy-retried (they may reconnect after a failure), so the callback
	// is invoked on every session build; the implementation must read once per call and not cache.
	prompt func() string
	// nonce/proof carry a challenge the caller already completed elsewhere (link-daemon delegation: the
	// interactive CLI gets the nonce via IPC and derives the proof locally). When proof is non-empty no
	// prompt is shown and the plaintext never reaches this process.
	nonce []byte
	proof []byte
	// SCRAM variant of the same delegation (PRIVATE-P1-05): the CLI completes the SCRAM exchange and hands the
	// final/proof plus the expected ServerSignature to the daemon.
	scramFinal     string
	scramProof     []byte
	scramServerSig []byte
	// cpConn is the Control-Plane connection the daemon already used to obtain this challenge. Reusing it for
	// the admission keeps both steps on the same CP process, so a multi-instance CP needs no sticky routing.
	// Ownership transfers to clientcore (closed on failure / by the session).
	cpConn *transport.SecureConn
}

// cachePrompt makes this mode's prompt run at most once for the process lifetime. Long-lived commands
// (`vialync forward` builds one tunnel per accepted connection) would otherwise ask for the password on every
// connection. The plaintext stays in this process's memory only; the process exit releases it.
func (m *secPWMode) cachePrompt() {
	m.cachePromptWith(secPWPrompt)
}

// cachePromptWith is cachePrompt with an injectable source (tests use it to count prompts).
func (m *secPWMode) cachePromptWith(prompt func() string) {
	if m.prompt != nil {
		return
	}
	var once sync.Once
	var pw string
	m.prompt = func() string {
		once.Do(func() { pw = prompt() })
		return pw
	}
}

// secPWPrompt is the default security password input prompt (no echo), reusing the same TTY /
// controlling-console fallback as promptAccessKey (P1-13). It never writes to stdout: in a ProxyCommand
// run stdout/stdin are the SSH data stream, and a stray prompt would corrupt the protocol (and would
// read the password from the stream). When stdin is a real TTY it prompts on stderr; otherwise it
// switches to the controlling terminal (CONIN$/CONOUT$ on Windows, /dev/tty elsewhere). Returns empty
// when no console is reachable (the caller then treats it as "no password provided").
func secPWPrompt() string {
	var r io.Reader
	var w io.Writer
	closeF := func() error { return nil }
	if isTTY(os.Stdin) {
		r, w = os.Stdin, os.Stderr
	} else {
		cr, cw, cf, cErr := openControlConsole()
		if cErr != nil {
			return ""
		}
		r, w, closeF = cr, cw, cf
	}
	defer closeF()
	fmt.Fprintf(w, "固定密码：")
	pw, _ := bufio.NewReader(r).ReadString('\n')
	return strings.TrimSpace(pw)
}

package transport

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/hust-lai/vialync/core/cpcert"
)

// verifyCPIdentity authenticates the Control Plane after the Noise XX handshake has read the
// responder's msg2, and before the initiator sends msg3.
//
// Policy (every failure is fail-closed; nothing silently downgrades):
//
//  1. VIALYNC_INSECURE_CP=1 bypasses everything (diagnostics only, loopback control planes only).
//  2. A server that presents no certificate:
//     - is refused if this host was previously authenticated by certificate (a CP that lost its
//     certificate after being re-deployed, i.e. an operational downgrade), and
//     - is refused for official hosts, so an impostor cannot choose "no certificate" on first contact;
//     - otherwise falls back to TOFU (self-hosted CPs without a root).
//  3. A server that presents a certificate must present a VALID one: the signing bytes must verify
//     against a trusted root, the certificate must bind the key used in this handshake, and the
//     validity window must contain now. A malformed/invalid certificate never falls back to TOFU.
//  4. On success the host is anchored in certificate mode.
func verifyCPIdentity(host string, peerStatic, payload []byte) error {
	if insecureCP() {
		return requireInsecureLoopback(host)
	}
	// A revoked static key is refused before any trust decision, including the TOFU fallback below.
	if err := checkCPRevoked(host, peerStatic); err != nil {
		return err
	}

	if len(payload) == 0 {
		anchor, found, anchorErr := loadCPAnchor(host)
		if anchorErr != nil {
			// Cannot tell whether this host is pinned to certificate mode → fail closed instead of TOFU.
			return fmt.Errorf("control plane %s: %w", host, anchorErr)
		}
		if found && anchor.Mode == anchorModeCert {
			return fmt.Errorf("control plane %s previously presented a signed certificate but now offers none (possible downgrade); refusing",
				host)
		}
		if cpcert.RequiresSignedCert(host) {
			return fmt.Errorf("control plane %s offered no identity certificate; official control planes must present one signed by the built-in root",
				host)
		}
		return verifyOrStorePin(host, peerStatic)
	}

	return verifyCPCertificate(host, peerStatic, payload)
}

// verifyCPIdentityNoTOFU is verifyCPIdentity without the trust-on-first-use fallback: a server must
// either match a pre-shared static pin (checked by CPIdentityPolicy) or present a root-signed
// certificate. Used by callers that must never establish a first-use trust anchor (the relay's CP
// reporting link).
func verifyCPIdentityNoTOFU(host string, peerStatic, payload []byte) error {
	if err := checkCPRevoked(host, peerStatic); err != nil {
		return err
	}
	if len(payload) == 0 {
		return fmt.Errorf("control plane %s offered no identity certificate and no static pin is configured; an explicit trust anchor is required (configure --cp-static-pin, VIALYNC_CP_ROOT, or an official signed certificate)",
			host)
	}
	return verifyCPCertificate(host, peerStatic, payload)
}

// verifyCPCertificate validates the CP's root-signed identity certificate and anchors the host in
// certificate mode. A malformed or invalid certificate never falls back to TOFU.
func verifyCPCertificate(host string, peerStatic, payload []byte) error {
	cert, err := cpcert.Parse(payload)
	if err != nil {
		return fmt.Errorf("control plane %s: %w", host, err)
	}
	if err := cert.Verify(cpcert.Roots(), time.Now(), peerStatic); err != nil {
		if errors.Is(err, cpcert.ErrNoRoots) {
			return fmt.Errorf("control plane %s: %w; set VIALYNC_CP_ROOT to trust a self-hosted root", host, err)
		}
		return fmt.Errorf("control plane %s: %w", host, err)
	}

	// Certificate mode: this host is expected to keep presenting a signed certificate on every
	// subsequent connection, so a later "no certificate" handshake is refused above.
	if err := saveCPAnchor(host, CPAnchor{Mode: anchorModeCert, Pub: peerStatic}); err != nil {
		return fmt.Errorf("control plane %s: %w", host, err)
	}
	return nil
}

// requireInsecureLoopback confines the VIALYNC_INSECURE_CP break-glass to loopback control planes, so
// disabling identity verification can never protect a production link to a remote CP.
func requireInsecureLoopback(host string) error {
	if !isLoopbackCPHost(host) {
		return fmt.Errorf("VIALYNC_INSECURE_CP=1 is only allowed for a loopback control plane (dev); refusing %s", host)
	}
	return nil
}

// isLoopbackCPHost reports whether host is an explicit loopback address ("localhost" or a loopback IP).
// Hostnames are deliberately not resolved: a DNS name must not turn into a dev-only bypass.
func isLoopbackCPHost(host string) bool {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// CPIdentityPolicy is an explicit Control Plane identity policy for callers that must not rely on
// trust-on-first-use (the relay's CP reporting link). The zero value keeps the historical behaviour
// (certificate verification with a TOFU fallback for self-hosted CPs).
type CPIdentityPolicy struct {
	// StaticPin is the expected Control Plane Noise static public key (X25519, 32 bytes). It is checked
	// against the responder's msg2, before the initiator sends msg3.
	StaticPin []byte
	// RequireExplicitAnchor disables the TOFU fallback: the server must present a certificate signed by
	// a trusted root (built-in or VIALYNC_CP_ROOT) or match StaticPin.
	RequireExplicitAnchor bool
	// Insecure skips identity verification. Only honoured for a loopback control plane.
	Insecure bool
}

// cpStaticPinLen is the X25519 public-key length used by the Noise XX handshake.
const cpStaticPinLen = 32

// Validate fails closed on a malformed policy before any connection is attempted.
func (p CPIdentityPolicy) Validate(addr string) error {
	if len(p.StaticPin) > 0 && len(p.StaticPin) != cpStaticPinLen {
		return fmt.Errorf("control plane static pin must be %d bytes, got %d", cpStaticPinLen, len(p.StaticPin))
	}
	if p.Insecure && !isLoopbackCPHost(cpHostKey(addr)) {
		return fmt.Errorf("insecure control-plane verification is only allowed for a loopback address (dev); refusing %s", addr)
	}
	return nil
}

// verify authenticates the responder during the Noise XX handshake, before msg3 is sent.
func (p CPIdentityPolicy) verify(host string, peerStatic, payload []byte) error {
	if p.Insecure {
		return nil // Validate already rejected non-loopback addresses.
	}
	if len(p.StaticPin) > 0 {
		if len(peerStatic) != len(p.StaticPin) || subtle.ConstantTimeCompare(peerStatic, p.StaticPin) != 1 {
			return fmt.Errorf("control plane %s static identity mismatch (pinned %s, offered %s); refusing before authentication",
				host, Fingerprint(p.StaticPin), Fingerprint(peerStatic))
		}
		// A pinned key can still be revoked by the operator; honor the list here too.
		return checkCPRevoked(host, peerStatic)
	}
	if p.RequireExplicitAnchor {
		return verifyCPIdentityNoTOFU(host, peerStatic, payload)
	}
	return verifyCPIdentity(host, peerStatic, payload)
}

package transport

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/flynn/noise"
)

// Control Plane identity anchors.
//
// The CP authenticates itself in the Noise XX handshake with its static key. How that key is trusted
// depends on the deployment:
//
//   - Official CPs present a certificate signed by an offline Ed25519 root whose public key is built
//     into this binary (see core/cpcert). Clients accept any key the root signed, so the CP may rotate
//     its static key freely — no user action, no `trust reset`.
//   - Self-hosted CPs without a certificate keep the original TOFU behaviour: the first connection
//     pins the server's static key and later connections must present the same one.
//
// Anchors are stored per host (port ignored) in the machine config dir. Threat-model note: the anchor
// store lives next to the machine identity; a local attacker who can rewrite it could already replace
// the binaries, so local file tampering is out of scope (mirrors the existing machine-layout trust model).

// cpPinsFileName is the anchor store, keyed by Control Plane host (e.g. "vialync.cn").
const cpPinsFileName = "control-plane-pins.json"

// Anchor modes stored alongside the pinned key.
const (
	// anchorModeTOFU is first-use pinning: the host is expected to keep presenting the same key.
	anchorModeTOFU = "tofu"
	// anchorModeCert means the host presented a certificate signed by a trusted root. A later
	// connection that offers no certificate is refused (downgrade protection).
	anchorModeCert = "cert"
)

// CPAnchor is one stored Control Plane identity anchor.
type CPAnchor struct {
	Mode string // anchorModeTOFU or anchorModeCert
	Pub  []byte // the server's Noise static public key
}

// cpPinsMu serializes reads/writes of the anchor store (dialQUICRace may connect several front-ends).
var cpPinsMu sync.Mutex

// insecureCP reports whether the operator has opted out of Control Plane identity verification for this
// connection (VIALYNC_INSECURE_CP=1). This is a break-glass for diagnostics only: with signed
// certificates, a legitimate static-key rotation no longer requires it.
func insecureCP() bool { return os.Getenv("VIALYNC_INSECURE_CP") == "1" }

// cpPinsPath returns the path to the anchor store JSON file. Overridable via VIALYNC_CP_PIN_PATH
// (mainly so tests isolate their store from the real machine config dir).
func cpPinsPath() string {
	if p := os.Getenv("VIALYNC_CP_PIN_PATH"); p != "" {
		return p
	}
	dir, err := MachineConfigDir()
	if err != nil || dir == "" {
		return ""
	}
	return filepath.Join(dir, cpPinsFileName)
}

// loadCPAnchor returns the stored anchor for a host, if any. Values written by older builds have no
// "mode:" prefix; those are read as TOFU anchors.
//
// found=false with err=nil means "this host has no anchor yet" and is the ONLY case that may start a new
// trust-on-first-use anchor. A read/parse failure returns an error: treating a damaged or unreadable trust
// store as "no anchor" would silently re-run TOFU and let an impostor be pinned (an integrity rollback).
func loadCPAnchor(host string) (CPAnchor, bool, error) {
	cpPinsMu.Lock()
	defer cpPinsMu.Unlock()
	m, err := readCPPins()
	if err != nil {
		return CPAnchor{}, false, fmt.Errorf("read control-plane trust store: %w", err)
	}
	raw, ok := m[host]
	if !ok {
		return CPAnchor{}, false, nil
	}
	mode, encoded := anchorModeTOFU, raw
	if i := strings.IndexByte(raw, ':'); i > 0 {
		mode, encoded = raw[:i], raw[i+1:]
	}
	// R-P3-05: only the two anchor modes this build understands are accepted. Silently treating a future or
	// misspelled mode as TOFU would weaken the downgrade protection the mode encodes.
	if mode != anchorModeTOFU && mode != anchorModeCert {
		return CPAnchor{}, false, fmt.Errorf("control-plane trust store entry for %s has unknown mode %q", host, mode)
	}
	pub, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return CPAnchor{}, false, fmt.Errorf("control-plane trust store entry for %s is corrupt: %w", host, err)
	}
	return CPAnchor{Mode: mode, Pub: pub}, true, nil
}

// loadCPPin returns the pinned server static public key for the given Control Plane host, if any.
func loadCPPin(host string) ([]byte, bool, error) {
	a, found, err := loadCPAnchor(host)
	if err != nil || !found {
		return nil, false, err
	}
	return a.Pub, true, nil
}

// saveCPAnchor records the anchor for host, replacing any previous one. It fails closed on an unreadable
// store: the existing anchors are never discarded just because the file could not be read.
func saveCPAnchor(host string, a CPAnchor) error {
	if host == "" || len(a.Pub) == 0 {
		return fmt.Errorf("refusing to store an empty trust anchor for %q", host)
	}
	mode := a.Mode
	if mode != anchorModeCert {
		mode = anchorModeTOFU
	}
	cpPinsMu.Lock()
	defer cpPinsMu.Unlock()
	m, err := readCPPins()
	if err != nil {
		return fmt.Errorf("read control-plane trust store before update: %w", err)
	}
	m[host] = mode + ":" + base64.StdEncoding.EncodeToString(a.Pub)
	if err := writeCPPins(m); err != nil {
		return fmt.Errorf("write control-plane trust store: %w", err)
	}
	return nil
}

// saveCPPin records a TOFU anchor for host (first-use pinning).
func saveCPPin(host string, pub []byte) error {
	return saveCPAnchor(host, CPAnchor{Mode: anchorModeTOFU, Pub: pub})
}

// ResetCPPin removes the anchor for host; the next connection to that Control Plane re-anchors (used
// after a self-hosted CP legitimately rotates its static key, via `vialync trust reset <cp>`).
func ResetCPPin(host string) error {
	cpPinsMu.Lock()
	defer cpPinsMu.Unlock()
	m, err := readCPPins()
	if err != nil {
		return fmt.Errorf("read control-plane trust store before reset: %w", err)
	}
	delete(m, host)
	if err := writeCPPins(m); err != nil {
		return fmt.Errorf("write control-plane trust store after reset: %w", err)
	}
	return nil
}

// CPPinHost returns the anchor key for a Control Plane address (host part only), so a front-end
// reachable on multiple ports shares one entry. Exported for the `vialync trust` command.
func CPPinHost(addr string) string { return cpHostKey(addr) }

// PinnedCPAnchors returns the currently anchored Control Plane hosts (for `vialync trust`). An unreadable
// store returns an error instead of an empty map, so the CLI never reports "nothing anchored" for a store it
// simply could not read.
func PinnedCPAnchors() (map[string]CPAnchor, error) {
	cpPinsMu.Lock()
	defer cpPinsMu.Unlock()
	m, err := readCPPins()
	if err != nil {
		return nil, err
	}
	out := make(map[string]CPAnchor, len(m))
	for host, raw := range m {
		mode, encoded := anchorModeTOFU, raw
		if i := strings.IndexByte(raw, ':'); i > 0 {
			mode, encoded = raw[:i], raw[i+1:]
		}
		// R-P3-05: never silently skip or reinterpret a bad entry here — the CLI would otherwise report a
		// smaller, healthier anchor set than what is actually stored.
		if mode != anchorModeTOFU && mode != anchorModeCert {
			return nil, fmt.Errorf("control-plane trust store entry for %s has unknown mode %q", host, mode)
		}
		pub, e := base64.StdEncoding.DecodeString(encoded)
		if e != nil {
			return nil, fmt.Errorf("control-plane trust store entry for %s is corrupt: %w", host, e)
		}
		out[host] = CPAnchor{Mode: mode, Pub: pub}
	}
	return out, nil
}

// PinnedCPHosts returns the anchored hosts and their public keys. Kept for callers that only need keys.
func PinnedCPHosts() (map[string][]byte, error) {
	anchors, err := PinnedCPAnchors()
	if err != nil {
		return nil, err
	}
	out := make(map[string][]byte, len(anchors))
	for host, a := range anchors {
		out[host] = a.Pub
	}
	return out, nil
}

func readCPPins() (map[string]string, error) {
	p := cpPinsPath()
	if p == "" {
		return nil, fmt.Errorf("no machine config dir")
	}
	data, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]string{}, nil
		}
		return nil, err
	}
	m := map[string]string{}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	return m, nil
}

func writeCPPins(m map[string]string) error {
	p := cpPinsPath()
	if p == "" {
		return fmt.Errorf("no machine config dir")
	}
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	// N3: write atomically (temp file in the same dir + rename) so a crash mid-write never leaves a truncated
	// pin file. A truncated file would otherwise be parsed as empty by readCPPins, silently re-triggering a
	// fresh TOFU (an integrity rollback) instead of an error.
	tmp, err := os.CreateTemp(filepath.Dir(p), ".cppins-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}

// cpHostKey derives the anchor key from a Control Plane address (the host part, ignoring the port, so a
// front-end reachable on both 4242 and 443 anchors to the same entry).
func cpHostKey(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

// controlLocalStatic returns the initiator static key used for the Control Plane's XX handshake. It
// prefers the machine's persisted identity; falls back to a one-shot random key (e.g. a fresh machine
// before its first identity, or a non-agent CLI). The CP does not depend on this value at the transport
// layer, so a one-shot key is harmless.
func controlLocalStatic() noise.DHKey {
	if id, err := LoadIdentity(); err == nil && id != nil && len(id.Keypair.Private) > 0 {
		return id.Keypair
	}
	cs := noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)
	if kp, err := cs.GenerateKeypair(rand.Reader); err == nil {
		return kp
	}
	return noise.DHKey{}
}

// verifyOrStorePin is the TOFU fallback used by self-hosted Control Planes that present no certificate.
// On first contact (no anchor) it stores the peer's static key; on later contacts it fails-closed on any
// mismatch. The break-glass override (VIALYNC_INSECURE_CP=1) skips the check for this one connection
// without replacing the anchor.
func verifyOrStorePin(host string, peerStatic []byte) error {
	// The break-glass is confined to loopback control planes: a remote CP must never be reached with
	// identity verification disabled (RELAY-P1-13).
	if insecureCP() {
		if err := requireInsecureLoopback(host); err != nil {
			return err
		}
		return nil
	}
	pin, have, err := loadCPPin(host)
	if err != nil {
		// A trust store we cannot read is NOT "first contact": fail closed rather than silently re-anchoring.
		return fmt.Errorf("control plane %s: cannot read the trust store (%w); refusing to establish a new trust anchor", host, err)
	}
	switch {
	case have:
		if len(peerStatic) == 0 {
			return fmt.Errorf("control plane %s offered no static identity key", host)
		}
		if !bytes.Equal(pin, peerStatic) {
			return fmt.Errorf("control plane %s identity mismatch (possible MITM): server offered %s, anchored %s — run `vialync trust reset %s` if this self-hosted CP legitimately rotated its key",
				host, Fingerprint(peerStatic), Fingerprint(pin), host)
		}
	case len(peerStatic) > 0:
		if err := saveCPPin(host, peerStatic); err != nil {
			return fmt.Errorf("control plane %s: cannot persist the trust anchor (%w); refusing to continue", host, err)
		}
	}
	return nil
}

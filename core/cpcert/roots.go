package cpcert

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"strings"
)

// RootKeysB64 holds the built-in Control Plane root public keys as comma-separated base64 (standard
// encoding) Ed25519 public keys. It MUST stay a string: the linker's -X flag can only inject strings,
// and the release build may override this value. Official root public keys are not secret, so the
// production value can simply be committed here once generated.
//
// During a root rotation keep BOTH the old and the new key here for one client release (see the
// rotation runbook); a certificate carries only one signature, so the moment CPs are re-signed with
// the new root, clients that only know the old root reject them.
//
// 2026-11 root rotation, final stage (R_new): the old root was removed after the CP was re-signed with
// the new root (key_id cp-2026-12) and every supported client/relay shipped dual-root builds. Clients
// built from this commit reject anything signed by the retired root, which is the point of the
// rotation: the old private key was exposed. Only the new root remains below
// (SHA-256 5c647718be8480774d77631026cee12f81cfc695ba24aa81b385a09b99b99bbc).
var RootKeysB64 = "ywz9uKM5+lQtzDgs6sA3NPYhWwF6aM2rwT1xUzrXsEA="

// RequiredHostsCSV lists the hosts that MUST present a signed certificate. For these hosts a server
// that offers no certificate is rejected (fail-closed) instead of falling back to TOFU, so a network
// attacker cannot impersonate an official front-end on first contact.
//
// This list is therefore the ONLY first-contact protection for official hostnames: every newly added
// official front-end hostname (e.g. a domestic gateway) must be added here at the same time as it is
// added to config.DefaultControlPlaneCandidates, or that host silently degrades to plain TOFU.
//
// vialync.com is a legacy official domain: agents installed before the rename still have
// `--cp=vialync.com:4242` baked into their systemd unit (see agent/cmd/vialync/unit_migrate.go).
var RequiredHostsCSV = "vialync.cn,vialync.com"

// Roots returns the trusted root public keys: the built-in list plus any extra keys supplied through
// VIALYNC_CP_ROOT (comma-separated base64), which is how a self-hosted/enterprise deployment injects
// its own root without rebuilding the client.
func Roots() []ed25519.PublicKey {
	var roots []ed25519.PublicKey
	seen := make(map[string]bool)
	add := func(spec string) {
		for _, part := range strings.Split(spec, ",") {
			part = strings.TrimSpace(part)
			if part == "" || seen[part] {
				continue
			}
			raw, err := base64.StdEncoding.DecodeString(part)
			if err != nil || len(raw) != ed25519.PublicKeySize {
				// A malformed entry must not silently disable the others; skip it.
				continue
			}
			seen[part] = true
			roots = append(roots, ed25519.PublicKey(raw))
		}
	}
	add(RootKeysB64)
	add(os.Getenv("VIALYNC_CP_ROOT"))
	return roots
}

// RequiredHosts returns the hosts that must present a signed certificate. VIALYNC_CP_REQUIRED_HOSTS
// overrides the built-in list; tests use it to point the rule at 127.0.0.1.
func RequiredHosts() []string {
	spec := RequiredHostsCSV
	if override := os.Getenv("VIALYNC_CP_REQUIRED_HOSTS"); strings.TrimSpace(override) != "" {
		spec = override
	}
	out := make([]string, 0, 4)
	for _, part := range strings.Split(spec, ",") {
		if h := normalizeHost(part); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// RequiresSignedCert reports whether host must present a signed certificate.
func RequiresSignedCert(host string) bool {
	h := normalizeHost(host)
	if h == "" {
		return false
	}
	for _, required := range RequiredHosts() {
		if h == required {
			return true
		}
	}
	return false
}

// normalizeHost lowercases a hostname and drops a trailing dot, whitespace, and IPv6 brackets so the
// comparison is stable regardless of how the address was written.
func normalizeHost(host string) string {
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	return strings.ToLower(h)
}

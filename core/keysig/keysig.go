// Package keysig shares the signing domain and tolerance window for "Access Key report" (approach B).
//
// The device signs the normalized KEY_REPORT content with an Ed25519 private key, and the CP verifies it
// against the public-key anchor registered at first registration. This package is shared by the agent
// (signer) and the controlplane (verifier) so both ends produce byte-identical signature input, avoiding a
// verification mismatch caused by hardcoding the concatenation logic separately on each side.
package keysig

import (
	"fmt"
	"strings"
	"time"
)

// SigningTolerance is the absolute tolerance window for the KEY_REPORT signature time; beyond it the
// report is judged expired/forged, preventing replay.
const SigningTolerance = 5 * time.Minute

// esc makes a field unambiguous inside the "|"-delimited signing domain. Without it, values that themselves
// contain "|" could make two different field tuples produce the same signature input (cross-field ambiguity).
func esc(s string) string { return strings.ReplaceAll(s, "|", "%7C") }

// KeyReportInput builds the normalized signing domain for KEY_REPORT (UTF-8, | delimited).
// Every message carries its own domain tag (P3): without one, a signature over one message's field tuple
// could be replayed as another message whose concatenation happens to be identical.
//
// deliveryPubHex binds the HPKE delivery public key into the same signature, so a captured report cannot be
// replayed with a swapped delivery key (which would redirect future Access Key deliveries to an attacker).
func KeyReportInput(deviceID, keyHash, policy, deliveryPubHex string, expiresAt, signedAt int64) string {
	return fmt.Sprintf("key_report|%s|%s|%s|%d|%s|%d", esc(deviceID), esc(keyHash), esc(policy), expiresAt, esc(deliveryPubHex), signedAt)
}

// KeyDeliveryInput builds the normalized signing domain for one Access Key delivery (B3).
// The device signs with its Ed25519 signing anchor so the requester can prove the ciphertext was produced by
// the target device for THIS request (request_id + recipient key + expected hash + ciphertext hash).
func KeyDeliveryInput(deviceID, requestID, recipientPubHex, expectedHash, ciphertextHashHex string) string {
	return fmt.Sprintf("key_delivery|%s|%s|%s|%s|%s",
		esc(deviceID), esc(requestID), esc(recipientPubHex), esc(expectedHash), esc(ciphertextHashHex))
}

// DeviceAuthorizeInput builds the normalized signing domain for DEVICE_AUTHORIZE (UTF-8, | delimited).
//
// The device root signs (device_id, account_email, signed_at) with the device signing key. This is what lets
// the CP accept the request from a connection that is NOT the device's own registered control link: the
// one-shot `vialync authorize` CLI dials the CP on a fresh connection, and it cannot become that link (a
// second registration for an online device is refused by the clone guard). The signature preserves the P0-2
// property — an anonymous or forged socket still cannot flip a victim device's ownership, because it cannot
// sign with the device key.
//
// accountEmail is the address as trimmed by the caller (both ends must trim, or the signature will not match).
func DeviceAuthorizeInput(deviceID, accountEmail string, signedAt int64) string {
	return fmt.Sprintf("device_authorize|%s|%s|%d", esc(deviceID), esc(accountEmail), signedAt)
}

// DeviceAutoBindInput builds the normalized signing domain for auto-bind (UTF-8, | delimited).
// The device signs (device_id, account_email, signed_at) with its pinned signing key so the CP can accept an
// auto-bind from the agent's one-shot authenticated connection without trusting the shared Temporary Access Key.
func DeviceAutoBindInput(deviceID, accountEmail string, signedAt int64) string {
	email := strings.ToLower(strings.TrimSpace(accountEmail))
	return fmt.Sprintf("device_auto_bind|%s|%s|%d", esc(strings.TrimSpace(deviceID)), esc(email), signedAt)
}

// DeviceUnauthorizeInput builds the normalized signing domain for DEVICE_UNAUTHORIZE (UTF-8, | delimited).
// Same rationale as DeviceAuthorizeInput, for the device root revoking its own authorization.
func DeviceUnauthorizeInput(deviceID string, signedAt int64) string {
	return fmt.Sprintf("device_unauthorize|%s|%d", esc(deviceID), signedAt)
}

// DeviceSelfDeleteInput builds the normalized signing domain for DEVICE_SELF_DELETE (UTF-8, | delimited).
// The device root signs (device_id, signed_at) to remove itself from the provider on uninstall; same trust
// anchor as authorize/unauthorize (only root on the device can read the signing key), but no online/account
// requirement — uninstall has already stopped the agent, and an "authorized" (not logged-in) device has no token.
//
// The "self_delete|" tag is prefixed ON PURPOSE so this domain can never equal DeviceUnauthorizeInput's (which
// would otherwise also be "device_id|signed_at"): without it, a captured DEVICE_UNAUTHORIZE signature could be
// replayed as a DEVICE_SELF_DELETE, a strictly more destructive full delete. A per-message domain tag is what
// makes cross-message signature reuse impossible.
func DeviceSelfDeleteInput(deviceID string, signedAt int64) string {
	return fmt.Sprintf("self_delete|%s|%d", esc(deviceID), signedAt)
}

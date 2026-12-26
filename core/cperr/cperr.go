// Package cperr defines the Control-Plane error-code contract shared by the public (github.com/hust-lai/vialync/core) and the
// private (github.com/hust-lai/vialync-relay) repos.
//
// P3-61: agent-side behavior branches used to rely on matching the wording of Control-Plane error messages
// (e.g. isAccessDenied checking for the substring "access denied"), which silently breaks whenever the CP's
// wording changes. This package replaces that fragile coupling with a fixed, versioned error-code token:
// the CP prefixes a port-error message with "vialync:err:<code>: ", and the agent branches on that token via
// Is/CodeOf — never on message wording. Because both repos import the same constants here, the contract stays
// in one place and a CP rewording cannot regress an agent branch.
//
// A code prefix is placed at the START of the error string and is structurally ignored by user-facing output
// (see Strip). An error without any prefix ("") behaves exactly like today, so older/foreign CPs remain
// compatible.
package cperr

import (
	"regexp"
	"strings"
)

// Prefix marks the start of a structured error-code token. The full token is "<Prefix><code>: ".
const Prefix = "vialync:err:"

// Structured error codes. Keep these lower_snake_case; codes are the ONLY supported form for a structural
// branch in the agent. Add new codes here for both repos; the agent can then Is() on them.
const (
	AccessDenied         = "access_denied"      // Access Key rejected (wrong / stale after 24h auto-rotation)
	ConcurrentRelayLimit = "relay_limit"        // free-account concurrent relay device cap reached
	Banned               = "banned"             // account is banned
	DeviceOffline        = "device_offline"     // target device not registered / not online
	GeoBlocked           = "geo_blocked"        // geographic compliance restriction (e.g. overseas controlled end)
	SecPwRequired        = "sec_pw_required"    // session requires the device security password
	CredTempDisabled     = "cred_temp_disabled" // device is fixed-password-only: the temporary password (Access Key) is disabled
	AuthUpgradeRequired  = "auth_upgrade_required" // account still uses legacy password auth and legacy login is disabled
)

// allCodes lists every code in declaration order, for CodeOf lookup.
var allCodes = []string{
	AccessDenied,
	ConcurrentRelayLimit,
	Banned,
	DeviceOffline,
	GeoBlocked,
	SecPwRequired,
	CredTempDisabled,
	AuthUpgradeRequired,
}

// encode returns the full "<Prefix><code>: " token used to prefix a Control-Plane error message.
func encode(code string) string { return Prefix + code + ": " }

// WithCode prefixes the structured code token to a CP error message so the agent can branch on it
// structurally rather than matching wording. Used by the Control Plane when it constructs a denial.
func WithCode(code, msg string) string { return encode(code) + msg }

// CodeOf extracts the structured error code embedded in a Control-Plane error string, or "" when none is
// present. It never matches message wording — only the exact "<Prefix><code>: " token.
func CodeOf(s string) string {
	for _, c := range allCodes {
		if strings.Contains(s, encode(c)) {
			return c
		}
	}
	return ""
}

// Is reports whether the (possibly wrapped) error carries the given structured error code.
func Is(err error, code string) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), encode(code))
}

// stripRe removes any "<Prefix><code>: " token so user-facing messages stay clean (the code is not meant for
// the user, only for structural branching).
var stripRe = regexp.MustCompile(Prefix + `[a-z_]+: `)

// Strip removes every structured error-code prefix from a message. Safe to apply to any user-facing error text.
func Strip(s string) string { return stripRe.ReplaceAllString(s, "") }

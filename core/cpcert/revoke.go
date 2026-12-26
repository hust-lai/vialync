package cpcert

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// Signed revocation list (PRIVATE-P1-01).
//
// A certificate only proves that a root key vouched for a Control Plane static key during a validity
// window. If that static private key leaks, a valid certificate keeps working until it expires. The
// revocation list is a separately root-signed, monotonically numbered document that tells clients which
// static keys must be refused immediately. It is distributed out of band (VIALYNC_CP_REVOCATIONS); the
// list itself is authenticated by the same trusted roots, so a compromised CP cannot forge or replay it.
//
// key_id is intentionally NOT part of revocation matching: it is an operator label, not a key identity.
// Clients match on the full SHA-256 of the static public key (and never on a truncated fingerprint).
const (
	// RevocationVersion is the only revocation-list format this code accepts.
	RevocationVersion = 1
	// MaxRevocationSize caps one revocation payload before JSON parsing.
	MaxRevocationSize = 64 * 1024
	// MaxRevokedKeys bounds the number of entries a single list may carry.
	MaxRevokedKeys = 4096
)

var (
	// ErrRevoked means the peer's static key appears in a valid revocation list.
	ErrRevoked = errors.New("control plane static key is revoked")
	// ErrRevocationExpired means the revocation list itself is past its not_after.
	ErrRevocationExpired = errors.New("revocation list has expired")
	// ErrRevocationUntrusted means the revocation list signature does not verify against a trusted root.
	ErrRevocationUntrusted = errors.New("revocation list is not signed by a trusted root")
	// ErrRevocationRollback means the list is older than the highest serial already accepted.
	ErrRevocationRollback = errors.New("revocation list serial went backwards")
)

// RevocationList is the JSON payload of a signed revocation document.
type RevocationList struct {
	Version int `json:"v"`
	// Serial is monotonically increasing; a client refuses a list older than the highest it has seen.
	Serial uint64 `json:"serial"`
	// NotAfter is the Unix second after which the list must not be trusted.
	NotAfter int64 `json:"not_after"`
	// RevokedSHA256 holds lowercase hex SHA-256 digests of revoked static public keys.
	RevokedSHA256 []string `json:"revoked_sha256"`
	// Sig is the Ed25519 signature over RevocationSigningInput.
	Sig []byte `json:"sig"`
}

// RevocationSigningInput returns the exact bytes the root key signs. The revoked digest list is sorted
// and de-duplicated first so the encoding is canonical regardless of input order.
func RevocationSigningInput(r *RevocationList) string {
	hashes := normalizeHashes(r.RevokedSHA256)
	return fmt.Sprintf("cp_revocation|%d|%d|%d|%s",
		r.Version, r.Serial, r.NotAfter, strings.Join(hashes, ","))
}

func normalizeHashes(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, h := range in {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		if _, ok := seen[h]; ok {
			continue
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// StaticKeySHA256 returns the lowercase hex SHA-256 of a static public key, the value used both in the
// list and in Revoked.
func StaticKeySHA256(staticPub []byte) string {
	sum := sha256.Sum256(staticPub)
	return hex.EncodeToString(sum[:])
}

// ParseRevocations decodes and structurally validates a revocation payload. It does not verify the
// signature (call Verify) so callers may inspect a list for display.
func ParseRevocations(payload []byte) (*RevocationList, error) {
	if len(payload) == 0 {
		return nil, errors.New("empty revocation list")
	}
	if len(payload) > MaxRevocationSize {
		return nil, fmt.Errorf("revocation list too large: %d bytes (max %d)", len(payload), MaxRevocationSize)
	}
	var r RevocationList
	if err := json.Unmarshal(payload, &r); err != nil {
		return nil, fmt.Errorf("malformed revocation list: %w", err)
	}
	if r.Version != RevocationVersion {
		return nil, fmt.Errorf("unsupported revocation list version %d (want %d)", r.Version, RevocationVersion)
	}
	if r.Serial == 0 {
		return nil, errors.New("revocation list serial must be greater than zero")
	}
	if r.NotAfter <= 0 {
		return nil, errors.New("revocation list not_after is missing")
	}
	if len(r.RevokedSHA256) > MaxRevokedKeys {
		return nil, fmt.Errorf("revocation list has too many entries: %d (max %d)", len(r.RevokedSHA256), MaxRevokedKeys)
	}
	for _, h := range r.RevokedSHA256 {
		h = strings.ToLower(strings.TrimSpace(h))
		if len(h) != 64 {
			return nil, fmt.Errorf("revocation entry must be a full SHA-256 hex digest, got %q", h)
		}
		if _, err := hex.DecodeString(h); err != nil {
			return nil, fmt.Errorf("revocation entry is not hex: %w", err)
		}
	}
	if len(r.Sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("revocation signature must be %d bytes, got %d", ed25519.SignatureSize, len(r.Sig))
	}
	r.RevokedSHA256 = normalizeHashes(r.RevokedSHA256)
	return &r, nil
}

// Sign fills Sig with an Ed25519 signature over RevocationSigningInput by the offline root key.
func (r *RevocationList) Sign(priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid root private key size %d (want %d)", len(priv), ed25519.PrivateKeySize)
	}
	r.Version = RevocationVersion
	r.RevokedSHA256 = normalizeHashes(r.RevokedSHA256)
	r.Sig = ed25519.Sign(priv, []byte(RevocationSigningInput(r)))
	return nil
}

// Verify checks the validity window and the root signature. An empty root set is an error: a caller that
// loaded a revocation list must be able to authenticate it or fail closed.
func (r *RevocationList) Verify(roots []ed25519.PublicKey, now time.Time) error {
	if time.Unix(r.NotAfter, 0).UTC().Add(ClockSkew).Before(now) {
		return fmt.Errorf("%w: expired at %s", ErrRevocationExpired,
			time.Unix(r.NotAfter, 0).UTC().Format(time.RFC3339))
	}
	if len(roots) == 0 {
		return ErrNoRoots
	}
	input := []byte(RevocationSigningInput(r))
	for _, root := range roots {
		if len(root) == ed25519.PublicKeySize && ed25519.Verify(root, input, r.Sig) {
			return nil
		}
	}
	return ErrRevocationUntrusted
}

// Revoked reports whether staticPub is listed as revoked. Matching uses the full SHA-256 digest.
func (r *RevocationList) Revoked(staticPub []byte) bool {
	if r == nil {
		return false
	}
	want := StaticKeySHA256(staticPub)
	for _, h := range r.RevokedSHA256 {
		if bytes.EqualFold([]byte(h), []byte(want)) {
			return true
		}
	}
	return false
}

// LoadRevocationsFile reads and parses a revocation list from disk. It never returns a partially valid
// list: any read/parse error is reported so the caller can fail closed.
func LoadRevocationsFile(path string) (*RevocationList, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read revocation list: %w", err)
	}
	return ParseRevocations(data)
}

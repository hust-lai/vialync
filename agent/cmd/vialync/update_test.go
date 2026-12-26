package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

// TestForceHTTPS pins the source-scheme policy: a remote plaintext source is promoted to https (never
// downgraded) so it cannot serve a binary+checksum pair, while loopback may stay on http for local testing.
func TestForceHTTPS(t *testing.T) {
	cases := map[string]string{
		"http://127.0.0.1:8080":  "http://127.0.0.1:8080",
		"http://localhost:9000":  "http://localhost:9000",
		"http://example.com":     "https://example.com",
		"download.example.com":   "https://download.example.com",
		"https://dl.example.com": "https://dl.example.com",
	}
	for in, want := range cases {
		if got := forceHTTPS(in); got != want {
			t.Errorf("forceHTTPS(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestSelfHostedLatestManifestFlow covers the mainland-China path end to end against a loopback server:
// latest.json drives version discovery and the asset/checksum resolution, download falls back to the
// self-hosted URL first, and the hash is obtained from the source actually used (no GitHub access).
func TestSelfHostedLatestManifestFlow(t *testing.T) {
	bin := []byte("fake-vialync-binary-contents")
	sum := sha256.Sum256(bin)
	hexSum := hex.EncodeToString(sum[:])
	filename := assetFilenameForThisGo()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest.json":
			doc := map[string]any{
				"version":   "v9.9.9",
				"assets":    map[string]string{filename: hexSum},
				"checksums": "v9.9.9/checksums.txt",
			}
			_ = json.NewEncoder(w).Encode(doc)
		case "/v9.9.9/" + filename:
			_, _ = w.Write(bin)
		case "/v9.9.9/" + filename + ".sha256":
			_, _ = w.Write([]byte(hexSum + "  " + filename + "\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	m, err := fetchLatestManifest(srv.URL)
	if err != nil {
		t.Fatalf("fetchLatestManifest: %v", err)
	}
	if m.Version != "v9.9.9" {
		t.Fatalf("version = %q, want v9.9.9", m.Version)
	}
	if !strings.EqualFold(m.Assets[filename], hexSum) {
		t.Fatalf("asset hash = %q, want %q", m.Assets[filename], hexSum)
	}

	src := sourceFromBase(forceHTTPS(srv.URL))
	if src.baseURL != srv.URL {
		t.Fatalf("sourceFromBase base = %q, want %q", src.baseURL, srv.URL)
	}

	cands := downloadCandidates(src, "hust-lai/vialync", m.Version, filename)
	if len(cands) != 3 {
		t.Fatalf("candidates = %v, want 3 (pinned, bare, github)", cands)
	}
	if cands[0] != srv.URL+"/v9.9.9/"+filename {
		t.Fatalf("first candidate = %q", cands[0])
	}
	if cands[1] != srv.URL+"/"+filename {
		t.Fatalf("second candidate = %q", cands[1])
	}
	if !strings.HasPrefix(cands[2], "https://github.com/") {
		t.Fatalf("last candidate should be GitHub, got %q", cands[2])
	}

	tmp, err := downloadToTemp(cands[0])
	if err != nil {
		t.Fatalf("downloadToTemp: %v", err)
	}
	defer os.Remove(tmp)

	// updatePubKeyB64 is empty in tests, so the signed-manifest step is skipped and the hash comes from the
	// .sha256 served next to the binary actually downloaded — no GitHub request is made.
	hash, _, err := resolveExpectedHash(src, "hust-lai/vialync", m.Version, filename, m, cands[0])
	if err != nil {
		t.Fatalf("resolveExpectedHash: %v", err)
	}
	if !strings.EqualFold(hash, hexSum) {
		t.Fatalf("expected hash = %q, want %q", hash, hexSum)
	}
	actual, err := sha256File(tmp)
	if err != nil {
		t.Fatalf("sha256File: %v", err)
	}
	if !strings.EqualFold(actual, hash) {
		t.Fatalf("hash mismatch: actual=%q expected=%q", actual, hash)
	}
}

// TestChecksumBaseSelfHosted verifies the signed-manifest base follows the path declared by latest.json.
func TestChecksumBaseSelfHosted(t *testing.T) {
	src := sourceFromBase("https://download.vialync.cn")
	got := checksumBase(src, "hust-lai/vialync", "v0.3.0", &latestManifest{Checksums: "v0.3.0/checksums.txt"})
	if got != "https://download.vialync.cn/v0.3.0" {
		t.Fatalf("checksumBase = %q", got)
	}
	// Without a declared path it falls back to the pinned v<ver>/ directory convention.
	got = checksumBase(src, "hust-lai/vialync", "v0.3.0", nil)
	if got != "https://download.vialync.cn/v0.3.0" {
		t.Fatalf("checksumBase(no manifest) = %q", got)
	}
}

// TestLookupManifestHashRejectsBadEntries covers AGENT-P2-05: once a manifest is signature-verified it is the
// only trust source, so a malformed or conflicting entry for the requested asset must fail instead of being
// skipped (which would let an attacker hide a malicious hash behind a malformed line).
func TestLookupManifestHashRejectsBadEntries(t *testing.T) {
	good := strings.Repeat("a", 64)
	other := strings.Repeat("b", 64)

	hash, found, err := lookupManifestHash([]byte(good+"  file.bin\n"), "file.bin")
	if err != nil || !found || hash != good {
		t.Fatalf("valid entry: hash=%q found=%v err=%v", hash, found, err)
	}

	// Comments, blanks and the wrong asset are ignored.
	manifest := []byte("# comment\n\n" + other + "  other.bin\n" + good + "  file.bin\n")
	hash, found, err = lookupManifestHash(manifest, "file.bin")
	if err != nil || !found || hash != good {
		t.Fatalf("mixed manifest: hash=%q found=%v err=%v", hash, found, err)
	}

	// Uppercase hash and filename are accepted (checksums are case-insensitive).
	hash, found, err = lookupManifestHash([]byte(strings.ToUpper(good)+"  FILE.BIN\n"), "file.bin")
	if err != nil || !found || hash != good {
		t.Fatalf("uppercase entry: hash=%q found=%v err=%v", hash, found, err)
	}

	// A malformed hash for the target must abort, not be skipped.
	if _, _, err := lookupManifestHash([]byte("deadbeef  file.bin\n"), "file.bin"); err == nil {
		t.Fatal("malformed target entry should be rejected")
	}

	// Conflicting duplicates must abort; byte-identical duplicates are harmless.
	if _, _, err := lookupManifestHash([]byte(good+"  file.bin\n"+other+"  file.bin\n"), "file.bin"); err == nil {
		t.Fatal("conflicting duplicate entry should be rejected")
	}
	if hash, found, err := lookupManifestHash([]byte(good+"  file.bin\n"+good+"  file.bin\n"), "file.bin"); err != nil || !found || hash != good {
		t.Fatalf("identical duplicate: hash=%q found=%v err=%v", hash, found, err)
	}

	// A missing target is reported as not found (the caller decides it is fatal).
	if hash, found, err := lookupManifestHash([]byte(other+"  other.bin\n"), "file.bin"); err != nil || found || hash != "" {
		t.Fatalf("missing target: hash=%q found=%v err=%v", hash, found, err)
	}
}

// TestResolveExpectedHashSignedManifestIsFinal covers AGENT-P2-05 + AGENT-P1-08: with an embedded update key, a
// verified checksums.txt is final. A missing/invalid/conflicting entry must abort and must never fall back to
// the unsigned same-origin .sha256 (which a compromised mirror could pair with a malicious binary). The v1
// manifest header (release + key_id) is required and the declared size is returned.
func TestResolveExpectedHashSignedManifestIsFinal(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	oldKey, oldVer := updatePubKeyB64, Version
	updatePubKeyB64 = base64.StdEncoding.EncodeToString(pub)
	Version = "0.0.1-dev" // irrelevant when a key is embedded
	defer func() { updatePubKeyB64, Version = oldKey, oldVer }()

	const target = "vialync_linux_amd64"
	const tag = "v1.0.0"
	keyID := keyIDFingerprint(pub)
	header := "# vialync-manifest v1 release=" + tag + " key_id=" + keyID + "\n"
	goodHash := strings.Repeat("1", 64)
	otherHash := strings.Repeat("2", 64)
	unsignedHash := strings.Repeat("3", 64)

	var manifestBody, sigBody string
	sign := func(entries string) {
		manifestBody = header + entries
		sigBody = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(manifestBody)))
	}
	var unsignedFetched atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1.0.0/checksums.txt":
			_, _ = w.Write([]byte(manifestBody))
		case "/v1.0.0/checksums.txt.sig":
			_, _ = w.Write([]byte(sigBody))
		case "/v1.0.0/" + target + ".sha256":
			unsignedFetched.Store(true)
			_, _ = w.Write([]byte(unsignedHash + "  " + target + "\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	src := sourceFromBase(forceHTTPS(srv.URL))
	usedURL := srv.URL + "/v1.0.0/" + target

	// 1. Signed manifest omits the target → abort, never consult the unsigned .sha256.
	sign(otherHash + "  other.bin  100\n")
	if _, _, err := resolveExpectedHash(src, "hust-lai/vialync", tag, target, nil, usedURL); err == nil {
		t.Fatal("missing target in signed manifest should abort")
	}
	if unsignedFetched.Load() {
		t.Fatal("must not fall back to unsigned .sha256 after signature verification")
	}

	// 2. Signed manifest lists the target → its hash and declared size are returned.
	sign(otherHash + "  other.bin  100\n" + goodHash + "  " + target + "  200\n")
	hash, size, err := resolveExpectedHash(src, "hust-lai/vialync", tag, target, nil, usedURL)
	if err != nil {
		t.Fatalf("valid signed manifest: %v", err)
	}
	if hash != goodHash {
		t.Fatalf("hash = %q, want %q", hash, goodHash)
	}
	if size != 200 {
		t.Fatalf("size = %d, want 200", size)
	}
	if unsignedFetched.Load() {
		t.Fatal("must use the signed hash, not the unsigned .sha256")
	}

	// 3. Malformed entry for the target → abort without unsigned fallback.
	sign("notahex  " + target + "  1\n")
	if _, _, err := resolveExpectedHash(src, "hust-lai/vialync", tag, target, nil, usedURL); err == nil {
		t.Fatal("malformed target entry in signed manifest should abort")
	}
	if unsignedFetched.Load() {
		t.Fatal("must not fall back to unsigned .sha256 on a malformed signed entry")
	}

	// 4. Bad signature → abort (pre-existing fail-closed behaviour, pinned here).
	manifestBody = header + goodHash + "  " + target + "  200\n"
	sigBody = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if _, _, err := resolveExpectedHash(src, "hust-lai/vialync", tag, target, nil, usedURL); err == nil {
		t.Fatal("invalid signature should abort")
	}
}

// TestResolveExpectedHashDevOnlyUnsigned pins the narrow unsigned path: it exists ONLY for dev builds that
// never embedded an update key; a versioned build without the key refuses to update at all.
func TestResolveExpectedHashDevOnlyUnsigned(t *testing.T) {
	oldKey, oldVer := updatePubKeyB64, Version
	updatePubKeyB64 = ""
	defer func() { updatePubKeyB64, Version = oldKey, oldVer }()

	const target = "vialync_linux_amd64"
	unsignedHash := strings.Repeat("3", 64)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1.0.0/"+target+".sha256" {
			_, _ = w.Write([]byte(unsignedHash + "  " + target + "\n"))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	src := sourceFromBase(forceHTTPS(srv.URL))
	usedURL := srv.URL + "/v1.0.0/" + target

	Version = "0.0.1-dev"
	hash, _, err := resolveExpectedHash(src, "hust-lai/vialync", "v1.0.0", target, nil, usedURL)
	if err != nil {
		t.Fatalf("dev unsigned fallback: %v", err)
	}
	if hash != unsignedHash {
		t.Fatalf("hash = %q, want %q", hash, unsignedHash)
	}

	// A versioned build with no embedded key must refuse to update (no unsigned trust).
	Version = "1.2.3"
	if _, _, err := resolveExpectedHash(src, "hust-lai/vialync", "v1.0.0", target, nil, usedURL); err == nil {
		t.Fatal("versioned build without an embedded key should refuse unsigned updates")
	}
}

// TestP108ManifestHeaderBinding covers AGENT-P1-08: with an embedded key, the v1 manifest header is required
// and binds the release + signing key id. A release mismatch, an untrusted key_id, a missing header, or an
// unsupported format version must abort before any binary is trusted — the download source cannot serve a
// different release's manifest nor silently swap in its own signing key, even if it re-signs consistently.
func TestP108ManifestHeaderBinding(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	oldKey := updatePubKeyB64
	updatePubKeyB64 = base64.StdEncoding.EncodeToString(pub)
	defer func() { updatePubKeyB64 = oldKey }()

	const target = "vialync-linux-amd64"
	const tag = "v1.0.0"
	keyID := keyIDFingerprint(pub)
	goodHash := strings.Repeat("a", 64)

	var manifestBody, sigBody string
	sign := func(body string) {
		manifestBody = body
		sigBody = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(body)))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1.0.0/checksums.txt":
			_, _ = w.Write([]byte(manifestBody))
		case "/v1.0.0/checksums.txt.sig":
			_, _ = w.Write([]byte(sigBody))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	src := sourceFromBase(forceHTTPS(srv.URL))
	usedURL := srv.URL + "/v1.0.0/" + target

	header := "# vialync-manifest v1 release=" + tag + " key_id=" + keyID + "\n"

	// Valid: header binds release=tag + trusted key_id → accepted, hash + size returned.
	sign(header + goodHash + "  " + target + "  5\n")
	hash, size, err := resolveExpectedHash(src, "hust-lai/vialync", tag, target, nil, usedURL)
	if err != nil || hash != goodHash || size != 5 {
		t.Fatalf("valid manifest: hash=%q size=%d err=%v", hash, size, err)
	}

	// Release mismatch: manifest claims v9.9.9 while v1.0.0 was requested → abort.
	sign("# vialync-manifest v1 release=v9.9.9 key_id=" + keyID + "\n" + goodHash + "  " + target + "  5\n")
	if _, _, err := resolveExpectedHash(src, "hust-lai/vialync", tag, target, nil, usedURL); err == nil {
		t.Fatal("release mismatch in manifest header should abort")
	}

	// Untrusted key_id: header names a key the client does not trust → abort, even though the signature is
	// cryptographically valid (made with the real priv). This is exactly the mirror-swaps-its-own-key attack:
	// the attacker replaces asset+metadata+hash and re-signs, but their key is not pre-trusted → rejected.
	badKeyID := strings.Repeat("0", 16)
	sign("# vialync-manifest v1 release=" + tag + " key_id=" + badKeyID + "\n" + goodHash + "  " + target + "  5\n")
	if _, _, err := resolveExpectedHash(src, "hust-lai/vialync", tag, target, nil, usedURL); err == nil {
		t.Fatal("manifest signed by an untrusted key_id should abort")
	}

	// Missing header: a key-embedded client rejects a headerless (old-format) manifest — no release/key binding.
	sign(goodHash + "  " + target + "  5\n")
	if _, _, err := resolveExpectedHash(src, "hust-lai/vialync", tag, target, nil, usedURL); err == nil {
		t.Fatal("headerless manifest with an embedded key should abort")
	}

	// Unsupported format version → abort.
	sign("# vialync-manifest v9 release=" + tag + " key_id=" + keyID + "\n" + goodHash + "  " + target + "  5\n")
	if _, _, err := resolveExpectedHash(src, "hust-lai/vialync", tag, target, nil, usedURL); err == nil {
		t.Fatal("unsupported manifest format version should abort")
	}
}

// TestP108TransitionalAltSignature covers AGENT-P1-08 key rotation: a transitional release may carry
// checksums.txt.sig (current key) and checksums.txt.sig.alt (previous key). A client pre-trusting either
// accepts; neither path falls back to unsigned. Signatures made by an untrusted key are always rejected.
func TestP108TransitionalAltSignature(t *testing.T) {
	pubA, privA, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey A: %v", err)
	}
	pubB, privB, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey B: %v", err)
	}
	// Client pre-trusts both A (current) and B (previous) — comma-separated embedded keys.
	oldKey := updatePubKeyB64
	updatePubKeyB64 = base64.StdEncoding.EncodeToString(pubA) + "," + base64.StdEncoding.EncodeToString(pubB)
	defer func() { updatePubKeyB64 = oldKey }()

	const target = "vialync-linux-amd64"
	const tag = "v2.0.0"
	keyIDA := keyIDFingerprint(pubA)
	goodHash := strings.Repeat("c", 64)
	body := "# vialync-manifest v1 release=" + tag + " key_id=" + keyIDA + "\n" + goodHash + "  " + target + "  9\n"
	sigA := base64.StdEncoding.EncodeToString(ed25519.Sign(privA, []byte(body)))
	sigB := base64.StdEncoding.EncodeToString(ed25519.Sign(privB, []byte(body)))

	var serveSigA, serveSigB string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2.0.0/checksums.txt":
			_, _ = w.Write([]byte(body))
		case "/v2.0.0/checksums.txt.sig":
			if serveSigA == "" {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(serveSigA))
		case "/v2.0.0/checksums.txt.sig.alt":
			if serveSigB == "" {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(serveSigB))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	src := sourceFromBase(forceHTTPS(srv.URL))
	usedURL := srv.URL + "/v2.0.0/" + target
	call := func() (string, int64, error) {
		return resolveExpectedHash(src, "hust-lai/vialync", tag, target, nil, usedURL)
	}

	// 1. Only .sig.alt (B) present, .sig absent → accepted via the alternate (no unsigned fallback).
	serveSigA, serveSigB = "", sigB
	hash, size, err := call()
	if err != nil || hash != goodHash || size != 9 {
		t.Fatalf("alt-only sig: hash=%q size=%d err=%v", hash, size, err)
	}

	// 2. .sig present but BAD, .sig.alt valid → falls through to alt, accepted.
	serveSigA, serveSigB = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize)), sigB
	hash, size, err = call()
	if err != nil || hash != goodHash || size != 9 {
		t.Fatalf("bad primary + good alt: hash=%q size=%d err=%v", hash, size, err)
	}

	// 3. Only .sig (A) present → accepted.
	serveSigA, serveSigB = sigA, ""
	hash, size, err = call()
	if err != nil || hash != goodHash || size != 9 {
		t.Fatalf("primary-only sig: hash=%q size=%d err=%v", hash, size, err)
	}

	// 4. Neither sig present → fail closed (no unsigned fallback).
	serveSigA, serveSigB = "", ""
	if _, _, err := call(); err == nil {
		t.Fatal("missing both signatures should fail closed")
	}

	// 5. Header declares a trusted key_id (passes binding) but both signatures are by an UNTRUSTED key →
	// verification fails → rejected. This pins that "trusted header + valid-looking sig" is not enough; the
	// actual signing key must be pre-trusted.
	_, privX, xerr := ed25519.GenerateKey(rand.Reader)
	if xerr != nil {
		t.Fatalf("GenerateKey X: %v", xerr)
	}
	sigX := base64.StdEncoding.EncodeToString(ed25519.Sign(privX, []byte(body)))
	serveSigA, serveSigB = sigX, sigX
	if _, _, err := call(); err == nil {
		t.Fatal("signatures by an untrusted key should be rejected even with a trusted header key_id")
	}
}

// TestP108LookupManifestEntrySize covers the size column parsing in v1 manifests (and the 2-field legacy
// fallback). Bad or conflicting sizes abort, since the entry is covered by a verified signature.
func TestP108LookupManifestEntrySize(t *testing.T) {
	good := strings.Repeat("a", 64)
	other := strings.Repeat("b", 64)

	hash, size, found, err := lookupManifestEntry([]byte(good+"  file.bin\n"), "file.bin")
	if err != nil || !found || hash != good || size != -1 {
		t.Fatalf("2-field legacy: hash=%q size=%d found=%v err=%v", hash, size, found, err)
	}

	hash, size, found, err = lookupManifestEntry([]byte(good+"  file.bin  12345\n"), "file.bin")
	if err != nil || !found || hash != good || size != 12345 {
		t.Fatalf("3-field v1: hash=%q size=%d found=%v err=%v", hash, size, found, err)
	}

	m := []byte("# vialync-manifest v1 release=v1.0.0 key_id=abcd\n" + other + "  other.bin  1\n" + good + "  file.bin  2\n")
	hash, size, found, err = lookupManifestEntry(m, "file.bin")
	if err != nil || !found || hash != good || size != 2 {
		t.Fatalf("with header: hash=%q size=%d found=%v err=%v", hash, size, found, err)
	}

	if _, _, _, err := lookupManifestEntry([]byte(good+"  file.bin  notanumber\n"), "file.bin"); err == nil {
		t.Fatal("non-numeric size should be rejected")
	}
	if _, _, _, err := lookupManifestEntry([]byte(good+"  file.bin  -1\n"), "file.bin"); err == nil {
		t.Fatal("negative size should be rejected")
	}
	if _, _, _, err := lookupManifestEntry([]byte(good+"  file.bin  1\n"+good+"  file.bin  2\n"), "file.bin"); err == nil {
		t.Fatal("conflicting duplicate size should be rejected")
	}
}

// TestP108KeyIDFingerprintStable pins the key-id fingerprint contract: deterministic, 16 lowercase hex chars,
// and distinct for distinct keys. This fingerprint is what the manifest declares (key_id=) and the client
// matches against its pre-trusted set.
func TestP108KeyIDFingerprintStable(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	id := keyIDFingerprint(pub)
	if len(id) != 16 {
		t.Fatalf("key id length = %d, want 16", len(id))
	}
	if id != keyIDFingerprint(pub) {
		t.Fatal("key id fingerprint must be deterministic")
	}
	pub2, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey 2: %v", err)
	}
	if id == keyIDFingerprint(pub2) {
		t.Fatal("distinct keys should have distinct fingerprints")
	}
	for _, r := range id {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			t.Fatalf("key id not lowercase hex: %q", id)
		}
	}
}

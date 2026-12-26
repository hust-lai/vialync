// Command vialync-sign is the release signing tool for the Vialync update channel.
//
// Modes:
//
//	-gen                  generate a new Ed25519 keypair; print keyfile, public key and key_id.
//	-key-id -key <file>   print the key_id fingerprint of the given private key and exit.
//	-manifest -release <tag> -key <file> -dir <dist> -out <checksums.txt>
//	                      build the v1 manifest (header binding release + key_id, then sha256 + name + size
//	                      per asset) from the release assets in -dir, write it to -out, and sign it to
//	                      <out>.sig. With -prev-key <file> also write a transitional <out>.sig.alt signed by
//	                      the previous key, so a release is trusted by clients holding either key.
//	-key <file> -in <file> -out <file>
//	                      sign the raw bytes of -in (backward-compatible mode).
//
// The manifest format is parsed and enforced by agent/cmd/vialync/update.go (see manifestHeader). The whole
// manifest (header + entries) is covered by the signature, so release, key_id and per-asset size are all bound
// to the listed hashes. key_id is hex(SHA256(pubkey)[:8]) — the client matches it against its pre-trusted set,
// so the download source cannot rotate the signing key unilaterally.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// keyIDFingerprint returns the stable 16-hex fingerprint of a public key (first 8 bytes of SHA-256(pub)).
// Must match agent/cmd/vialync/update.go:keyIDFingerprint exactly.
func keyIDFingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// readKey reads an Ed25519 private seed from path: a "keyfile=<base64>" line or a bare base64 line.
func readKey(path string) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var seedB64 string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "keyfile=") {
			seedB64 = strings.TrimSpace(strings.TrimPrefix(line, "keyfile="))
		} else {
			seedB64 = line
		}
		break
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(seedB64))
	if err != nil {
		return nil, nil, fmt.Errorf("invalid base64 seed: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, nil, fmt.Errorf("invalid seed length %d (want %d)", len(seed), ed25519.SeedSize)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return priv, priv.Public().(ed25519.PublicKey), nil
}

// sha256File returns the lowercase hex sha256 and byte size of path.
func sha256File(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// isManifestAsset reports whether name should be listed in the release manifest. Derived/sidecar files
// (.sha256, .sig, .gz), the manifest itself and latest.json are excluded; only the canonical release assets
// (vialync-*, install.sh, install.ps1) are signed.
func isManifestAsset(name string) bool {
	if name == "" || strings.HasPrefix(name, ".") {
		return false
	}
	switch name {
	case "checksums.txt", "checksums.txt.sig", "checksums.txt.sig.alt", "latest.json":
		return false
	}
	for _, ext := range []string{".sha256", ".sig", ".gz"} {
		if strings.HasSuffix(name, ext) {
			return false
		}
	}
	return strings.HasPrefix(name, "vialync-") || name == "install.sh" || name == "install.ps1"
}

// buildManifest produces the v1 manifest body for the release assets in dir.
func buildManifest(release, keyID, dir, outName string) ([]byte, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	type row struct {
		name, hash string
		size       int64
	}
	var rows []row
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !isManifestAsset(name) || name == outName {
			continue
		}
		hash, size, err := sha256File(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		rows = append(rows, row{name, hash, size})
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("no release assets found in %s (expected vialync-* / install.sh / install.ps1)", dir)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].name < rows[j].name })
	var b strings.Builder
	fmt.Fprintf(&b, "# vialync-manifest v1 release=%s key_id=%s\n", release, keyID)
	for _, r := range rows {
		fmt.Fprintf(&b, "%s  %s  %d\n", r.hash, r.name, r.size)
	}
	return []byte(b.String()), nil
}

func writeFile(path string, data []byte) error {
	return os.WriteFile(path, data, 0644)
}

// signAndWrite signs manifest with priv and writes the base64 signature (+ newline) to sigPath.
func signAndWrite(manifest []byte, priv ed25519.PrivateKey, sigPath string) error {
	encoded := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, manifest)) + "\n"
	return writeFile(sigPath, []byte(encoded))
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func main() {
	gen := flag.Bool("gen", false, "generate a new Ed25519 keypair and print keyfile + public key + key_id")
	keyPath := flag.String("key", "", "path to private key file (seed base64)")
	inPath := flag.String("in", "", "input file to sign (raw bytes)")
	outPath := flag.String("out", "", "output file")
	release := flag.String("release", "", "release tag (required with -manifest)")
	dir := flag.String("dir", "", "directory of release assets (required with -manifest)")
	manifestMode := flag.Bool("manifest", false, "build checksums.txt manifest (header + sha256 + name + size) and sign it")
	prevKeyPath := flag.String("prev-key", "", "previous private key for transitional dual-signing (writes a <out>.sig.alt)")
	prevSigPath := flag.String("prev-sig-out", "", "output path for the transitional alternate signature (default <out>.sig.alt)")
	keyIDOnly := flag.Bool("key-id", false, "print the key_id fingerprint of -key and exit")
	flag.Parse()

	if *gen {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			fail("GenerateKey failed: %v", err)
		}
		fmt.Printf("private_key=%s\n", base64.StdEncoding.EncodeToString(priv.Seed()))
		fmt.Printf("public_key =%s\n", base64.StdEncoding.EncodeToString(pub))
		fmt.Printf("key_id     =%s\n", keyIDFingerprint(pub))
		return
	}

	if *keyPath == "" {
		flag.Usage()
		os.Exit(2)
	}
	priv, pub, err := readKey(*keyPath)
	if err != nil {
		fail("read key: %v", err)
	}

	if *keyIDOnly {
		fmt.Println(keyIDFingerprint(pub))
		return
	}

	if *manifestMode {
		if *release == "" || *dir == "" || *outPath == "" {
			fail("-manifest requires -release, -dir and -out")
		}
		outName := filepath.Base(*outPath)
		manifest, err := buildManifest(*release, keyIDFingerprint(pub), *dir, outName)
		if err != nil {
			fail("build manifest: %v", err)
		}
		if err := writeFile(*outPath, manifest); err != nil {
			fail("write manifest: %v", err)
		}
		if err := signAndWrite(manifest, priv, *outPath+".sig"); err != nil {
			fail("write primary signature: %v", err)
		}
		fmt.Printf("wrote %s (%d bytes, key_id=%s) and %s.sig\n", *outPath, len(manifest), keyIDFingerprint(pub), *outPath)
		if *prevKeyPath != "" {
			prevPriv, _, err := readKey(*prevKeyPath)
			if err != nil {
				fail("read prev-key: %v", err)
			}
			alt := *prevSigPath
			if alt == "" {
				alt = *outPath + ".sig.alt"
			}
			if err := signAndWrite(manifest, prevPriv, alt); err != nil {
				fail("write alternate signature: %v", err)
			}
			fmt.Printf("wrote transitional alternate signature %s\n", alt)
		}
		return
	}

	// Raw-sign mode (backward compatible): sign -in bytes, write base64 sig + newline to -out.
	if *inPath == "" || *outPath == "" {
		flag.Usage()
		os.Exit(2)
	}
	msg, err := os.ReadFile(*inPath)
	if err != nil {
		fail("read input: %v", err)
	}
	if err := signAndWrite(msg, priv, *outPath); err != nil {
		fail("write output: %v", err)
	}
}

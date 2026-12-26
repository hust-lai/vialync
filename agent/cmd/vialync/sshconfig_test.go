package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDedupSSHHosts(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config")

	input := `# misc header
Host real-server
  HostName 1.2.3.4
  User root

Host good
    HostName TESTCODE1
    ProxyCommand vialync ssh good

Host other-name
    HostName TESTCODE1
    ProxyCommand vialync ssh other-name

Host old-device
    HostName TESTCODE2
    ProxyCommand vialync ssh old-device
`
	if err := os.WriteFile(path, []byte(input), 0o600); err != nil {
		t.Fatal(err)
	}

	// device → canonical (cloud) name
	canon := map[string]string{"TESTCODE1": "good"}
	dedupSSHHosts(path, canon)

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := string(got)

	// non-vialync entry preserved
	if !strings.Contains(out, "Host real-server") {
		t.Errorf("non-vialync entry was removed:\n%s", out)
	}
	// canonical cloud-name entry kept
	if !strings.Contains(out, "Host good") {
		t.Errorf("canonical entry 'good' should be kept:\n%s", out)
	}
	// duplicate alias to the SAME valid device is dropped (only cloud name stays)
	if strings.Contains(out, "Host other-name") {
		t.Errorf("duplicate alias 'other-name' to device TESTCODE1 should be dropped:\n%s", out)
	}
	// stale device (not on account) dropped
	if strings.Contains(out, "TESTCODE2") {
		t.Errorf("stale entry 'old-device' should be dropped:\n%s", out)
	}
}

// TestDedupSSHHostsPreservesUserBlocks verifies P2-15: a user's own SSH config block that merely mentions
// "vialync ssh" — or that uses a real hostname/IP instead of a device code — is NOT treated as managed and
// is never deleted by dedupSSHHosts.
func TestDedupSSHHostsPreservesUserBlocks(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config")

	input := `Host user-own
  HostName 1.2.3.4
  User root

Host user-tunnel-note
  # my own wrapper that reaches out via vialync ssh
  HostName my-vps.example.com
  ProxyCommand ssh -W %h:%p bastion; # mentions vialync ssh in a comment

Host real-vialync
    HostName TESTCODE1
    ProxyCommand vialync ssh real-vialync
`
	if err := os.WriteFile(path, []byte(input), 0o600); err != nil {
		t.Fatal(err)
	}

	// TESTCODE1 is on the account with canonical name "real-vialync"; nothing else is managed.
	canon := map[string]string{"TESTCODE1": "real-vialync"}
	dedupSSHHosts(path, canon)

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := string(got)

	// user blocks are preserved regardless of mentioning "vialync ssh"
	for _, h := range []string{"Host user-own", "Host user-tunnel-note", "Host real-vialync"} {
		if !strings.Contains(out, h) {
			t.Errorf("block %q was wrongly removed (P2-15):\n%s", h, out)
		}
	}
}

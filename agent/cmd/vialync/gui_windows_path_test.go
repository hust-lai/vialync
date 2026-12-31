//go:build windows

package main

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func openTempPathKey(t *testing.T) (registry.Key, string) {
	t.Helper()
	subkey := fmt.Sprintf(`Software\VialyncTests\Path-%d-%p`, os.Getpid(), t)
	k, _, err := registry.CreateKey(registry.CURRENT_USER, subkey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		t.Fatalf("create temp registry key: %v", err)
	}
	t.Cleanup(func() {
		k.Close()
		_ = registry.DeleteKey(registry.CURRENT_USER, subkey)
	})
	return k, subkey
}

// TestAppendToRegistryPathPreservesExpandType verifies that adding or re-adding a PATH entry never
// downgrades the machine Path value from REG_EXPAND_SZ to REG_SZ (which would stop %SystemRoot% etc.
// from expanding for every process on the system).
func TestAppendToRegistryPathPreservesExpandType(t *testing.T) {
	k, subkey := openTempPathKey(t)
	orig := `%SystemRoot%\system32;%SystemRoot%;C:\ExistingDir`
	if err := k.SetExpandStringValue("Path", orig); err != nil {
		t.Fatal(err)
	}

	const dir = `C:\Program Files\Vialync`
	if err := appendToRegistryPathUnder(registry.CURRENT_USER, subkey, dir); err != nil {
		t.Fatalf("appendToRegistryPathUnder: %v", err)
	}

	_, valType, err := k.GetValue("Path", nil)
	if err != nil {
		t.Fatal(err)
	}
	if valType != registry.EXPAND_SZ {
		t.Fatalf("Path registry value type = %d, want REG_EXPAND_SZ (%d)", valType, registry.EXPAND_SZ)
	}
	got, _, err := k.GetStringValue("Path")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got, orig+";") || !pathListContains(got, dir) {
		t.Fatalf("Path content = %q, want %q followed by %q", got, orig, dir)
	}

	// Idempotent second append with trailing backslash: still only one entry.
	if err := appendToRegistryPathUnder(registry.CURRENT_USER, subkey, dir+`\`); err != nil {
		t.Fatal(err)
	}
	got2, _, _ := k.GetStringValue("Path")
	if got2 != got {
		t.Fatalf("second append modified Path: %q -> %q", got, got2)
	}

	// Pre-existing REG_SZ (simulating an older bad install) gets healed to REG_EXPAND_SZ on re-append.
	if err := k.SetStringValue("Path", orig); err != nil {
		t.Fatal(err)
	}
	if err := appendToRegistryPathUnder(registry.CURRENT_USER, subkey, dir); err != nil {
		t.Fatal(err)
	}
	_, valType, _ = k.GetValue("Path", nil)
	if valType != registry.EXPAND_SZ {
		t.Fatalf("REG_SZ Path was not healed to REG_EXPAND_SZ (type=%d)", valType)
	}
}

// TestRemoveFromRegistryPathPreservesExpandType verifies removal also writes REG_EXPAND_SZ and removes
// only the matching entry (including a trailing backslash variant).
func TestRemoveFromRegistryPathPreservesExpandType(t *testing.T) {
	k, subkey := openTempPathKey(t)
	orig := `%SystemRoot%\system32;C:\Program Files\Vialync;C:\Other`
	if err := k.SetExpandStringValue("Path", orig); err != nil {
		t.Fatal(err)
	}
	if err := removeFromRegistryPathUnder(registry.CURRENT_USER, subkey, `C:\Program Files\Vialync\`); err != nil {
		t.Fatal(err)
	}
	got, _, _ := k.GetStringValue("Path")
	if want := `%SystemRoot%\system32;C:\Other`; got != want {
		t.Fatalf("Path after removal = %q, want %q", got, want)
	}
	_, valType, _ := k.GetValue("Path", nil)
	if valType != registry.EXPAND_SZ {
		t.Fatalf("Path type after removal = %d, want EXPAND_SZ", valType)
	}
}

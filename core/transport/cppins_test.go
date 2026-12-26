package transport

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// withPinPath runs fn with the CP pin store redirected to a temp file, restoring the previous env value.
func withPinPath(t *testing.T, fn func(pinPath string)) {
	t.Helper()
	dir := t.TempDir()
	pinPath := filepath.Join(dir, "pins.json")
	old, had := os.LookupEnv("VIALYNC_CP_PIN_PATH")
	err := os.Setenv("VIALYNC_CP_PIN_PATH", pinPath)
	if err != nil {
		t.Fatalf("setenv: %v", err)
	}
	t.Cleanup(func() {
		if !had {
			_ = os.Unsetenv("VIALYNC_CP_PIN_PATH")
		} else {
			_ = os.Setenv("VIALYNC_CP_PIN_PATH", old)
		}
	})
	fn(pinPath)
}

func TestCPPinStoreSaveLoadReset(t *testing.T) {
	withPinPath(t, func(pinPath string) {
		const host = "vialync.cn"
		pub := bytes.Repeat([]byte{0xAB}, 32)

		if _, ok, err := loadCPPin(host); ok || err != nil {
			t.Fatal("expected no pin and no error before any save")
		}
		if err := saveCPPin(host, pub); err != nil {
			t.Fatalf("save pin: %v", err)
		}
		got, ok, err := loadCPPin(host)
		if err != nil || !ok {
			t.Fatalf("expected pin after save (err=%v ok=%v)", err, ok)
		}
		if !bytes.Equal(got, pub) {
			t.Fatalf("saved pin mismatch: got %x want %x", got, pub)
		}

		if err := ResetCPPin(host); err != nil {
			t.Fatalf("reset pin: %v", err)
		}
		if _, ok, err := loadCPPin(host); ok || err != nil {
			t.Fatal("expected no pin and no error after reset")
		}
	})
}

func TestVerifyOrStorePinFirstUseStores(t *testing.T) {
	withPinPath(t, func(_ string) {
		const host = "vialync.cn"
		pub := bytes.Repeat([]byte{0x11}, 32)
		if err := verifyOrStorePin(host, pub); err != nil {
			t.Fatalf("first-use should succeed, got %v", err)
		}
		got, ok, err := loadCPPin(host)
		if err != nil || !ok || !bytes.Equal(got, pub) {
			t.Fatalf("first use did not store pin: got %x ok=%v err=%v", got, ok, err)
		}
	})
}

func TestVerifyOrStorePinMatchOK(t *testing.T) {
	withPinPath(t, func(_ string) {
		const host = "vialync.cn"
		pub := bytes.Repeat([]byte{0x22}, 32)
		if err := saveCPPin(host, pub); err != nil {
			t.Fatalf("save pin: %v", err)
		}
		if err := verifyOrStorePin(host, pub); err != nil {
			t.Fatalf("matching pin should pass, got %v", err)
		}
	})
}

func TestVerifyOrStorePinMismatchFails(t *testing.T) {
	withPinPath(t, func(_ string) {
		const host = "vialync.cn"
		if err := saveCPPin(host, bytes.Repeat([]byte{0x33}, 32)); err != nil {
			t.Fatalf("save pin: %v", err)
		}
		wrong := bytes.Repeat([]byte{0x44}, 32)
		if err := verifyOrStorePin(host, wrong); err == nil {
			t.Fatal("mismatched pin must fail closed")
		}
	})
}

func TestVerifyOrStorePinInsecureSkipsAndKeepsPin(t *testing.T) {
	withPinPath(t, func(_ string) {
		const host = "127.0.0.1"
		saved := bytes.Repeat([]byte{0x55}, 32)
		if err := saveCPPin(host, saved); err != nil {
			t.Fatalf("save pin: %v", err)
		}

		old, had := os.LookupEnv("VIALYNC_INSECURE_CP")
		os.Setenv("VIALYNC_INSECURE_CP", "1")
		defer func() {
			if !had {
				_ = os.Unsetenv("VIALYNC_INSECURE_CP")
			} else {
				_ = os.Setenv("VIALYNC_INSECURE_CP", old)
			}
		}()

		wrong := bytes.Repeat([]byte{0x66}, 32)
		if err := verifyOrStorePin(host, wrong); err != nil {
			t.Fatalf("break-glass should skip mismatch, got %v", err)
		}
		got, ok, err := loadCPPin(host)
		if err != nil || !ok || !bytes.Equal(got, saved) {
			t.Fatalf("break-glass must not replace the stored pin: got %x ok=%v err=%v", got, ok, err)
		}
	})
}

// TestCPPinCorruptStoreFailsClosed guards AGENT-P2-01: a damaged trust store must NOT be treated as "no anchor"
// (which would silently re-run TOFU and let an impostor be pinned). Every accessor reports the error instead.
func TestCPPinCorruptStoreFailsClosed(t *testing.T) {
	withPinPath(t, func(pinPath string) {
		if err := os.WriteFile(pinPath, []byte("{not json"), 0600); err != nil {
			t.Fatalf("write corrupt store: %v", err)
		}
		const host = "vialync.cn"

		if _, _, err := loadCPPin(host); err == nil {
			t.Fatal("loadCPPin must report a corrupt trust store")
		}
		if err := verifyOrStorePin(host, bytes.Repeat([]byte{0x77}, 32)); err == nil {
			t.Fatal("verifyOrStorePin must fail closed on a corrupt trust store instead of re-anchoring")
		}
		if _, err := PinnedCPAnchors(); err == nil {
			t.Fatal("PinnedCPAnchors must report a corrupt trust store")
		}
		// saveCPAnchor must not overwrite (and thereby discard) an unreadable store.
		if err := saveCPPin(host, bytes.Repeat([]byte{0x78}, 32)); err == nil {
			t.Fatal("saveCPPin must refuse to overwrite an unreadable trust store")
		}
		if got, err := os.ReadFile(pinPath); err != nil || string(got) != "{not json" {
			t.Fatalf("corrupt store was modified: %q err=%v", got, err)
		}
	})
}

// TestCPPinStrictEntries pins R-P3-05: an unknown anchor mode or an undecodable key is an error for both the
// dial path and `vialync trust`, instead of a silent TOFU downgrade or a skipped entry.
func TestCPPinStrictEntries(t *testing.T) {
	cases := []struct {
		name  string
		entry string
	}{
		{"unknown mode", "future:AAAA"},
		{"bad base64", "tofu:!!!"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			withPinPath(t, func(pinPath string) {
				const host = "vialync.cn"
				doc := `{"` + host + `":"` + c.entry + `"}`
				if err := os.WriteFile(pinPath, []byte(doc), 0600); err != nil {
					t.Fatalf("write store: %v", err)
				}
				if _, _, err := loadCPAnchor(host); err == nil {
					t.Fatal("loadCPAnchor must reject a bad entry")
				}
				if err := verifyOrStorePin(host, bytes.Repeat([]byte{0x11}, 32)); err == nil {
					t.Fatal("verifyOrStorePin must fail closed on a bad entry")
				}
				if _, err := PinnedCPAnchors(); err == nil {
					t.Fatal("PinnedCPAnchors must report a bad entry instead of skipping it")
				}
			})
		})
	}
}

func TestCPPinPathOverride(t *testing.T) {
	withPinPath(t, func(pinPath string) {
		if got := cpPinsPath(); got != pinPath {
			t.Fatalf("cpPinsPath override: got %q want %q", got, pinPath)
		}
	})
}

func TestCPPinHostKeyStripsPort(t *testing.T) {
	if CPPinHost("vialync.cn:4242") != "vialync.cn" {
		t.Fatal("CPPinHost should strip the port")
	}
	if CPPinHost("vialync.cn") != "vialync.cn" {
		t.Fatal("CPPinHost should pass through a bare host")
	}
}

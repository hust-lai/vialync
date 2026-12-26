package goclient

import (
	"errors"
	"strings"
	"testing"
)

// ANDROID-P3-03: console origin validation and self-hosted configuration requirement.
func TestNormalizeConsoleBaseURL(t *testing.T) {
	ok := []string{
		"https://console.example.com",
		"https://console.example.com:8443/base",
		"http://127.0.0.1:8787",
		"http://localhost:8787/base",
		"http://[::1]:8787",
	}
	for _, raw := range ok {
		got, err := normalizeConsoleBaseURL(raw)
		if err != nil {
			t.Fatalf("%q must be accepted: %v", raw, err)
		}
		if strings.HasSuffix(got, "/") {
			t.Fatalf("%q must be normalized without a trailing slash: %q", raw, got)
		}
	}
	bad := []string{
		"console.example.com",
		"ftp://console.example.com",
		"http://console.example.com",
		"https://user:pass@console.example.com",
		"https://console.example.com/?x=1",
		"https://console.example.com/#frag",
		"https://",
	}
	for _, raw := range bad {
		if _, err := normalizeConsoleBaseURL(raw); err == nil {
			t.Fatalf("%q must be rejected", raw)
		}
	}
}

func TestResolveConsoleBaseURLRequiresConfigForSelfHosted(t *testing.T) {
	official := "vialync.cn:4242"
	got, err := resolveConsoleBaseURL("", official)
	if err != nil || got != "https://vialync.cn" {
		t.Fatalf("official derivation: got %q err=%v", got, err)
	}
	if _, err := resolveConsoleBaseURL("", "selfhosted.example:4242"); !errors.Is(err, ErrConsoleNotConfigured) {
		t.Fatalf("self-hosted without console_base_url must fail closed, got %v", err)
	}
	got, err = resolveConsoleBaseURL("https://selfhosted.example:8443/console", "selfhosted.example:4242")
	if err != nil || got != "https://selfhosted.example:8443/console" {
		t.Fatalf("explicit console: got %q err=%v", got, err)
	}
}

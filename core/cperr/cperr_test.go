package cperr

import (
	"errors"
	"fmt"
	"testing"
)

func TestStructuredCode(t *testing.T) {
	msg := WithCode(AccessDenied, "access denied: wrong key")
	if CodeOf(msg) != AccessDenied {
		t.Fatalf("CodeOf(%q) = %q, want %q", msg, CodeOf(msg), AccessDenied)
	}
	if !Is(errors.New(msg), AccessDenied) {
		t.Fatalf("Is should report AccessDenied for %q", msg)
	}
	if Is(errors.New("access denied"), ConcurrentRelayLimit) {
		t.Fatalf("unrelated error must not match a code")
	}
}

func TestWithCodeEmbeddedAfterWrap(t *testing.T) {
	inner := errors.New(WithCode(ConcurrentRelayLimit, "limit reached"))
	err := fmt.Errorf("session failed: %w", inner)
	if !Is(err, ConcurrentRelayLimit) {
		t.Fatalf("wrapped error should carry the code")
	}
}

func TestCodeOfUnset(t *testing.T) {
	if CodeOf("not logged in: run `vialync login` first") != "" {
		t.Fatalf("plain message should have no code")
	}
	if Is(errors.New("access denied"), AccessDenied) {
		t.Fatalf("bare wording must not satisfy the structured contract")
	}
	if Is(nil, AccessDenied) {
		t.Fatalf("nil error must not carry a code")
	}
}

func TestStrip(t *testing.T) {
	in := WithCode(GeoBlocked, "该设备位于境外无法访问")
	if out := Strip(in); out != "该设备位于境外无法访问" {
		t.Fatalf("Strip(%q) = %q", in, out)
	}
	// a message with no code is untouched
	if out := Strip("plain"); out != "plain" {
		t.Fatalf("Strip should be a no-op without a code token, got %q", out)
	}
}

func TestAllCodesEncodeUniquely(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range allCodes {
		tok := encode(c)
		if seen[tok] {
			t.Fatalf("duplicate code token %q", tok)
		}
		seen[tok] = true
	}
}

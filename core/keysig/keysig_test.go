package keysig

import "testing"

// TestSigningDomainsAreUnambiguous guards P3: every message has its own domain tag, and "|" inside a field can
// no longer make two different field tuples produce the same signature input.
func TestSigningDomainsAreUnambiguous(t *testing.T) {
	inputs := map[string]string{
		"key_report":        KeyReportInput("d1", "h1", "rotate_24h", "aa", 100, 200),
		"key_delivery":      KeyDeliveryInput("d1", "r1", "bb", "h1", "cc"),
		"device_authorize":  DeviceAuthorizeInput("d1", "a@b.c", 200),
		"device_auto_bind":  DeviceAutoBindInput("d1", "a@b.c", 200),
		"device_unauth":     DeviceUnauthorizeInput("d1", 200),
		"device_selfdelete": DeviceSelfDeleteInput("d1", 200),
	}
	seen := map[string]string{}
	for name, in := range inputs {
		if prev, ok := seen[in]; ok {
			t.Fatalf("domains %q and %q share the same signature input %q", prev, name, in)
		}
		seen[in] = name
	}

	// Field-shift ambiguity: ("a|b", "c") vs ("a", "b|c") must differ once "|" is escaped.
	if DeviceAuthorizeInput("a|b", "c", 1) == DeviceAuthorizeInput("a", "b|c", 1) {
		t.Fatal("field separator inside a value still creates a cross-field ambiguity")
	}
}

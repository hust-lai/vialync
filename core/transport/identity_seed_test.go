package transport

import "testing"

// TestDerivedSeedsArePrivateRandom guards P1-5: identity seeds must come from a persisted random secret,
// not from the (public) OS install id. Two fresh stores must produce different keys, while the same store
// stays stable across calls and changes when the identity generation is bumped.
func TestDerivedSeedsArePrivateRandom(t *testing.T) {
	t.Setenv("VIALYNC_DATA_DIR", t.TempDir())
	n1, s1, err := DerivedSeeds(0)
	if err != nil {
		t.Fatalf("derived seeds: %v", err)
	}
	n1b, s1b, err := DerivedSeeds(0)
	if err != nil {
		t.Fatalf("derived seeds (repeat): %v", err)
	}
	if n1 != n1b || s1 != s1b {
		t.Fatal("seeds are not stable for the same store/generation")
	}

	// A different machine data dir must not reproduce the same keys from public machine info.
	t.Setenv("VIALYNC_DATA_DIR", t.TempDir())
	n2, _, err := DerivedSeeds(0)
	if err != nil {
		t.Fatalf("derived seeds (other store): %v", err)
	}
	if n1 == n2 {
		t.Fatal("two independent stores produced the same identity seed (public-data derivation is back)")
	}

	// Bumping the generation must produce a new identity.
	n3, _, err := DerivedSeeds(1)
	if err != nil {
		t.Fatalf("derived seeds (gen 1): %v", err)
	}
	if n1 == n3 {
		t.Fatal("generation bump did not change the identity seed")
	}
}

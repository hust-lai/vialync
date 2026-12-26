// secpw_scram_test.go pins the client-side SCRAM security-password exchange against RFC 7677 values.
package clientcore

import (
	"encoding/base64"
	"testing"
)

func TestSecPWSCRAMExchangeRFCVector(t *testing.T) {
	salt, err := base64.StdEncoding.DecodeString("W22ZaJ0SNY7soEsUEjb6gQ==")
	if err != nil {
		t.Fatalf("decode salt: %v", err)
	}

	final, proof, sig, xerr := scramExchange("pencil", salt, 4096, "user",
		"rOprNGfwEbeRWgbNEkqO", "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0")
	if xerr != nil {
		t.Fatalf("exchange: %v", xerr)
	}
	wantFinal := "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0"
	if final != wantFinal {
		t.Fatalf("client-final = %q, want %q", final, wantFinal)
	}
	if got, want := base64.StdEncoding.EncodeToString(proof), "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="; got != want {
		t.Fatalf("ClientProof = %s, want %s", got, want)
	}
	wantSig := []byte("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")
	if !VerifySecPWSCRAMServerSignature(wantSig, sig) {
		t.Fatalf("ServerSignature mismatch: got %s", base64.StdEncoding.EncodeToString(sig))
	}
}

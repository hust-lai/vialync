package main

import (
	"testing"

	pb "github.com/hust-lai/vialync/core/proto"
)

// TestShouldUseLegacyBcryptLogin table-covers R-P2-16 for the CLI. The decision uses only the structured flag;
// rate-limit/lock/internal/legacy-off error text must never trigger a plaintext AUTH_LOGIN.
func TestShouldUseLegacyBcryptLogin(t *testing.T) {
	tests := []struct {
		name string
		ch   *pb.AuthScramChallenge
		want bool
	}{
		{name: "nil challenge", ch: nil, want: false},
		{name: "grace bcrypt", ch: &pb.AuthScramChallenge{Success: false, LegacyBcrypt: true}, want: true},
		{name: "successful SCRAM never downgrades", ch: &pb.AuthScramChallenge{Success: true, LegacyBcrypt: true}, want: false},
		{name: "rate limited", ch: &pb.AuthScramChallenge{Success: false, Error: "rate limited", LegacyBcrypt: false}, want: false},
		{name: "account locked", ch: &pb.AuthScramChallenge{Success: false, Error: "account locked"}, want: false},
		{name: "internal error", ch: &pb.AuthScramChallenge{Success: false, Error: "internal error"}, want: false},
		{name: "legacy auth off", ch: &pb.AuthScramChallenge{Success: false, Error: "legacy auth disabled"}, want: false},
		{name: "misleading error text no flag", ch: &pb.AuthScramChallenge{Success: false, Error: "legacy_bcrypt grace upgrade required"}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := shouldUseLegacyBcryptLogin(tt.ch); got != tt.want {
				t.Fatalf("shouldUseLegacyBcryptLogin() = %v, want %v", got, tt.want)
			}
		})
	}
}

//go:build tools

// Package tools pins build-time tooling so CI can run an exact, checksum-verified
// version instead of a mutable @latest reference (AGENT-P3-02).
package tools

import _ "github.com/securego/gosec/v2/cmd/gosec"

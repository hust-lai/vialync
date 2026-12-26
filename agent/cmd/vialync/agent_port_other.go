//go:build !linux

// agent_port_other.go Non-Linux: the agent's UDP-port recovery is a safe no-op. Precise /proc-based stale
// agent detection is Linux-only; elsewhere a port conflict surfaces as a clear error (change --tunnel or
// stop the conflicting process) instead of auto-killing anything (never blindly kill by port).
package main

func killStaleAgentByPort(_ string) bool { return false }

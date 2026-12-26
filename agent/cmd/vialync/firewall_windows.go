//go:build windows

package main

import (
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/log"
)

// firewallRuleName is a stable, namespaced rule name so repeated calls are idempotent (we delete any
// stale rule under the same name before re-adding, avoiding duplicates after an agent restart).
const firewallRuleName = "vialync-agent-udp"

// ensureInboundUDPFirewall opens an inbound UDP allow rule for the agent's data port. Without it, Windows
// Firewall silently drops inbound UDP (the firewall does not "ping-open" for UDP the way it auto-allows
// ICMP echo), so same-LAN and P2P direct connects handshake over UDP that never reaches the agent — the
// whole point of this fix. Best-effort: it requires admin; when the agent isn't elevated the rule simply
// is not added and the agent continues to start normally (it will just rely on relay fallback).
func ensureInboundUDPFirewall(tunnelAddr string) {
	host, portStr, err := net.SplitHostPort(tunnelAddr)
	if err != nil {
		log.Warn("firewall: skipping, bad tunnel addr", zap.String("tunnel", tunnelAddr), zap.Error(err))
		return
	}
	if host != "" && host != "0.0.0.0" && host != "::" {
		// Agent listens on a specific (non-wildcard) address; it is not meant to accept inbound from the LAN,
		// so no firewall change is needed.
		return
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		log.Warn("firewall: skipping, bad port", zap.String("tunnel", tunnelAddr), zap.Error(err))
		return
	}

	// Remove any previous rule under the same name first (idempotent). Ignore errors — the rule may not exist.
	_, _ = runNetsh("advfirewall", "firewall", "delete", "rule", "name="+firewallRuleName)

	addArgs := []string{
		"advfirewall", "firewall", "add", "rule",
		"name=" + firewallRuleName,
		"dir=in",
		"action=allow",
		"protocol=UDP",
		"localport=" + strconv.Itoa(port),
		"profile=any",
		"enable=yes",
	}
	// P2-46: scope the rule to THIS executable so only the vialync-agent binary can use the opened inbound
	// UDP port — a rogue process on the host cannot ride on a firewall hole meant for the agent. Best-effort:
	// if the path cannot be determined (unlikely), fall back to a program-unscoped rule rather than skipping.
	if exe, err := os.Executable(); err == nil && exe != "" {
		addArgs = append(addArgs, "program="+exe)
	} else if err != nil {
		log.Warn("firewall: os.Executable failed, adding rule without program scope", zap.Error(err))
	}
	out, err := runNetsh(addArgs...)
	if err != nil {
		log.Info("firewall: could not add inbound UDP rule (agent likely not elevated); same-LAN direct may fall back to relay",
			zap.Int("port", port), zap.Error(err), zap.String("out", strings.TrimSpace(out)))
		return
	}
	log.Info("firewall: inbound UDP allow rule configured", zap.Int("port", port))
}

// runNetsh shells out to the Windows advanced-firewall command. It uses exec so it works even when the
// process is not linked against the native firewall API, and is kept out of the hot path (called once at
// agent start).
func runNetsh(args ...string) (string, error) {
	cmd := exec.Command("netsh", args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

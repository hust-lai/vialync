//go:build !windows

package main

// ensureInboundUDPFirewall is a no-op on non-Windows platforms. Linux (iptables/nftables) and macOS
// do not drop unsolicited inbound UDP by default the way Windows Firewall does, so same-LAN/P2P direct
// connects already reach the agent without any firewall rule.
func ensureInboundUDPFirewall(tunnelAddr string) {}

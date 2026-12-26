// Package nat provides NAT traversal functionality: a STUN client and reflexive-address retrieval.
//
// The STUN server list includes several domestic and international servers, tried in order. In production,
// a self-hosted STUN (built into the Control Plane) should be preferred; third parties are only a backup.
package nat

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/pion/stun/v3"
)

// DefaultSTUNServers is the default STUN server list (domestic first). It is used only as a fallback;
// a self-hosted STUN (DefaultSelfSTUNServers) is always tried first when one is set.
var DefaultSTUNServers = []string{
	"stun.miwifi.com:3478",    // Xiaomi (domestic)
	"stun.qq.com:3478",        // Tencent (domestic)
	"stun.l.google.com:19302", // Google (international)
}

// DefaultSelfSTUNServers lists self-hosted STUN servers (e.g. the deployment's own STUN co-located with the
// Control Plane). Deployers override it at build time via -ldflags to keep reflexive-address discovery
// entirely on their own infrastructure and only fall back to third parties when self-hosting is absent:
//
//	-ldflags "-X 'github.com/hust-lai/vialync/core/nat.DefaultSelfSTUNServers=stun.mydomain:3478'"
//
// The pattern mirrors DefaultControlPlaneCandidates (config.go). Empty = no self-hosted STUN = use the
// public DefaultSTUNServers list.
var DefaultSelfSTUNServers = []string{}

// stunCandidates returns, in priority order, the STUN servers to try: self-hosted first, then the public
// defaults. When a configured candidate set is passed in via GetReflexiveAddress the caller's set wins.
func stunCandidates(servers []string) []string {
	if len(servers) > 0 {
		return servers // explicit caller-provided order takes precedence
	}
	if len(DefaultSelfSTUNServers) == 0 {
		return DefaultSTUNServers
	}
	out := make([]string, 0, len(DefaultSelfSTUNServers)+len(DefaultSTUNServers))
	out = append(out, DefaultSelfSTUNServers...)
	out = append(out, DefaultSTUNServers...)
	return out
}

// GetReflexiveAddress queries the STUN server for this machine's public reflexive address.
// It tries the STUN servers in servers in order (self-hosted first when servers is empty), returning on
// the first success. When servers is empty, DefaultSelfSTUNServers then DefaultSTUNServers are used.
func GetReflexiveAddress(ctx context.Context, servers []string) (net.Addr, error) {
	servers = stunCandidates(servers)

	var lastErr error
	for _, server := range servers {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}

		// Use a fresh connection each time (ephemeral port); its port is not guaranteed to match the
		// subsequent QUIC port.
		addr, err := querySTUNWithContext(ctx, server, nil)
		if err == nil {
			return addr, nil
		}
		lastErr = fmt.Errorf("%s: %w", server, err)
	}
	return nil, fmt.Errorf("all STUN servers failed, last error: %w", lastErr)
}

// GetReflexiveAddressWithConn queries the reflexive address using an existing UDP connection.
// Key point: the port the reflexive address corresponds to is conn's port; the later QUIC hole punch uses
// the same conn, so the NAT port mapping stays consistent.
func GetReflexiveAddressWithConn(ctx context.Context, conn net.PacketConn, servers []string) (net.Addr, error) {
	servers = stunCandidates(servers)

	var lastErr error
	for _, server := range servers {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}

		addr, err := querySTUNWithContext(ctx, server, conn)
		if err == nil {
			return addr, nil
		}
		lastErr = fmt.Errorf("%s: %w", server, err)
	}
	return nil, fmt.Errorf("all STUN servers failed, last error: %w", lastErr)
}

// querySTUN sends a Binding Request to a single STUN server.
// When conn is nil, a temporary connection is created (its port is not guaranteed to match the later
// QUIC port). When conn is non-nil, the existing connection is used (guaranteeing a consistent port, for
// the P2P hole-punch scenario).
func querySTUN(server string, conn net.PacketConn) (net.Addr, error) {
	return querySTUNWithContext(context.Background(), server, conn)
}

// querySTUNWithContext is querySTUN with a caller context and bounded retries: a single lost/stray packet no
// longer fails the whole candidate, and cancellation from the caller stops further attempts (P3).
func querySTUNWithContext(ctx context.Context, server string, conn net.PacketConn) (net.Addr, error) {
	serverAddr, err := net.ResolveUDPAddr("udp", server)
	if err != nil {
		return nil, fmt.Errorf("resolve: %w", err)
	}

	ownConn := false
	if conn == nil {
		conn, err = net.ListenUDP("udp", &net.UDPAddr{Port: 0})
		if err != nil {
			return nil, fmt.Errorf("listen: %w", err)
		}
		ownConn = true
	}
	defer func() {
		if ownConn {
			conn.Close()
		} else {
			conn.SetDeadline(time.Time{})
		}
	}()

	const (
		attempts      = 3
		attemptWindow = 2 * time.Second
	)
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		msg := stun.MustBuild(stun.TransactionID, stun.BindingRequest)
		tx := msg.TransactionID
		if _, werr := conn.WriteTo(msg.Raw, serverAddr); werr != nil {
			lastErr = fmt.Errorf("write: %w", werr)
			continue
		}
		deadline := time.Now().Add(attemptWindow)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		_ = conn.SetDeadline(deadline)

		buf := make([]byte, 1500)
		for {
			n, src, rerr := conn.ReadFrom(buf)
			if rerr != nil {
				lastErr = fmt.Errorf("read: %w", rerr)
				break // next attempt
			}
			// P1-R2: the response must come from the STUN server we asked; unrelated/stray packets are ignored
			// so one injected packet cannot fail an otherwise healthy probe.
			if src == nil || src.String() != serverAddr.String() {
				continue
			}
			resp := &stun.Message{Raw: buf[:n]}
			if resp.Decode() != nil || resp.TransactionID != tx || resp.Type != stun.BindingSuccess {
				continue
			}
			var xorAddr stun.XORMappedAddress
			if err := xorAddr.GetFrom(resp); err != nil {
				var mappedAddr stun.MappedAddress
				if err := mappedAddr.GetFrom(resp); err != nil {
					lastErr = fmt.Errorf("extract address: %w", err)
					break
				}
				return &net.UDPAddr{IP: mappedAddr.IP, Port: mappedAddr.Port}, nil
			}
			return &net.UDPAddr{IP: xorAddr.IP, Port: xorAddr.Port}, nil
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no STUN response")
	}
	return nil, lastErr
}

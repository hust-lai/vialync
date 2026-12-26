// NAT type detection (RFC 5780 + two-server port comparison fallback).
//
// Used by `vialync doctor` for diagnosis: determine the local NAT behavior, assess the P2P hole-punch
// success rate, and help the user understand why a direct connection failed and whether an encrypted
// relay is needed.
package nat

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/pion/stun/v3"
)

// NATType describes the detected NAT behavior (a user-friendly description).
type NATType string

const (
	// NATUnknown cannot be determined (e.g. the server does not support full probing).
	NATUnknown NATType = "unknown"
	// NATBlocked UDP is blocked or the public STUN server is unreachable.
	NATBlocked NATType = "udp blocked"
	// NATOpen direct public connection (no NAT).
	NATOpen NATType = "open (no NAT)"
	// NATFullCone Full Cone NAT.
	NATFullCone NATType = "full cone"
	// NATRestrCone Restricted Cone NAT.
	NATRestrCone NATType = "restricted cone"
	// NATPortRestr Port Restricted Cone NAT.
	NATPortRestr NATType = "port restricted cone"
	// NATCone cone NAT (only confirms a stable port mapping, cannot subdivide).
	NATCone NATType = "cone"
	// NATSymmetric Symmetric NAT (port varies with destination, hole punching is hard).
	NATSymmetric NATType = "symmetric"
)

// DetectNAT detects the local NAT type.
// Prefers the full RFC 5780 probe (requires a STUN server supporting OTHER-ADDRESS and CHANGE-REQUEST,
// e.g. stun.l.google.com); when the server does not support it, falls back to "two-server port
// comparison" (send STUN from the same socket to two different IPs and compare whether the reflected
// port changes), which can only distinguish cone vs symmetric.
// When servers is empty, DefaultSTUNServers is used.
func DetectNAT(ctx context.Context, servers []string) (NATType, error) {
	if len(servers) == 0 {
		servers = DefaultSTUNServers
	}
	if len(servers) == 0 {
		return NATUnknown, errors.New("no STUN servers")
	}

	// Try the full RFC 5780 probe on the first server first
	if t, err := detectRFC5780(ctx, servers[0]); err == nil {
		return t, nil
	}

	return detectTwoServer(ctx, servers)
}

// stunRoundTrip sends a STUN message and reads the response (within timeout).
func stunRoundTrip(ctx context.Context, conn *net.UDPConn, msg *stun.Message, addr *net.UDPAddr, timeout time.Duration) (*stun.Message, error) {
	// Honor the caller's deadline: a cancelled ctx must stop the probe instead of waiting out the fixed timeout.
	if d, ok := ctx.Deadline(); ok {
		if until := time.Until(d); until < timeout {
			timeout = until
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	_ = msg.NewTransactionID()
	if _, err := conn.WriteTo(msg.Raw, addr); err != nil {
		return nil, err
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 1500)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		return nil, err
	}
	resp := &stun.Message{Raw: buf[:n]}
	if err := resp.Decode(); err != nil {
		return nil, err
	}
	if resp.Type != stun.BindingSuccess {
		return nil, fmt.Errorf("unexpected response type: %s", resp.Type)
	}
	return resp, nil
}

// xorAddrOf extracts the XOR-MAPPED-ADDRESS from a STUN response.
func xorAddrOf(resp *stun.Message) (*net.UDPAddr, error) {
	var xor stun.XORMappedAddress
	if err := xor.GetFrom(resp); err != nil {
		return nil, err
	}
	return &net.UDPAddr{IP: xor.IP, Port: xor.Port}, nil
}

// reflectingLocalAddr reports whether addr is one of this host's interface addresses on the given source port
// (used to detect direct public connectivity: no NAT rewrote either the IP or the port). Bound sockets on all
// interfaces report 0.0.0.0:port as LocalAddr, so the reflected address is matched against the interface set.
func reflectingLocalAddr(addr *net.UDPAddr, srcPort int) bool {
	if addr == nil {
		return false
	}
	if addr.Port != srcPort {
		return false
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		// compare as 4-byte if both are IPv4 to avoid ::ffff: mapping mismatches
		if ip4 := ipNet.IP.To4(); ip4 != nil {
			if addr.IP.To4() != nil && ip4.Equal(addr.IP.To4()) {
				return true
			}
		} else if ipNet.IP.Equal(addr.IP) {
			return true
		}
	}
	return false
}

// otherAddrOf extracts OTHER-ADDRESS (an RFC 5780 support indicator).
func otherAddrOf(resp *stun.Message) (*net.UDPAddr, error) {
	var oa stun.OtherAddress
	if err := oa.GetFrom(resp); err != nil {
		return nil, err
	}
	return &net.UDPAddr{IP: oa.IP, Port: oa.Port}, nil
}

// detectRFC5780 probes NAT behavior per RFC 5780.
// Modeled on pion/stun's stun-nat-behaviour implementation:
//   - Mapping behavior: send to OTHER-ADDRESS and see whether the reflected port changes (symmetric detection)
//   - Filtering behavior: CHANGE-REQUEST to switch IP/port to see whether it is allowed (full/restricted/port-restricted)
func detectRFC5780(ctx context.Context, server string) (NATType, error) {
	serverAddr, err := net.ResolveUDPAddr("udp4", server)
	if err != nil {
		return NATUnknown, err
	}
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return NATUnknown, err
	}
	defer conn.Close()
	const timeout = 3 * time.Second

	// Test I: a normal Binding Request → reflected address + OTHER-ADDRESS
	req := stun.MustBuild(stun.TransactionID, stun.BindingRequest)
	resp, err := stunRoundTrip(ctx, conn, req, serverAddr, timeout)
	if err != nil {
		return NATBlocked, fmt.Errorf("test I: %w", err)
	}
	addr1, err := xorAddrOf(resp)
	if err != nil {
		return NATUnknown, fmt.Errorf("test I xor addr: %w", err)
	}
	otherAddr, err := otherAddrOf(resp)
	if err != nil {
		// The server does not support RFC 5780
		return NATUnknown, errors.New("server does not support RFC 5780")
	}

	// P2-5: the reflected address == a local interface address AND the reflected port == the bound source port
	// → direct public connection (no NAT). We cannot just compare to conn.LocalAddr().String() because binding
	// "udp4" on all interfaces yields 0.0.0.0:port, which never equals the public reflected address, so NATOpen
	// was never detected. Instead confirm the reflected IP is one of this host's interface addresses on the same
	// source port (direct connectivity means no NAT rewrote either).
	if reflectingLocalAddr(addr1, conn.LocalAddr().(*net.UDPAddr).Port) {
		return NATOpen, nil
	}

	// Test II: send to OTHER-ADDRESS's IP (port still the main server's port) to measure Mapping
	// Port varying with the destination IP → symmetric (hard to hole-punch)
	req2 := stun.MustBuild(stun.TransactionID, stun.BindingRequest)
	otherSamePort := &net.UDPAddr{IP: otherAddr.IP, Port: serverAddr.Port}
	resp2, err := stunRoundTrip(ctx, conn, req2, otherSamePort, timeout)
	if err != nil {
		return NATUnknown, fmt.Errorf("test II: %w", err)
	}
	addr2, err := xorAddrOf(resp2)
	if err != nil {
		return NATUnknown, fmt.Errorf("test II xor addr: %w", err)
	}
	if addr2.String() != addr1.String() {
		return NATSymmetric, nil
	}

	// Test III: CHANGE-REQUEST with IP+port both changed, measures Filtering
	// Received → Full Cone (any external address can send back)
	req3 := stun.MustBuild(stun.TransactionID, stun.BindingRequest)
	req3.Add(stun.AttrChangeRequest, []byte{0x00, 0x00, 0x00, 0x06}) // Change IP and Port
	if _, err := stunRoundTrip(ctx, conn, req3, serverAddr, timeout); err == nil {
		return NATFullCone, nil
	}

	// Test IV: CHANGE-REQUEST changing only the port, measures Address-Restricted vs Port-Restricted
	req4 := stun.MustBuild(stun.TransactionID, stun.BindingRequest)
	req4.Add(stun.AttrChangeRequest, []byte{0x00, 0x00, 0x00, 0x02}) // Change Port only
	if _, err := stunRoundTrip(ctx, conn, req4, serverAddr, timeout); err == nil {
		return NATRestrCone, nil
	}
	return NATPortRestr, nil
}

// detectTwoServer is a fallback: use the same socket (same local port) to send to two STUN servers with
// different IPs and compare whether the reflected port changes:
//   - ports match → the port mapping does not change with destination (cone)
//   - port changes → symmetric
func detectTwoServer(ctx context.Context, servers []string) (NATType, error) {
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return NATUnknown, err
	}
	defer conn.Close()

	const timeout = 3 * time.Second
	var mapped []*net.UDPAddr
	var seenIPs []string
	var lastErr error

	for _, s := range servers {
		select {
		case <-ctx.Done():
			return NATUnknown, ctx.Err()
		default:
		}

		serverAddr, err := net.ResolveUDPAddr("udp4", s)
		if err != nil {
			continue
		}
		if containsStr(seenIPs, serverAddr.IP.String()) {
			continue
		}

		req := stun.MustBuild(stun.TransactionID, stun.BindingRequest)
		resp, err := stunRoundTrip(ctx, conn, req, serverAddr, timeout)
		if err != nil {
			lastErr = err
			continue
		}
		a, err := xorAddrOf(resp)
		if err != nil {
			continue
		}
		mapped = append(mapped, a)
		seenIPs = append(seenIPs, serverAddr.IP.String())
		if len(mapped) >= 2 {
			break
		}
	}

	if len(mapped) == 0 {
		return NATBlocked, fmt.Errorf("all STUN servers unreachable, last error: %w", lastErr)
	}
	if len(mapped) == 1 {
		return NATUnknown, errors.New("only one STUN server reachable, cannot compare ports")
	}

	if mapped[0].Port != mapped[1].Port {
		return NATSymmetric, nil
	}
	return NATCone, nil
}

// containsStr reports whether the slice contains the given string.
func containsStr(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

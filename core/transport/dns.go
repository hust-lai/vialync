package transport

import (
	"context"
	"fmt"
	"net"
	"os"
	"sync"
	"time"
)

// dnsResolveTimeout bounds a single IPv4(A)-only hostname resolution before dialing. Go's default resolver
// (net/quic) waits for the FULL address set — A(IPv4) + AAAA(IPv6) — before proceeding, and on networks whose
// upstream DNS is slow/blocked (e.g. some mobile hotspots) the AAAA query can hang, dragging the whole
// `lookup host` past the dial budget even though the A record was available in milliseconds. We therefore
// resolve A-only ourselves under a short independent cap and dial the literal IP, so a hanging AAAA never
// stalls a connection. Overridable via VIALYNC_DNS_RESOLVE_TIMEOUT (Go duration, e.g. "1.5s"), mirroring the
// udpDialTimeout override pattern.
var dnsResolveTimeout = func() time.Duration {
	if v := os.Getenv("VIALYNC_DNS_RESOLVE_TIMEOUT"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return 4 * time.Second
}()

// dnsCache memorizes hostname → IP within this process so repeated dials (many control-plane front-ends,
// relay reconnects) do not re-resolve every time. Entries expire after dnsCacheTTL so a CP/relay changing its
// address is picked up instead of a long-lived daemon dialing the old IP forever (P2-14).
var dnsCache sync.Map // host (string) -> dnsCacheEntry

// dnsCacheTTL bounds how long a resolved address is reused.
const dnsCacheTTL = 5 * time.Minute

type dnsCacheEntry struct {
	ip      string
	expires time.Time
}

// resolveHostToDialAddr turns a "host:port" address into a "ip:port" address by resolving the host to an
// IPv4 literal, WITHOUT waiting on AAAA (which is what makes stock net/quic resolution flaky on slow-DNS
// networks). The returned address can be passed straight to quic.DialAddr / net.Dialer.DialContext and will
// not touch the resolver again.
//
// Rules:
//   - host already an IP literal, or addr malformed / port empty → returned unchanged (no DNS involved).
//   - host in the in-process cache → cache hit, no re-resolution.
//   - otherwise a bounded "ip4"-only lookup (own dnsResolveTimeout cap even when the outer ctx has a deadline,
//     so a dead resolver fails fast instead of eating the whole outer budget); if ip4 yields nothing, falls
//     back to "ip6" before giving up.
//   - resolution failure returns a clear "dns lookup <host>" error so the caller surfaces the REAL cause
//     instead of the generic "all front-ends unreachable".
func resolveHostToDialAddr(ctx context.Context, addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return addr, nil
	}
	// Already an IP literal (e.g. self-hosted relay "1.2.3.4:4243"): nothing to resolve.
	if net.ParseIP(host) != nil {
		return addr, nil
	}
	if cached, ok := dnsCache.Load(host); ok {
		if e, ok := cached.(dnsCacheEntry); ok && time.Now().Before(e.expires) {
			return net.JoinHostPort(e.ip, port), nil
		}
	}

	// Resolve A-only under an independent short cap, regardless of the outer ctx deadline.
	dctx := ctx
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		dctx, cancel = context.WithTimeout(ctx, dnsResolveTimeout)
		defer cancel()
	}
	ips, err := net.DefaultResolver.LookupIP(dctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		// No IPv4: try IPv6 before giving up (a dual-stack host with only AAAA reachable).
		if a6, e6 := net.DefaultResolver.LookupIP(dctx, "ip6", host); e6 == nil && len(a6) > 0 {
			ip := a6[0].String()
			dnsCache.Store(host, dnsCacheEntry{ip: ip, expires: time.Now().Add(dnsCacheTTL)})
			return net.JoinHostPort(ip, port), nil
		}
		if err == nil {
			err = &net.DNSError{Err: "no addresses", Name: host, IsNotFound: true}
		}
		return "", fmt.Errorf("dns lookup %s: %w", host, err)
	}
	ip := ips[0].String()
	dnsCache.Store(host, dnsCacheEntry{ip: ip, expires: time.Now().Add(dnsCacheTTL)})
	return net.JoinHostPort(ip, port), nil
}

package node

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// DefaultResolveTimeout bounds each peer endpoint lookup. Go's resolver
// can otherwise spend 15+ seconds retrying a name whose upstream server
// answers SERVFAIL, and sync must not stall on one peer's bad DNS.
const DefaultResolveTimeout = 3 * time.Second

// endpointResolver turns peer endpoints ("host:port") into UDP
// addresses. Lookups run concurrently, each with its own timeout, and the
// last good address per endpoint is remembered so a transient DNS outage
// doesn't strip a peer of a working endpoint.
type endpointResolver struct {
	timeout time.Duration
	lookup  func(ctx context.Context, host string) ([]netip.Addr, error)

	mu   sync.Mutex
	last map[string]*net.UDPAddr
}

func newEndpointResolver() *endpointResolver {
	return &endpointResolver{
		timeout: DefaultResolveTimeout,
		lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		last: make(map[string]*net.UDPAddr),
	}
}

// ResolveAll resolves every endpoint concurrently. It returns the
// addresses it has (fresh, or the last known good one) and the endpoints
// it could not resolve at all.
func (r *endpointResolver) ResolveAll(ctx context.Context, endpoints []string) (map[string]*net.UDPAddr, []string) {
	type result struct {
		ep   string
		addr *net.UDPAddr
		err  error
	}
	results := make(chan result, len(endpoints))
	for _, ep := range endpoints {
		go func(ep string) {
			addr, err := r.resolve(ctx, ep)
			results <- result{ep, addr, err}
		}(ep)
	}

	out := make(map[string]*net.UDPAddr, len(endpoints))
	var failed []string
	r.mu.Lock()
	defer r.mu.Unlock()
	for range endpoints {
		res := <-results
		switch {
		case res.err == nil:
			out[res.ep] = res.addr
			r.last[res.ep] = res.addr
		case r.last[res.ep] != nil:
			out[res.ep] = r.last[res.ep]
		default:
			failed = append(failed, res.ep)
		}
	}
	return out, failed
}

func (r *endpointResolver) resolve(ctx context.Context, endpoint string) (*net.UDPAddr, error) {
	if addr, ok := literalEndpoint(endpoint); ok {
		return addr, nil
	}
	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}

	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	addrs, err := r.lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no addresses for %q", host)
	}
	// Prefer IPv4: it is what LAN and most NAT setups actually route.
	pick := addrs[0]
	for _, a := range addrs {
		if a.Unmap().Is4() {
			pick = a
			break
		}
	}
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(pick.Unmap(), uint16(port))), nil
}

// literalEndpoint parses an "ip:port" endpoint without any DNS.
func literalEndpoint(endpoint string) (*net.UDPAddr, bool) {
	ap, err := netip.ParseAddrPort(endpoint)
	if err != nil {
		return nil, false
	}
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())), true
}

package node

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func fakeResolver(lookup func(ctx context.Context, host string) ([]netip.Addr, error)) *endpointResolver {
	r := newEndpointResolver()
	r.timeout = 100 * time.Millisecond
	r.lookup = lookup
	return r
}

func TestResolveAllLiteralNeedsNoDNS(t *testing.T) {
	r := fakeResolver(func(context.Context, string) ([]netip.Addr, error) {
		t.Fatal("literal ip:port must not hit DNS")
		return nil, nil
	})
	got, failed := r.ResolveAll(context.Background(), []string{"192.168.1.5:51820"})
	if len(failed) != 0 || got["192.168.1.5:51820"].String() != "192.168.1.5:51820" {
		t.Fatalf("got %v, failed %v", got, failed)
	}
}

func TestResolveAllTimesOutSlowLookups(t *testing.T) {
	r := fakeResolver(func(ctx context.Context, host string) ([]netip.Addr, error) {
		<-ctx.Done() // a hung upstream DNS server
		return nil, ctx.Err()
	})
	start := time.Now()
	_, failed := r.ResolveAll(context.Background(), []string{"a.example:1", "b.example:2", "c.example:3"})
	if len(failed) != 3 {
		t.Fatalf("want 3 failures, got %v", failed)
	}
	// Concurrent lookups: total time is about one timeout, not three.
	if el := time.Since(start); el > 250*time.Millisecond {
		t.Fatalf("lookups took %v; they should run concurrently and time out after ~100ms", el)
	}
}

func TestResolveAllKeepsLastGoodAddress(t *testing.T) {
	var broken atomic.Bool
	r := fakeResolver(func(ctx context.Context, host string) ([]netip.Addr, error) {
		if broken.Load() {
			return nil, errors.New("SERVFAIL")
		}
		return []netip.Addr{netip.MustParseAddr("10.1.2.3")}, nil
	})
	if got, _ := r.ResolveAll(context.Background(), []string{"peer.example:51820"}); got["peer.example:51820"] == nil {
		t.Fatal("first lookup should succeed")
	}
	broken.Store(true)
	got, failed := r.ResolveAll(context.Background(), []string{"peer.example:51820"})
	if len(failed) != 0 {
		t.Fatalf("a previously resolved endpoint must not count as failed: %v", failed)
	}
	if a := got["peer.example:51820"]; a == nil || a.String() != "10.1.2.3:51820" {
		t.Fatalf("want last good address 10.1.2.3:51820, got %v", a)
	}
}

func TestResolveAllPrefersIPv4(t *testing.T) {
	r := fakeResolver(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("10.0.0.9")}, nil
	})
	got, _ := r.ResolveAll(context.Background(), []string{"dual.example:51820"})
	if a := got["dual.example:51820"]; a == nil || a.String() != "10.0.0.9:51820" {
		t.Fatalf("want 10.0.0.9:51820, got %v", a)
	}
}

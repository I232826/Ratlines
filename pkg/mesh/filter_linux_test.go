//go:build linux

package mesh

import (
	"net"
	"testing"
)

func TestFilterKeyIgnoresOrder(t *testing.T) {
	a, b := net.ParseIP("10.44.0.1"), net.ParseIP("10.44.0.2")
	if filterKey([]net.IP{a, b}) != filterKey([]net.IP{b, a}) {
		t.Fatal("same set in different order must give the same key")
	}
	if filterKey([]net.IP{a}) == filterKey([]net.IP{a, b}) {
		t.Fatal("different sets must give different keys")
	}
	if filterKey(nil) != "" {
		t.Fatal("empty set must give the empty key")
	}
}

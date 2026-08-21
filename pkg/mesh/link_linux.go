//go:build linux

package mesh

import (
	"errors"
	"fmt"
	"net"
	"os"

	"github.com/vishvananda/netlink"
)

// DefaultMTU leaves room for the WireGuard header inside a 1500-byte
// path MTU.
const DefaultMTU = 1420

// Link manages the lifecycle of a WireGuard network interface: creating
// it, assigning the device's mesh address, and bringing it up. This
// requires CAP_NET_ADMIN (root, or a container run with --cap-add
// NET_ADMIN); the peer configuration itself lives in Configurator.
type Link struct {
	name string
}

// NewLink returns a handle to the named WireGuard interface. The
// interface need not exist yet — call Ensure to create it.
func NewLink(name string) *Link {
	return &Link{name: name}
}

// Name returns the interface name.
func (l *Link) Name() string { return l.name }

// Ensure creates the WireGuard interface if it does not already exist,
// assigns addr (a CIDR such as 10.44.0.2/24) to it, and brings it up.
// It is safe to call repeatedly.
func (l *Link) Ensure(addr string) error {
	link, err := netlink.LinkByName(l.name)
	if err != nil {
		var notFound netlink.LinkNotFoundError
		if !errors.As(err, &notFound) {
			return fmt.Errorf("mesh: look up link %q: %w", l.name, err)
		}
		attrs := netlink.NewLinkAttrs()
		attrs.Name = l.name
		attrs.MTU = DefaultMTU
		if err := netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: attrs}); err != nil {
			if os.IsPermission(err) {
				return fmt.Errorf("mesh: create link %q: %w (needs CAP_NET_ADMIN)", l.name, err)
			}
			return fmt.Errorf("mesh: create link %q: %w", l.name, err)
		}
		if link, err = netlink.LinkByName(l.name); err != nil {
			return fmt.Errorf("mesh: look up newly created link %q: %w", l.name, err)
		}
	}

	if addr != "" {
		if err := l.ensureAddr(link, addr); err != nil {
			return err
		}
	}

	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("mesh: bring up link %q: %w", l.name, err)
	}
	return nil
}

// ensureAddr adds addr to the link unless it is already present.
func (l *Link) ensureAddr(link netlink.Link, addr string) error {
	want, err := netlink.ParseAddr(addr)
	if err != nil {
		return fmt.Errorf("mesh: parse address %q: %w", addr, err)
	}

	existing, err := netlink.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		return fmt.Errorf("mesh: list addresses on %q: %w", l.name, err)
	}
	for _, e := range existing {
		if e.Equal(*want) {
			return nil
		}
	}

	if err := netlink.AddrAdd(link, want); err != nil && !os.IsExist(err) {
		return fmt.Errorf("mesh: add address %s to %q: %w", addr, l.name, err)
	}
	return nil
}

// Delete removes the interface. It is not an error if it is already gone.
func (l *Link) Delete() error {
	link, err := netlink.LinkByName(l.name)
	if err != nil {
		var notFound netlink.LinkNotFoundError
		if errors.As(err, &notFound) {
			return nil
		}
		return fmt.Errorf("mesh: look up link %q: %w", l.name, err)
	}
	if err := netlink.LinkDel(link); err != nil {
		return fmt.Errorf("mesh: delete link %q: %w", l.name, err)
	}
	return nil
}

// Exists reports whether the interface is present.
func (l *Link) Exists() bool {
	_, err := netlink.LinkByName(l.name)
	return err == nil
}

// Addrs returns the addresses currently assigned to the interface.
func (l *Link) Addrs() ([]net.IPNet, error) {
	link, err := netlink.LinkByName(l.name)
	if err != nil {
		return nil, fmt.Errorf("mesh: look up link %q: %w", l.name, err)
	}
	list, err := netlink.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		return nil, fmt.Errorf("mesh: list addresses on %q: %w", l.name, err)
	}
	out := make([]net.IPNet, 0, len(list))
	for _, a := range list {
		out = append(out, *a.IPNet)
	}
	return out, nil
}

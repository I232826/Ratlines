//go:build linux

package mesh

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"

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
	// Mode picks the WireGuard implementation: ModeAuto tries the
	// kernel module and falls back to wireguard-go, ModeKernel and
	// ModeUserspace force one.
	Mode string

	userspace *userspaceDevice
	// external is a device someone else set up (Android's VpnService
	// TUN); nothing to create, address or route here.
	external *TUNDevice
	// routes are the share routes SetRoutes installed.
	routes []netip.Prefix
	exitOn bool
	// Map: this network has its own local range on this device (another
	// network uses its addresses here); wireguard-go then swaps them at
	// the tunnel's edge.
	Map *NetMap
}

// SetRoutes routes exactly these prefixes into the interface (the shares
// this device uses), removing ones it added before that are gone. The
// system (Android's VpnService) does this itself for external devices.
func (l *Link) SetRoutes(want []netip.Prefix) error {
	if l.external != nil {
		return nil
	}
	link, err := netlink.LinkByName(l.name)
	if err != nil {
		return err
	}
	keep := map[netip.Prefix]bool{}
	var errs []string
	for _, p := range want {
		keep[p] = true
		r := netlink.Route{LinkIndex: link.Attrs().Index, Dst: &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}}
		if err := netlink.RouteReplace(&r); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", p, err))
		}
	}
	for _, p := range l.routes {
		if !keep[p] {
			r := netlink.Route{LinkIndex: link.Attrs().Index, Dst: &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}}
			_ = netlink.RouteDel(&r)
		}
	}
	l.routes = append(l.routes[:0], want...)
	if len(errs) > 0 {
		return fmt.Errorf("mesh: routes: %s", strings.Join(errs, "; "))
	}
	return nil
}

// WireGuard implementation modes for Link.Mode.
const (
	ModeAuto      = "auto"
	ModeKernel    = "kernel"
	ModeUserspace = "userspace"
)

// NewLink returns a handle to the named WireGuard interface. The
// interface need not exist yet — call Ensure to create it.
func NewLink(name string) *Link {
	return &Link{name: name, Mode: ModeAuto}
}

// Name returns the interface name.
func (l *Link) Name() string { return l.name }

// Userspace reports whether the interface is backed by in-process
// wireguard-go rather than the kernel module.
func (l *Link) Userspace() bool { return l.userspace != nil || l.external != nil }

// External reports a device someone else set up (Android's VpnService):
// routing, marks and the like are the system's business there.
func (l *Link) External() bool { return l.external != nil }

// Close stops an in-process wireguard-go device, if one is running.
// Kernel interfaces are left in place.
func (l *Link) Close() {
	if l.external != nil {
		l.external.Close()
		l.external = nil
		return
	}
	if l.userspace != nil {
		l.userspace.Close()
		l.userspace = nil
	}
}

// create makes the interface, using the kernel module or wireguard-go
// according to Mode.
func (l *Link) create() error {
	if l.Mode != ModeUserspace && l.Map == nil {
		attrs := netlink.NewLinkAttrs()
		attrs.Name = l.name
		attrs.MTU = DefaultMTU
		err := netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: attrs})
		if err == nil {
			return nil
		}
		if os.IsPermission(err) {
			return fmt.Errorf("mesh: create link %q: %w (needs CAP_NET_ADMIN)", l.name, err)
		}
		if l.Mode == ModeKernel {
			return fmt.Errorf("mesh: create kernel wireguard link %q: %w", l.name, err)
		}
		// Kernel has no WireGuard (EOPNOTSUPP or similar): fall back.
	}
	u, err := startUserspace(l.name, DefaultMTU, l.Map)
	if err != nil {
		return err
	}
	l.userspace = u
	return nil
}

// Ensure creates the WireGuard interface if it does not already exist,
// assigns addr (a CIDR such as 10.44.0.2/24) to it, and brings it up.
// It is safe to call repeatedly.
func (l *Link) Ensure(addr string) error {
	if l.external != nil {
		return nil
	}
	link, err := netlink.LinkByName(l.name)
	if err != nil {
		var notFound netlink.LinkNotFoundError
		if !errors.As(err, &notFound) {
			return fmt.Errorf("mesh: look up link %q: %w", l.name, err)
		}
		if err := l.create(); err != nil {
			return err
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
	if l.external != nil {
		l.Close()
		return nil
	}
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
	if l.external != nil {
		return true
	}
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

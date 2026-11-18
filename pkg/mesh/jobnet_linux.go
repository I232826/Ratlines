//go:build linux

package mesh

import (
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// JobNet is a sandbox's only way out (COMPUTE.md, bring your own egress):
// a WireGuard interface to the guest's own exit device. It is created in
// the host's namespace, so its encrypted packets travel over the mesh, and
// then moved into the sandbox's namespace, where it is the only interface
// besides loopback and holds the default route. There is no path from the
// sandbox to the host's own network or internet line.
type JobNet struct {
	// Name of the interface (at most 15 bytes), e.g. "rlj-1a2b3c".
	Name       string
	PrivateKey wgtypes.Key
	// Address is the sandbox's address (the guest's job-exit handout).
	Address netip.Addr
	// Peer is the guest's exit device: its WireGuard key and its mesh
	// address and port.
	Peer     wgtypes.Key
	Endpoint netip.AddrPort
	// MTU inside the mesh's own tunnel (default 1340).
	MTU int
}

// Attach gives the namespace at nsPath (e.g. /proc/PID/ns/net) the job's
// interface. It needs CAP_NET_ADMIN in the host's namespace.
func (j JobNet) Attach(nsPath string) error {
	if len(j.Name) == 0 || len(j.Name) > 15 {
		return fmt.Errorf("mesh: job interface name %q", j.Name)
	}
	if j.MTU == 0 {
		j.MTU = 1340
	}
	target, err := netns.GetFromPath(nsPath)
	if err != nil {
		return fmt.Errorf("mesh: job namespace %s: %w", nsPath, err)
	}
	defer target.Close()

	la := netlink.NewLinkAttrs()
	la.Name = j.Name
	la.MTU = j.MTU
	link := &netlink.Wireguard{LinkAttrs: la}
	if err := netlink.LinkAdd(link); err != nil {
		return fmt.Errorf("mesh: create %s: %w", j.Name, err)
	}
	cleanup := func() { _ = netlink.LinkDel(link) }

	wg, err := wgctrl.New()
	if err != nil {
		cleanup()
		return err
	}
	defer wg.Close()
	keep := 25 * time.Second
	_, all, _ := net.ParseCIDR("0.0.0.0/0")
	if err := wg.ConfigureDevice(j.Name, wgtypes.Config{
		PrivateKey:   &j.PrivateKey,
		ReplacePeers: true,
		Peers: []wgtypes.PeerConfig{{
			PublicKey:                   j.Peer,
			Endpoint:                    net.UDPAddrFromAddrPort(j.Endpoint),
			AllowedIPs:                  []net.IPNet{*all},
			PersistentKeepaliveInterval: &keep,
			ReplaceAllowedIPs:           true,
		}},
	}); err != nil {
		cleanup()
		return fmt.Errorf("mesh: configure %s: %w", j.Name, err)
	}
	// Into the sandbox. The UDP socket stays here, in the host namespace.
	if err := netlink.LinkSetNsFd(link, int(target)); err != nil {
		cleanup()
		return fmt.Errorf("mesh: move %s into the sandbox: %w", j.Name, err)
	}
	h, err := netlink.NewHandleAt(target)
	if err != nil {
		return err
	}
	defer h.Close()
	inside, err := h.LinkByName(j.Name)
	if err != nil {
		return err
	}
	fail := func(err error) error {
		_ = h.LinkDel(inside)
		return err
	}
	if lo, err := h.LinkByName("lo"); err == nil {
		_ = h.LinkSetUp(lo)
	}
	addr := &netlink.Addr{IPNet: &net.IPNet{IP: j.Address.AsSlice(), Mask: net.CIDRMask(32, 32)}}
	if err := h.AddrAdd(inside, addr); err != nil {
		return fail(fmt.Errorf("mesh: job address: %w", err))
	}
	if err := h.LinkSetUp(inside); err != nil {
		return fail(err)
	}
	if err := h.RouteAdd(&netlink.Route{LinkIndex: inside.Attrs().Index, Dst: all, Scope: netlink.SCOPE_LINK}); err != nil {
		return fail(fmt.Errorf("mesh: job route: %w", err))
	}
	return nil
}

// DetachJob removes a job's interface from the namespace at nsPath (it
// also goes away with the namespace).
func DetachJob(nsPath, name string) error {
	target, err := netns.GetFromPath(nsPath)
	if err != nil {
		return err
	}
	defer target.Close()
	h, err := netlink.NewHandleAt(target)
	if err != nil {
		return err
	}
	defer h.Close()
	l, err := h.LinkByName(name)
	if err != nil {
		return nil
	}
	return h.LinkDel(l)
}

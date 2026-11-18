//go:build linux

package mesh

import (
	"fmt"
	"net"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Exit routing, the way wg-quick does it: WireGuard marks its own packets
// with ExitMark; everything unmarked is looked up in ExitTable, whose
// default route is the mesh interface. More specific routes in the main
// table (the LAN, the mesh, share routes) still win, thanks to
// suppress_prefixlength 0. The agent's own sockets carry the mark too
// (pkg/netmark), so it reaches its coordinator directly.
//
// While an exit is chosen and it's unreachable, internet traffic stops
// rather than quietly leaving through the device's own connection.
const (
	ExitMark  = 0xca6c
	ExitTable = 51820
	exitPrio  = 32700
)

func (l *Link) exitRules() []*netlink.Rule {
	main := netlink.NewRule()
	main.Table = unix.RT_TABLE_MAIN
	main.SuppressPrefixlen = 0
	main.Priority = exitPrio - 1
	main.Family = unix.AF_INET

	toMesh := netlink.NewRule()
	toMesh.Table = ExitTable
	toMesh.Mark = ExitMark
	toMesh.Invert = true
	toMesh.Priority = exitPrio
	toMesh.Family = unix.AF_INET
	return []*netlink.Rule{main, toMesh}
}

// SetExit turns exit routing on or off.
func (l *Link) SetExit(on bool) error {
	if l.external != nil {
		return nil // Android: VpnService routes
	}
	link, err := netlink.LinkByName(l.name)
	if err != nil {
		return err
	}
	def := &netlink.Route{LinkIndex: link.Attrs().Index, Table: ExitTable, Dst: &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}}
	if !on {
		for _, r := range l.exitRules() {
			for netlink.RuleDel(r) == nil {
			}
		}
		_ = netlink.RouteDel(def)
		l.exitOn = false
		return nil
	}
	if err := netlink.RouteReplace(def); err != nil {
		return fmt.Errorf("mesh: exit route: %w", err)
	}
	if !l.exitOn {
		for _, r := range l.exitRules() {
			for netlink.RuleDel(r) == nil { // no duplicates from an earlier run
			}
			if err := netlink.RuleAdd(r); err != nil {
				return fmt.Errorf("mesh: exit rule: %w", err)
			}
		}
		l.exitOn = true
	}
	return nil
}

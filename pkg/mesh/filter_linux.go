//go:build linux

package mesh

import (
	"fmt"
	"net"
	"os/exec"
	"strings"
)

// Filter manages iptables rules on the mesh interface to enforce role
// directionality. A WireGuard tunnel exists whenever either side may
// reach the other (symmetric closure), but the role model is
// directional — guest→server doesn't mean server→guest. Without a
// filter, an established tunnel carries traffic in both directions.
//
// The filter works by maintaining a set of allowed source IPs on the
// INPUT chain for the mesh interface. Traffic from peers whose roles
// don't grant reaching this device is dropped.
type Filter struct {
	iface string
	chain string
}

// NewFilter creates a filter for the named WireGuard interface. The
// chain name is derived from the interface name to avoid collisions.
func NewFilter(iface string) *Filter {
	return &Filter{
		iface: iface,
		chain: "RATLINES-" + strings.ToUpper(iface),
	}
}

// Apply installs iptables rules allowing only the listed source IPs to
// send traffic into this device on the mesh interface. All other mesh
// traffic is dropped. Safe to call repeatedly — it flushes the chain
// before repopulating.
func (f *Filter) Apply(allowed []net.IP) error {
	if err := f.ensureChain(); err != nil {
		return err
	}
	if err := f.flush(); err != nil {
		return err
	}
	for _, ip := range allowed {
		if err := iptables("-A", f.chain, "-s", ip.String(), "-j", "ACCEPT"); err != nil {
			return fmt.Errorf("mesh: filter allow %s: %w", ip, err)
		}
	}
	if err := iptables("-A", f.chain, "-j", "DROP"); err != nil {
		return fmt.Errorf("mesh: filter default drop: %w", err)
	}
	return nil
}

// Delete removes the chain and its jump rule from INPUT.
func (f *Filter) Delete() error {
	_ = iptables("-D", "INPUT", "-i", f.iface, "-j", f.chain)
	_ = f.flush()
	_ = iptables("-X", f.chain)
	return nil
}

func (f *Filter) ensureChain() error {
	if err := iptables("-N", f.chain); err != nil {
		if !strings.Contains(err.Error(), "already exists") {
			return fmt.Errorf("mesh: create filter chain: %w", err)
		}
	}
	// Ensure a jump from INPUT to our chain for this interface. Check
	// first to avoid duplicates.
	if err := iptables("-C", "INPUT", "-i", f.iface, "-j", f.chain); err != nil {
		if err := iptables("-I", "INPUT", "-i", f.iface, "-j", f.chain); err != nil {
			return fmt.Errorf("mesh: insert filter jump: %w", err)
		}
	}
	return nil
}

func (f *Filter) flush() error {
	return iptables("-F", f.chain)
}

func iptables(args ...string) error {
	out, err := exec.Command("iptables", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("iptables %s: %s (%w)", strings.Join(args, " "), strings.TrimSpace(string(out)), err)
	}
	return nil
}

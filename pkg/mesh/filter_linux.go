//go:build linux

package mesh

import (
	"fmt"
	"net"
	"os/exec"
	"sort"
	"strings"
	"sync"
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

	applied bool   // the chain currently holds lastKey's rules
	lastKey string // filterKey of the last successfully applied set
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
// traffic is dropped. Safe to call repeatedly: if the allowed set is
// unchanged since the last successful Apply it does nothing, which
// spares slow devices a burst of iptables runs on every sync and avoids
// the brief fail-open window while the chain is flushed and refilled.
func (f *Filter) Apply(allowed []net.IP) error {
	key := filterKey(allowed)
	if f.applied && key == f.lastKey {
		return nil
	}
	f.applied = false
	if err := f.ensureChain(); err != nil {
		return err
	}
	if err := f.flush(); err != nil {
		return err
	}
	// Replies to connections this device opened are always allowed:
	// directionality is about who may *initiate*. Without this, a guest
	// (whom nobody may reach) couldn't receive answers from the server
	// it is allowed to reach.
	if err := iptables("-A", f.chain, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"); err != nil {
		return fmt.Errorf("mesh: filter allow established: %w", err)
	}
	for _, ip := range allowed {
		if err := iptables("-A", f.chain, "-s", ip.String(), "-j", "ACCEPT"); err != nil {
			return fmt.Errorf("mesh: filter allow %s: %w", ip, err)
		}
	}
	if err := iptables("-A", f.chain, "-j", "DROP"); err != nil {
		return fmt.Errorf("mesh: filter default drop: %w", err)
	}
	f.applied, f.lastKey = true, key
	return nil
}

// filterKey is an order-independent fingerprint of an allowed-source set.
func filterKey(allowed []net.IP) string {
	s := make([]string, len(allowed))
	for i, ip := range allowed {
		s[i] = ip.String()
	}
	sort.Strings(s)
	return strings.Join(s, ",")
}

// Delete removes the chain and its jump rule from INPUT.
func (f *Filter) Delete() error {
	f.applied = false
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

var (
	iptablesOnce sync.Once
	iptablesBin  = "iptables"
)

// iptablesCommand picks the iptables binary that actually works on this
// kernel. Modern distros ship the nftables-backed iptables by default,
// which fails on kernels without nf_tables (e.g. Android's 3.x kernels);
// there the legacy x_tables build is used instead.
func iptablesCommand() string {
	iptablesOnce.Do(func() {
		for _, bin := range []string{"iptables", "iptables-legacy"} {
			if exec.Command(bin, "-S", "INPUT").Run() == nil {
				iptablesBin = bin
				return
			}
		}
	})
	return iptablesBin
}

func iptables(args ...string) error {
	out, err := exec.Command(iptablesCommand(), args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("iptables %s: %s (%w)", strings.Join(args, " "), strings.TrimSpace(string(out)), err)
	}
	return nil
}

// iptablesOutput runs iptables and returns its output.
func iptablesOutput(args ...string) (string, error) {
	out, err := exec.Command(iptablesCommand(), args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("iptables %s: %s (%w)", strings.Join(args, " "), strings.TrimSpace(string(out)), err)
	}
	return string(out), nil
}

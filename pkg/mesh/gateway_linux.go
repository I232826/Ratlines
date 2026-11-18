//go:build linux

package mesh

import (
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"sync"

	"ratlines/pkg/roles"
)

// Gateway forwards from the mesh to the things this device shares
// (roles.Netshare): exactly the shared targets, from exactly the devices
// allowed to use them, and nothing else. It is the "drop everything else"
// end of netshare: a device using a share reaches that NAS port, never the
// rest of the LAN, the gateway's other services, or — unless this device
// has opted in to being an exit — the internet.
//
//	nat PREROUTING  → RL-NS-PRE:  share address → real target (DNAT)
//	filter FORWARD  → RL-NS-FWD:  allowed source → target, else DROP
//	nat POSTROUTING → RL-NS-POST: masquerade towards the target, so the
//	                              NAS needs no route back into the mesh
type Gateway struct {
	iface string
	// AllowExit is this device's own consent to forward to the internet.
	// Without it, exit shares naming this device are ignored: an admin
	// can't make someone's connection an exit.
	AllowExit bool

	mu         sync.Mutex
	lastKey    string
	installed  bool
	prevFwd    string // ip_forward before we changed it
	changedFwd bool
	usage      map[string]int64 // byte counters per source, last read
}

// NewGateway handles shares for the mesh interface iface.
func NewGateway(iface string) *Gateway { return &Gateway{iface: iface} }

const (
	nsAcct = "RL-NS-ACCT" // per-user byte counters, both directions
	nsFwd  = "RL-NS-FWD"
	nsPre  = "RL-NS-PRE"
	nsPost = "RL-NS-POST"
)

// meshSources is where mesh traffic comes from (devices and, later,
// handed-out configs).
const meshSources = "10.44.0.0/16"

// privateNets are never reachable through an exit: an exit shares the
// internet, not its LAN.
var privateNets = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8"}

// Apply installs the rules for shares (those whose Via is this device),
// each usable by the given source addresses.
func (g *Gateway) Apply(shares []roles.Netshare, users map[string][]net.IP) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	var active []roles.Netshare
	for _, s := range shares {
		if s.Kind == roles.ShareExit && !g.AllowExit {
			continue
		}
		if len(users[s.Name]) > 0 {
			active = append(active, s)
		}
	}
	if len(active) == 0 {
		if g.installed {
			return g.remove()
		}
		return nil
	}
	key := gatewayKey(active, users, g.AllowExit)
	if g.installed && key == g.lastKey {
		return nil
	}
	if err := g.enableForwarding(); err != nil {
		return err
	}
	if err := g.ensureChains(); err != nil {
		return err
	}
	for _, c := range [][]string{{"-t", "filter", "-F", nsAcct}, {"-t", "filter", "-F", nsFwd}, {"-t", "nat", "-F", nsPre}, {"-t", "nat", "-F", nsPost}} {
		if err := iptables(c...); err != nil {
			return err
		}
	}
	fwd := func(args ...string) error { return iptables(append([]string{"-t", "filter", "-A", nsFwd}, args...)...) }
	pre := func(args ...string) error { return iptables(append([]string{"-t", "nat", "-A", nsPre}, args...)...) }
	post := func(args ...string) error { return iptables(append([]string{"-t", "nat", "-A", nsPost}, args...)...) }

	// Accounting first: a rule with no target only counts. Every packet
	// a user sends (-s) or receives (-d) through the shares is seen here,
	// not just the first of each connection.
	acct := map[string]bool{}
	for _, s := range active {
		for _, src := range users[s.Name] {
			acct[src.String()] = true
		}
	}
	for ip := range acct {
		if err := iptables("-t", "filter", "-A", nsAcct, "-s", ip); err != nil {
			return err
		}
		if err := iptables("-t", "filter", "-A", nsAcct, "-d", ip); err != nil {
			return err
		}
	}
	if err := fwd("-j", nsAcct); err != nil {
		return err
	}
	if err := fwd("-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"); err != nil {
		return err
	}
	// Shares first, exits last: an exit's "no private nets" must not
	// swallow a subnet share.
	sort.SliceStable(active, func(i, j int) bool { return active[i].Kind != roles.ShareExit && active[j].Kind == roles.ShareExit })
	for _, s := range active {
		srcs := users[s.Name]
		switch s.Kind {
		case roles.ShareHost, roles.SharePort:
			target, addr := s.Target, s.ShareAddress().String()
			for _, m := range portMatches(s) {
				if err := pre(append(append([]string{"-i", g.iface, "-d", addr}, m...), "-j", "DNAT", "--to-destination", target)...); err != nil {
					return err
				}
				for _, src := range srcs {
					if err := fwd(append(append([]string{"-i", g.iface, "-s", src.String(), "-d", target}, m...), "-j", "ACCEPT")...); err != nil {
						return err
					}
				}
			}
			if err := post("-s", meshSources, "-d", target, "-j", "MASQUERADE"); err != nil {
				return err
			}
		case roles.ShareSubnet:
			for _, src := range srcs {
				if err := fwd("-i", g.iface, "-s", src.String(), "-d", s.Target, "-j", "ACCEPT"); err != nil {
					return err
				}
			}
			if err := post("-s", meshSources, "-d", s.Target, "-j", "MASQUERADE"); err != nil {
				return err
			}
		case roles.ShareExit:
			for _, src := range srcs {
				for _, pn := range privateNets {
					if err := fwd("-i", g.iface, "-s", src.String(), "-d", pn, "-j", "DROP"); err != nil {
						return err
					}
				}
				if err := fwd("-i", g.iface, "-s", src.String(), "!", "-o", g.iface, "-j", "ACCEPT"); err != nil {
					return err
				}
			}
			if err := post("-s", meshSources, "!", "-o", g.iface, "-j", "MASQUERADE"); err != nil {
				return err
			}
		}
	}
	// Nothing else crosses between the mesh and anything else.
	if err := fwd("-i", g.iface, "-j", "DROP"); err != nil {
		return err
	}
	if err := fwd("-o", g.iface, "-j", "DROP"); err != nil {
		return err
	}
	g.lastKey, g.installed = key, true
	return nil
}

// portMatches is the iptables match per protocol and port range (one
// empty match for a host share: everything).
func portMatches(s roles.Netshare) [][]string {
	if s.Kind != roles.SharePort {
		return [][]string{{}}
	}
	prs, _ := s.PortRanges()
	var out [][]string
	for _, pr := range prs {
		ports := fmt.Sprint(pr.From)
		if pr.To != pr.From {
			ports = fmt.Sprintf("%d:%d", pr.From, pr.To)
		}
		protos := []string{"tcp", "udp"}
		if pr.Proto != "" {
			protos = []string{pr.Proto}
		}
		for _, p := range protos {
			out = append(out, []string{"-p", p, "--dport", ports})
		}
	}
	return out
}

func gatewayKey(shares []roles.Netshare, users map[string][]net.IP, exit bool) string {
	var b strings.Builder
	fmt.Fprint(&b, exit)
	for _, s := range shares {
		fmt.Fprintf(&b, "|%s %s %s %s %v %s:", s.Name, s.Kind, s.Target, s.ShareAddress(), s.Ports, strings.Join(s.For, ","))
		ips := make([]string, 0, len(users[s.Name]))
		for _, ip := range users[s.Name] {
			ips = append(ips, ip.String())
		}
		sort.Strings(ips)
		b.WriteString(strings.Join(ips, ","))
	}
	return b.String()
}

func (g *Gateway) ensureChains() error {
	for _, c := range [][2]string{{"filter", nsAcct}, {"filter", nsFwd}, {"nat", nsPre}, {"nat", nsPost}} {
		if iptables("-t", c[0], "-S", c[1]) != nil {
			if err := iptables("-t", c[0], "-N", c[1]); err != nil {
				return err
			}
		}
	}
	jumps := [][]string{
		{"-t", "filter", "FORWARD", "-i", g.iface, "-j", nsFwd},
		{"-t", "filter", "FORWARD", "-o", g.iface, "-j", nsFwd},
		{"-t", "nat", "PREROUTING", "-i", g.iface, "-j", nsPre},
		{"-t", "nat", "POSTROUTING", "-j", nsPost},
	}
	for _, j := range jumps {
		check := append([]string{j[0], j[1], "-C"}, j[2:]...)
		if iptables(check...) != nil {
			ins := append([]string{j[0], j[1], "-I"}, j[2:]...)
			if err := iptables(ins...); err != nil {
				return err
			}
		}
	}
	return nil
}

// Delete removes every rule and restores forwarding as it was.
func (g *Gateway) Delete() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.remove()
}

func (g *Gateway) remove() error {
	for _, j := range [][]string{
		{"-t", "filter", "-D", "FORWARD", "-i", g.iface, "-j", nsFwd},
		{"-t", "filter", "-D", "FORWARD", "-o", g.iface, "-j", nsFwd},
		{"-t", "nat", "-D", "PREROUTING", "-i", g.iface, "-j", nsPre},
		{"-t", "nat", "-D", "POSTROUTING", "-j", nsPost},
	} {
		for iptables(j...) == nil { // remove duplicates too
		}
	}
	for _, c := range [][2]string{{"filter", nsFwd}, {"filter", nsAcct}, {"nat", nsPre}, {"nat", nsPost}} {
		_ = iptables("-t", c[0], "-F", c[1])
	}
	for _, c := range [][2]string{{"filter", nsFwd}, {"filter", nsAcct}, {"nat", nsPre}, {"nat", nsPost}} {
		_ = iptables("-t", c[0], "-X", c[1])
	}
	if g.changedFwd {
		_ = os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte(g.prevFwd), 0o644)
		g.changedFwd = false
	}
	g.installed, g.lastKey = false, ""
	return nil
}

func (g *Gateway) enableForwarding() error {
	cur, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil {
		return fmt.Errorf("mesh: read ip_forward: %w", err)
	}
	if strings.TrimSpace(string(cur)) == "1" {
		return nil
	}
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644); err != nil {
		return fmt.Errorf("mesh: enable ip_forward (needed to share): %w", err)
	}
	g.prevFwd, g.changedFwd = strings.TrimSpace(string(cur)), true
	return nil
}

// Usage reports the bytes each user moved through the shares (sent and
// received) since the previous call, from the accounting chain's
// counters.
func (g *Gateway) Usage() map[string]int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := map[string]int64{}
	if !g.installed {
		return out
	}
	raw, err := iptablesOutput("-t", "filter", "-L", nsAcct, "-nvx")
	if err != nil {
		return out
	}
	now := map[string]int64{}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		// pkts bytes [no target] prot opt in out source destination
		if len(f) < 8 {
			continue
		}
		var b int64
		if _, err := fmt.Sscan(f[1], &b); err != nil {
			continue
		}
		src, dst := f[len(f)-2], f[len(f)-1]
		switch {
		case src != "0.0.0.0/0":
			now[src] += b
		case dst != "0.0.0.0/0":
			now[dst] += b
		}
	}
	// The counters start at zero when the rules are made (by us), so the
	// first read counts everything since.
	for src, b := range now {
		if d := b - g.usage[src]; d > 0 {
			out[src] = d
		} else if d < 0 { // rules were rebuilt: counters restarted
			out[src] = b
		}
	}
	g.usage = now
	return out
}

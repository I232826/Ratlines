package mesh

import (
	"fmt"
	"net"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// DefaultPersistentKeepalive is sent to peers periodically to keep NAT
// mappings open, since mesh peers may be behind NATs on either side.
const DefaultPersistentKeepalive = 25 * time.Second

// Peer describes one other device this device should be able to reach
// directly over WireGuard. Endpoint may be nil for a peer whose current
// address isn't known yet (e.g. resolved later via the p2p/coordination
// layer); AllowedIPs is the set of addresses routed through this peer,
// as resolved by the roles package for this device's view of the mesh.
type Peer struct {
	PublicKey  wgtypes.Key
	Endpoint   *net.UDPAddr
	AllowedIPs []net.IPNet
	// DialIn: a handed-out config that only ever dials in (no device to
	// reach, so nothing to relay to).
	DialIn bool
	// Quiet: nothing is sent to it without need (no keepalive), so being
	// on doesn't show.
	Quiet bool
	// Move: go to Endpoint even from a session that works elsewhere (it's
	// on the same network; WireGuard finds its way back if it isn't
	// reached there).
	Move bool
}

// DeviceConfig is the desired state of this device's local WireGuard
// interface: its own key, listen port, and the peers it should have
// tunnels to.
type DeviceConfig struct {
	InterfaceName string
	PrivateKey    wgtypes.Key
	ListenPort    int
	Peers         []Peer
	// FwMark, if set, marks WireGuard's own packets (exit routing).
	FwMark int
}

// BuildWGConfig converts a DeviceConfig into the wgctrl config type used
// to actually program the kernel/userspace WireGuard device. It performs
// no I/O and no privileged operations, so it's safe to unit test without
// root or a real network interface.
func BuildWGConfig(cfg DeviceConfig) (wgtypes.Config, error) {
	if cfg.InterfaceName == "" {
		return wgtypes.Config{}, fmt.Errorf("mesh: interface name is required")
	}

	peerConfigs := make([]wgtypes.PeerConfig, 0, len(cfg.Peers))
	for i, p := range cfg.Peers {
		if p.PublicKey == (wgtypes.Key{}) {
			return wgtypes.Config{}, fmt.Errorf("mesh: peer %d: public key is required", i)
		}
		if len(p.AllowedIPs) == 0 {
			return wgtypes.Config{}, fmt.Errorf("mesh: peer %d: at least one allowed IP is required", i)
		}
		keepalive := DefaultPersistentKeepalive
		if p.Quiet {
			keepalive = 0
		}
		peerConfigs = append(peerConfigs, wgtypes.PeerConfig{
			PublicKey:                   p.PublicKey,
			Endpoint:                    p.Endpoint,
			AllowedIPs:                  p.AllowedIPs,
			PersistentKeepaliveInterval: &keepalive,
			ReplaceAllowedIPs:           true,
		})
	}

	listenPort := cfg.ListenPort
	// Peers are updated in place rather than replaced wholesale:
	// ReplacePeers would delete every peer on each sync, dropping live
	// sessions and any endpoint learned from incoming traffic (which is
	// the only endpoint a NAT-bound peer has). Stale peers are removed
	// explicitly by PrunePeers instead.
	var fwmark *int
	if cfg.FwMark != 0 {
		fwmark = &cfg.FwMark
	}
	return wgtypes.Config{
		FirewallMark: fwmark,
		PrivateKey:   &cfg.PrivateKey,
		ListenPort:   &listenPort,
		Peers:        peerConfigs,
	}, nil
}

// SameListenPort leaves the port out when the device listens on it
// already: setting it makes wireguard-go close its socket and open a new
// one, which fails ("address already in use") while a send still holds
// the old one, and then the device has no socket at all until the next
// sync.
func SameListenPort(cfg *wgtypes.Config, current int) {
	if cfg.ListenPort != nil && *cfg.ListenPort == current && current != 0 {
		cfg.ListenPort = nil
	}
}

// LiveSessionWindow is how recent a peer's last handshake must be for
// its session to count as live. WireGuard rekeys every 2 minutes on an
// active tunnel (and persistent keepalive keeps it active), so a live
// peer always has a handshake within roughly this window.
const LiveSessionWindow = 3 * time.Minute

// KeepLiveEndpoints leaves the endpoint of every peer with a live
// session untouched (nil Endpoint means "don't change" to WireGuard).
// WireGuard updates a peer's endpoint to wherever authenticated packets
// actually arrive from ("roaming"), which is the only correct address
// for a peer behind a NAT that remapped its port. Re-applying the
// coordinator's guess on every sync would clobber it.
func KeepLiveEndpoints(cfg *wgtypes.Config, current []wgtypes.Peer, now time.Time, move map[wgtypes.Key]bool) {
	live := make(map[wgtypes.Key]bool, len(current))
	for _, p := range current {
		if !p.LastHandshakeTime.IsZero() && now.Sub(p.LastHandshakeTime) < LiveSessionWindow && p.Endpoint != nil {
			live[p.PublicKey] = true
		}
	}
	for i := range cfg.Peers {
		if live[cfg.Peers[i].PublicKey] && !move[cfg.Peers[i].PublicKey] {
			cfg.Peers[i].Endpoint = nil
		}
	}
}

// Moving are cfg's peers that go to their endpoint whatever session they
// have.
func (cfg DeviceConfig) Moving() map[wgtypes.Key]bool {
	out := map[wgtypes.Key]bool{}
	for _, p := range cfg.Peers {
		if p.Move {
			out[p.PublicKey] = true
		}
	}
	return out
}

// PrunePeers adds a removal entry to cfg for every peer currently on the
// device that cfg no longer lists, so peers dropped from network state
// (revoked, deleted, or out of role scope) lose their tunnel.
func PrunePeers(cfg *wgtypes.Config, current []wgtypes.Key) {
	want := make(map[wgtypes.Key]bool, len(cfg.Peers))
	for _, p := range cfg.Peers {
		want[p.PublicKey] = true
	}
	for _, k := range current {
		if !want[k] {
			cfg.Peers = append(cfg.Peers, wgtypes.PeerConfig{PublicKey: k, Remove: true})
		}
	}
}

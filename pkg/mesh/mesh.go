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
}

// DeviceConfig is the desired state of this device's local WireGuard
// interface: its own key, listen port, and the peers it should have
// tunnels to.
type DeviceConfig struct {
	InterfaceName string
	PrivateKey    wgtypes.Key
	ListenPort    int
	Peers         []Peer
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
	return wgtypes.Config{
		PrivateKey: &cfg.PrivateKey,
		ListenPort: &listenPort,
		Peers:      peerConfigs,
	}, nil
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

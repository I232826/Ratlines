package mesh

import (
	"fmt"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Configurator applies a DeviceConfig to a real WireGuard interface.
// Implementations require an already-existing network interface (e.g.
// created via `ip link add <name> type wireguard`, which needs root) and
// so are not exercised by unit tests — BuildWGConfig carries the testable
// logic.
type Configurator interface {
	Apply(cfg DeviceConfig) error
	// Peers reports the interface's current peers, with handshake times
	// and the endpoints WireGuard is actually using.
	Peers(iface string) ([]wgtypes.Peer, error)
	Close() error
}

// wgctrlConfigurator is the real Configurator, backed by wgctrl-go.
type wgctrlConfigurator struct {
	client *wgctrl.Client
}

// NewConfigurator opens a wgctrl client for configuring WireGuard
// interfaces on this host. Requires the privileges wgctrl itself needs
// (typically root, or CAP_NET_ADMIN on Linux).
func NewConfigurator() (Configurator, error) {
	client, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("mesh: open wgctrl client: %w", err)
	}
	return &wgctrlConfigurator{client: client}, nil
}

func (c *wgctrlConfigurator) Apply(cfg DeviceConfig) error {
	wgCfg, err := BuildWGConfig(cfg)
	if err != nil {
		return err
	}
	dev, err := c.client.Device(cfg.InterfaceName)
	if err != nil {
		return fmt.Errorf("mesh: read device %q: %w", cfg.InterfaceName, err)
	}
	current := make([]wgtypes.Key, len(dev.Peers))
	for i, p := range dev.Peers {
		current[i] = p.PublicKey
	}
	SameListenPort(&wgCfg, dev.ListenPort)
	KeepLiveEndpoints(&wgCfg, dev.Peers, time.Now(), cfg.Moving())
	PrunePeers(&wgCfg, current)
	if err := c.client.ConfigureDevice(cfg.InterfaceName, wgCfg); err != nil {
		return fmt.Errorf("mesh: configure device %q: %w", cfg.InterfaceName, err)
	}
	return nil
}

func (c *wgctrlConfigurator) Peers(iface string) ([]wgtypes.Peer, error) {
	dev, err := c.client.Device(iface)
	if err != nil {
		return nil, err
	}
	return dev.Peers, nil
}

func (c *wgctrlConfigurator) Close() error {
	return c.client.Close()
}

//go:build linux

package mesh

import (
	"fmt"
	"os"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// TUNDevice is wireguard-go running on a TUN device the caller already
// has — on Android, the one VpnService hands the app, with its address
// and routes set by the system. It brings its own Link, Configurator
// (in-process, no UAPI socket) and packet filter for the node.
type TUNDevice struct {
	dev    *device.Device
	filter *TUNFilter
}

// NewTUNDeviceFromFD runs wireguard-go on an open TUN file descriptor.
func NewTUNDeviceFromFD(fd int) (*TUNDevice, error) {
	t, _, err := tun.CreateUnmonitoredTUNFromFD(fd)
	if err != nil {
		return nil, fmt.Errorf("mesh: tun from fd: %w", err)
	}
	return NewTUNDevice(t)
}

// NewTUNDevice runs wireguard-go on t.
func NewTUNDevice(t tun.Device) (*TUNDevice, error) {
	f := NewTUNFilter()
	logger := device.NewLogger(device.LogLevelError, "wireguard-go: ")
	dev := device.NewDevice(&filteredTUN{Device: t, f: f}, conn.NewDefaultBind(), logger)
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("mesh: bring up wireguard-go: %w", err)
	}
	return &TUNDevice{dev: dev, filter: f}, nil
}

// Link is the node's handle on this device. Ensure does nothing (the
// system configured the interface); Delete and Close stop wireguard-go.
func (d *TUNDevice) Link(name string) *Link { return &Link{name: name, external: d} }

// Configurator configures this device in-process.
func (d *TUNDevice) Configurator() Configurator { return uapiConfigurator{d.dev} }

// Filter is the device's userspace packet filter.
func (d *TUNDevice) Filter() *TUNFilter { return d.filter }

// Close stops wireguard-go and closes the TUN.
func (d *TUNDevice) Close() { d.dev.Close() }

// filteredTUN passes packets through the TUNFilter: reads are what this
// device sends (opening flows), writes what the mesh delivers to it.
type filteredTUN struct {
	tun.Device
	f *TUNFilter
}

func (t *filteredTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := t.Device.Read(bufs, sizes, offset)
	for i := 0; i < n; i++ {
		t.f.Outbound(bufs[i][offset : offset+sizes[i]])
	}
	return n, err
}

func (t *filteredTUN) Write(bufs [][]byte, offset int) (int, error) {
	keep := bufs[:0:0]
	for _, b := range bufs {
		if t.f.Inbound(b[offset:]) {
			keep = append(keep, b)
		}
	}
	if len(keep) == 0 {
		return len(bufs), nil
	}
	if _, err := t.Device.Write(keep, offset); err != nil {
		return 0, err
	}
	return len(bufs), nil
}

func (t *filteredTUN) File() *os.File { return t.Device.File() }

type uapiConfigurator struct{ dev *device.Device }

func (c uapiConfigurator) Apply(cfg DeviceConfig) error {
	wgCfg, err := BuildWGConfig(cfg)
	if err != nil {
		return err
	}
	get, err := c.dev.IpcGet()
	if err != nil {
		return err
	}
	cur, err := uapiPeers(get)
	if err != nil {
		return err
	}
	SameListenPort(&wgCfg, uapiListenPort(get))
	keys := make([]wgtypes.Key, len(cur))
	for i, p := range cur {
		keys[i] = p.PublicKey
	}
	KeepLiveEndpoints(&wgCfg, cur, time.Now(), cfg.Moving())
	PrunePeers(&wgCfg, keys)
	if err := c.dev.IpcSet(uapiSet(wgCfg)); err != nil {
		return fmt.Errorf("mesh: configure wireguard-go: %w", err)
	}
	return nil
}

func (c uapiConfigurator) Peers(string) ([]wgtypes.Peer, error) {
	get, err := c.dev.IpcGet()
	if err != nil {
		return nil, err
	}
	return uapiPeers(get)
}

func (c uapiConfigurator) Close() error { return nil }

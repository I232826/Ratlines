//go:build linux

package mesh

import (
	"fmt"
	"net"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/ipc"
	"golang.zx2c4.com/wireguard/tun"
)

// userspaceDevice is an in-process wireguard-go device, used when the
// kernel has no WireGuard support (e.g. old Android kernels). It exposes
// the standard UAPI socket under /var/run/wireguard, so wgctrl — and
// therefore the Configurator — talks to it exactly like a kernel device.
//
// Its lifetime is tied to this process: the interface disappears when
// the agent exits.
type userspaceDevice struct {
	dev  *device.Device
	uapi net.Listener
}

func startUserspace(name string, mtu int, m *NetMap) (*userspaceDevice, error) {
	t, err := tun.CreateTUN(name, mtu)
	if err != nil {
		return nil, fmt.Errorf("mesh: create tun %q: %w", name, err)
	}
	realName, err := t.Name()
	if err != nil {
		t.Close()
		return nil, fmt.Errorf("mesh: read tun name: %w", err)
	}

	logger := device.NewLogger(device.LogLevelError, fmt.Sprintf("wireguard-go(%s): ", realName))
	var td tun.Device = t
	if m != nil && m.Valid() {
		td = &mappedTUN{Device: t, m: *m}
	}
	dev := device.NewDevice(td, conn.NewDefaultBind(), logger)

	uapiFile, err := ipc.UAPIOpen(realName)
	if err != nil {
		dev.Close()
		return nil, fmt.Errorf("mesh: open uapi socket for %q: %w", realName, err)
	}
	uapi, err := ipc.UAPIListen(realName, uapiFile)
	if err != nil {
		uapiFile.Close()
		dev.Close()
		return nil, fmt.Errorf("mesh: listen on uapi socket for %q: %w", realName, err)
	}
	go func() {
		for {
			c, err := uapi.Accept()
			if err != nil {
				return
			}
			go dev.IpcHandle(c)
		}
	}()

	if err := dev.Up(); err != nil {
		uapi.Close()
		dev.Close()
		return nil, fmt.Errorf("mesh: bring up wireguard-go device: %w", err)
	}
	return &userspaceDevice{dev: dev, uapi: uapi}, nil
}

func (u *userspaceDevice) Close() {
	u.uapi.Close()
	u.dev.Close()
}

// mappedTUN swaps a network's addresses for its local range on this
// device (NetMap): reads are what this device sends, writes what the
// network delivers.
type mappedTUN struct {
	tun.Device
	m NetMap
}

func (t *mappedTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := t.Device.Read(bufs, sizes, offset)
	for i := 0; i < n; i++ {
		t.m.Outbound(bufs[i][offset : offset+sizes[i]])
	}
	return n, err
}

func (t *mappedTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		t.m.Inbound(b[offset:])
	}
	return t.Device.Write(bufs, offset)
}

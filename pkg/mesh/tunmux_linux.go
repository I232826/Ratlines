//go:build linux

package mesh

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

// TUNMux shares one TUN device (Android's VpnService gives an app one)
// among several networks: packets this device sends go to the network
// whose local range holds their destination (the first network takes
// everything else), and every network writes back into the one TUN.
type TUNMux struct {
	real   tun.Device
	mu     sync.Mutex // writes to real
	ports  []*muxPort
	main   *muxPort
	closed chan struct{}
}

// NewTUNMux reads real and hands packets to the ports added before Run.
func NewTUNMux(real tun.Device) *TUNMux {
	return &TUNMux{real: real, closed: make(chan struct{})}
}

// Port is a TUN for one network: local is its range here (invalid: the
// first network, which gets whatever no other range holds).
func (m *TUNMux) Port(local netip.Prefix) tun.Device {
	p := &muxPort{m: m, local: local, in: make(chan []byte, 256), events: make(chan tun.Event, 1), done: make(chan struct{})}
	p.events <- tun.EventUp
	if !local.IsValid() {
		m.main = p
	} else {
		m.ports = append(m.ports, p)
	}
	return p
}

// Run moves packets from the TUN to the ports until it closes.
func (m *TUNMux) Run() {
	bs := m.real.BatchSize()
	bufs := make([][]byte, bs)
	sizes := make([]int, bs)
	for i := range bufs {
		bufs[i] = make([]byte, 65535)
	}
	for {
		n, err := m.real.Read(bufs, sizes, 0)
		if err != nil {
			close(m.closed)
			return
		}
		for i := 0; i < n; i++ {
			pkt := bufs[i][:sizes[i]]
			p := m.main
			if len(pkt) >= 20 && pkt[0]>>4 == 4 {
				dst := netip.AddrFrom4([4]byte(pkt[16:20]))
				for _, q := range m.ports {
					if q.local.Contains(dst) {
						p = q
						break
					}
				}
			}
			if p == nil {
				continue
			}
			select {
			case p.in <- append([]byte(nil), pkt...):
			default: // that network is behind: drop, like a full queue would
			}
		}
	}
}

type muxPort struct {
	m      *TUNMux
	local  netip.Prefix
	in     chan []byte
	events chan tun.Event
	once   sync.Once
	done   chan struct{} // closed: this network's WireGuard stopped
}

func (p *muxPort) File() *os.File { return nil }

func (p *muxPort) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case pkt := <-p.in:
		if len(bufs[0])-offset < len(pkt) {
			return 0, errors.New("tunmux: buffer too small")
		}
		sizes[0] = copy(bufs[0][offset:], pkt)
		return 1, nil
	case <-p.m.closed:
		return 0, os.ErrClosed
	case <-p.done:
		return 0, os.ErrClosed
	}
}

func (p *muxPort) Write(bufs [][]byte, offset int) (int, error) {
	p.m.mu.Lock()
	defer p.m.mu.Unlock()
	return p.m.real.Write(bufs, offset)
}

func (p *muxPort) MTU() (int, error) { return p.m.real.MTU() }
func (p *muxPort) Name() (string, error) {
	n, err := p.m.real.Name()
	return fmt.Sprintf("%s:%s", n, p.local), err
}
func (p *muxPort) Events() <-chan tun.Event { return p.events }
func (p *muxPort) BatchSize() int           { return 1 }

// Close stops this port; the first network's closes the TUN too (the
// others have stopped by then).
func (p *muxPort) Close() error {
	p.once.Do(func() { close(p.done) })
	if p == p.m.main {
		return p.m.real.Close()
	}
	return nil
}

// NewTUNDeviceMapped runs wireguard-go on t for a network with its own
// local range here: the filter sees local addresses, WireGuard the
// network's own.
func NewTUNDeviceMapped(t tun.Device, m NetMap) (*TUNDevice, error) {
	f := NewTUNFilter()
	logger := device.NewLogger(device.LogLevelError, "wireguard-go: ")
	dev := device.NewDevice(&mappedTUN{Device: &filteredTUN{Device: t, f: f}, m: m}, conn.NewDefaultBind(), logger)
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("mesh: bring up wireguard-go: %w", err)
	}
	return &TUNDevice{dev: dev, filter: f}, nil
}

// TUNFromFD is the TUN VpnService handed over, for a TUNMux.
func TUNFromFD(fd int) (tun.Device, error) {
	t, _, err := tun.CreateUnmonitoredTUNFromFD(fd)
	if err != nil {
		return nil, fmt.Errorf("mesh: tun from fd: %w", err)
	}
	return t, nil
}

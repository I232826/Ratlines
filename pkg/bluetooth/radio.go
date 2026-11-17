// Package bluetooth is a minimal byte-stream transport between nearby
// devices: what Ratlines gossips over when IP connectivity is gone.
//
// On Linux it uses Bluetooth Low Energy L2CAP channels straight from the
// kernel's Bluetooth stack (no pairing, no D-Bus). Peers are not
// discovered over the air: devices learn each other's Bluetooth
// addresses from the mesh while it works, and dial them directly when
// it doesn't. Security is not this package's job: callers run an
// authenticated, encrypted channel over the stream.
package bluetooth

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
)

// Radio is one device's Bluetooth endpoint.
type Radio interface {
	// Addr is the address other devices dial to reach this one.
	Addr() string
	// Listen accepts incoming connections.
	Listen() (net.Listener, error)
	// Dial connects to another device's Addr.
	Dial(ctx context.Context, addr string) (net.Conn, error)
}

// ErrNoAdapter means there's no usable Bluetooth adapter.
var ErrNoAdapter = errors.New("no Bluetooth adapter that is up")

// Open picks a radio from a -bluetooth setting:
//
//	"off" or ""      none (nil, nil)
//	"auto"           the first adapter that is up, or none (nil, nil)
//	"hci0", "hci1"…  that adapter (an error if it isn't there or isn't up)
//	"sim:DIR/NAME"   a simulated radio for tests: every sim radio with
//	                 the same DIR is in range of the others
func Open(spec string) (Radio, error) {
	switch {
	case spec == "" || spec == "off":
		return nil, nil
	case func() bool { _, ok := lookup(spec); return ok }():
		r, _ := lookup(spec)
		return r, nil
	case spec == "auto":
		r, err := openAdapter("")
		if errors.Is(err, ErrNoAdapter) {
			return nil, nil
		}
		return r, err
	case strings.HasPrefix(spec, "hci"):
		return openAdapter(spec)
	case strings.HasPrefix(spec, "sim:"):
		return OpenSim(strings.TrimPrefix(spec, "sim:"))
	}
	return nil, fmt.Errorf("-bluetooth wants off, auto, an adapter like hci0, or sim:DIR/NAME; got %q", spec)
}

// btAddr is a net.Addr for Bluetooth endpoints.
type btAddr string

func (a btAddr) Network() string { return "bluetooth" }
func (a btAddr) String() string  { return string(a) }

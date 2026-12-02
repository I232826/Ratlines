// Package coord defines how a node learns the state of the network:
// which devices exist, what roles they hold, and where to reach them.
//
// The Source interface is deliberately narrow so the backend can be
// swapped without touching the rest of the node — a static file for
// testing, a central HTTP coordinator for the self-hosted case, and
// (later) a libp2p + CRDT gossip backend for the fully decentralized
// case. See ARCHITECTURE.md section 3.
package coord

import (
	"context"
	"fmt"
	"github.com/I232826/Ratlines/pkg/cert"
	"net"
	"strings"
	"time"

	"github.com/I232826/Ratlines/pkg/roles"
)

// Device is one enrolled device as seen in the network state. Only
// public information appears here — private keys never leave the device
// that generated them, so they are never part of coordination state.
type Device struct {
	// Name is a human-readable device label, unique in the network.
	Name string `json:"name"`
	// PublicKey is the device's WireGuard public key, base64-encoded.
	PublicKey string `json:"public_key"`
	// MeshIP is the address this device holds inside the mesh.
	MeshIP string `json:"mesh_ip"`
	// MeetingPoint: others find the network through it (decentralized).
	MeetingPoint bool `json:"meeting_point,omitempty"`
	// Endpoint is the last known reachable host:port, if any. Empty
	// when unknown — the peer may still be reachable if it initiates,
	// or via NAT traversal once the p2p layer lands.
	Endpoint string `json:"endpoint,omitempty"`
	// LocalEndpoints are the device's own LAN host:port addresses. Peers
	// behind the same NAT (same public IP in Endpoint) use these instead
	// of Endpoint, since many routers don't hairpin traffic to their own
	// public address.
	LocalEndpoints []string `json:"local_endpoints,omitempty"`
	// LAN is where this device (the one asking) knows it to be on their
	// common network; it's nobody's word, so it isn't passed on.
	LAN string `json:"-"`
	// Roles this device holds; permissions are the union of them.
	Roles []string `json:"roles"`
	// EnrolledBy is the identity that enrolled this device through
	// login-based enrollment (e.g. "github:anyrat"); only it may
	// re-enroll the same name.
	EnrolledBy string `json:"enrolled_by,omitempty"`
	// Owner is who the device belongs to (a pseudonymous user ID) and the
	// username they chose: from the device's certificate.
	Owner     string `json:"owner,omitempty"`
	OwnerName string `json:"owner_name,omitempty"`
	// Mobile: a phone, tablet or laptop (from its certificate). It never
	// configures its owner's other machines.
	Mobile bool `json:"mobile,omitempty"`
	// Quiet: its owner doesn't show others whether it's on.
	Quiet bool `json:"quiet,omitempty"`
	// Network is the federated network a device belongs to (federation.go);
	// in views, local devices carry this network's name.
	Network string `json:"network,omitempty"`
	// OnionKey is the device's onion relay key (X25519, hex), when it
	// relays for the network's onion routing.
	OnionKey string `json:"onion_key,omitempty"`
	// Attested is the address servers of three verified people confirm
	// seeing this device at (attest.go); empty when unconfirmed.
	Attested string `json:"attested,omitempty"`
}

// Validate checks the device is well-formed enough to build config from.
func (d Device) Validate() error {
	if d.Name == "" {
		return fmt.Errorf("coord: device with empty name")
	}
	if d.PublicKey == "" {
		return fmt.Errorf("coord: device %q has no public key", d.Name)
	}
	if net.ParseIP(d.MeshIP) == nil {
		return fmt.Errorf("coord: device %q has invalid mesh IP %q", d.Name, d.MeshIP)
	}
	if d.Endpoint != "" {
		if _, _, err := net.SplitHostPort(d.Endpoint); err != nil {
			return fmt.Errorf("coord: device %q has invalid endpoint %q: %w", d.Name, d.Endpoint, err)
		}
	}
	return nil
}

// Network is the full coordination state: the role policy plus every
// device enrolled in the mesh.
//
// Note this is the *unfiltered* state. A node only ever receives the
// subset its own roles permit — see ARCHITECTURE.md section 4 on
// per-device filtered views. Filtering happens in Source
// implementations that serve other nodes, and again defensively when
// the node builds its peer view.
type Network struct {
	Policy  roles.Policy `json:"policy"`
	Devices []Device     `json:"devices"`
	// Revoked lists public keys that must not be trusted, regardless of
	// whether they still appear in Devices. See ARCHITECTURE.md §7.
	Revoked []string `json:"revoked,omitempty"`
	// Quarantined devices are cut off like revoked ones, but an admin can
	// restore them. The dead-man's switch quarantines a device that stops
	// checking in for longer than its role's heartbeat_grace.
	Quarantined []Quarantine `json:"quarantined,omitempty"`
	// Lost devices (lost.go): reported lost or stolen, and cut off.
	Lost []Lost `json:"lost,omitempty"`
	// OwnerCerts are owners' certificates, published by their main
	// devices; each device sees its own owner's (lost mode seals reports
	// to that key).
	OwnerCerts []cert.OwnerCert `json:"owner_certs,omitempty"`
	// Successions retire owner keys from lost devices (cert/succession.go);
	// everyone sees them.
	Successions []cert.Succession `json:"successions,omitempty"`
	// Alerts about lost devices (alerts.go).
	Alerts []Alert `json:"alerts,omitempty"`
	// Verification and co-ownership (verify.go).
	Verifications []Verification   `json:"verifications,omitempty"`
	Agreements    []AgreementEntry `json:"agreements,omitempty"`
	Openings      []Opening        `json:"openings,omitempty"`
	// Prepaid credits (credits.go).
	Credits []Credit `json:"credits,omitempty"`
	// Bookings of exclusive resources (resources.go). Kept by the
	// coordinator; devices see only the resulting Policy.Holds.
	Bookings []roles.Booking `json:"bookings,omitempty"`
	// Line is who waits for a turn at a resource (resources.go), in order.
	Line []LineEntry `json:"line,omitempty"`
}

// Quarantine records why and since when a device is cut off.
type Quarantine struct {
	PublicKey string    `json:"public_key"`
	Name      string    `json:"name"`
	Since     time.Time `json:"since"`
	Reason    string    `json:"reason"`
}

// Validate checks the network state is internally consistent.
func (n Network) Validate() error {
	if err := n.Policy.Validate(); err != nil {
		return err
	}
	seenName := make(map[string]bool, len(n.Devices))
	seenKey := make(map[string]bool, len(n.Devices))
	for _, d := range n.Devices {
		if err := d.Validate(); err != nil {
			return err
		}
		if seenName[d.Name] {
			return fmt.Errorf("coord: duplicate device name %q", d.Name)
		}
		if seenKey[d.PublicKey] {
			return fmt.Errorf("coord: duplicate public key on device %q", d.Name)
		}
		seenName[d.Name] = true
		seenKey[d.PublicKey] = true
		for _, r := range d.Roles {
			if _, ok := n.Policy.Lookup(r); !ok {
				return fmt.Errorf("coord: device %q holds undefined role %q", d.Name, r)
			}
		}
	}
	return nil
}

// IsRevoked reports whether a public key has been revoked.
func (n Network) IsQuarantined(publicKey string) bool {
	for _, q := range n.Quarantined {
		if strings.EqualFold(q.PublicKey, publicKey) {
			return true
		}
	}
	return false
}

// IsCutOff reports whether a key must get no tunnels: revoked or
// quarantined.
func (n Network) IsCutOff(publicKey string) bool {
	return n.IsRevoked(publicKey) || n.IsQuarantined(publicKey)
}

func (n Network) IsRevoked(publicKey string) bool {
	for _, k := range n.Revoked {
		if strings.EqualFold(k, publicKey) {
			return true
		}
	}
	return false
}

// Device returns the named device.
func (n Network) Device(name string) (Device, bool) {
	for _, d := range n.Devices {
		if d.Name == name {
			return d, true
		}
	}
	return Device{}, false
}

// Source provides network state to a node. Implementations may poll,
// stream, or read from disk; Fetch must return the current best-known
// state and is expected to be called repeatedly.
type Source interface {
	Fetch(ctx context.Context) (Network, error)
}

// LineEntry is someone waiting for a turn.
type LineEntry struct {
	Resource string    `json:"resource"`
	Owner    string    `json:"owner"`
	Class    string    `json:"class"`
	Since    time.Time `json:"since"`
}

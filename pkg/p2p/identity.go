// Package p2p provides the decentralized coordination layer: a libp2p
// host for peer discovery and NAT traversal, and a gossip-backed
// implementation of coord.Source so nodes can learn the network without
// a central server. See ARCHITECTURE.md section 3.
package p2p

import (
	"crypto/rand"
	"errors"
	"fmt"
	"github.com/I232826/Ratlines/pkg/secretfile"
	"os"
	"path/filepath"

	"github.com/libp2p/go-libp2p/core/crypto"
)

// hostKeyFile is the libp2p host key, stored alongside the device's
// WireGuard key. They are separate keys: WireGuard uses Curve25519 for
// the data plane, libp2p uses this Ed25519 key for its own transport
// security and peer identity. Both stay on the device.
const hostKeyFile = "p2p_host.key"

// LoadOrCreateHostKey returns this device's persistent libp2p identity,
// generating one on first use. A stable key means a node keeps the same
// peer ID across restarts, so peers can find it again.
func LoadOrCreateHostKey(dir string) (crypto.PrivKey, error) {
	path := filepath.Join(dir, hostKeyFile)

	raw, err := secretfile.Read(path)
	switch {
	case err == nil:
		key, err := crypto.UnmarshalPrivateKey(raw)
		if err != nil {
			return nil, fmt.Errorf("p2p: parse host key: %w", err)
		}
		return key, nil
	case !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("p2p: read host key: %w", err)
	}

	priv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("p2p: generate host key: %w", err)
	}
	out, err := crypto.MarshalPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("p2p: marshal host key: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("p2p: create state dir: %w", err)
	}
	if err := secretfile.Write(path, out, 0o600); err != nil {
		return nil, fmt.Errorf("p2p: write host key: %w", err)
	}
	return priv, nil
}

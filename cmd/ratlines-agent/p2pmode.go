package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"

	"ratlines/pkg/coord"
	"ratlines/pkg/identity"
	"ratlines/pkg/p2p"
	"ratlines/pkg/roles"
)

// p2pConfig is the local configuration for decentralized mode.
//
// Everything here is configured locally rather than learned from the
// network. That is deliberate for the policy in particular: the role
// policy decides who may reach whom, so accepting it from peers would
// let the network talk a node into a weaker one.
type p2pConfig struct {
	// NetworkKey is the shared hex private-network key. Every node in
	// the mesh must hold the same value; libp2p will not speak to hosts
	// that do not.
	NetworkKey string `json:"network_key"`
	// Bootstrap lists known peers to join through, as full multiaddrs
	// including the peer ID.
	Bootstrap []string `json:"bootstrap,omitempty"`
	// Listen overrides the libp2p listen addresses.
	Listen []string `json:"listen,omitempty"`
	// DHTServer makes this node serve DHT queries. Set on always-on
	// nodes with stable addresses.
	DHTServer bool `json:"dht_server,omitempty"`
	// MeshIP is this device's address inside the mesh.
	MeshIP string `json:"mesh_ip"`
	// Roles this device claims.
	Roles []string `json:"roles"`
	// Policy is the role definitions, shared by every node.
	Policy roles.Policy `json:"policy"`
}

func loadP2PConfig(path string) (p2pConfig, error) {
	var cfg p2pConfig
	raw, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read p2p config: %w", err)
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("parse p2p config %s: %w", path, err)
	}
	if cfg.NetworkKey == "" {
		return cfg, fmt.Errorf("p2p config: network_key is required")
	}
	if cfg.MeshIP == "" {
		return cfg, fmt.Errorf("p2p config: mesh_ip is required")
	}
	if err := cfg.Policy.Validate(); err != nil {
		return cfg, err
	}
	for _, r := range cfg.Roles {
		if _, ok := cfg.Policy.Lookup(r); !ok {
			return cfg, fmt.Errorf("p2p config: this device claims undefined role %q", r)
		}
	}
	return cfg, nil
}

// startP2P brings up the libp2p host and gossip layer, returning a
// coord.Source backed by the network rather than a central server.
func startP2P(
	ctx context.Context,
	cfg p2pConfig,
	deviceName, stateDir, advertise string,
	id *identity.Identity,
	logger *slog.Logger,
) (coord.Source, func() error, error) {
	host, err := p2p.NewNode(ctx, p2p.Config{
		StateDir:    stateDir,
		NetworkKey:  cfg.NetworkKey,
		ListenAddrs: cfg.Listen,
		Bootstrap:   cfg.Bootstrap,
		DHTServer:   cfg.DHTServer,
	}, logger)
	if err != nil {
		return nil, nil, err
	}

	for _, a := range host.Addrs() {
		logger.Info("p2p bootstrap address", "addr", a)
	}

	self := p2p.Record{
		Name:      deviceName,
		PublicKey: id.PublicKey.String(),
		MeshIP:    cfg.MeshIP,
		Endpoint:  advertise,
		Roles:     cfg.Roles,
	}

	gossip, err := p2p.NewGossip(ctx, host, self, cfg.Policy, logger)
	if err != nil {
		_ = host.Close()
		return nil, nil, err
	}

	closeAll := func() error {
		err := gossip.Close()
		if hostErr := host.Close(); err == nil {
			err = hostErr
		}
		return err
	}
	return gossip, closeAll, nil
}

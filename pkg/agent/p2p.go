package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/I232826/Ratlines/pkg/agentapi"
	"github.com/I232826/Ratlines/pkg/bluetooth"
	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/chat"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/identity"
	"github.com/I232826/Ratlines/pkg/p2p"
	"github.com/I232826/Ratlines/pkg/roles"
)

// P2PConfig is the local configuration for decentralized mode.
//
// Everything here is configured locally rather than learned from the
// network. That is deliberate for the policy in particular: the role
// policy decides who may reach whom, so accepting it from peers would
// let the network talk a node into a weaker one.
type P2PConfig struct {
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
	// Announce: public addresses forwarded to this device (libp2p
	// multiaddrs, e.g. /ip4/203.0.113.7/tcp/4001).
	Announce []string `json:"announce,omitempty"`
	// MeetingPoint: others find the network through this device (its
	// router forwards PublicPort, or the listen port, to it). It follows
	// its public address as it changes. Servers are by default.
	MeetingPoint *bool `json:"meeting_point,omitempty"`
	PublicPort   int   `json:"public_port,omitempty"`
	// MeshIP is this device's address inside the mesh.
	MeshIP string `json:"mesh_ip"`
	// Roles this device claims.
	Roles []string `json:"roles"`
	// Policy is the role definitions, shared by every node.
	Policy roles.Policy `json:"policy"`
	// TrustAnchors are hex-encoded Ed25519 public keys of owners trusted
	// to sign device certificates. Local config — never gossiped.
	TrustAnchors []string `json:"trust_anchors"`
	// CertFile is the path to this device's certificate (JSON), signed
	// by one of the trust anchors.
	CertFile string `json:"cert_file,omitempty"`
	// Private, if set: this is this owner's private network. Only their
	// devices count here; nobody is invited.
	Private string `json:"private,omitempty"`
}

// Anchors is the trust set the network's certificates are checked with.
func (c P2PConfig) Anchors() (cert.TrustAnchors, error) {
	if c.Private == "" {
		return cert.NewTrustAnchors(c.TrustAnchors)
	}
	if len(c.TrustAnchors) != 1 {
		return cert.TrustAnchors{}, fmt.Errorf("p2p config: a private network has one root")
	}
	return cert.PrivateAnchors(c.TrustAnchors[0], c.Private)
}

func LoadP2PConfig(path string) (P2PConfig, error) {
	var cfg P2PConfig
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
	if len(cfg.TrustAnchors) == 0 {
		return cfg, fmt.Errorf("p2p config: trust_anchors is required (list of owner signing pubkeys)")
	}
	return cfg, nil
}

// StartP2P brings up the libp2p host and gossip layer, returning a
// coord.Source backed by the network rather than a central server.
func StartP2P(
	ctx context.Context,
	cfg P2PConfig,
	deviceName, stateDir, iface, advertise, btSpec string,
	id *identity.Identity,
	logger *slog.Logger,
) (coord.Source, func() error, *P2PRuntime, error) {
	host, err := p2p.NewNode(ctx, p2p.Config{
		StateDir:     stateDir,
		NetworkKey:   cfg.NetworkKey,
		ListenAddrs:  cfg.Listen,
		Bootstrap:    cfg.Bootstrap,
		DHTServer:    cfg.DHTServer || cfg.IsMeetingPoint(),
		Announce:     cfg.Announce,
		MeetingPoint: cfg.IsMeetingPoint(),
		PublicPort:   cfg.PublicPort,
	}, logger)
	if err != nil {
		return nil, nil, nil, err
	}

	for _, a := range host.Addrs() {
		logger.Info("p2p bootstrap address", "addr", a)
	}

	// Load or create this device's Ed25519 signing identity.
	signer, err := cert.LoadOrCreateSigningIdentity(stateDir)
	if err != nil {
		_ = host.Close()
		return nil, nil, nil, fmt.Errorf("signing identity: %w", err)
	}
	logger.Info("signing key", "pubkey", signer.PublicKeyHex())

	// Build trust anchors from the locally-configured owner keys.
	anchors, err := cfg.Anchors()
	if err != nil {
		_ = host.Close()
		return nil, nil, nil, err
	}

	// Load the device certificate.
	certPath := cfg.CertFile
	if certPath == "" {
		certPath = stateDir + "/device.cert"
	}
	var deviceCert cert.Certificate
	certRaw, err := os.ReadFile(certPath)
	if err != nil {
		_ = host.Close()
		return nil, nil, nil, fmt.Errorf("read device certificate %s: %w (use -sign-cert to create one)", certPath, err)
	}
	if err := json.Unmarshal(certRaw, &deviceCert); err != nil {
		_ = host.Close()
		return nil, nil, nil, fmt.Errorf("parse device certificate: %w", err)
	}
	if err := deviceCert.Verify(anchors); err != nil {
		_ = host.Close()
		return nil, nil, nil, fmt.Errorf("device certificate is not valid: %w", err)
	}
	if deviceCert.Expired() {
		_ = host.Close()
		return nil, nil, nil, fmt.Errorf("device certificate has expired — run -sign-cert or -renew-cert to get a new one")
	}
	if deviceCert.ExpiresWithin(7 * 24 * time.Hour) {
		logger.Warn("device certificate expires soon — consider renewing",
			"expires_at", time.Unix(deviceCert.ExpiresAt, 0).UTC())
	}

	self := p2p.Record{
		Name:      deviceName,
		PublicKey: id.PublicKey.String(),
		MeshIP:    cfg.MeshIP,
		Endpoint:  advertise,
		Roles:     cfg.Roles,
		// Always-on nodes relay WireGuard for members behind hard NATs.
		Relay:        cfg.DHTServer || cfg.IsMeetingPoint(),
		MeetingPoint: cfg.IsMeetingPoint(),
	}

	gc := p2p.GossipConfig{
		DeviceCert: deviceCert,
		Signer:     signer,
		Anchors:    anchors,
		StateFile:  filepath.Join(stateDir, "devices.json"),
	}
	gossip, err := p2p.NewGossip(ctx, host, self, cfg.Policy, gc, logger)
	if err != nil {
		_ = host.Close()
		return nil, nil, nil, err
	}

	// Chat: this node's replica, synced directly with peers, and the
	// local API the -chat CLI talks to.
	store, err := chat.NewStore(chat.Validator{Anchors: anchors, Policy: cfg.Policy}, filepath.Join(stateDir, "chat.json"))
	if err != nil {
		_ = gossip.Close()
		_ = host.Close()
		return nil, nil, nil, err
	}
	// Room encryption: room keys are wrapped to members' WireGuard keys.
	store.SetIdentity(id.PrivateKey)
	chatSync := p2p.NewChatSync(ctx, host, store, p2p.ChatSyncConfig{
		Self:       chat.SelfMember(deviceName, id.PrivateKey, deviceCert.Roles),
		Members:    gossip.ChatMembers,
		DeviceCert: deviceCert,
		Signer:     signer,
		Anchors:    anchors,
		Policy:     cfg.Policy,
		Revoked:    gossip.IsCutOff,
	}, logger)
	// The network's inventory: a replica of its own, kept and encrypted as
	// chat is.
	inv, err := chat.NewStore(chat.Validator{Anchors: anchors, Policy: cfg.Policy, NoDelete: true}, filepath.Join(stateDir, "inventory.json"))
	if err != nil {
		_ = gossip.Close()
		_ = host.Close()
		return nil, nil, nil, err
	}
	inv.SetIdentity(id.PrivateKey)
	invSync := p2p.NewChatSync(ctx, host, inv, p2p.ChatSyncConfig{
		Self:       chat.SelfMember(deviceName, id.PrivateKey, deviceCert.Roles),
		Members:    gossip.ChatMembers,
		DeviceCert: deviceCert,
		Signer:     signer,
		Anchors:    anchors,
		Policy:     cfg.Policy,
		Revoked:    gossip.IsCutOff,
		Protocol:   p2p.InventoryProtocol,
	}, logger)
	go gossip.RunWatchdog(ctx, 0)
	logger.Info("chat ready", "ops", store.Len())

	// Bluetooth: keep gossiping with devices in range when IP is gone.
	var bt *p2p.BTSync
	if radio, err := bluetooth.Open(btSpec); err != nil {
		logger.Warn("bluetooth gossip off", "err", err)
	} else if radio != nil {
		if bt, err = p2p.StartBluetooth(ctx, host, gossip, chatSync, radio, 0, logger); err != nil {
			logger.Warn("bluetooth gossip off", "err", err)
		}
	}
	// The agent API (built once the node exists) serves these.
	rt := &P2PRuntime{
		Peer:      &coord.PeerSigner{Cert: deviceCert, Signer: signer},
		Anchors:   anchors,
		Node:      host,
		Config:    cfg,
		gossip:    gossip,
		bt:        bt,
		inventory: &Inventory{store: inv, sync: invSync, self: chat.ViewerFor(cfg.Policy, deviceCert.Roles), owner: deviceCert.Owner, name: deviceCert.OwnerName},
		chat:      p2pChat{store: store, sync: chatSync, self: chat.ViewerFor(cfg.Policy, deviceCert.Roles), revoked: gossip.IsCutOff, name: deviceCert.Name, owner: deviceCert.Owner},
	}

	closeAll := func() error {
		err := gossip.Close()
		if hostErr := host.Close(); err == nil {
			err = hostErr
		}
		return err
	}
	return gossip, closeAll, rt, nil
}

// P2PRuntime is what decentralized mode hands to the agent API.
type P2PRuntime struct {
	// Peer signs as this device for other devices' APIs.
	Peer *coord.PeerSigner
	// Anchors are the network's trust anchors.
	Anchors cert.TrustAnchors
	// Node is the libp2p host; Config what it was started with.
	Node   *p2p.Node
	Config P2PConfig
	gossip *p2p.Gossip
	bt     *p2p.BTSync
	chat   p2pChat
	// inventory is the network's list of things.
	inventory *Inventory
}

// Gossip is the decentralized device directory.
func (r *P2PRuntime) Gossip() *p2p.Gossip { return r.gossip }

// Bluetooth is Bluetooth gossip, or nil when it's off.
func (r *P2PRuntime) Bluetooth() *p2p.BTSync { return r.bt }

// Chat is this node's chat.
func (r *P2PRuntime) Chat() agentapi.Chat { return r.chat }

// MeshRange is where networks keep their devices' addresses.
const MeshRange = "10.44.0.0/16"

// IsMeetingPoint: set explicitly, or by default every server (a device
// with the server role).
func (c P2PConfig) IsMeetingPoint() bool {
	if c.MeetingPoint != nil {
		return *c.MeetingPoint
	}
	return slices.Contains(c.Roles, "server")
}

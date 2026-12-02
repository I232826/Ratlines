package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/I232826/Ratlines/pkg/agent"
	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/identity"
	"github.com/I232826/Ratlines/pkg/p2p"
	"github.com/I232826/Ratlines/pkg/roles"
	"github.com/I232826/Ratlines/pkg/vault"
)

// defaultPolicy is what a new network starts with: everyone's devices
// reach everyone's (members), servers reach members too. Everything else
// (who may use what) is decided by each machine's owner, on the machine.
func defaultPolicy() roles.Policy {
	return roles.Policy{Roles: []roles.Role{
		{Name: "member", Rules: []roles.Rule{{To: []string{"member", "server"}}}, Capabilities: []roles.Capability{roles.CapChatPost}, Channels: []string{"*"}},
		{Name: "server", Rules: []roles.Rule{{To: []string{"member", "server"}}}, Capabilities: []roles.Capability{roles.CapChatPost, roles.CapStorageNode}, Channels: []string{"*"}},
	}}
}

// runStartNetwork makes a new network without a coordinator, with this
// device as its first: the network's key and its root (kept here, in
// network-anchor/), the owner's identity, this device's certificate, and
// p2p.json. Others join by invites (any member makes them).
func runStartNetwork(name, ownerName, dir string) error {
	if name == "" {
		return errors.New("-start-network needs -name (what this device should be called)")
	}
	if ownerName == "" {
		return errors.New("-start-network needs -owner-name (your name in the network, not your real one)")
	}
	if err := cert.ValidOwnerName(ownerName); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, "p2p.json")); err == nil {
		return errors.New("this device is in a network already (p2p.json)")
	}
	if _, err := cert.LoadOwnerKey(dir); err == nil {
		return errors.New("this device carries an identity already")
	}
	ownerKey, err := cert.NewOwnerKey(dir)
	if err != nil {
		return err
	}
	if err := startNetwork(name, cert.Owner{ID: cert.UserOwnerID(ownerKey), Name: ownerName}, dir); err != nil {
		return err
	}
	fmt.Printf("A new network, with you as %s (%s) and this device as %q at 10.44.0.1.\n\nStart the agent with:\n\n    ratlines-agent -name %s -p2p-config %s\n\nThen invite people (and add your own devices) from the app's Identity page.\n",
		ownerName, cert.OwnerNumber(cert.UserOwnerID(ownerKey)), name, name, filepath.Join(dir, "p2p.json"))
	return nil
}

// runStartPrivate makes a new identity in dir with its private network,
// this device its first (-setup start and invite).
func runStartPrivate(name, ownerName, dir string) error {
	if err := cert.ValidOwnerName(ownerName); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, "p2p.json")); err == nil {
		return errors.New("this device is in a network already (p2p.json)")
	}
	if _, err := cert.LoadOwnerKey(dir); err == nil {
		return errors.New("this device carries an identity already")
	}
	k, err := cert.NewOwnerKey(dir)
	if err != nil {
		return err
	}
	if _, err := vault.CloudKey(dir); err != nil {
		return err
	}
	return agent.NewPrivate(dir, name, cert.Owner{ID: cert.UserOwnerID(k), Name: ownerName}, agent.MobileChassis(), defaultPolicy())
}

// startNetwork makes a network for the owner key in dir.
func startNetwork(name string, owner cert.Owner, dir string) error {
	psk, err := p2p.GeneratePSK()
	if err != nil {
		return err
	}
	anchorDir := filepath.Join(dir, "network-anchor")
	anchor, err := cert.LoadOrCreateSigningIdentity(anchorDir)
	if err != nil {
		return err
	}
	ownerKey, err := cert.LoadOwnerKey(dir)
	if err != nil {
		return err
	}
	pol := defaultPolicy()
	oc, err := cert.SignOwnerCert(owner, ownerKey.PublicKeyHex(), []string{"member", "server"}, time.Time{}, anchor)
	if err != nil {
		return err
	}
	if err := cert.SaveOwnerCert(dir, oc); err != nil {
		return err
	}
	if _, err := vault.CloudKey(dir); err != nil {
		return err
	}
	id, err := identity.LoadOrCreate(dir)
	if err != nil {
		return err
	}
	signer, err := cert.LoadOrCreateSigningIdentity(dir)
	if err != nil {
		return err
	}
	c, err := signThisDevice(name, id.PublicKey.String(), signer.PublicKeyHex(), []string{"member"}, oc, ownerKey)
	if err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(c, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "device.cert"), raw, 0o600); err != nil {
		return err
	}
	cfg := map[string]any{"network_key": psk, "bootstrap": []string{}, "listen": []string{"/ip4/0.0.0.0/tcp/4001", "/ip6/::/tcp/4001"},
		"dht_server": true, "meeting_point": true, "mesh_ip": "10.44.0.1", "roles": []string{"member"}, "policy": pol, "trust_anchors": []string{anchor.PublicKeyHex()}}
	out, _ := json.MarshalIndent(cfg, "", "  ")
	p := filepath.Join(dir, "p2p.json")
	return os.WriteFile(p, out, 0o600)
}

package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/identity"
	"github.com/I232826/Ratlines/pkg/node"
	"github.com/I232826/Ratlines/pkg/p2p"
	"github.com/I232826/Ratlines/pkg/roles"
	"github.com/I232826/Ratlines/pkg/vault"
)

// Every identity has a private network: its own devices, nobody else.
// A new identity starts with it (cmd/ratlines-agent -setup); one from
// before gets it next to its first network: one of the owner's stationary
// machines makes it, the others, and the mobile devices, take it from
// there over the network they share.

// NetOffer is what a device needs to be in a network its owner is in: the
// private one, or one they take it with them into (take.go).
type NetOffer struct {
	Owner      cert.OwnerCert `json:"owner_cert"` // as that network certifies it
	NetworkKey string         `json:"network_key"`
	Bootstrap  []string       `json:"bootstrap"`
	Anchors    []string       `json:"anchors"`
	Private    string         `json:"private,omitempty"` // whose private network
	Roles      []string       `json:"roles"`             // for the device
	Policy     roles.Policy   `json:"policy"`
	Taken      []string       `json:"taken,omitempty"` // mesh addresses in use
	// Cert: made by a stationary machine for the mobile device that asked.
	Cert *cert.Certificate `json:"cert,omitempty"`
}

// ID tells private networks of one owner apart (two machines may make
// one each before they hear of each other: the smaller ID stays).
func (o NetOffer) ID() string {
	return NetworkID(o.NetworkKey)
}

// NetworkID names a network by its key, without giving the key away.
func NetworkID(networkKey string) string {
	h := sha256.Sum256([]byte("ratlines-network\x00" + networkKey))
	return hex.EncodeToString(h[:8])
}

func (o NetOffer) anchors() (cert.TrustAnchors, error) {
	return P2PConfig{TrustAnchors: o.Anchors, Private: o.Private}.Anchors()
}

// check: the offer is for a network that certifies owner, as it says.
func (o NetOffer) check(owner string) error {
	ta, err := o.anchors()
	switch {
	case err != nil:
		return err
	case o.NetworkKey == "" || len(o.Roles) == 0:
		return errors.New("that network's offer isn't complete")
	case o.Owner.Owner != owner || (o.Private != "" && o.Private != owner):
		return errors.New("that network is offered to someone else")
	}
	return o.Owner.Verify(ta)
}

// privateIP is a device's address in the private network: from its own
// key, so machines that join at once pick different ones.
func privateIP(wgKey string, taken []string) string {
	h := sha256.Sum256([]byte(wgKey))
	at := int(h[0])<<8 | int(h[1])
	for i := 0; i < 253; i++ {
		ip := fmt.Sprintf("10.44.0.%d", 2+(at+i)%253)
		if !slices.Contains(taken, ip) {
			return ip
		}
	}
	return "10.44.0.254"
}

// NewPrivate makes the private network of the identity in dir (its owner
// key is there, the certificate is made here), with name as its first
// device.
func NewPrivate(dir, name string, who cert.Owner, mobile bool, pol roles.Policy) error {
	k, err := cert.LoadOwnerKey(dir)
	if err != nil {
		return err
	}
	psk, err := p2p.GeneratePSK()
	if err != nil {
		return err
	}
	oc, err := cert.SignOwnerCert(who, k.PublicKeyHex(), []string{"member", "server"}, time.Time{}, k)
	if err != nil {
		return err
	}
	return JoinOffered(dir, name, mobile, NetOffer{Owner: oc, NetworkKey: psk, Anchors: []string{k.PublicKeyHex()}, Private: who.ID, Roles: []string{"member"}, Policy: pol})
}

// JoinOffered puts the device whose state is dir into the network of o: its certificate (made with the owner key in dir, or o.Cert) and
// p2p.json.
func JoinOffered(dir, name string, mobile bool, o NetOffer) error {
	if err := o.check(o.Owner.Owner); err != nil {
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
	var c cert.Certificate
	if o.Cert != nil {
		c = *o.Cert
		if !c.Mobile || c.PublicKey != id.PublicKey.String() || c.SigningKey != signer.PublicKeyHex() {
			return errors.New("the certificate that came isn't for this device")
		}
	} else {
		k, err := cert.LoadOwnerKey(dir)
		if err != nil {
			return err
		}
		sign := cert.SignDeviceCert
		if mobile {
			sign = cert.SignMobileCert
		}
		if c, err = sign(name, id.PublicKey.String(), signer.PublicKeyHex(), o.Roles, time.Time{}, o.Owner, k); err != nil {
			return err
		}
	}
	ta, err := o.anchors()
	if err != nil {
		return err
	}
	if err := c.Verify(ta); err != nil {
		return err
	}
	if err := cert.SaveOwnerCert(dir, o.Owner); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(c, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "device.cert"), raw, 0o600); err != nil {
		return err
	}
	cfg := P2PConfig{NetworkKey: o.NetworkKey, Bootstrap: o.Bootstrap, MeshIP: privateIP(c.PublicKey, o.Taken), Roles: c.Roles,
		Policy: o.Policy, TrustAnchors: o.Anchors, Private: o.Private,
		Listen: []string{"/ip4/0.0.0.0/tcp/4001", "/ip6/::/tcp/4001"}}
	cfg.DHTServer = o.Private != "" && !c.Mobile // stationary machines relay for the others
	out, _ := json.MarshalIndent(cfg, "", "  ")
	return os.WriteFile(filepath.Join(dir, "p2p.json"), out, 0o600)
}

// PrivateHere is the private network among a machine's networks: its
// folder ("": none).
func PrivateHere(base string) (string, P2PConfig) {
	dirs := []string{base}
	for _, l := range networkLetters {
		dirs = append(dirs, filepath.Join(base, "networks", string(l)))
	}
	for _, d := range dirs {
		raw, err := os.ReadFile(filepath.Join(d, "p2p.json"))
		var c P2PConfig
		if err == nil && json.Unmarshal(raw, &c) == nil && c.Private != "" {
			return d, c
		}
	}
	return "", P2PConfig{}
}

// PrivateNet keeps the owner's private network on their devices: the
// first network's agent of each machine.
type PrivateNet struct {
	Base     string // the first network's state dir
	RunDir   string // the control sockets'
	Owner    string // who uses the app (control-owner)
	N        *node.Node
	Siblings *Siblings
	Policy   roles.Policy
	Logger   *slog.Logger
	// Add sets up the network prepared in dir, as its own service; Leave
	// leaves one (its letter). Set by Start when the machine can.
	Add   func(ctx context.Context, dir string) error
	Leave func(ctx context.Context, letter string) error

	rounds int
}

// Start answers the owner's other devices and keeps this machine in the
// private network.
func (p *PrivateNet) Start(ctx context.Context) {
	if dir, _ := PrivateHere(p.Base); dir == p.Base && dir != "" {
		return // the first network is it: all of the owner's devices are in it
	}
	p.Siblings.Answer("/v1/sibling/private/", p.give)
	p.Siblings.StationaryOnly("/v1/sibling/private/")
	p.Siblings.Answer("/v1/sibling/private-mobile/", p.certify)
	if p.Add == nil || p.Leave == nil {
		return
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(20 * time.Second):
			}
			if err := p.step(ctx); err != nil {
				p.Logger.Warn("private network", "err", err)
			}
		}
	}()
}

// offer is this machine's private network, asked of its agent.
func (p *PrivateNet) offer() (NetOffer, error) {
	dir, _ := PrivateHere(p.Base)
	if dir == "" || dir == p.Base {
		return NetOffer{}, errors.New("no private network here")
	}
	return askOffer(p.RunDir, filepath.Base(dir))
}

// askOffer asks the agent of one of this machine's further networks.
func askOffer(runDir, letter string) (NetOffer, error) {
	c := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(runDir, letter+".sock"))
		}}}
	resp, err := c.Get("http://agent/network-offer")
	if err != nil {
		return NetOffer{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return NetOffer{}, errors.New(resp.Status)
	}
	var o NetOffer
	return o, json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&o)
}

// Offer is what a network's own agent answers (GET /network-offer, to this
// machine's root only).
func Offer(dir string, rt *P2PRuntime, n *node.Node) (NetOffer, error) {
	oc, err := cert.LoadOwnerCert(dir)
	if err != nil {
		return NetOffer{}, err
	}
	nw := (&Invites{P2P: &InviteNet{Node: rt.Node, Gossip: rt.Gossip(), Config: rt.Config}}).P2PNetwork(oc.Owner)
	o := NetOffer{Owner: oc, NetworkKey: nw.NetworkKey, Bootstrap: nw.Bootstrap, Anchors: nw.Anchors, Private: nw.Private, Roles: []string{"member"}, Policy: rt.Config.Policy}
	if c := rt.Peer.DeviceCert(); c != nil {
		o.Roles = c.Roles
	}
	for _, d := range n.Network().Devices {
		if d.MeshIP != "" {
			o.Taken = append(o.Taken, n.ToNet(d.MeshIP))
		}
	}
	return o, nil
}

// give hands the private network to another stationary machine, sealed.
func (p *PrivateNet) give(_, pub string) any {
	o, err := p.offer()
	if err != nil || cert.Retired(o.Owner.Key) {
		return struct{}{}
	}
	return sealOffer(o, pub)
}

func sealOffer(o NetOffer, pub string) any {
	raw, _ := json.Marshal(o)
	sealed, err := vault.SealBytes(raw, pub)
	if err != nil {
		return struct{}{}
	}
	return map[string][]byte{"sealed": sealed}
}

// MobileAsk is a mobile device's request: its keys for the private
// network.
type MobileAsk struct {
	WireGuardKey string `json:"wg"`
	SigningKey   string `json:"signing"`
	SealKey      string `json:"seal"`
}

// certify makes a mobile device's certificate for the private network
// and hands that over. The device keeps its name; it gets no key.
func (p *PrivateNet) certify(device, arg string) any {
	raw, err := base64.RawURLEncoding.DecodeString(arg)
	var a MobileAsk
	if err != nil || json.Unmarshal(raw, &a) != nil {
		return struct{}{}
	}
	nw := p.N.Network()
	d, ok := nw.Device(device)
	dir, _ := PrivateHere(p.Base)
	if !ok || !d.Mobile || dir == "" {
		return struct{}{}
	}
	o, err := p.offer()
	if err != nil || cert.Retired(o.Owner.Key) {
		return struct{}{}
	}
	// The owner key is the same in all of the owner's networks; this one's
	// own copy is opened by its own agent only.
	k, err := cert.LoadOwnerIdentity(p.Base)
	if err != nil || k.Cert.Key != o.Owner.Key {
		return struct{}{}
	}
	c, err := cert.SignMobileCert(d.Name, a.WireGuardKey, a.SigningKey, o.Roles, time.Time{}, o.Owner, k.Key)
	if err != nil {
		p.Logger.Warn("private network", "device", device, "err", err)
		return struct{}{}
	}
	o.Cert = &c
	p.Logger.Info("a mobile device of yours takes your private network", "device", device)
	return sealOffer(o, a.SealKey)
}

// OpenOffer opens an answer to this device.
func OpenOffer(raw json.RawMessage, seal *vault.SealKey, owner string) (NetOffer, bool) {
	var a struct {
		Sealed []byte `json:"sealed"`
	}
	var o NetOffer
	if json.Unmarshal(raw, &a) != nil || len(a.Sealed) == 0 {
		return o, false
	}
	plain, err := seal.OpenBytes(a.Sealed)
	if err != nil || json.Unmarshal(plain, &o) != nil || o.check(owner) != nil {
		return o, false
	}
	return o, true
}

// AskMobile asks the owner's stationary machines for the private network,
// for the keys in dir.
func AskMobile(ctx context.Context, sib *Siblings, dir, owner string) (NetOffer, bool) {
	id, err1 := identity.LoadOrCreate(dir)
	signer, err2 := cert.LoadOrCreateSigningIdentity(dir)
	seal, err3 := vault.LoadOrCreateSealKey(dir)
	if err1 != nil || err2 != nil || err3 != nil {
		return NetOffer{}, false
	}
	raw, _ := json.Marshal(MobileAsk{id.PublicKey.String(), signer.PublicKeyHex(), seal.Public()})
	var best NetOffer
	found := false
	sib.EachStationaryAnswer(ctx, "/v1/sibling/private-mobile/"+base64.RawURLEncoding.EncodeToString(raw), func(_ string, raw json.RawMessage) {
		if o, ok := OpenOffer(raw, seal, owner); ok && o.Cert != nil && (!found || o.ID() < best.ID()) {
			best, found = o, true
		}
	})
	return best, found
}

// stageIdentity brings the identity of base into a network being prepared
// in dir: the cloud key, and the owner key (withKey).
func stageIdentity(base, dir string, withKey bool) error {
	os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if withKey {
		k, err := cert.LoadOwnerIdentity(base)
		if err != nil {
			return err
		}
		if err := cert.SaveOwnerKey(dir, k.Key); err != nil {
			return err
		}
	}
	ck, err := vault.CloudKey(base)
	if err != nil {
		return err
	}
	return vault.SetCloudKey(dir, ck, max(vault.CloudVersion(base), 1))
}

func (p *PrivateNet) step(ctx context.Context) error {
	me := p.Siblings.Peer.DeviceCert()
	if me == nil || me.Owner == "" {
		return nil
	}
	dir, cfg := PrivateHere(p.Base)
	p.rounds++
	staged := filepath.Join(p.Base, "networks", ".private")
	stage := func(mobile bool) error { return stageIdentity(p.Base, staged, !mobile) }
	defer os.RemoveAll(staged)

	if me.Mobile {
		if dir != "" {
			return nil
		}
		if err := stage(true); err != nil {
			return err
		}
		o, ok := AskMobile(ctx, p.Siblings, staged, me.Owner)
		if !ok {
			return nil
		}
		if err := JoinOffered(staged, me.Name, true, o); err != nil {
			return err
		}
		return p.Add(ctx, staged)
	}

	k, err := cert.LoadOwnerIdentity(p.Base)
	if err != nil || cert.Retired(k.Cert.Key) {
		return nil // it takes the owner key first
	}
	seal, err := vault.LoadOrCreateSealKey(p.Base)
	if err != nil {
		return err
	}
	var best NetOffer
	found := false
	p.Siblings.EachStationary(ctx, "/v1/sibling/private/"+seal.Public(), func(_ string, raw json.RawMessage) {
		if o, ok := OpenOffer(raw, seal, me.Owner); ok && o.Owner.Key == k.Cert.Key && (!found || o.ID() < best.ID()) {
			best, found = o, true
		}
	})
	switch {
	case dir != "" && (!found || best.ID() >= (NetOffer{NetworkKey: cfg.NetworkKey}).ID()):
		return nil
	case dir != "":
		// Two machines made one each: the smaller stays.
		p.Logger.Info("your machines made two private networks: keeping the other one")
		if err := p.Leave(ctx, filepath.Base(dir)); err != nil {
			return err
		}
	case !found && p.rounds < 5:
		return nil // the others may have it: they get a moment to answer
	}
	if err := stage(false); err != nil {
		return err
	}
	if found {
		err = JoinOffered(staged, me.Name, false, best)
	} else {
		err = NewPrivate(staged, me.Name, cert.Owner{ID: k.Cert.Owner, Name: k.Cert.OwnerName}, false, p.Policy)
	}
	if err != nil {
		return err
	}
	if err := p.Add(ctx, staged); err != nil {
		return err
	}
	p.Logger.Info("this machine is in your private network", "made_here", !found)
	return nil
}

// UseSystemd sets up and leaves networks by running this binary (it runs
// as root), as Machine.JoinNetwork does.
func (p *PrivateNet) UseSystemd(name string) {
	run := func(ctx context.Context, args ...string) error {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		defer cancel()
		out, err := exec.CommandContext(ctx, exe, args...).CombinedOutput()
		if err != nil {
			if m := lastLine(string(bytes.TrimSpace(out))); m != "" {
				return errors.New(m)
			}
		}
		return err
	}
	p.Add = func(ctx context.Context, dir string) error {
		args := []string{"-add-network", dir, "-state-dir", p.Base, "-name", name}
		if p.Owner != "" {
			args = append(args, "-control-owner", p.Owner)
		}
		return run(ctx, args...)
	}
	p.Leave = func(ctx context.Context, letter string) error {
		return run(ctx, "-leave-network", letter, "-state-dir", p.Base)
	}
}

// PanicElsewhere has the agents of this machine's other networks panic
// too (each revokes itself there and wipes what it has).
func PanicElsewhere(runDir string, logger *slog.Logger) {
	socks, _ := filepath.Glob(filepath.Join(runDir, "[b-p].sock"))
	for _, sock := range socks {
		c := http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sock)
			}}}
		resp, err := c.Post("http://agent/panic", "application/json", nil)
		if err != nil {
			logger.Warn("panic in another network", "socket", sock, "err", err)
			continue
		}
		resp.Body.Close()
	}
	if len(socks) > 0 {
		time.Sleep(PanicSpreadTime)
	}
}

// CanAddNetworks: this machine's agent sets up further services (root,
// with systemd).
func CanAddNetworks() bool {
	if os.Geteuid() != 0 {
		return false
	}
	_, err := os.Stat("/run/systemd/system")
	return err == nil
}

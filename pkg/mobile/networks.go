package mobile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/I232826/Ratlines/pkg/agent"
	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/identity"
	"github.com/I232826/Ratlines/pkg/mesh"
	"github.com/I232826/Ratlines/pkg/node"
	"github.com/I232826/Ratlines/pkg/p2p"
	"github.com/I232826/Ratlines/pkg/pair"
	"github.com/I232826/Ratlines/pkg/relay"
	"github.com/I232826/Ratlines/pkg/roles"
	"github.com/I232826/Ratlines/pkg/vault"
)

// Several networks on the phone, like on a computer (cmd/ratlines-agent
// -also-join): the first is the engine's own; each further one lives in
// networks/<letter> with keys of its own (the phone isn't linkable across
// networks by them), the same person (owner key) and the same cloud key,
// and a local range here (10.101.0.0/16 for b, …). One VPN, split by
// destination (mesh.TUNMux).

const netLetters = "bcdefghijklmnop"

var joiningAlso sync.Mutex

type extraNet struct {
	letter, dir string
	cfg         Config
	m           mesh.NetMap
	id          *identity.Identity
	ctx         context.Context
	cancel      context.CancelFunc
	src         coord.Source
	closeSrc    func() error
	rt          *agent.P2PRuntime
	node        *node.Node
	fwd         *relay.Forwarder
	api         http.Handler
	done        chan struct{}
}

func localRange(letter string) netip.Prefix {
	return netip.MustParsePrefix(fmt.Sprintf("10.%d.0.0/16", 101+strings.Index(netLetters, letter)))
}

func (e *Engine) extraDirs() [][2]string {
	var out [][2]string
	for _, l := range netLetters {
		d := filepath.Join(e.dir, "networks", string(l))
		if _, err := os.Stat(filepath.Join(d, configFile)); err == nil {
			out = append(out, [2]string{string(l), d})
		}
	}
	return out
}

// joinAlso joins another network as the person this phone carries (op
// "join.also"): with an "Add a device" code from one of the owner's
// stationary machines in that network (it certifies the phone, which
// carries no owner key), or, on a phone that still holds the key (the
// owner's only device), with an invite.
func (e *Engine) joinAlso(codeText, name string) (any, error) {
	if !joiningAlso.TryLock() {
		return nil, errors.New("it's joining a network already")
	}
	defer joiningAlso.Unlock()
	codeText, err := longCode(codeText)
	if err != nil {
		return nil, err
	}
	code, err := pair.Parse(codeText)
	if err != nil {
		return nil, err
	}
	if code.P2P == nil || (!code.Invite && !code.Own) {
		return nil, errors.New("that takes an Add-a-device code from one of your machines in that network (or an invite)")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("joining needs a name for this phone")
	}
	var ok *cert.SigningIdentity
	if code.Invite {
		if ok, err = cert.LoadOwnerKey(e.dir); err != nil {
			return nil, errors.New("this phone doesn't carry your key: on one of your machines in that network, Identity → Add a device, and use that code here")
		}
		if err := e.keyLock.Gate(); err != nil {
			return nil, err // the app asks for fingerprint or PIN, then tries again
		}
	}
	letter := ""
	for _, l := range netLetters {
		if _, err := os.Stat(filepath.Join(e.dir, "networks", string(l))); os.IsNotExist(err) {
			letter = string(l)
			break
		}
	}
	if letter == "" {
		return nil, errors.New("this phone is in as many networks as it can be")
	}
	dir := filepath.Join(e.dir, "networks", letter)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	fail := func(err error) (any, error) { os.RemoveAll(dir); return nil, err }
	id, err := identity.LoadOrCreate(dir)
	if err != nil {
		return fail(err)
	}
	signer, err := cert.LoadOrCreateSigningIdentity(dir)
	if err != nil {
		return fail(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	nd, err := p2p.NewNode(ctx, p2p.Config{StateDir: dir, NetworkKey: code.P2P.NetworkKey, Bootstrap: code.P2P.Bootstrap}, e.logger)
	if err != nil {
		return fail(err)
	}
	var c cert.Certificate
	var oc cert.OwnerCert
	var meshIP string
	if code.Own {
		// One of the owner's machines there certifies this phone and hands
		// over the identity, without the key.
		seal, err := vault.LoadOrCreateSealKey(dir)
		if err != nil {
			nd.Close()
			return fail(err)
		}
		res, err := pair.JoinOwnP2P(ctx, nd, code, name, id.PublicKey.String(), signer.PublicKeyHex(), seal.Public(), true)
		nd.Close()
		if err != nil {
			return fail(err)
		}
		if c, err = pair.FinishOwn(dir, seal, res, name, id.PublicKey.String(), signer.PublicKeyHex(), nil, true); err != nil {
			return fail(err)
		}
		if oc, err = cert.LoadOwnerCert(dir); err != nil {
			return fail(err)
		}
		meshIP = res.MeshIP
	} else {
		if err := cert.SaveOwnerKey(dir, ok); err != nil {
			nd.Close()
			return fail(err)
		}
		if ck, err := vault.CloudKey(e.dir); err == nil {
			vault.SetCloudKey(dir, ck, max(vault.CloudVersion(e.dir), 1))
		}
		oc, meshIP, err = pair.JoinInviteP2P(ctx, nd, code, name, id.PublicKey.String(), signer.PublicKeyHex(), ok.PublicKeyHex())
		nd.Close()
		if err != nil {
			return fail(err)
		}
		if err := cert.SaveOwnerCert(dir, oc); err != nil {
			return fail(err)
		}
		rs := oc.Roles
		if slices.Contains(rs, "mobile") {
			rs = []string{"mobile"}
		}
		if c, err = cert.SignMobileCert(name, id.PublicKey.String(), signer.PublicKeyHex(), rs, time.Time{}, oc, ok); err != nil {
			return fail(err)
		}
	}
	raw, _ := json.MarshalIndent(c, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "device.cert"), raw, 0o600); err != nil {
		return fail(err)
	}
	var pol roles.Policy
	json.Unmarshal(code.P2P.Policy, &pol)
	if meshIP == "" {
		return fail(errors.New("the network gave no address"))
	}
	cfg := Config{Name: name, P2P: &agent.P2PConfig{NetworkKey: code.P2P.NetworkKey, Bootstrap: code.P2P.Bootstrap,
		MeshIP: meshIP, Roles: c.Roles, Policy: pol, TrustAnchors: code.P2P.Anchors, Private: code.P2P.Private}}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, configFile), b, 0o600); err != nil {
		return fail(err)
	}
	e.logger.Info("joined another network", "letter", letter, "as", oc.OwnerName)
	return map[string]string{"network": string(rune('A' + len(e.extraDirs()))), "range": localRange(letter).String()}, nil
}

// keepPrivate brings this phone into its owner's private network, from
// one of their stationary machines in the first network; the app then
// reconnects (the VPN's routes).
func (e *Engine) keepPrivate(s *session, sib *agent.Siblings) {
	if s.cfg.P2P == nil || s.cfg.P2P.Private != "" {
		return // the first network is it
	}
	checked := false
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(20 * time.Second):
		}
		old := ""
		oldID := ""
		for _, ld := range e.extraDirs() {
			raw, err := os.ReadFile(filepath.Join(ld[1], configFile))
			var c Config
			if err == nil && json.Unmarshal(raw, &c) == nil && c.P2P != nil && c.P2P.Private != "" {
				old, oldID = ld[0], agent.NetOffer{NetworkKey: c.P2P.NetworkKey}.ID()
			}
		}
		if old != "" && checked {
			return
		}
		ok, err := e.takePrivate(s, sib, old, oldID)
		if err != nil {
			e.logger.Warn("private network", "err", err)
		}
		checked = checked || ok
	}
}

// takePrivate asks for the private network; old is the one this phone has
// (its letter, "": none), left for another only if the owner's machines
// settled on that one. ok: a machine answered.
func (e *Engine) takePrivate(s *session, sib *agent.Siblings, old, oldID string) (ok bool, err error) {
	if !joiningAlso.TryLock() {
		return false, nil
	}
	defer joiningAlso.Unlock()
	me := sib.Peer.DeviceCert()
	dir := filepath.Join(e.dir, "networks", ".private")
	os.RemoveAll(dir)
	defer os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false, err
	}
	o, ok := agent.AskMobile(s.ctx, sib, dir, me.Owner)
	if !ok || (old != "" && o.ID() >= oldID) {
		return ok, nil
	}
	if ck, err := vault.CloudKey(e.dir); err == nil {
		vault.SetCloudKey(dir, ck, max(vault.CloudVersion(e.dir), 1))
	}
	if err := agent.JoinOffered(dir, me.Name, true, o); err != nil {
		return ok, err
	}
	if old != "" {
		if err := e.leaveNetwork(old); err != nil {
			return ok, err
		}
	}
	return ok, e.addPrepared(s, me.Name, dir)
}

// addPrepared makes the network prepared in dir (agent.JoinOffered) one of
// this phone's; the app reconnects for its routes.
func (e *Engine) addPrepared(s *session, name, dir string) error {
	p2pCfg, err := agent.LoadP2PConfig(filepath.Join(dir, "p2p.json"))
	if err != nil {
		return err
	}
	p2pCfg.Listen = nil // a free port here
	b, _ := json.MarshalIndent(Config{Name: name, P2P: &p2pCfg}, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, configFile), b, 0o600); err != nil {
		return err
	}
	os.Remove(filepath.Join(dir, "p2p.json"))
	for _, l := range netLetters {
		to := filepath.Join(e.dir, "networks", string(l))
		if _, err := os.Stat(to); os.IsNotExist(err) {
			if err := os.Rename(dir, to); err != nil {
				return err
			}
			e.logger.Info("in another network of yours", "letter", string(l), "private", p2pCfg.Private != "")
			e.mu.Lock()
			s.reconnect = true
			e.mu.Unlock()
			return nil
		}
	}
	return errors.New("this phone is in as many networks as it can be")
}

// networkIDs are the networks this phone is in, by letter.
func (e *Engine) networkIDs() map[string]string {
	out := map[string]string{}
	if c, err := e.config(); err == nil && c.P2P != nil {
		out["a"] = agent.NetworkID(c.P2P.NetworkKey)
	}
	for _, ld := range e.extraDirs() {
		raw, err := os.ReadFile(filepath.Join(ld[1], configFile))
		var c Config
		if err == nil && json.Unmarshal(raw, &c) == nil && c.P2P != nil {
			out[ld[0]] = agent.NetworkID(c.P2P.NetworkKey)
		}
	}
	return out
}

// prepareExtras gets the other networks ready (their sources and this
// phone's place there); a network that can't be reached now is skipped.
func (e *Engine) prepareExtras() []string {
	var routes []string
	var nets []*extraNet
	for _, ld := range e.extraDirs() {
		letter, dir := ld[0], ld[1]
		raw, err := os.ReadFile(filepath.Join(dir, configFile))
		var cfg Config
		if err != nil || json.Unmarshal(raw, &cfg) != nil || cfg.P2P == nil {
			continue
		}
		id, err := identity.LoadOrCreate(dir)
		if err != nil {
			continue
		}
		no := false
		cfg.P2P.MeetingPoint = &no
		if len(cfg.P2P.Listen) == 0 {
			// The first network has libp2p's usual port: a free one here.
			cfg.P2P.Listen = []string{"/ip4/0.0.0.0/tcp/0", "/ip6/::/tcp/0"}
		}
		ctx, cancel := context.WithCancel(context.Background())
		src, closeSrc, rt, err := agent.BuildSource(ctx, agent.SourceOptions{
			P2P: cfg.P2P, Name: cfg.Name, StateDir: dir, Iface: "tun-" + letter, Bluetooth: "off", ID: id,
		}, e.logger.With("network", strings.ToUpper(letter)))
		if err != nil {
			cancel()
			e.logger.Warn("network", "letter", letter, "err", err)
			continue
		}
		x := &extraNet{letter: letter, dir: dir, cfg: cfg, id: id, ctx: ctx, cancel: cancel, src: src, closeSrc: closeSrc, rt: rt,
			m: mesh.NetMap{Net: netip.MustParsePrefix(agent.MeshRange), Local: localRange(letter)}, done: make(chan struct{})}
		nets = append(nets, x)
		routes = append(routes, x.m.Local.String())
	}
	e.mu.Lock()
	e.extras = nets
	e.mu.Unlock()
	return routes
}

// startExtras runs each other network's WireGuard on its port of the
// mux (before the mux runs).
func (e *Engine) startExtras(mux *mesh.TUNMux) {
	e.mu.Lock()
	nets := e.extras
	e.mu.Unlock()
	e.mu.Lock()
	host := ""
	if e.sess != nil {
		host = e.sess.meshIP
	}
	e.mu.Unlock()
	for _, x := range nets {
		// One VPN address for all: the phone's address in the first
		// network stands for its address in this one.
		if h, err := netip.ParseAddr(host); err == nil {
			if s, err := netip.ParseAddr(x.cfg.P2P.MeshIP); err == nil {
				x.m.Host, x.m.Self = h, s
			}
		}
		dev, err := mesh.NewTUNDeviceMapped(mux.Port(x.m.Local), x.m)
		if err != nil {
			e.logger.Warn("network", "letter", x.letter, "err", err)
			continue
		}
		port, err := agent.LoadOrCreateListenPort(x.dir)
		if err != nil {
			dev.Close()
			continue
		}
		m := x.m
		x.node = node.New(node.Config{
			DeviceName: x.cfg.Name, InterfaceName: "tun-" + x.letter, ListenPort: port, MeshCIDR: 16,
			SyncInterval: 15 * time.Second, Filter: dev.Filter(), Map: &m,
		}, x.id, x.src, dev.Link("tun-"+x.letter), dev.Configurator(), e.logger.With("network", strings.ToUpper(x.letter)))
		if tr := agent.RelayTransport(x.ctx, x.src, e.logger); tr != nil {
			x.fwd = relay.NewForwarder(port, tr, x.node.IsPeer, e.logger)
			x.node.SetRelay(x.fwd)
		}
		x.api = agent.NewAPI(x.node, x.src, x.rt).Handler()
		go func(x *extraNet) {
			defer close(x.done)
			if err := x.node.Run(x.ctx); err != nil && x.ctx.Err() == nil {
				e.logger.Error("network stopped", "letter", x.letter, "err", err)
			}
		}(x)
		e.logger.Info("connected", "network", strings.ToUpper(x.letter), "range", x.m.Local)
	}
}

func (e *Engine) stopExtras() {
	e.mu.Lock()
	nets := e.extras
	e.extras = nil
	e.mu.Unlock()
	for _, x := range nets {
		x.cancel()
		if x.node != nil {
			select {
			case <-x.done:
			case <-time.After(5 * time.Second):
			}
			if x.fwd != nil {
				x.fwd.Close()
			}
			x.node.Close()
		}
		if x.closeSrc != nil {
			x.closeSrc()
		}
	}
}

// NetworkInfo is one network as op "networks" lists it.
type NetworkInfo struct {
	Network string        `json:"network"` // A, B, … in the order joined
	ID      string        `json:"id"`      // for op "api": "a", or the folder's letter
	Range   string        `json:"range,omitempty"`
	MeshIP  string        `json:"mesh_ip,omitempty"`
	Peers   int           `json:"peers"`
	Online  int           `json:"online"`
	Devices []NetworkPeer `json:"devices,omitempty"`
	Error   string        `json:"error,omitempty"`
	Private bool          `json:"private,omitempty"`
	Synced  time.Time     `json:"synced,omitempty"`
}

// NetworkPeer is a peer in another network, as this phone reaches it.
type NetworkPeer struct {
	Name    string `json:"name"`
	MeshIP  string `json:"mesh_ip"`
	Online  bool   `json:"online"`
	Relayed bool   `json:"relayed,omitempty"`
}

// networks lists the phone's networks (op "networks").
func (e *Engine) networks() []NetworkInfo {
	out := []NetworkInfo{{Network: "A", ID: "a"}}
	e.mu.Lock()
	s, nets := e.sess, e.extras
	e.mu.Unlock()
	if cfg, err := e.config(); err == nil && cfg.P2P != nil {
		out[0].Private = cfg.P2P.Private != ""
	}
	if s != nil && s.node != nil {
		st := s.node.Status()
		out[0].MeshIP, out[0].Peers = st.MeshIP, len(st.Peers)
		for _, p := range st.Peers {
			if p.Online {
				out[0].Online++
			}
		}
	}
	running := map[string]*extraNet{}
	for _, x := range nets {
		running[x.letter] = x
	}
	for _, ld := range e.extraDirs() {
		n := NetworkInfo{Network: string(rune('A' + len(out))), ID: ld[0], Range: localRange(ld[0]).String()}
		if x := running[ld[0]]; x != nil && x.node != nil {
			st := x.node.Status()
			n.Private = x.cfg.P2P.Private != ""
			n.MeshIP, n.Peers, n.Error, n.Synced = st.MeshIP, len(st.Peers), st.LastError, st.LastSync
			for _, p := range st.Peers {
				if p.Online {
					n.Online++
				}
				n.Devices = append(n.Devices, NetworkPeer{Name: p.Name, MeshIP: p.MeshIP, Online: p.Online, Relayed: p.Relayed})
			}
		}
		out = append(out, n)
	}
	return out
}

// netAPI is op "api" for another network (Request.Network: "B", …).
func (e *Engine) netAPI(network, method, path string, body json.RawMessage) (APIResponse, error) {
	e.mu.Lock()
	var h http.Handler
	for _, x := range e.extras {
		if strings.EqualFold(x.letter, network) {
			h = x.api
		}
	}
	e.mu.Unlock()
	if h == nil {
		return APIResponse{}, fmt.Errorf("network %s isn't connected", network)
	}
	if method == "" {
		method = http.MethodGet
	}
	req := httptest.NewRequest(method, "http://agent"+path, bytes.NewReader(body))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	out := APIResponse{Status: w.Code}
	if b := w.Body.Bytes(); json.Valid(b) && len(b) > 0 {
		out.Body = b
	} else {
		out.Text = strings.TrimSpace(string(b))
	}
	return out, nil
}

// leaveNetwork leaves one of the phone's further networks (its id: the
// folder's letter): the phone revokes itself there, stops it and deletes
// what it kept for it (op "leave.network"). The VPN needs connecting
// again for its routes.
func (e *Engine) leaveNetwork(id string) error {
	id = strings.ToLower(strings.TrimSpace(id))
	if len(id) != 1 || !strings.Contains(netLetters, id) {
		return errors.New("which network?")
	}
	dir := filepath.Join(e.dir, "networks", id)
	if _, err := os.Stat(dir); err != nil {
		return errors.New("this phone isn't in that network")
	}
	e.mu.Lock()
	var x *extraNet
	rest := e.extras[:0:0]
	for _, n := range e.extras {
		if n.letter == id {
			x = n
		} else {
			rest = append(rest, n)
		}
	}
	e.extras = rest
	e.mu.Unlock()
	if x != nil {
		if x.api != nil {
			req := httptest.NewRequest(http.MethodPost, "http://agent/leave", nil)
			x.api.ServeHTTP(httptest.NewRecorder(), req) // revoked there; spreads for a moment
		}
		x.cancel()
		if x.node != nil {
			select {
			case <-x.done:
			case <-time.After(5 * time.Second):
			}
			if x.fwd != nil {
				x.fwd.Close()
			}
			x.node.Close()
		}
		if x.closeSrc != nil {
			x.closeSrc()
		}
	}
	e.logger.Info("left a network", "network", strings.ToUpper(id))
	return os.RemoveAll(dir)
}

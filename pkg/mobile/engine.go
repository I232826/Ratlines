// Package mobile is the Ratlines agent as a library, for the Android app.
//
// The app drives it through one function, Engine.Call, taking and
// returning JSON — a single, small surface for the JNI bridge
// (cmd/ratlines-android). Connecting is two steps, because Android's
// VpnService needs the device's mesh address before it creates the
// TUN device:
//
//	prepare  → join the network (coordinator or decentralized) and
//	           return this device's mesh address and prefix
//	start    → with the TUN fd from VpnService: run WireGuard and the node
//
// Everything else the app shows — status, devices, chat, admin, panic —
// goes through "api", which runs the same agent API the desktop app
// talks to over the control socket, in-process.
package mobile

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"net"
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
	"github.com/I232826/Ratlines/pkg/agentapi"
	"github.com/I232826/Ratlines/pkg/autopanic"
	"github.com/I232826/Ratlines/pkg/bluetooth"
	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/enroll"
	"github.com/I232826/Ratlines/pkg/identity"
	"github.com/I232826/Ratlines/pkg/mesh"
	"github.com/I232826/Ratlines/pkg/node"
	"github.com/I232826/Ratlines/pkg/p2p"
	"github.com/I232826/Ratlines/pkg/pair"
	"github.com/I232826/Ratlines/pkg/relay"
	"github.com/I232826/Ratlines/pkg/roles"
	"github.com/I232826/Ratlines/pkg/secretfile"
	"github.com/I232826/Ratlines/pkg/vault"
)

// Config is what the app stores about how this device joins.
type Config struct {
	Name        string           `json:"name"`
	Coordinator string           `json:"coordinator,omitempty"`
	Token       string           `json:"token,omitempty"`
	P2P         *agent.P2PConfig `json:"p2p,omitempty"`
	// NoRelay turns off relaying through the coordinator/libp2p.
	NoRelay bool `json:"no_relay,omitempty"`
	// Bluetooth: gossip over Bluetooth when IP is gone (decentralized
	// mode). The app does the Bluetooth part (ops bt.next / bt.fail).
	Bluetooth bool `json:"bluetooth,omitempty"`
	// Exit is the exit share this phone sends its internet traffic
	// through ("": none — only the mesh and shares go through the VPN).
	Exit string `json:"exit,omitempty"`

	stateFile string // tests: a static network state file
}

const configFile = "mobile.json"

// Engine is one device's agent. Safe for concurrent use.
type Engine struct {
	// keyLock: this phone's owner key (if it holds it) signs only after
	// its owner unlocked it with fingerprint or PIN.
	keyLock agent.KeyLock
	dir     string
	logs    *ring
	logger  *slog.Logger

	mu       sync.Mutex
	sess     *session
	enroll   context.CancelFunc
	pending  map[string]enroll.StartResponse // enrollments started, by server+name
	lastErr  string
	panicked bool
	bridge   *bluetooth.Bridge
	notice   *Notice // the latest autopanic notice, for the app to show
	beacon   context.CancelFunc
	extras   []*extraNet // the phone's other networks (networks.go)
}

// startBeacon runs lost mode's beacon if this phone was reported lost.
func (e *Engine) startBeacon() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.beacon != nil || !agent.IsLost(e.dir) {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.beacon = cancel
	go agent.RunBeacon(ctx, e.dir, e.logger)
}

// Notice is something the app should tell the user (autopanic).
type Notice struct {
	Title string    `json:"title"`
	Text  string    `json:"text"`
	At    time.Time `json:"at"`
}

type session struct {
	lost *agent.LostMode
	// machine: this phone as its owner's machines set it up.
	machine *agent.Machine
	sib     *agent.Siblings
	// reconnect: a new certificate came; the app reconnects with it.
	reconnect bool
	ctx       context.Context
	cancel    context.CancelFunc
	cfg       Config
	id        *identity.Identity
	src       coord.Source
	closeSrc  func() error
	rt        *agent.P2PRuntime
	meshIP    string
	cidr      int
	started   bool
	dev       *mesh.TUNDevice
	node      *node.Node
	fwd       *relay.Forwarder
	api       http.Handler
	guard     *agent.Guard
	jobs      *agent.JobClient
	zk        agentapi.ZKControl
	routes    []string // what the VPN was set up with
	done      chan struct{}
}

// New returns an engine keeping its identity and settings in dir (the
// app's private files directory).
func New(dir string) (*Engine, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	logs := newRing(500)
	e := &Engine{dir: dir, logs: logs, pending: map[string]enroll.StartResponse{}}
	e.logger = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	// A phone is mobile: if it holds the owner key (its owner's only
	// device), the key signs only while unlocked.
	cert.SetOwnerKeyGate(e.keyLock.Gate)
	e.startBeacon()
	return e, nil
}

// Request is one call from the app.
type Request struct {
	Op string `json:"op"`

	FD     int             `json:"fd,omitempty"`
	Config *Config         `json:"config,omitempty"`
	Cert   json.RawMessage `json:"cert,omitempty"`
	Server string          `json:"server,omitempty"`
	Name   string          `json:"name,omitempty"`
	Roles  []string        `json:"roles,omitempty"`
	Method string          `json:"method,omitempty"`
	Path   string          `json:"path,omitempty"`
	Body   json.RawMessage `json:"body,omitempty"`
	Key    []byte          `json:"key,omitempty"` // unlock: base64
	Token  string          `json:"token,omitempty"`
	Wait   int             `json:"wait_ms,omitempty"`
	Reason string          `json:"reason,omitempty"`
	Owner  string          `json:"owner_name,omitempty"`
	Code   string          `json:"code,omitempty"` // join: the code from the main device
	// Network: another network of the phone's ("B", …) for op "api".
	Network string `json:"network,omitempty"`
	// MeetingPoint: join, join.also: a meeting point's address typed in
	// (host:port), when the invite's are out of date.
	MeetingPoint string `json:"meeting_point,omitempty"`
	// Broadcasts: op "lan": the local networks' broadcast addresses, as
	// Android tells the app (Go can't list interfaces there).
	Broadcasts []string `json:"broadcasts,omitempty"`
}

// Response is the answer: Error set, or Result.
type Response struct {
	Error  string `json:"error,omitempty"`
	Result any    `json:"result,omitempty"`
}

// Call runs one request given as JSON and answers in JSON. Some ops
// block (prepare, enroll.wait); the app calls them off its UI thread.
func (e *Engine) Call(req []byte) []byte {
	var r Request
	var res any
	err := json.Unmarshal(req, &r)
	if err == nil {
		res, err = e.do(r)
	}
	var out Response
	if err != nil {
		out.Error = err.Error()
	} else {
		out.Result = res
	}
	b, _ := json.Marshal(out)
	return b
}

func (e *Engine) do(r Request) (any, error) {
	if r.MeetingPoint != "" && r.Code != "" {
		c, err := pair.Parse(r.Code)
		if err != nil {
			return nil, err
		}
		if err := c.AddMeetingPoint(r.MeetingPoint); err != nil {
			return nil, err
		}
		r.Code = c.String()
	}
	switch r.Op {
	case "unlock":
		// The data key that seals this device's private keys on disk,
		// unwrapped by the app from the Android Keystore.
		return secretfile.Sealing(), secretfile.SetKey(r.Key)
	case "reset":
		// This device's keys can't be opened (or the user wants a new
		// identity): forget everything and start over.
		e.Stop()
		agent.Wipe(e.dir, e.logger)
		_ = os.Remove(filepath.Join(e.dir, configFile))
		e.mu.Lock()
		e.panicked = false
		e.mu.Unlock()
		return nil, nil
	case "bt.next":
		// The app's Bluetooth loop: the next connection Go wants, or null.
		b, err := e.bt()
		if err != nil {
			return nil, err
		}
		wait := time.Duration(r.Wait) * time.Millisecond
		if wait <= 0 || wait > time.Minute {
			wait = 30 * time.Second
		}
		return b.Next(wait), nil
	case "bt.fail":
		if b, err := e.bt(); err == nil {
			b.Fail(r.Token, r.Reason)
		}
		return nil, nil
	case "autopanic.event":
		// From the app: "unlocked", "failed_unlock", "sim_changed".
		e.mu.Lock()
		s := e.sess
		e.mu.Unlock()
		if s == nil || s.guard == nil {
			return nil, nil
		}
		switch ev := autopanic.Event(r.Name); ev {
		case autopanic.Unlocked, autopanic.FailedUnlock, autopanic.SimChanged:
			s.guard.Note(ev)
		default:
			return nil, fmt.Errorf("unknown autopanic event %q", r.Name)
		}
		return nil, nil
	case "autopanic.cancel":
		e.mu.Lock()
		s := e.sess
		e.mu.Unlock()
		if s != nil && s.guard != nil {
			s.guard.Cancel()
		}
		return nil, nil
	case "config.get":
		return e.config()
	case "config.set":
		if r.Config == nil {
			return nil, errors.New("no config")
		}
		return nil, e.saveConfig(*r.Config)
	case "keys":
		return e.keys()
	case "cert.import":
		return e.importCert(r.Cert)
	case "enroll.begin":
		return e.enrollBegin(r.Server, r.Name, r.Roles, r.Owner)
	case "enroll.wait":
		return e.enrollWait(r.Server, r.Name)
	case "lan":
		p2p.SetLANBroadcasts(r.Broadcasts)
		return nil, nil
	case "join":
		return e.join(r.Code, r.Name)
	case "join.also":
		return e.joinAlso(r.Code, r.Name)
	case "networks":
		return e.networks(), nil
	case "leave.network":
		return nil, e.leaveNetwork(r.Network)
	case "enroll.cancel", "join.cancel":
		e.mu.Lock()
		if e.enroll != nil {
			e.enroll()
		}
		e.mu.Unlock()
		return nil, nil
	case "prepare":
		return e.prepare()
	case "start":
		return nil, e.start(r.FD)
	case "stop":
		e.Stop()
		return nil, nil
	case "state":
		return e.state(), nil
	case "owner.unlock":
		// The app asked for fingerprint or PIN (Android's own prompt) and
		// it said yes: the owner key signs for a few minutes.
		return e.keyLock.Open(), nil
	case "owner.lock":
		e.keyLock.Close()
		return nil, nil
	case "api":
		if r.Network != "" && !strings.EqualFold(r.Network, "A") {
			return e.netAPI(r.Network, r.Method, r.Path, r.Body)
		}
		return e.api(r.Method, r.Path, r.Body)
	case "logs":
		return e.logs.String(), nil
	case "shell":
		return e.shell(r.Body)
	case "zk.put":
		return e.zkFile(true, r.Body)
	case "zk.get":
		return e.zkFile(false, r.Body)
	case "play":
		return e.play(r.Body)
	}
	return nil, fmt.Errorf("unknown op %q", r.Op)
}

// --- settings and identity

// cfgOverride replaces the stored config in tests (for unexported fields).
var cfgOverride *Config

func (e *Engine) config() (Config, error) {
	if cfgOverride != nil {
		return *cfgOverride, nil
	}
	var c Config
	raw, err := os.ReadFile(filepath.Join(e.dir, configFile))
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	return c, json.Unmarshal(raw, &c)
}

func (e *Engine) saveConfig(c Config) error {
	c.Name = strings.TrimSpace(c.Name)
	c.Coordinator = strings.TrimRight(strings.TrimSpace(c.Coordinator), "/")
	raw, _ := json.MarshalIndent(c, "", "  ")
	return os.WriteFile(filepath.Join(e.dir, configFile), raw, 0o600)
}

// Keys is this device's public identity, and its certificate if any.
type Keys struct {
	WireGuardKey string            `json:"wireguard_key"`
	SigningKey   string            `json:"signing_key"`
	Cert         *cert.Certificate `json:"cert,omitempty"`
}

func (e *Engine) keys() (Keys, error) {
	id, err := identity.LoadOrCreate(e.dir)
	if err != nil {
		return Keys{}, err
	}
	si, err := cert.LoadOrCreateSigningIdentity(e.dir)
	if err != nil {
		return Keys{}, err
	}
	k := Keys{WireGuardKey: id.PublicKey.String(), SigningKey: si.PublicKeyHex()}
	if raw, err := os.ReadFile(filepath.Join(e.dir, "device.cert")); err == nil {
		var c cert.Certificate
		if json.Unmarshal(raw, &c) == nil {
			k.Cert = &c
		}
	}
	return k, nil
}

// importCert stores a certificate an owner signed for this device, after
// checking that it certifies this device's own keys.
// markMobile re-certifies this phone as mobile (certificates from before
// the mark), when it carries its owner's key: the owner's other machines
// don't take configuration from phones.
func (e *Engine) markMobile() {
	raw, err := os.ReadFile(filepath.Join(e.dir, "device.cert"))
	if err != nil {
		return
	}
	var c cert.Certificate
	if json.Unmarshal(raw, &c) != nil || c.Mobile || c.Delegation == nil {
		return
	}
	oi, err := cert.LoadOwnerIdentity(e.dir)
	if err != nil || oi.Cert.Key != c.Delegation.Key {
		return
	}
	nc, err := cert.SignMobileCert(c.Name, c.PublicKey, c.SigningKey, c.Roles, time.Time{}, oi.Cert, oi.Key)
	if err != nil {
		return
	}
	out, _ := json.Marshal(nc)
	e.importCert(out)
}

func (e *Engine) importCert(raw json.RawMessage) (*cert.Certificate, error) {
	var c cert.Certificate
	if err := json.Unmarshal(raw, &c); err != nil || c.Name == "" {
		return nil, errors.New("that isn't a Ratlines device certificate")
	}
	k, err := e.keys()
	if err != nil {
		return nil, err
	}
	if c.PublicKey != k.WireGuardKey || c.SigningKey != k.SigningKey {
		return nil, errors.New("this certificate is for another device (its keys don't match this phone's)")
	}
	if c.Expired() {
		return nil, errors.New("this certificate has expired")
	}
	out, _ := json.MarshalIndent(c, "", "  ")
	if err := os.WriteFile(filepath.Join(e.dir, "device.cert"), out, 0o600); err != nil {
		return nil, err
	}
	cfg, _ := e.config()
	if cfg.Name != c.Name {
		cfg.Name = c.Name
		_ = e.saveConfig(cfg)
	}
	return &c, nil
}

// --- enrollment (sign in with GitHub/Google/Microsoft)

func (e *Engine) enrollBegin(server, name string, roles []string, ownerName string) (enroll.StartResponse, error) {
	if server == "" || strings.TrimSpace(name) == "" {
		return enroll.StartResponse{}, errors.New("enrolling needs the server's address and a name for this device")
	}
	k, err := e.keys()
	if err != nil {
		return enroll.StartResponse{}, err
	}
	// The device that signs in holds the owner identity (certificates
	// only): its owner key is made here and never leaves it.
	ok, err := cert.NewOwnerKey(e.dir)
	if err != nil {
		return enroll.StartResponse{}, err
	}
	st, err := enroll.Begin(context.Background(), server, enroll.StartRequest{Name: strings.TrimSpace(name), WireGuardKey: k.WireGuardKey, SigningKey: k.SigningKey,
		OwnerKey: ok.PublicKeyHex(), Roles: roles, OwnerName: strings.TrimSpace(ownerName)})
	if err != nil {
		return st, err
	}
	// Kept for enroll.wait; the poll token never leaves the engine.
	e.mu.Lock()
	e.pending[server+"\x00"+name] = st
	e.mu.Unlock()
	st.PollToken = ""
	return st, nil
}

func (e *Engine) enrollWait(server, name string) (*cert.Certificate, error) {
	ctx, cancel := context.WithCancel(context.Background())
	e.mu.Lock()
	st, ok := e.pending[server+"\x00"+name]
	if e.enroll != nil {
		e.enroll()
	}
	e.enroll = cancel
	e.mu.Unlock()
	defer cancel()
	if !ok {
		return nil, errors.New("no enrollment in progress")
	}
	res, err := enroll.Wait(ctx, server, st, nil)
	e.mu.Lock()
	delete(e.pending, server+"\x00"+name)
	e.mu.Unlock()
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return nil, errors.New("cancelled")
		}
		return nil, err
	}
	raw, _ := json.Marshal(res.Cert)
	c, err := e.importCert(raw)
	if err != nil {
		return nil, err
	}
	if res.OwnerCert != nil {
		if err := cert.SaveOwnerCert(e.dir, *res.OwnerCert); err != nil {
			return nil, err
		}
	}
	cfg, _ := e.config()
	if cfg.Coordinator == "" && cfg.P2P == nil {
		// The enrollment server is the coordinator (ratlines-coord
		// -enroll-config); a standalone one is configured by hand.
		cfg.Coordinator = strings.TrimRight(server, "/")
	}
	cfg.Name = c.Name
	return c, e.saveConfig(cfg)
}

// join adds this phone to its owner's identity with the code the main
// device shows (pkg/pair): the phone sends its public keys and waits until
// the owner approves there. Blocking; cancelled by join.cancel.
func (e *Engine) join(codeText, name string) (*cert.Certificate, error) {
	codeText, err := longCode(codeText)
	if err != nil {
		return nil, err
	}
	code, err := pair.Parse(codeText)
	if err != nil {
		return nil, err
	}
	if code.Invite {
		return e.acceptInvite(code, name)
	}
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("joining needs a name for this phone")
	}
	k, err := e.keys()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	e.mu.Lock()
	if e.enroll != nil {
		e.enroll()
	}
	e.enroll = cancel
	e.mu.Unlock()
	defer cancel()
	seal, err := vault.LoadOrCreateSealKey(e.dir)
	if err != nil {
		return nil, err
	}
	if code.Own {
		return e.joinOwnP2P(ctx, code, strings.TrimSpace(name), k, seal)
	}
	res, err := pair.JoinAs(ctx, code, coord.PairJoin{Name: strings.TrimSpace(name), WireGuardKey: k.WireGuardKey, SigningKey: k.SigningKey, SealKey: seal.Public(), Mobile: true})
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return nil, errors.New("cancelled")
		}
		return nil, err
	}
	if len(res.Identity) > 0 {
		b, err := seal.Open(res.Identity)
		if err != nil {
			return nil, fmt.Errorf("your identity didn't arrive intact: %w", err)
		}
		if err := b.Install(e.dir); err != nil {
			return nil, err
		}
	}
	raw, _ := json.Marshal(res.Cert)
	c, err := e.importCert(raw)
	if err != nil {
		return nil, err
	}
	cfg, _ := e.config()
	cfg.Coordinator, cfg.P2P, cfg.Name = code.Coordinator, nil, c.Name
	return c, e.saveConfig(cfg)
}

// joinOwnP2P adds this phone to its owner's devices without a
// coordinator: it asks their device over libp2p until they confirm,
// takes the identity that comes and certifies itself.
func (e *Engine) joinOwnP2P(ctx context.Context, code pair.Code, name string, k Keys, seal *vault.SealKey) (*cert.Certificate, error) {
	node, err := p2p.NewNode(ctx, p2p.Config{StateDir: e.dir, NetworkKey: code.P2P.NetworkKey, Bootstrap: code.P2P.Bootstrap}, e.logger)
	if err != nil {
		return nil, err
	}
	res, err := pair.JoinOwnP2P(ctx, node, code, name, k.WireGuardKey, k.SigningKey, seal.Public(), true)
	node.Close()
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return nil, errors.New("cancelled")
		}
		return nil, err
	}
	c, err := pair.FinishOwn(e.dir, seal, res, name, k.WireGuardKey, k.SigningKey, func(r []string) []string {
		if slices.Contains(r, "mobile") {
			return []string{"mobile"}
		}
		return r
	}, true)
	if err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(c)
	if _, err := e.importCert(raw); err != nil {
		return nil, err
	}
	var pol roles.Policy
	json.Unmarshal(code.P2P.Policy, &pol)
	meshIP := res.MeshIP
	if meshIP == "" {
		meshIP = fmt.Sprintf("10.44.0.%d", 100+mrand.IntN(150))
	}
	cfg, _ := e.config()
	cfg.Name, cfg.Coordinator = name, ""
	cfg.P2P = &agent.P2PConfig{NetworkKey: code.P2P.NetworkKey, Bootstrap: code.P2P.Bootstrap,
		MeshIP: meshIP, Roles: c.Roles, Policy: pol, TrustAnchors: code.P2P.Anchors, Private: code.P2P.Private}
	return &c, e.saveConfig(cfg)
}

// --- connecting

// Prepared is what VpnService needs to set up the TUN device.
type Prepared struct {
	Name   string `json:"name"`
	Mode   string `json:"mode"`
	MeshIP string `json:"mesh_ip"`
	Prefix int    `json:"prefix"`
	// Route is the mesh network to route into the VPN.
	Route string `json:"route"`
	// Routes are all the prefixes to route into the VPN: the mesh, the
	// shares this phone uses, and 0.0.0.0/0 with an exit. Split tunnel:
	// nothing else.
	Routes []string `json:"routes"`
	// Exit: the app must exclude itself from the VPN (its own WireGuard
	// and coordinator traffic would otherwise loop into the tunnel).
	Exit bool `json:"exit"`
	MTU  int  `json:"mtu"`
}

const meshPrefix = 24

func (e *Engine) prepare() (Prepared, error) {
	e.Stop()
	if agent.IsLost(e.dir) {
		return Prepared{}, errors.New("this phone was reported lost: it only reports where it is to its owner")
	}
	cfg, err := e.config()
	if err != nil {
		return Prepared{}, err
	}
	e.markMobile()
	if cfg.Name == "" {
		return Prepared{}, errors.New("this device has no name yet: enroll it or import its certificate")
	}
	id, err := identity.LoadOrCreate(e.dir)
	if err != nil {
		return Prepared{}, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	bt := "off"
	if cfg.Bluetooth && cfg.P2P != nil {
		if _, err := e.bt(); err == nil {
			bt = "android"
		}
	}
	if cfg.P2P != nil {
		no := false
		cfg.P2P.MeetingPoint = &no // a phone comes and goes: never one
	}
	src, closeSrc, rt, err := agent.BuildSource(ctx, agent.SourceOptions{
		StatePath: cfg.stateFile, Coordinator: cfg.Coordinator, P2P: cfg.P2P, Name: cfg.Name, Token: cfg.Token,
		StateDir: e.dir, Iface: "tun", Bluetooth: bt, ID: id,
	}, e.logger)
	if err != nil {
		cancel()
		return Prepared{}, err
	}
	s := &session{ctx: ctx, cancel: cancel, cfg: cfg, id: id, src: src, closeSrc: closeSrc, rt: rt, cidr: meshPrefix, done: make(chan struct{})}
	cleanup := func() {
		cancel()
		if closeSrc != nil {
			closeSrc()
		}
	}

	// In decentralized mode the address is local config; with a
	// coordinator, ask it (allowing a moment for p2p to settle).
	fctx, fcancel := context.WithTimeout(ctx, 30*time.Second)
	defer fcancel()
	var me coord.Device
	for {
		state, err := src.Fetch(fctx)
		if err == nil {
			var ok bool
			if me, ok = state.Device(cfg.Name); ok {
				if state.IsRevoked(me.PublicKey) {
					cleanup()
					return Prepared{}, errors.New("this device has been revoked; it has to be enrolled again")
				}
				break
			}
			err = fmt.Errorf("the network doesn't know a device called %q (yet)", cfg.Name)
		}
		select {
		case <-fctx.Done():
			cleanup()
			return Prepared{}, err
		case <-time.After(time.Second):
		}
	}
	ip := net.ParseIP(me.MeshIP)
	if ip == nil || ip.To4() == nil {
		cleanup()
		return Prepared{}, fmt.Errorf("bad mesh address %q", me.MeshIP)
	}
	s.meshIP = me.MeshIP
	route := &net.IPNet{IP: ip.To4().Mask(net.CIDRMask(meshPrefix, 32)), Mask: net.CIDRMask(meshPrefix, 32)}
	e.mu.Lock()
	e.sess, e.lastErr = s, ""
	e.mu.Unlock()
	mode := "coordinator"
	if rt != nil {
		mode = "p2p"
	}
	e.logger.Info("prepared", "device", cfg.Name, "mode", mode, "mesh_ip", me.MeshIP)
	routes := []string{route.String()}
	if st, err := src.Fetch(ctx); err == nil {
		for _, p := range node.ShareRoutes(st, cfg.Name) {
			routes = append(routes, p.String())
		}
		if cfg.Exit != "" {
			for _, sh := range st.Policy.SharesFor(me.Member(), st.OwnerOf) {
				if sh.Name == cfg.Exit && sh.Kind == roles.ShareExit {
					routes = append(routes, "0.0.0.0/0")
				}
			}
		}
	}
	s.routes = routes                                                       // the first network's (what "state" compares)
	routes = append(append([]string(nil), routes...), e.prepareExtras()...) // and the phone's other networks
	return Prepared{Name: cfg.Name, Mode: mode, MeshIP: me.MeshIP, Prefix: meshPrefix, Route: route.String(), Routes: routes,
		Exit: slices.Contains(routes, "0.0.0.0/0"), MTU: mesh.DefaultMTU}, nil
}

// start runs WireGuard on the TUN fd VpnService created.
func (e *Engine) start(fd int) error {
	e.mu.Lock()
	extras := len(e.extras) > 0
	e.mu.Unlock()
	if !extras {
		dev, err := mesh.NewTUNDeviceFromFD(fd)
		if err != nil {
			return err
		}
		return e.startWith(dev)
	}
	// Several networks: one VPN, split by destination.
	t, err := mesh.TUNFromFD(fd)
	if err != nil {
		return err
	}
	mux := mesh.NewTUNMux(t)
	dev, err := mesh.NewTUNDevice(mux.Port(netip.Prefix{}))
	if err != nil {
		t.Close()
		return err
	}
	e.startExtras(mux)
	go mux.Run()
	return e.startWith(dev)
}

func (e *Engine) startWith(dev *mesh.TUNDevice) error {
	e.mu.Lock()
	s := e.sess
	e.mu.Unlock()
	if s == nil || s.started {
		dev.Close()
		return errors.New("prepare first")
	}
	port, err := agent.LoadOrCreateListenPort(e.dir)
	if err != nil {
		dev.Close()
		return err
	}
	s.dev = dev
	s.node = node.New(node.Config{
		DeviceName: s.cfg.Name, InterfaceName: "tun", ListenPort: port, MeshCIDR: s.cidr,
		SyncInterval: 15 * time.Second, Filter: dev.Filter(), Exit: s.cfg.Exit,
	}, s.id, s.src, dev.Link("tun"), dev.Configurator(), e.logger)
	if !s.cfg.NoRelay {
		if tr := agent.RelayTransport(s.ctx, s.src, e.logger); tr != nil {
			s.fwd = relay.NewForwarder(port, tr, s.node.IsPeer, e.logger)
			s.node.SetRelay(s.fwd)
		}
	}
	api := agent.NewAPI(s.node, s.src, s.rt)
	seen := agent.NewSeenBook(s.node, e.dir) // switched-off devices stay listed
	go seen.Run(s.ctx)
	api.Seen, api.Forget = seen.All, seen.Forget
	api.AfterPanic = func() { e.afterPanic(api.Mode) }
	api.Netshares = func() any { return agent.Netshares(s.node, s.cfg.Exit) }
	res := agent.NewResources(s.ctx, s.node, s.src, e.dir)
	api.Resources = res
	// Signing as this phone for other devices' APIs: with a coordinator,
	// through it; without one, with the certificate itself.
	var peer coord.Peer
	if hs, ok := s.src.(*coord.HTTPSource); ok && hs.DeviceCert() != nil {
		peer = hs
	} else if s.rt != nil && s.rt.Peer != nil {
		peer = s.rt.Peer
	}
	if peer != nil {
		cal := &agent.Calendars{N: s.node, Peer: peer}
		if hs, ok := s.src.(*coord.HTTPSource); ok {
			cal.Src = hs
		}
		res.Cal = cal
		credits := &agent.Credits{N: s.node, Cal: cal, Logger: e.logger}
		if hs, ok := s.src.(*coord.HTTPSource); ok {
			credits.Src = hs
		}
		api.Credits = credits.API()
		go credits.Run(s.ctx)
		// The owner's devices among themselves: their settings (ways out).
		anchors, err := cert.NewTrustAnchors([]string{peer.DeviceCert().Anchor()})
		if s.rt != nil {
			anchors, err = s.rt.Anchors, nil
		}
		if err == nil {
			sib := &agent.Siblings{N: s.node, Peer: peer, Anchors: anchors, Logger: e.logger}
			settings := &agent.Settings{Dir: e.dir, Siblings: sib}
			go seen.Sync(s.ctx, sib) // a new device learns of the ones that are off
			go settings.Run(s.ctx)
			// A phone is mobile: it lets go of the owner key once one of
			// the owner's stationary machines holds it.
			go (&agent.OwnerKeys{Dir: e.dir, N: s.node, Siblings: sib, Peer: peer, Anchors: anchors, Logger: e.logger}).RunMobile(s.ctx)
			api.Settings = settings
			if s.rt != nil {
				// Co-owned machines: this phone shows them and tells of their
				// seal; deciding is for its owner's computers.
				co := &agent.CoOwn{Dir: e.dir, Base: e.dir, N: s.node, Peer: peer, Signer: s.rt.Peer.Signer, Anchors: anchors,
					Siblings: sib, Gossip: s.rt.Gossip(), Logger: e.logger}
				if err := co.Load(); err == nil {
					api.CoOwn = co
					co.Start(s.ctx)
				}
			}
			if s.rt != nil {
				go settings.KeepQuiet(s.ctx, s.rt.Gossip(), s.cfg.Name, nil, false)
			}
			// The owner's stationary machines set this phone up too: its
			// autopanic rules, name and roles (siblings.go: manageable).
			m := &agent.Machine{Dir: e.dir, CertPath: filepath.Join(e.dir, "device.cert"), N: s.node, Peer: peer,
				Siblings: sib, Anchors: anchors, Logger: e.logger, OnPhone: true}
			m.Networks = e.networkIDs
			m.AddOffered = func(_ context.Context, dir string) error { return e.addPrepared(s, s.cfg.Name, dir) }
			m.CertInstalled = func(c cert.Certificate) error { return e.takeCert(c) }
			api.Machine, s.machine, s.sib = m, m, sib
			sib.Manage = api.Handler()
			go sib.Serve(s.ctx)
			go e.keepPrivate(s, sib)
			ways := &agent.Ways{N: s.node, Settings: settings, Peer: peer, Logger: e.logger}
			api.ExitCandidates = ways.Candidates
			// A phone can't be a way out (Android can't forward): jobs,
			// play and containers go out through the owner's network.
			s.jobs = &agent.JobClient{N: s.node, Src: peer, Ways: ways}
			api.Jobs = s.jobs.API()
			api.Containers = s.jobs.ContainersAPI()
		}
		// The private cloud, opened with the identity this phone carries.
		zkAPI := agent.NewZKAPI(e.dir, "", 0, 0, nil, func() []string { return agent.StorageNodes(s.node) })
		api.ZK = zkAPI
		go zkAPI.Keep(s.ctx, e.logger)
		s.zk = api.ZK
	}
	if hs, ok := s.src.(*coord.HTTPSource); ok && hs.DeviceCert() != nil {
		api.Lost = (&agent.LostControl{Src: hs, StateDir: e.dir, Siblings: s.sib}).API()
		// Onion routing as a client (a phone doesn't relay).
		on := &agent.Onion{N: s.node, Src: hs, Dir: e.dir, Logger: e.logger}
		if on.LoadKey() == nil {
			api.Onion = on.View
			api.OnionConnect = func(spec string) error { return on.Connect(s.ctx, spec) }
		}
		lm := &agent.LostMode{N: s.node, Src: hs, Dir: e.dir, Logger: e.logger,
			Restart: func() { go e.Stop(); e.startBeacon() }}
		s.lost = lm
		go lm.Watch(s.ctx)
		go lm.PublishOwnerCert(s.ctx)
	}
	// Autopanic: every trigger, fed by the app's events (unlocks, SIM, ...).
	s.guard = agent.NewGuard(s.node, api, agent.AllTriggers, e.logger)
	s.guard.Dir = e.dir // the owner's own rules for this phone
	if s.machine != nil {
		s.machine.Guard = s.guard
	}
	s.guard.Wipe = func() {
		if s.lost != nil {
			s.lost.Enter(s.ctx, "autopanic") // wipes, then only reports where it is
			return
		}
		e.afterPanic("")
	}
	s.guard.Notify = func(title, text string) {
		e.mu.Lock()
		e.notice = &Notice{Title: title, Text: text, At: time.Now()}
		e.mu.Unlock()
	}
	if s.rt != nil {
		s.guard.Contact = s.rt.Gossip().LastHeard
	}
	go s.guard.Run(s.ctx)
	s.api = api.Handler()
	s.started = true
	go func() {
		defer close(s.done)
		if err := s.node.Run(s.ctx); err != nil && s.ctx.Err() == nil {
			e.logger.Error("stopped", "err", err)
			e.mu.Lock()
			e.lastErr = err.Error()
			e.mu.Unlock()
		}
	}()
	e.logger.Info("connected", "device", s.cfg.Name, "listen_port", port)
	return nil
}

func (e *Engine) afterPanic(mode string) {
	// The phone's other networks (its owner's private one, say) carry the
	// same identity: it revokes itself there too, before it goes quiet.
	elsewhere := e.revokeElsewhere()
	if mode == "p2p" || elsewhere {
		time.Sleep(agent.PanicSpreadTime) // let the self-revocations spread
	}
	e.logger.Warn("PANIC: revoked; wiping keys")
	e.Stop()
	agent.Wipe(e.dir, e.logger)
	_ = os.Remove(filepath.Join(e.dir, configFile))
	e.mu.Lock()
	e.panicked = true
	e.mu.Unlock()
}

// revokeElsewhere revokes this phone in each of its further networks;
// whether there was one.
func (e *Engine) revokeElsewhere() bool {
	e.mu.Lock()
	nets := slices.Clone(e.extras)
	e.mu.Unlock()
	any := false
	for _, x := range nets {
		if x.rt == nil || x.rt.Gossip() == nil {
			continue
		}
		if err := x.rt.Gossip().RevokeSelf("panic: revoked by the device itself"); err != nil {
			e.logger.Warn("panic in another network", "network", strings.ToUpper(x.letter), "err", err)
			continue
		}
		any = true
	}
	return any
}

// Stop disconnects (the app then closes its TUN fd / VpnService).
func (e *Engine) Stop() {
	e.stopExtras()
	e.mu.Lock()
	s := e.sess
	e.sess = nil
	e.mu.Unlock()
	if s == nil {
		return
	}
	s.cancel()
	if s.started {
		select {
		case <-s.done:
		case <-time.After(5 * time.Second):
		}
		if s.fwd != nil {
			s.fwd.Close()
		}
		s.node.Close()
	}
	if s.closeSrc != nil {
		s.closeSrc()
	}
	e.logger.Info("disconnected")
}

// State is whether the engine is connected.
type State struct {
	Prepared  bool   `json:"prepared"`
	Running   bool   `json:"running"`
	LastError string `json:"last_error,omitempty"`
	Panicked  bool   `json:"panicked,omitempty"`
	// RoutesChanged: the shares changed; the app must reconnect for the
	// VPN to carry the new routes.
	RoutesChanged bool `json:"routes_changed,omitempty"`
	// Autopanic: countdowns, and the latest notice to show.
	Autopanic any     `json:"autopanic,omitempty"`
	Notice    *Notice `json:"notice,omitempty"`
	// Lost: this phone was reported lost; it only reports where it is.
	Lost bool `json:"lost,omitempty"`
	// OwnerKey: "locked" or "open" when this phone holds the owner key
	// (it's its owner's only device); "" when it doesn't.
	OwnerKey string `json:"owner_key,omitempty"`
}

func (e *Engine) state() State {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := State{LastError: e.lastErr, Panicked: e.panicked, Notice: e.notice, Lost: e.beacon != nil}
	if _, err := cert.LoadOwnerKey(e.dir); err == nil {
		st.OwnerKey = "locked"
		if e.keyLock.Gate() == nil {
			st.OwnerKey = "open"
		}
	}
	e.notice = nil
	if e.sess != nil {
		st.Prepared, st.Running = true, e.sess.started
		if e.sess.guard != nil {
			st.Autopanic = e.sess.guard.Status()
		}
		if e.sess.started && e.sess.node != nil {
			st.RoutesChanged = !sameRoutes(e.sess.routes, e.currentRoutes(e.sess))
		}
		if e.sess.reconnect {
			st.RoutesChanged = true // a new certificate: the app reconnects with it
		}
	}
	return st
}

// APIResponse is the agent API's answer.
type APIResponse struct {
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body,omitempty"`
	Text   string          `json:"text,omitempty"`
}

func (e *Engine) api(method, path string, body json.RawMessage) (APIResponse, error) {
	e.mu.Lock()
	var h http.Handler
	if e.sess != nil {
		h = e.sess.api
	}
	e.mu.Unlock()
	if h == nil {
		return APIResponse{}, errors.New("not connected")
	}
	if method == "" {
		method = http.MethodGet
	}
	req := httptest.NewRequest(method, "http://agent"+path, bytes.NewReader(body))
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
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

// bt is the Bluetooth bridge to the app, made on first use.
func (e *Engine) bt() (*bluetooth.Bridge, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.bridge == nil {
		b, err := bluetooth.NewBridge()
		if err != nil {
			return nil, err
		}
		b.SameUser = sameUser
		e.bridge = b
		bluetooth.Register("android", b)
	}
	return e.bridge, nil
}

// --- logs: the last lines, for the app's log screen

type ring struct {
	mu    sync.Mutex
	lines []string
	max   int
}

func newRing(max int) *ring { return &ring{max: max} }

func (r *ring) Write(p []byte) (int, error) {
	r.mu.Lock()
	for _, l := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		r.lines = append(r.lines, l)
	}
	if over := len(r.lines) - r.max; over > 0 {
		r.lines = r.lines[over:]
	}
	r.mu.Unlock()
	return len(p), nil
}

func (r *ring) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.lines, "\n")
}

// currentRoutes is what the VPN should carry now (see prepare).
func (e *Engine) currentRoutes(s *session) []string {
	net := s.node.Network()
	me, ok := net.Device(s.cfg.Name)
	if !ok || len(s.routes) == 0 {
		return s.routes
	}
	out := []string{s.routes[0]} // the mesh
	for _, p := range node.ShareRoutes(net, s.cfg.Name) {
		out = append(out, p.String())
	}
	for _, sh := range net.Policy.SharesFor(me.Member(), net.OwnerOf) {
		if s.cfg.Exit != "" && sh.Name == s.cfg.Exit && sh.Kind == roles.ShareExit {
			out = append(out, "0.0.0.0/0")
		}
	}
	return out
}

func sameRoutes(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}

// --- play sessions

// play opens a play session on a host (agent.JobClient.Play) and offers
// its stream to the app on a loopback port, for one connection that first
// sends the token: no other app on the phone can attach to it. Mesh
// addresses are reachable from this app only without an exit chosen
// (with one, the app is outside its own VPN).
func (e *Engine) play(body json.RawMessage) (any, error) {
	var req struct {
		Host     string   `json:"host"`
		Resource string   `json:"resource"`
		Codecs   []string `json:"codecs"`
	}
	if err := json.Unmarshal(body, &req); err != nil || req.Host == "" || req.Resource == "" {
		return nil, errors.New("play: host and resource")
	}
	e.mu.Lock()
	var jc *agent.JobClient
	if e.sess != nil {
		jc = e.sess.jobs
	}
	e.mu.Unlock()
	if jc == nil {
		return nil, errors.New("play sessions need a connection to a coordinator")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	remote, err := jc.Play(ctx, req.Host, req.Resource, req.Codecs, false)
	if err != nil {
		return nil, err
	}
	return loopback(remote)
}

// acceptInvite brings this phone in with a friend's invite (a link): it
// makes the phone owner's own identity here, has the inviter's device
// certify it, signs its own certificate and, with a coordinator,
// registers. Without a coordinator it keeps what the invite brought to
// reach the network.
func (e *Engine) acceptInvite(code pair.Code, name string) (*cert.Certificate, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("joining needs a name for this phone")
	}
	if _, err := cert.LoadOwnerKey(e.dir); err == nil {
		return nil, errors.New("this phone already carries an identity")
	}
	ownerKey, err := cert.NewOwnerKey(e.dir)
	if err != nil {
		return nil, err
	}
	k, err := e.keys()
	if err != nil {
		return nil, err
	}
	signer, err := cert.LoadOrCreateSigningIdentity(e.dir)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	e.mu.Lock()
	if e.enroll != nil {
		e.enroll()
	}
	e.enroll = cancel
	e.mu.Unlock()
	defer cancel()
	var oc cert.OwnerCert
	meshIP := ""
	if code.P2P != nil {
		node, err := p2p.NewNode(ctx, p2p.Config{StateDir: e.dir, NetworkKey: code.P2P.NetworkKey, Bootstrap: code.P2P.Bootstrap}, e.logger)
		if err != nil {
			return nil, err
		}
		oc, meshIP, err = pair.JoinInviteP2P(ctx, node, code, name, k.WireGuardKey, k.SigningKey, ownerKey.PublicKeyHex())
		node.Close()
		if err != nil {
			return nil, err
		}
	} else if oc, err = pair.JoinInvite(ctx, code, name, k.WireGuardKey, k.SigningKey, ownerKey.PublicKeyHex()); err != nil {
		return nil, err
	}
	if err := cert.SaveOwnerCert(e.dir, oc); err != nil {
		return nil, err
	}
	if _, err := vault.CloudKey(e.dir); err != nil {
		return nil, err
	}
	mobile := oc.Roles
	if slices.Contains(oc.Roles, "mobile") {
		mobile = []string{"mobile"}
	}
	c, err := cert.SignMobileCert(name, k.WireGuardKey, k.SigningKey, mobile, time.Time{}, oc, ownerKey)
	if err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(c)
	if _, err := e.importCert(raw); err != nil {
		return nil, err
	}
	cfg, _ := e.config()
	cfg.Name = name
	if code.P2P != nil {
		var pol roles.Policy
		json.Unmarshal(code.P2P.Policy, &pol)
		if meshIP == "" {
			meshIP = fmt.Sprintf("10.44.0.%d", 100+mrand.IntN(150))
		}
		cfg.Coordinator, cfg.P2P = "", &agent.P2PConfig{NetworkKey: code.P2P.NetworkKey, Bootstrap: code.P2P.Bootstrap,
			MeshIP: meshIP, Roles: c.Roles, Policy: pol, TrustAnchors: code.P2P.Anchors, Private: code.P2P.Private}
	} else {
		src := coord.NewHTTPSource(code.Coordinator, name, "")
		src.SetDeviceAuth(c, signer)
		resp, err := src.Request(ctx, "POST", "/v1/register", nil)
		if err != nil {
			return nil, err
		}
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("the network refused this phone: %s", strings.TrimSpace(string(msg)))
		}
		cfg.Coordinator, cfg.P2P = code.Coordinator, nil
	}
	return &c, e.saveConfig(cfg)
}

// loopback offers remote to the app on a loopback port, for one connection
// that first sends the token (one line): no other app on the phone can
// attach to it.
func loopback(remote net.Conn) (any, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		remote.Close()
		return nil, err
	}
	tok := make([]byte, 16)
	rand.Read(tok)
	token := hex.EncodeToString(tok)
	go func() {
		defer remote.Close()
		defer ln.Close()
		ln.(*net.TCPListener).SetDeadline(time.Now().Add(30 * time.Second))
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			line := make([]byte, 0, 40)
			b := make([]byte, 1)
			for len(line) < 64 { // byte by byte: nothing after the token is taken
				if _, err := c.Read(b); err != nil || b[0] == '\n' {
					break
				}
				line = append(line, b[0])
			}
			if strings.TrimSpace(string(line)) != token {
				c.Close()
				continue
			}
			c.SetReadDeadline(time.Time{})
			ln.Close()
			done := make(chan struct{}, 2)
			go func() { io.Copy(remote, c); done <- struct{}{} }()
			go func() { io.Copy(c, remote); done <- struct{}{} }()
			<-done
			c.Close()
			return
		}
	}()
	return map[string]any{"port": ln.Addr().(*net.TCPAddr).Port, "token": token}, nil
}

// shell opens a shell in one of the owner's containers, offered to the app
// on a loopback port (rshell frames).
func (e *Engine) shell(body json.RawMessage) (any, error) {
	var req struct {
		Host string `json:"host"`
		ID   string `json:"id"`
	}
	if err := json.Unmarshal(body, &req); err != nil || req.Host == "" || req.ID == "" {
		return nil, errors.New("shell: host and id")
	}
	e.mu.Lock()
	var jc *agent.JobClient
	if e.sess != nil {
		jc = e.sess.jobs
	}
	e.mu.Unlock()
	if jc == nil {
		return nil, errors.New("not connected")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	remote, err := jc.Shell(ctx, req.Host, req.ID)
	if err != nil {
		return nil, err
	}
	return loopback(remote)
}

// zkFile stores a file (from the app's cache) in the private cloud, or
// fetches one into it.
func (e *Engine) zkFile(put bool, body json.RawMessage) (any, error) {
	var req struct {
		Name string `json:"name"`
		Path string `json:"path"`
	}
	if err := json.Unmarshal(body, &req); err != nil || req.Name == "" || req.Path == "" {
		return nil, errors.New("zk: name and path")
	}
	e.mu.Lock()
	var z agentapi.ZKControl
	if e.sess != nil {
		z = e.sess.zk
	}
	e.mu.Unlock()
	if z == nil {
		return nil, errors.New("not connected")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	if put {
		f, err := os.Open(req.Path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return nil, z.Put(ctx, req.Name, f)
	}
	f, err := os.OpenFile(req.Path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	if err := z.Get(ctx, req.Name, f); err != nil {
		f.Close()
		os.Remove(req.Path)
		return nil, err
	}
	return nil, f.Close()
}

// takeCert installs a new certificate for this phone, made by one of the
// owner's stationary machines (another name, other roles), and has the
// app reconnect with it.
func (e *Engine) takeCert(c cert.Certificate) error {
	raw, _ := json.Marshal(c)
	if _, err := e.importCert(raw); err != nil {
		return err
	}
	cfg, err := e.config()
	if err != nil {
		return err
	}
	cfg.Name = c.Name
	if cfg.P2P != nil {
		cfg.P2P.Roles = c.Roles
	}
	if err := e.saveConfig(cfg); err != nil {
		return err
	}
	e.mu.Lock()
	if e.sess != nil {
		e.sess.reconnect = true
	}
	e.mu.Unlock()
	return nil
}

// longCode is the long code for a short one (five words, three numbers),
// looked for nearby and on the public DHT; a long code stays as it is.
func longCode(text string) (string, error) {
	if !pair.LooksShort(text) {
		return text, nil
	}
	s, err := pair.ParseShort(text)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	blob, err := p2p.FindShort(ctx, s.ID(), nil)
	if err != nil {
		return "", err
	}
	return s.Open(blob)
}

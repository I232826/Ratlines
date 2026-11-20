package agent

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"ratlines/pkg/coord"
	"ratlines/pkg/node"
	"ratlines/pkg/onion"
	"ratlines/pkg/secretfile"
)

// OnionPort is where devices relay onion circuits, on their mesh address.
const OnionPort = 7173

// Onion is onion routing on this device (pkg/onion): a relay when the
// network's profile turns it on, hidden services it offers, and local
// ports that reach others' hidden services.
type Onion struct {
	N        *node.Node
	Src      *coord.HTTPSource
	Dir      string
	Logger   *slog.Logger
	Relaying bool // this device relays for others (Linux agents)

	key      *ecdh.PrivateKey
	mu       sync.Mutex
	services []OnionServiceView
}

// OnionServiceView is a hidden service this device offers.
type OnionServiceView struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	Target  string `json:"target"`
	Hops    int    `json:"hops"`
}

// LoadKey reads or makes the relay key.
func (o *Onion) LoadKey() error {
	p := filepath.Join(o.Dir, "onion.key")
	raw, err := secretfile.Read(p)
	if err == nil && len(raw) == 32 {
		o.key, err = ecdh.X25519().NewPrivateKey(raw)
		return err
	}
	o.key, _ = ecdh.X25519().GenerateKey(rand.Reader)
	return secretfile.Write(p, o.key.Bytes(), 0o600)
}

// on reports whether the network's profile has onion routing on.
func (o *Onion) on() bool { return o.N != nil && o.N.Status().Profile.Onion }

// AnnouncedKey is the relay key to announce (empty: not relaying).
func (o *Onion) AnnouncedKey() string {
	if !o.Relaying || o.key == nil || !o.on() {
		return ""
	}
	return hex.EncodeToString(o.key.PublicKey().Bytes())
}

// --- onion.Directory

// Relays are the network's relays this device can reach.
func (o *Onion) Relays() []onion.Hop {
	var out []onion.Hop
	nw := o.N.Network()
	attested := nw.Policy.Profile.Features().Attestation
	for _, d := range nw.Devices {
		if d.OnionKey == "" || d.MeshIP == "" || nw.IsCutOff(d.PublicKey) {
			continue
		}
		if attested && d.Attested == "" {
			continue // its address isn't confirmed by three verified people
		}
		raw, err := hex.DecodeString(d.OnionKey)
		if err != nil {
			continue
		}
		k, err := ecdh.X25519().NewPublicKey(raw)
		if err != nil {
			continue
		}
		out = append(out, onion.Hop{Name: d.Name, Addr: net.JoinHostPort(d.MeshIP, strconv.Itoa(OnionPort)), Key: k})
	}
	return out
}

// Lookup asks the coordinator where a service waits.
func (o *Onion) Lookup(ctx context.Context, service string) (onion.Descriptor, error) {
	var d onion.Descriptor
	resp, err := o.Src.Request(ctx, http.MethodGet, "/v1/onion/services/"+service, nil)
	if err != nil {
		return d, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return d, fmt.Errorf("onion: %s", strings.TrimSpace(string(msg)))
	}
	return d, json.NewDecoder(resp.Body).Decode(&d)
}

// Publish tells the coordinator where a service of ours waits.
func (o *Onion) Publish(ctx context.Context, d onion.Descriptor) error {
	raw, _ := json.Marshal(d)
	resp, err := o.Src.Request(ctx, http.MethodPost, "/v1/onion/services", raw)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("onion: publishing: %s", resp.Status)
	}
	return nil
}

func dialMesh(ctx context.Context, addr string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", addr)
}

// RunRelay relays on the mesh address while the profile has onion on.
func (o *Onion) RunRelay(ctx context.Context) {
	if !o.Relaying {
		return
	}
	r := &onion.Relay{Key: o.key, Dial: dialMesh, Logger: o.Logger}
	for ctx.Err() == nil {
		ip := o.N.Status().MeshIP
		if !o.on() || ip == "" {
			sleepCtx(ctx, 10*time.Second)
			continue
		}
		l, err := net.Listen("tcp", net.JoinHostPort(ip, strconv.Itoa(OnionPort)))
		if err != nil {
			o.Logger.Warn("onion relay", "err", err)
			sleepCtx(ctx, 10*time.Second)
			continue
		}
		o.Logger.Info("relaying onion circuits", "listen", l.Addr())
		go func() { <-ctx.Done(); l.Close() }()
		r.Serve(l)
	}
}

func sleepCtx(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// parseSpec reads "a=b[@hops]".
func parseSpec(spec string) (left, right string, hops int, err error) {
	hops = 3
	left, right, ok := strings.Cut(strings.TrimSpace(spec), "=")
	if r, h, ok2 := strings.Cut(right, "@"); ok2 {
		right = r
		if hops, err = strconv.Atoi(h); err != nil || (hops != 1 && hops != 3) {
			return "", "", 0, fmt.Errorf("hops are 1 or 3: %q", spec)
		}
	}
	if !ok || left == "" || right == "" {
		return "", "", 0, fmt.Errorf("want name=host:port[@hops]: %q", spec)
	}
	return left, right, hops, nil
}

// Serve offers target as the hidden service name (its key kept in the
// state directory, so the address stays the same).
func (o *Onion) Serve(ctx context.Context, spec string) error {
	name, target, hops, err := parseSpec(spec)
	if err != nil {
		return err
	}
	p := filepath.Join(o.Dir, "onion-services", strings.ReplaceAll(name, "/", "_"))
	var key ed25519.PrivateKey
	if raw, err := secretfile.Read(p); err == nil && len(raw) == ed25519.SeedSize {
		key = ed25519.NewKeyFromSeed(raw)
	} else {
		_, key, _ = ed25519.GenerateKey(rand.Reader)
		os.MkdirAll(filepath.Dir(p), 0o700)
		if err := secretfile.Write(p, key.Seed(), 0o600); err != nil {
			return err
		}
	}
	sv := &onion.Service{Key: key, Hops: hops, Dir: o, Dial: dialMesh, Self: o.N.Status().Name, Handle: onion.ForwardTo(target), Logger: o.Logger}
	o.mu.Lock()
	o.services = append(o.services, OnionServiceView{Name: name, Address: sv.Address(), Target: target, Hops: hops})
	o.mu.Unlock()
	o.Logger.Info("hidden service", "name", name, "address", sv.Address(), "target", target, "hops", hops)
	go func() {
		for ctx.Err() == nil {
			if !o.on() {
				sleepCtx(ctx, 15*time.Second)
				continue
			}
			sv.Self = o.N.Status().Name
			sv.Run(ctx)
		}
	}()
	return nil
}

// Connect listens on a local address and reaches a hidden service for
// every connection.
func (o *Onion) Connect(ctx context.Context, spec string) error {
	service, listen, hops, err := parseSpec(spec)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); l.Close() }()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				dctx, cancel := context.WithTimeout(ctx, 30*time.Second)
				s, err := onion.Dial(dctx, o, dialMesh, service, hops, o.N.Status().Name)
				cancel()
				if err != nil {
					o.Logger.Warn("onion connect", "err", err)
					c.Close()
					return
				}
				done := make(chan struct{}, 2)
				go func() { io.Copy(s, c); done <- struct{}{} }()
				go func() { io.Copy(c, s); done <- struct{}{} }()
				<-done
				s.Close()
				c.Close()
			}()
		}
	}()
	o.Logger.Info("reaching a hidden service", "listen", l.Addr(), "service", service[:12]+"…", "hops", hops)
	return nil
}

// View is GET /onion.
func (o *Onion) View() any {
	o.mu.Lock()
	defer o.mu.Unlock()
	return map[string]any{"on": o.on(), "relaying": o.AnnouncedKey() != "", "relays": len(o.Relays()), "services": append([]OnionServiceView{}, o.services...)}
}

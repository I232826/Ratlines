package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/node"
	"github.com/I232826/Ratlines/pkg/p2p"
	"github.com/I232826/Ratlines/pkg/vault"
)

// OwnerKeys replaces the owner's key when a device that carried it is
// gone (cert/succession.go): this device makes a new one, has it
// certified by whoever certified the old one (the network's anchor, or
// the person who invited the owner), retires the old one with a
// succession that keeps the owner's other devices and the people they
// invited, and spreads it. The owner's other devices then fetch the new
// key, sealed to each one's own seal key.
type OwnerKeys struct {
	Dir      string
	N        *node.Node
	Siblings *Siblings
	Peer     coord.Peer
	Src      *coord.HTTPSource // with a coordinator
	Gossip   *p2p.Gossip       // without one
	Invites  *Invites
	Anchors  cert.TrustAnchors
	Logger   *slog.Logger
	// OtherNetworks hands a new key to this device's other networks.
	OtherNetworks func(ctx context.Context, nk *cert.SigningIdentity)
}

// TellOtherNetworks hands a new owner key to the agents of this device's
// other networks (control sockets b.sock, … in runDir).
func TellOtherNetworks(runDir string, logger *slog.Logger) func(context.Context, *cert.SigningIdentity) {
	return func(ctx context.Context, nk *cert.SigningIdentity) {
		socks, _ := filepath.Glob(filepath.Join(runDir, "[b-p].sock"))
		body, _ := json.Marshal(map[string]string{"key": hex.EncodeToString(nk.Private.Seed())})
		for _, sock := range socks {
			c := http.Client{Timeout: 2 * time.Minute, Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "unix", sock)
				}}}
			resp, err := c.Post("http://agent/identity/new-owner-key", "application/json", bytes.NewReader(body))
			if err != nil {
				logger.Warn("new owner key in another network", "socket", sock, "err", err)
				continue
			}
			msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
			resp.Body.Close()
			if resp.StatusCode >= 300 {
				logger.Warn("new owner key in another network", "socket", sock, "err", strings.TrimSpace(string(msg)))
			}
		}
	}
}

type succeedRequest struct {
	Prev     cert.OwnerCert `json:"prev"`
	Key      string         `json:"key"`
	Handover string         `json:"handover"`
}

type succeedAnswer struct {
	OwnerCert *cert.OwnerCert `json:"owner_cert,omitempty"`
	Error     string          `json:"error,omitempty"`
}

type sealedOwnerKey struct {
	Version int64  `json:"version"`
	Sealed  []byte `json:"sealed,omitempty"`
}

// Start certifies others' new keys where this device can, hands the
// owner's key to their other devices, and keeps up with successions.
func (k *OwnerKeys) Start(ctx context.Context) {
	k.Siblings.Open("/v1/open/succeed/", k.issue)
	k.Siblings.Answer("/v1/sibling/ownerkey/", k.give)
	k.Siblings.StationaryOnly("/v1/sibling/ownerkey/")
	k.Siblings.Share("/v1/sibling/ownercert", k.ownerCert)
	k.Siblings.Share("/v1/sibling/keyholder", k.keyholder)
	go k.run(ctx)
}

// RunMobile is the phone app's part (it serves nothing to siblings): it
// lets go of the owner key once a stationary machine of the owner holds
// it, and takes the owner's new certificate after a succession.
func (k *OwnerKeys) RunMobile(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		if o, err := cert.LoadOwnerIdentityUnlocked(k.Dir); err == nil {
			if cert.Retired(o.Cert.Key) {
				cert.DropOwnerKey(k.Dir)
				k.fetchCert(ctx, o.Cert)
			} else {
				k.dropIfHeldElsewhere(ctx, o)
			}
		} else if oc, err := cert.LoadOwnerCert(k.Dir); err == nil && cert.Retired(oc.Key) {
			k.fetchCert(ctx, oc)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ownerCert is the owner certificate this device has (mobile devices
// take a new one from here after a succession: they get no key).
func (k *OwnerKeys) ownerCert() any {
	oc, err := cert.LoadOwnerCert(k.Dir)
	if err != nil {
		return struct{}{}
	}
	return oc
}

// keyholderAnswer: a stationary machine of the owner that holds the key.
type keyholderAnswer struct {
	Key  string            `json:"key,omitempty"` // the owner key's public half
	Cert *cert.Certificate `json:"cert,omitempty"`
}

// keyholder tells the owner's mobile devices this machine holds the key
// (they drop theirs then).
func (k *OwnerKeys) keyholder() any {
	c := k.Peer.DeviceCert()
	o, err := cert.LoadOwnerIdentity(k.Dir)
	if c == nil || c.Mobile || err != nil || cert.Retired(o.Cert.Key) {
		return keyholderAnswer{}
	}
	return keyholderAnswer{Key: o.Cert.Key, Cert: c}
}

// IsMobile: this device's certificate marks it mobile.
func (k *OwnerKeys) isMobile() bool {
	c := k.Peer.DeviceCert()
	return c != nil && c.Mobile
}

// dropIfHeldElsewhere: a mobile device that still carries the owner key
// (it was the owner's first device, or from before mobile devices went
// without) lets it go once a stationary machine of theirs holds it.
func (k *OwnerKeys) dropIfHeldElsewhere(ctx context.Context, o *cert.OwnerIdentity) {
	dropped := false
	k.Siblings.Each(ctx, "/v1/sibling/keyholder", func(device string, raw json.RawMessage) {
		var a keyholderAnswer
		if dropped || json.Unmarshal(raw, &a) != nil || a.Cert == nil || a.Key != o.Cert.Key {
			return
		}
		c := a.Cert
		if c.Mobile || c.Name != device || c.Owner != o.Cert.Owner || c.Verify(k.Anchors) != nil {
			return
		}
		if err := cert.DropOwnerKey(k.Dir); err != nil {
			k.Logger.Warn("couldn't drop the owner key from this mobile device", "err", err)
			return
		}
		dropped = true
		k.Logger.Warn("this mobile device no longer carries your owner key: your stationary machine holds it", "holder", device)
	})
}

// fetchKey takes the owner key (the same one, or its successor) from a
// sibling: a machine that became stationary.
func (k *OwnerKeys) fetchKey(ctx context.Context, cur cert.OwnerCert) {
	seal, err := vault.LoadOrCreateSealKey(k.Dir)
	if err != nil {
		return
	}
	done := false
	k.Siblings.EachStationary(ctx, "/v1/sibling/ownerkey/"+seal.Public(), func(device string, raw json.RawMessage) {
		var s sealedOwnerKey
		if done || json.Unmarshal(raw, &s) != nil || len(s.Sealed) == 0 {
			return
		}
		plain, err := seal.OpenBytes(s.Sealed)
		if err != nil {
			return
		}
		var v struct {
			Key  string         `json:"key"`
			Cert cert.OwnerCert `json:"cert"`
		}
		if json.Unmarshal(plain, &v) != nil || (v.Cert.Key != cur.Key && !succeeds(v.Cert, cur.Key)) || cert.Retired(v.Cert.Key) || v.Cert.Verify(k.Anchors) != nil {
			return
		}
		nk, err := cert.SigningIdentityFromSeedHex(v.Key)
		if err != nil || nk.PublicKeyHex() != v.Cert.Key || cert.ReplaceOwnerKey(k.Dir, nk, v.Cert) != nil {
			return
		}
		done = true
		k.Logger.Info("this machine is stationary now: it carries your owner key", "from", device)
	})
}

// fetchCert takes the owner's new certificate (mobile devices: no key).
func (k *OwnerKeys) fetchCert(ctx context.Context, cur cert.OwnerCert) {
	done := false
	k.Siblings.Each(ctx, "/v1/sibling/ownercert", func(device string, raw json.RawMessage) {
		var oc cert.OwnerCert
		if done || json.Unmarshal(raw, &oc) != nil || !succeeds(oc, cur.Key) || cert.Retired(oc.Key) || oc.Verify(k.Anchors) != nil {
			return
		}
		if cert.SaveOwnerCert(k.Dir, oc) == nil {
			done = true
			k.Logger.Info("your new owner certificate, from another of your devices", "from", device)
		}
	})
}

func (k *OwnerKeys) anchor() *cert.SigningIdentity {
	a, err := cert.LoadSigningIdentity(filepath.Join(k.Dir, "network-anchor"))
	if err != nil {
		return nil
	}
	return a
}

// issue certifies an owner's new key, for a device of theirs, if this
// device certified the old one: it holds the network's anchor, or the
// owner's key of the person who invited them.
func (k *OwnerKeys) issue(c *cert.Certificate, arg string) (any, int) {
	raw, err := base64.RawURLEncoding.DecodeString(arg)
	var req succeedRequest
	if err != nil || json.Unmarshal(raw, &req) != nil {
		return succeedAnswer{Error: "bad request"}, http.StatusBadRequest
	}
	p := req.Prev
	switch {
	case c.Owner == "" || c.Owner != p.Owner:
		return succeedAnswer{Error: "only the owner's own devices ask"}, http.StatusForbidden
	case cert.Retired(p.Key):
		return succeedAnswer{Error: "that key was replaced already"}, http.StatusConflict
	case p.Verify(k.Anchors) != nil:
		return succeedAnswer{Error: "that certificate doesn't count"}, http.StatusForbidden
	}
	var oc cert.OwnerCert
	if p.Via == nil {
		a := k.anchor()
		if a == nil || a.PublicKeyHex() != p.Issuer {
			return succeedAnswer{Error: "not certified here"}, http.StatusNotFound
		}
		oc, err = cert.SucceedOwnerCert(p, req.Key, req.Handover, a, nil)
	} else {
		o, lerr := cert.LoadOwnerIdentity(k.Dir)
		if lerr != nil || o.Cert.Owner != p.Via.Owner || cert.Retired(o.Cert.Key) {
			return succeedAnswer{Error: "not certified here"}, http.StatusNotFound
		}
		oc, err = cert.SucceedOwnerCert(p, req.Key, req.Handover, o.Key, &o.Cert)
	}
	if err != nil {
		return succeedAnswer{Error: err.Error()}, http.StatusBadRequest
	}
	k.Logger.Info("certified an owner's new key", "owner", p.OwnerName, "for", c.Name)
	return succeedAnswer{OwnerCert: &oc}, http.StatusOK
}

// give hands the owner's key to another of their devices, sealed to the
// seal key it names.
func (k *OwnerKeys) give(_ string, pub string) any {
	o, err := cert.LoadOwnerIdentity(k.Dir)
	if err != nil || cert.Retired(o.Cert.Key) {
		return sealedOwnerKey{}
	}
	raw, _ := json.Marshal(map[string]any{"key": hex.EncodeToString(o.Key.Private.Seed()), "cert": o.Cert})
	sealed, err := vault.SealBytes(raw, pub)
	if err != nil {
		return sealedOwnerKey{}
	}
	return sealedOwnerKey{Version: o.Cert.IssuedAt, Sealed: sealed}
}

func (k *OwnerKeys) run(ctx context.Context) {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for {
		// With a coordinator, successions come with the network.
		for _, x := range k.N.Network().Successions {
			if ok, _ := cert.Accept(x, k.Anchors); ok {
				k.Logger.Warn("an owner key was retired", "key", x.Old, "owner", x.New.OwnerName)
			}
		}
		if o, err := cert.LoadOwnerIdentityUnlocked(k.Dir); err == nil && cert.Retired(o.Cert.Key) && k.isMobile() {
			cert.DropOwnerKey(k.Dir) // a retired key, and mobile devices get no new one
			k.fetchCert(ctx, o.Cert)
		} else if err == nil && cert.Retired(o.Cert.Key) {
			k.fetch(ctx, o)
		} else if err == nil && k.isMobile() {
			k.dropIfHeldElsewhere(ctx, o)
		} else if oc, err := cert.LoadOwnerCert(k.Dir); err == nil && cert.Retired(oc.Key) {
			k.fetchCert(ctx, oc)
		} else if _, kerr := cert.LoadOwnerKey(k.Dir); err == nil && kerr != nil && !k.isMobile() && k.Peer.DeviceCert() != nil {
			// Made stationary (it was mobile): it takes the key now.
			k.fetchKey(ctx, oc)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// fetch takes the owner's new key from another of their devices.
func (k *OwnerKeys) fetch(ctx context.Context, cur *cert.OwnerIdentity) {
	seal, err := vault.LoadOrCreateSealKey(k.Dir)
	if err != nil {
		return
	}
	done := false
	k.Siblings.Each(ctx, "/v1/sibling/ownerkey/"+seal.Public(), func(device string, raw json.RawMessage) {
		var s sealedOwnerKey
		if done || json.Unmarshal(raw, &s) != nil || len(s.Sealed) == 0 {
			return
		}
		plain, err := seal.OpenBytes(s.Sealed)
		if err != nil {
			return
		}
		var v struct {
			Key  string         `json:"key"`
			Cert cert.OwnerCert `json:"cert"`
		}
		if json.Unmarshal(plain, &v) != nil || !succeeds(v.Cert, cur.Cert.Key) || cert.Retired(v.Cert.Key) || v.Cert.Verify(k.Anchors) != nil {
			return
		}
		nk, err := cert.SigningIdentityFromSeedHex(v.Key)
		if err != nil || cert.ReplaceOwnerKey(k.Dir, nk, v.Cert) != nil {
			return
		}
		done = true
		k.Logger.Info("your new owner key, from another of your devices", "from", device)
	})
}

// succeeds: oc's line of predecessors reaches key.
func succeeds(oc cert.OwnerCert, key string) bool {
	for p := oc.Succeeds; p != nil; p = p.Succeeds {
		if p.Key == key {
			return true
		}
	}
	return false
}

// Succeed replaces the owner's key, because gone (a device name, or "")
// is lost or revoked.
func (k *OwnerKeys) Succeed(ctx context.Context, gone string) error {
	nk, err := cert.NewSigningIdentity()
	if err != nil {
		return err
	}
	if err := k.SucceedTo(ctx, gone, nk); err != nil {
		return err
	}
	// The same new key in this device's other networks (their agents).
	if k.OtherNetworks != nil {
		k.OtherNetworks(ctx, nk)
	}
	return nil
}

// SucceedTo replaces the owner's key with nk (made here, or in another
// network of this device's, so the person keeps one key everywhere).
func (k *OwnerKeys) SucceedTo(ctx context.Context, gone string, nk *cert.SigningIdentity) error {
	o, err := cert.LoadOwnerIdentity(k.Dir)
	if err != nil {
		return errors.New("this device doesn't carry your identity")
	}
	if o.Cert.Key == nk.PublicKeyHex() {
		return nil // already
	}
	if cert.Retired(o.Cert.Key) {
		return errors.New("your key was replaced already; this device takes the new one from your others")
	}
	nc, err := k.certify(ctx, o.Cert, nk.PublicKeyHex(), cert.HandOver(o.Key, o.Cert.Owner, nk.PublicKeyHex()))
	if err != nil {
		return err
	}
	x, err := cert.NewSuccession(o.Key, nk, nc, k.keep(ctx, o.Cert.Owner, gone))
	if err != nil {
		return err
	}
	ok, err := cert.Accept(x, k.Anchors)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("your key was replaced already, from somewhere else")
	}
	if err := cert.ReplaceOwnerKey(k.Dir, nk, nc); err != nil {
		return err
	}
	k.spread(ctx, x)
	k.Logger.Info("your owner key was replaced", "because", gone, "kept", len(x.Keep))
	return nil
}

// certify has the new key certified: here, if this device holds the
// anchor that certified the old one, or else by a device that does.
func (k *OwnerKeys) certify(ctx context.Context, prev cert.OwnerCert, key, handover string) (cert.OwnerCert, error) {
	if prev.Via == nil {
		if a := k.anchor(); a != nil && a.PublicKeyHex() == prev.Issuer {
			return cert.SucceedOwnerCert(prev, key, handover, a, nil)
		}
	}
	raw, _ := json.Marshal(succeedRequest{Prev: prev, Key: key, Handover: handover})
	path := "/v1/open/succeed/" + base64.RawURLEncoding.EncodeToString(raw)
	nw := k.N.Network()
	self := k.N.Status().Name
	last := "no device that can certify it answered"
	for _, d := range nw.Devices {
		if d.Name == self || d.MeshIP == "" || nw.IsCutOff(d.PublicKey) {
			continue
		}
		if prev.Via != nil && d.Owner != prev.Via.Owner {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		resp, err := k.Peer.PeerRequest(cctx, http.MethodGet, "http://"+net.JoinHostPort(d.MeshIP, strconv.Itoa(SiblingPort))+path, nil)
		if err != nil {
			cancel()
			continue
		}
		var a succeedAnswer
		json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&a)
		resp.Body.Close()
		cancel()
		if resp.StatusCode == http.StatusOK && a.OwnerCert != nil && a.OwnerCert.Key == key && a.OwnerCert.Succeeds != nil && a.OwnerCert.Succeeds.Key == prev.Key {
			return *a.OwnerCert, nil
		}
		if resp.StatusCode != http.StatusNotFound && a.Error != "" {
			last = d.Name + ": " + a.Error
		}
	}
	return cert.OwnerCert{}, fmt.Errorf("couldn't have your new key certified (%s)", last)
}

// keep is what the old key signed that still counts: the owner's devices
// but gone and those cut off, and everyone their devices invited.
func (k *OwnerKeys) keep(ctx context.Context, owner, gone string) []string {
	var out []string
	nw := k.N.Network()
	for _, d := range nw.Devices {
		if d.Owner == owner && d.Name != gone && !nw.IsCutOff(d.PublicKey) {
			out = append(out, "device:"+d.PublicKey)
		}
	}
	people := map[string]bool{}
	if k.Invites != nil {
		for _, o := range k.Invites.Invited() {
			people[o] = true
		}
	}
	k.Siblings.EachStationary(ctx, "/v1/sibling/invited-owners", func(_ string, raw json.RawMessage) {
		var l []string
		json.Unmarshal(raw, &l)
		for _, o := range l {
			people[o] = true
		}
	})
	for o := range people {
		out = append(out, "owner:"+o)
	}
	slices.Sort(out)
	return out
}

func (k *OwnerKeys) spread(ctx context.Context, x cert.Succession) {
	if k.Gossip != nil {
		if err := k.Gossip.AddSuccession(x); err != nil {
			k.Logger.Warn("succession", "err", err)
		}
	}
	if k.Src != nil {
		body, _ := json.Marshal(x)
		for i := 0; i < 5; i++ {
			resp, err := k.Src.Request(ctx, http.MethodPost, "/v1/succession", body)
			if err == nil {
				resp.Body.Close()
				if resp.StatusCode < 300 {
					return
				}
				k.Logger.Warn("succession", "status", resp.Status)
				return
			}
			sleepCtx(ctx, 3*time.Second)
		}
	}
}

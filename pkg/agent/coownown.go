package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coown"
	"github.com/I232826/Ratlines/pkg/vault"
)

// An owner's own device becomes co-owned. It's founded as it is, everyone
// signs, and then it gives up its owner's identity for one of its own (its
// own keys, and so its list, stay). Before that another stationary machine
// of the owner's holds the owner key and takes over who this one let in;
// after it, that machine retires the keys this one knew.

// ownersFiles are what an owner's identity leaves on a device: it goes.
var ownersFiles = []string{"cloud.key", "cloud.ver", "zk.key", "zk.root", "invites.json", "invited-owners.json", "owner-settings.json",
	"guardians.json", "coown-known.json", "coown-leaving.json"}

// canBecomeOwn: nothing here would be lost or given away with it.
func (c *CoOwn) canBecomeOwn() error {
	me := c.Peer.DeviceCert()
	switch {
	case me == nil || me.Owner == "":
		return errors.New("this device has no owner")
	case me.Mobile:
		return errors.New("a mobile device isn't co-owned")
	case c.Dir != c.Base && func() bool { d, _ := PrivateHere(c.Base); return d != c.Base }():
		return errors.New("do it in the machine's first network")
	case c.Gossip == nil:
		return errors.New("only without a coordinator")
	}
	if _, err := cert.LoadOwnerIdentity(c.Dir); err != nil {
		return errors.New("this device doesn't carry your key")
	}
	return nil
}

// leaving is what a device that becomes co-owned tells its owner's others.
type leaving struct {
	Owner   string   `json:"owner"`   // its new identity
	Invited []string `json:"invited"` // who it let in
}

type leavingAnswer struct {
	Key  string `json:"key,omitempty"`  // the owner key this machine holds
	Seal string `json:"seal,omitempty"` // to seal the network's root key to, if it comes
}

// anchorDir is where the network's root key is kept (the device that
// started the network holds it: it certifies people's keys anew).
func anchorDir(dir string) string { return filepath.Join(dir, "network-anchor") }

// startOwn answers the owner's other devices.
func (c *CoOwn) startOwn() {
	c.Siblings.Answer("/v1/sibling/coown-leaving/", c.takeLeaving)
	c.Siblings.StationaryOnly("/v1/sibling/coown-leaving/")
	c.Siblings.Answer("/v1/sibling/coown-anchor/", c.takeAnchor)
	c.Siblings.StationaryOnly("/v1/sibling/coown-anchor/")
}

// takeLeaving notes that another device of the owner's becomes co-owned:
// who it let in stays in, and it too, when the owner's key is replaced.
func (c *CoOwn) takeLeaving(device, arg string) any {
	raw, err := base64.RawURLEncoding.DecodeString(arg)
	var l leaving
	if err != nil || json.Unmarshal(raw, &l) != nil || l.Owner == "" || c.Invites == nil {
		return leavingAnswer{}
	}
	o, err := cert.LoadOwnerIdentity(c.Dir)
	d, ok := c.N.Network().Device(device)
	if err != nil || cert.Retired(o.Cert.Key) || !ok {
		return leavingAnswer{}
	}
	c.Invites.noteInvited(append(slices.Clone(l.Invited), l.Owner))
	c.mu.Lock()
	defer c.mu.Unlock()
	book := map[string]string{}
	c.read("coown-leaving.json", &book)
	book[d.PublicKey] = l.Owner
	if c.write("coown-leaving.json", book) != nil {
		return leavingAnswer{}
	}
	c.Logger.Info("one of your devices becomes co-owned", "device", device)
	a := leavingAnswer{Key: o.Cert.Key}
	if seal, err := vault.LoadOrCreateSealKey(c.Dir); err == nil {
		a.Seal = seal.Public()
	}
	return a
}

// takeAnchor keeps the network's root key that another device of the
// owner's hands over before it becomes co-owned.
func (c *CoOwn) takeAnchor(device, arg string) any {
	no := map[string]bool{"taken": false}
	sealed, err := base64.RawURLEncoding.DecodeString(arg)
	if err != nil {
		return no
	}
	seal, err := vault.LoadOrCreateSealKey(c.Dir)
	if err != nil {
		return no
	}
	plain, err := seal.OpenBytes(sealed)
	if err != nil {
		return no
	}
	k, err := cert.SigningIdentityFromSeedHex(string(plain))
	if err != nil {
		return no
	}
	if have, err := cert.LoadSigningIdentity(anchorDir(c.Dir)); err == nil {
		return map[string]bool{"taken": have.PublicKeyHex() == k.PublicKeyHex()}
	}
	if err := os.MkdirAll(anchorDir(c.Dir), 0o700); err != nil || k.Save(anchorDir(c.Dir)) != nil {
		return no
	}
	c.Logger.Warn("this machine holds the network's root key now", "from", device)
	return map[string]bool{"taken": true}
}

// handAnchor gives the network's root key to another stationary machine of
// the owner's (sealed to it), if this one holds it.
func (c *CoOwn) handAnchor(ctx context.Context, seals map[string]string) error {
	k, err := cert.LoadSigningIdentity(anchorDir(c.Dir))
	if err != nil {
		return nil // not here
	}
	for device, pub := range seals {
		sealed, err := vault.SealBytes([]byte(hex.EncodeToString(k.Private.Seed())), pub)
		if err != nil {
			continue
		}
		taken := false
		c.Siblings.EachStationary(ctx, "/v1/sibling/coown-anchor/"+base64.RawURLEncoding.EncodeToString(sealed), func(from string, raw json.RawMessage) {
			var a map[string]bool
			if from == device && json.Unmarshal(raw, &a) == nil && a["taken"] {
				taken = true
			}
		})
		if taken {
			for _, f := range []string{"signing.key", "signing.pub"} {
				wipeFile(filepath.Join(anchorDir(c.Dir), f))
			}
			os.RemoveAll(anchorDir(c.Dir))
			c.Logger.Warn("the network's root key is with another of your machines now", "device", device)
			return nil
		}
	}
	return errors.New("the network's root key has to go to another of your computers first")
}

// retire replaces the owner's keys (the owner key and the cloud's) that a
// device knew which is co-owned now.
func (c *CoOwn) retire() {
	book := map[string]string{}
	c.mu.Lock()
	ok := c.read("coown-leaving.json", &book)
	c.mu.Unlock()
	if !ok || len(book) == 0 || c.Gone == nil {
		return
	}
	me := c.Peer.DeviceCert()
	for _, d := range c.N.Network().Devices {
		// Announced, and no longer the owner's (whichever identity it took:
		// a retry may have made another).
		if to := book[d.PublicKey]; to == "" || d.Owner == "" || d.Owner == me.Owner {
			continue
		}
		// Noted first: once. (What's certified anew is the owner's, the
		// device's own identity stays in.)
		delete(book, d.PublicKey)
		c.mu.Lock()
		err := c.write("coown-leaving.json", book)
		c.mu.Unlock()
		if err != nil {
			c.Logger.Warn("co-ownership", "err", err)
			return
		}
		c.Logger.Info("a device of yours is co-owned now: your keys it knew are replaced", "device", d.Name)
		c.Gone(d.Name, me.Owner)
	}
}

func (c *CoOwn) waitFor(what string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.local.Wait != what {
		c.local.Wait = what
		c.write("coown-local.json", c.local)
	}
}

// becomeOwn gives this device an identity of its own, once everyone signed.
func (c *CoOwn) becomeOwn(ctx context.Context) {
	c.mu.Lock()
	due := c.local.Own && c.state.Active && c.state.Ended == ""
	c.mu.Unlock()
	if !due {
		return
	}
	me := c.Peer.DeviceCert()
	if !c.Is(me.Owner) {
		// It has taken it (the restart came in between).
		c.ownDone()
		return
	}
	if err := c.canBecomeOwn(); err != nil {
		c.waitFor(err.Error())
		return
	}
	o, err := cert.LoadOwnerIdentity(c.Dir)
	if err != nil || o.Cert.Owner != me.Owner {
		// Half done before a restart: the certificate is missing.
		if err == nil && c.finishOwn(me, o) == nil {
			return
		}
		c.waitFor("this device's key can't be read")
		return
	}
	nk, err := cert.NewSigningIdentity()
	if err != nil {
		return
	}
	if c.Invites == nil {
		return
	}
	// Another machine of the owner's has to have the key, and keep it.
	raw, _ := json.Marshal(leaving{Owner: cert.UserOwnerID(nk), Invited: c.Invites.Invited()})
	held := false
	seals := map[string]string{}
	c.Siblings.EachStationary(ctx, "/v1/sibling/coown-leaving/"+base64.RawURLEncoding.EncodeToString(raw), func(device string, raw json.RawMessage) {
		var a leavingAnswer
		if json.Unmarshal(raw, &a) == nil && a.Key == o.Cert.Key {
			held = true
			if a.Seal != "" {
				seals[device] = a.Seal
			}
		}
	})
	if !held {
		c.waitFor("another of your computers has to be on, and hold your identity")
		return
	}
	if err := c.handAnchor(ctx, seals); err != nil {
		c.waitFor(err.Error())
		return
	}
	c.waitFor("")
	// Its other networks are the owner's: it leaves them.
	if exe, err := os.Executable(); err == nil {
		for _, l := range networkLetters {
			if _, err := os.Stat(filepath.Join(c.Base, "networks", string(l))); err != nil || filepath.Join(c.Base, "networks", string(l)) == c.Dir {
				continue
			}
			lctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
			cmd := exec.CommandContext(lctx, exe, "-leave-network", string(l), "-state-dir", c.Base)
			cmd.Env = append(os.Environ(), "RATLINES_DECIDED=1")
			out, err := cmd.CombinedOutput()
			cancel()
			if err != nil {
				c.waitFor("it couldn't leave another network: " + lastLine(string(bytes.TrimSpace(out))))
				return
			}
		}
	}
	oc, err := cert.InviteOwnerCert(me.Name, nk.PublicKeyHex(), o.Cert.Roles, time.Time{}, o.Cert, o.Key)
	if err != nil {
		c.waitFor(err.Error())
		return
	}
	if c.Dir != c.Base {
		// Its first network is the owner's private one: it leaves that, and
		// has a private network of its own instead, with its new key.
		body, _ := json.Marshal(map[string]string{"key": hex.EncodeToString(nk.Private.Seed())})
		if err := c.act(ctx, coown.Action{Method: http.MethodPost, Path: "/coown/become-own", Body: body, First: true}); err != nil {
			c.waitFor("its first network didn't take its own identity: " + err.Error())
			return
		}
	}
	if err := cert.ReplaceOwnerKey(c.Dir, nk, oc); err != nil {
		c.waitFor(err.Error())
		return
	}
	c.finishOwn(me, &cert.OwnerIdentity{Key: nk, Cert: oc})
}

// finishOwn certifies this device with its own identity, lets what was its
// owner's go and restarts.
func (c *CoOwn) finishOwn(me *cert.Certificate, o *cert.OwnerIdentity) error {
	dc, err := cert.SignDeviceCert(me.Name, me.PublicKey, me.SigningKey, me.Roles, time.Time{}, o.Cert, o.Key)
	if err != nil {
		return err
	}
	if err := dc.Verify(c.Anchors); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(dc, "", "  ")
	if err := writeFileAtomic(filepath.Join(c.Dir, "device.cert"), raw, 0o600); err != nil {
		return err
	}
	for _, f := range ownersFiles {
		wipeFile(filepath.Join(c.Dir, f))
	}
	if _, err := vault.CloudKey(c.Dir); err != nil { // its own
		c.Logger.Warn("co-ownership", "err", err)
	}
	c.ownDone()
	c.Logger.Info("this device has an identity of its own now: it's co-owned")
	if c.Exit != nil {
		c.Exit()
	}
	return nil
}

func (c *CoOwn) ownDone() {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Its key is new: nobody has a copy.
	c.local.Own, c.local.Wait, c.local.Rekeyed = false, "", true
	if err := c.write("coown-local.json", c.local); err != nil {
		c.Logger.Warn("co-ownership", "err", err)
	}
}

// BecomeOwnBase is the machine's first network, the owner's private one,
// when the machine becomes co-owned in another: it leaves it and makes a
// private network of its own, with key (the machine's new identity).
func (c *CoOwn) BecomeOwnBase(seed string) error {
	me := c.Peer.DeviceCert()
	nk, err := cert.SigningIdentityFromSeedHex(seed)
	switch {
	case err != nil:
		return errors.New("that isn't a key")
	case me == nil || me.Mobile || c.Dir != c.Base:
		return errors.New("only a machine's first network does that")
	}
	dir, old := PrivateHere(c.Base)
	if dir != c.Base {
		return errors.New("this machine's first network isn't its owner's private one")
	}
	if o, err := cert.LoadOwnerKey(c.Dir); err == nil && o.PublicKeyHex() == nk.PublicKeyHex() {
		return nil // done already
	}
	if c.Gossip != nil {
		if err := c.Gossip.RevokeSelf("it's co-owned now: not its old owner's"); err == nil {
			time.Sleep(PanicSpreadTime) // let it reach the owner's other devices
		}
	}
	for _, f := range append([]string{"owner.key", "owner.cert", "devices.json", "known-peers.json", "chat.json", "inventory.json",
		"owner-cuts.json", "seen.json", "successions.json"}, ownersFiles...) {
		wipeFile(filepath.Join(c.Dir, f))
	}
	if err := cert.SaveOwnerKey(c.Dir, nk); err != nil {
		return err
	}
	if _, err := vault.CloudKey(c.Dir); err != nil {
		return err
	}
	if err := NewPrivate(c.Dir, me.Name, cert.Owner{ID: cert.UserOwnerID(nk), Name: me.Name}, false, old.Policy); err != nil {
		return err
	}
	// Where it listens and is found stays.
	if cfg, err := LoadP2PConfig(filepath.Join(c.Dir, "p2p.json")); err == nil {
		cfg.Listen, cfg.Announce, cfg.MeetingPoint, cfg.PublicPort = old.Listen, old.Announce, old.MeetingPoint, old.PublicPort
		raw, _ := json.MarshalIndent(cfg, "", "  ")
		writeFileAtomic(filepath.Join(c.Dir, "p2p.json"), raw, 0o600)
	}
	c.Logger.Warn("this machine is co-owned: its first network is a private one of its own now")
	if c.Exit != nil {
		go func() { time.Sleep(time.Second); c.Exit() }()
	}
	return nil
}

// --- handed back: one of the owners takes the machine as their own

// giveBack answers the machine a group gave to this device's owner: their
// identity, sealed to it, and its certificate (stationary machines that
// hold the key answer).
func (c *CoOwn) giveBack(from *cert.Certificate, arg string) (any, int) {
	var req struct {
		Seal string `json:"seal"`
	}
	raw, err := base64.RawURLEncoding.DecodeString(arg)
	if err != nil || json.Unmarshal(raw, &req) != nil || req.Seal == "" {
		return coownAnswer{Error: "bad request"}, http.StatusBadRequest
	}
	me := c.Peer.DeviceCert()
	o, err := cert.LoadOwnerIdentity(c.Dir)
	if me == nil || me.Mobile || err != nil || cert.Retired(o.Cert.Key) {
		return coownAnswer{Error: "not here"}, http.StatusNotFound
	}
	c.mu.Lock()
	m := c.known[from.PublicKey]
	given := m != nil && m.state != nil && m.state.Ended == "given" && m.state.GivenTo == me.Owner && m.Cert.SigningKey == from.SigningKey
	c.mu.Unlock()
	if !given {
		return coownAnswer{Error: "it wasn't given to you"}, http.StatusForbidden
	}
	b, err := vault.Load(c.Dir)
	if err != nil {
		return coownAnswer{Error: err.Error()}, http.StatusConflict
	}
	sealed, err := b.Seal(req.Seal)
	if err != nil {
		return coownAnswer{Error: err.Error()}, http.StatusBadRequest
	}
	dc, err := cert.SignDeviceCert(from.Name, from.PublicKey, from.SigningKey, from.Roles, time.Time{}, o.Cert, o.Key)
	if err != nil {
		return coownAnswer{Error: err.Error()}, http.StatusConflict
	}
	c.Logger.Info("a machine your group gave you is yours", "device", from.Name)
	return map[string]any{"identity": sealed, "cert": dc}, http.StatusOK
}

// takenBack is this machine, given to one of its owners: it takes their
// identity from one of their stationary machines and becomes theirs.
func (c *CoOwn) takenBack(ctx context.Context) {
	c.mu.Lock()
	to := ""
	if c.state.Ended == "given" {
		to = c.state.GivenTo
	}
	c.mu.Unlock()
	me := c.Peer.DeviceCert()
	if to == "" || me == nil || me.Owner == to {
		return
	}
	seal, err := vault.LoadOrCreateSealKey(c.Dir)
	if err != nil {
		return
	}
	raw, _ := json.Marshal(map[string]string{"seal": seal.Public()})
	nw := c.N.Network()
	for _, d := range nw.Devices {
		if d.Owner != to || d.Mobile || d.MeshIP == "" || nw.IsCutOff(d.PublicKey) {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		resp, err := c.Peer.PeerRequest(cctx, http.MethodGet, "http://"+net.JoinHostPort(d.MeshIP, strconv.Itoa(SiblingPort))+"/v1/open/coown/give/"+base64.RawURLEncoding.EncodeToString(raw), nil)
		if err != nil {
			cancel()
			continue
		}
		var a struct {
			Identity []byte           `json:"identity"`
			Cert     cert.Certificate `json:"cert"`
		}
		ok := resp.StatusCode == http.StatusOK && json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&a) == nil
		resp.Body.Close()
		cancel()
		if !ok {
			continue
		}
		b, err := seal.Open(a.Identity)
		switch {
		case err != nil || b.OwnerKey == "" || b.OwnerCert.Owner != to:
			continue
		case a.Cert.PublicKey != me.PublicKey || a.Cert.SigningKey != me.SigningKey || a.Cert.Owner != to || a.Cert.Verify(c.Anchors) != nil:
			continue
		}
		// Its own identity goes; theirs comes.
		for _, f := range append([]string{"owner.key", "owner.cert", "owner-cuts.json"}, ownersFiles...) {
			wipeFile(filepath.Join(c.Dir, f))
		}
		if err := b.Install(c.Dir); err != nil {
			c.Logger.Warn("co-ownership: taking the identity it was given", "err", err)
			return
		}
		raw, _ := json.MarshalIndent(a.Cert, "", "  ")
		if err := writeFileAtomic(filepath.Join(c.Dir, "device.cert"), raw, 0o600); err != nil {
			c.Logger.Warn("co-ownership", "err", err)
			return
		}
		c.Logger.Info("this machine is its owner's own again", "owner", b.OwnerCert.OwnerName)
		if c.Exit != nil {
			c.Exit()
		}
		return
	}
}

// wipeFile overwrites and removes a file.
func wipeFile(path string) {
	if st, err := os.Stat(path); err == nil && st.Mode().IsRegular() {
		if f, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
			f.Write(make([]byte, st.Size()))
			f.Sync()
			f.Close()
		}
	}
	os.Remove(path)
}

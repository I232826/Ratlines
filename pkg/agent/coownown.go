package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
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
	case c.Dir != c.Base:
		return errors.New("do it in the machine's first network")
	case c.Gossip == nil:
		return errors.New("only without a coordinator")
	}
	if _, err := os.Stat(filepath.Join(c.Dir, "network-anchor")); err == nil {
		return errors.New("this device holds the network's root key: it certifies people, and can't become someone else's")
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
	Key string `json:"key,omitempty"` // the owner key this machine holds
}

// startOwn answers the owner's other devices.
func (c *CoOwn) startOwn() {
	c.Siblings.Answer("/v1/sibling/coown-leaving/", c.takeLeaving)
	c.Siblings.StationaryOnly("/v1/sibling/coown-leaving/")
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
	return leavingAnswer{Key: o.Cert.Key}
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
		if to := book[d.PublicKey]; to == "" || d.Owner != to {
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
	c.Siblings.EachStationary(ctx, "/v1/sibling/coown-leaving/"+base64.RawURLEncoding.EncodeToString(raw), func(_ string, raw json.RawMessage) {
		var a leavingAnswer
		if json.Unmarshal(raw, &a) == nil && a.Key == o.Cert.Key {
			held = true
		}
	})
	if !held {
		c.waitFor("another of your computers has to be on, and hold your identity")
		return
	}
	c.waitFor("")
	// Its other networks are the owner's: it leaves them.
	if exe, err := os.Executable(); err == nil {
		for _, l := range networkLetters {
			if _, err := os.Stat(filepath.Join(c.Base, "networks", string(l))); err != nil {
				continue
			}
			lctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
			out, err := exec.CommandContext(lctx, exe, "-leave-network", string(l), "-state-dir", c.Base).CombinedOutput()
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

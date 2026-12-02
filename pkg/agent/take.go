package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/I232826/Ratlines/pkg/agentapi"
	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/identity"
)

// Take with it: a machine in one of its owner's further networks takes
// others of the owner's devices with it into that network. Joining is
// each device's own; this hands it what it needs, so nobody has to be
// asked for another invite. From stationary machines only (siblings.go).

// DeviceKeys are the keys a mobile device made for a network it's taken
// into.
type DeviceKeys struct {
	WireGuardKey string `json:"wg"`
	SigningKey   string `json:"signing"`
}

// TakeResult is what came of one device.
type TakeResult struct {
	Device string `json:"device"`
	Error  string `json:"error,omitempty"`
}

// Companion is one of the owner's other devices, for a network it could
// be taken into.
type Companion struct {
	Device string `json:"device"`
	Mobile bool   `json:"mobile,omitempty"`
	In     bool   `json:"in"`
	Error  string `json:"error,omitempty"` // why it can't be taken now
}

// networkIDs are the networks a machine is in, by letter ("a": the first).
func networkIDs(base string) map[string]string {
	out := map[string]string{}
	add := func(letter, dir string) {
		raw, err := os.ReadFile(filepath.Join(dir, "p2p.json"))
		var c P2PConfig
		if err == nil && json.Unmarshal(raw, &c) == nil && c.NetworkKey != "" {
			out[letter] = NetworkID(c.NetworkKey)
		}
	}
	add("a", base)
	for _, l := range networkLetters {
		add(string(l), filepath.Join(base, "networks", string(l)))
	}
	return out
}

func (m *Machine) networkIDs() map[string]string {
	if m.Networks != nil {
		return m.Networks()
	}
	if m.Base == "" {
		return map[string]string{}
	}
	return networkIDs(m.Base)
}

// offerOf is what another device needs for this machine's further network.
func (m *Machine) offerOf(letter string) (NetOffer, error) {
	if m.OnPhone || m.Base == "" || m.Dir != m.Base || m.RunDir == "" {
		return NetOffer{}, errors.New("take devices with you from one of your stationary machines' first network")
	}
	letter = strings.ToLower(letter)
	if len(letter) != 1 || !strings.Contains(networkLetters, letter) || m.networkIDs()[letter] == "" {
		return NetOffer{}, errors.New("this machine isn't in that network")
	}
	if d, _ := PrivateHere(m.Base); d != "" && filepath.Base(d) == letter {
		return NetOffer{}, errors.New("that's your private network: your devices come into it by themselves")
	}
	me := m.Peer.DeviceCert()
	if me == nil || me.Mobile {
		return NetOffer{}, errors.New("mobile devices don't take others with them")
	}
	return askOffer(m.RunDir, letter)
}

// mine are the owner's other devices in the first network.
func (m *Machine) mine() []coord.Device {
	me := m.Peer.DeviceCert()
	if me == nil || me.Owner == "" {
		return nil
	}
	nw := m.N.Network()
	var out []coord.Device
	for _, d := range nw.Devices {
		if d.Owner == me.Owner && d.Name != me.Name && !nw.IsCutOff(d.PublicKey) {
			out = append(out, d)
		}
	}
	return out
}

// remote asks another of the owner's devices.
func (m *Machine) remote(ctx context.Context, device, method, path string, body, out any) error {
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	resp, err := m.Siblings.ManageRemote(ctx, device, method, path, raw)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound {
			return fmt.Errorf("%s runs an older Ratlines: update it first", device)
		}
		return errors.New(strings.TrimSpace(string(msg)))
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

// Companions lists the owner's other devices for network letter.
func (m *Machine) Companions(ctx context.Context, letter string) (any, error) {
	o, err := m.offerOf(letter)
	if err != nil {
		return nil, err
	}
	ds := m.mine()
	out := make([]Companion, len(ds))
	var wg sync.WaitGroup
	for i, d := range ds {
		out[i] = Companion{Device: d.Name, Mobile: d.Mobile}
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			var v MachineView
			if err := m.remote(ctx, d.Name, http.MethodGet, "/machine", nil, &v); err != nil {
				out[i].Error = err.Error()
			} else if v.NetworkIDs == nil {
				out[i].Error = d.Name + " runs an older Ratlines: update it first"
			} else {
				for _, id := range v.NetworkIDs {
					out[i].In = out[i].In || id == o.ID()
				}
			}
		}()
	}
	wg.Wait()
	return out, nil
}

// Take takes devices into network letter: what came of each.
func (m *Machine) Take(ctx context.Context, letter string, devices []string) (any, error) {
	o, err := m.offerOf(letter)
	if err != nil {
		return nil, err
	}
	k, err := cert.LoadOwnerIdentity(m.Base)
	if err != nil || k.Cert.Key != o.Owner.Key {
		return nil, errors.New("this machine doesn't carry your current key for that network yet")
	}
	mine := map[string]coord.Device{}
	for _, d := range m.mine() {
		mine[d.Name] = d
	}
	out := make([]TakeResult, len(devices))
	for i, name := range devices { // one after another: each gets a free address
		out[i].Device = name
		d, ok := mine[name]
		if !ok {
			out[i].Error = "that isn't one of your devices"
			continue
		}
		dctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		wg, err := m.takeOne(dctx, d, o, k)
		cancel()
		if err != nil {
			out[i].Error = err.Error()
			continue
		}
		if wg != "" {
			o.Taken = append(o.Taken, privateIP(wg, o.Taken))
		}
		m.Logger.Info("took a device into a network", "device", name, "network", letter)
	}
	return out, nil
}

func (m *Machine) takeOne(ctx context.Context, d coord.Device, o NetOffer, k *cert.OwnerIdentity) (string, error) {
	if d.Mobile {
		// It carries no owner key: this machine certifies it.
		var a DeviceKeys
		if err := m.remote(ctx, d.Name, http.MethodPost, "/machine/networks/keys", nil, &a); err != nil {
			return "", err
		}
		if slices.Contains(o.Owner.Roles, "mobile") {
			o.Roles = []string{"mobile"}
		}
		c, err := cert.SignMobileCert(d.Name, a.WireGuardKey, a.SigningKey, o.Roles, time.Time{}, o.Owner, k.Key)
		if err != nil {
			return "", err
		}
		o.Cert = &c
	}
	var res struct {
		WireGuardKey string `json:"wg"`
	}
	err := m.remote(ctx, d.Name, http.MethodPost, "/machine/networks", map[string]any{"offer": o}, &res)
	return res.WireGuardKey, err
}

func (m *Machine) takenDir() string { return filepath.Join(m.Dir, "networks", ".taken") }

// NetworkKeys makes this mobile device's keys for a network it's being
// taken into (POST /machine/networks/keys, from a stationary sibling).
func (m *Machine) NetworkKeys() (any, error) {
	me := m.Peer.DeviceCert()
	if me == nil || !me.Mobile {
		return nil, errors.New("a stationary machine makes its own certificate")
	}
	if m.Base == "" && m.AddOffered == nil {
		return nil, errors.New("this device can't be in further networks")
	}
	dir := m.takenDir()
	if err := stageIdentity(m.Dir, dir, false); err != nil {
		return nil, err
	}
	id, err := identity.LoadOrCreate(dir)
	if err != nil {
		return nil, err
	}
	s, err := cert.LoadOrCreateSigningIdentity(dir)
	if err != nil {
		return nil, err
	}
	return DeviceKeys{id.PublicKey.String(), s.PublicKeyHex()}, nil
}

// JoinOffered joins the network another of the owner's stationary
// machines takes this device into.
func (m *Machine) JoinOffered(ctx context.Context, raw json.RawMessage) (any, error) {
	var o NetOffer
	if err := json.Unmarshal(raw, &o); err != nil {
		return nil, errors.New("that offer can't be read")
	}
	me := m.Peer.DeviceCert()
	if me == nil || me.Owner == "" {
		return nil, errors.New("this device has no owner")
	}
	if err := o.check(me.Owner); err != nil {
		return nil, err
	}
	if o.Private != "" {
		return nil, errors.New("a private network comes by itself")
	}
	for _, id := range m.networkIDs() {
		if id == o.ID() {
			return map[string]string{"result": "in already"}, nil
		}
	}
	dir := m.takenDir()
	defer os.RemoveAll(dir)
	if !me.Mobile {
		k, err := cert.LoadOwnerIdentity(m.Dir)
		if err != nil || k.Cert.Key != o.Owner.Key {
			return nil, errors.New("this machine doesn't carry that key yet")
		}
		if err := stageIdentity(m.Dir, dir, true); err != nil {
			return nil, err
		}
	} else if o.Cert == nil {
		return nil, errors.New("no certificate came for this device")
	}
	if err := JoinOffered(dir, me.Name, me.Mobile, o); err != nil {
		return nil, err
	}
	id, err := identity.LoadOrCreate(dir)
	if err != nil {
		return nil, err
	}
	add := m.AddOffered
	if add == nil {
		if m.Base == "" || m.Dir != m.Base || !CanAddNetworks() {
			return nil, errors.New("this device's agent can't set up further networks")
		}
		add = func(ctx context.Context, dir string) error {
			pn := &PrivateNet{Base: m.Base, Owner: m.Owner}
			pn.UseSystemd(me.Name)
			return pn.Add(ctx, dir)
		}
	}
	if err := add(ctx, dir); err != nil {
		return nil, err
	}
	m.Logger.Info("taken into another network", "network", o.ID())
	return map[string]string{"result": "joined", "wg": id.PublicKey.String()}, nil
}

var _ agentapi.MachineControl = (*Machine)(nil)

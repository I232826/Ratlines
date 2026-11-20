package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"ratlines/pkg/secretfile"
	"slices"
	"strings"
	"time"

	"ratlines/pkg/agentapi"
	"ratlines/pkg/cert"
	"ratlines/pkg/coord"
	"ratlines/pkg/guardian"
	"ratlines/pkg/node"
)

// Guardians (certificates only, SHARING.md 8a; pkg/guardian): the owner's
// main device splits the owner key onto devices of people the owner chose;
// those devices keep their shares and hand one over, sealed, only when
// their person enters the code a recovering device shows.

// GuardianPort is where devices take shares to keep, on their mesh address.
const GuardianPort = 7172

// GuardianHost keeps shares other owners hand this device.
type GuardianHost struct {
	N       *node.Node
	Self    cert.Certificate // this device's certificate
	Anchors cert.TrustAnchors
	Store   guardian.Store
	Logger  *slog.Logger

	replays coord.ReplayCache
}

// Serve takes shares on the mesh address until ctx ends.
func (h *GuardianHost) Serve(ctx context.Context) {
	var ip string
	for ctx.Err() == nil {
		if ip = h.N.Status().MeshIP; ip != "" {
			break
		}
		time.Sleep(time.Second)
	}
	srv := &http.Server{Addr: net.JoinHostPort(ip, fmt.Sprint(GuardianPort)), Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	for ctx.Err() == nil {
		if err := srv.ListenAndServe(); err != nil && ctx.Err() == nil {
			h.Logger.Warn("guardian service", "err", err)
			time.Sleep(3 * time.Second)
		}
	}
}

func (h *GuardianHost) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c, err := coord.VerifySignedRequest(r, h.Anchors, &h.replays)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	nw := h.N.Network()
	if d, ok := nw.Device(c.Name); !ok || d.PublicKey != c.PublicKey || nw.IsCutOff(d.PublicKey) {
		http.Error(w, "not a device of this network", http.StatusUnauthorized)
		return
	}
	if r.URL.Path != "/v1/guardian/hold" {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	switch r.Method {
	case http.MethodPut:
		var s guardian.Share
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&s); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		switch {
		case c.Owner == "" || s.Owner != c.Owner || s.OwnerCert.Owner != c.Owner:
			http.Error(w, "a share comes from its own owner's device", http.StatusForbidden)
			return
		case s.OwnerCert.Verify(h.Anchors) != nil:
			http.Error(w, "the share's owner certificate isn't from this network", http.StatusForbidden)
			return
		case c.Owner == h.Self.Owner:
			http.Error(w, "guardians are other people: this device is yours", http.StatusForbidden)
			return
		}
		if err := h.Store.Put(guardian.Held{Share: s, From: c.Name, Received: time.Now().UTC()}); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		h.Logger.Info("keeping a guardian share", "owner", cert.Owner{ID: s.Owner, Name: s.OwnerCert.OwnerName}.String(), "from", c.Name)
		w.WriteHeader(http.StatusNoContent)
	case http.MethodDelete:
		if c.Owner != "" {
			h.Store.Drop(c.Owner)
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

// Guardians is the owner's and the guardian's side, for the local API.
type Guardians struct {
	N        *node.Node
	Src      *coord.HTTPSource
	StateDir string
	Store    guardian.Store
}

// GuardianSet is who guards this owner's key.
type GuardianSet struct {
	K       int             `json:"k"`
	N       int             `json:"n"`
	Devices []GuardianEntry `json:"devices"`
	Created time.Time       `json:"created"`
}

// GuardianEntry is one guardian device.
type GuardianEntry struct {
	Device string `json:"device"`
	Owner  string `json:"owner"` // "name #1234-5678"
}

// GuardiansView is GET /guardians.
type GuardiansView struct {
	Owner      bool            `json:"owner"` // this device holds the owner key
	Mine       *GuardianSet    `json:"mine,omitempty"`
	Held       []guardian.Held `json:"held"`
	Candidates []GuardianEntry `json:"candidates"` // other people's devices
}

func (g *Guardians) setPath() string { return filepath.Join(g.StateDir, "guardians.json") }

func (g *Guardians) mine() *GuardianSet {
	raw, err := os.ReadFile(g.setPath())
	if err != nil {
		return nil
	}
	var s GuardianSet
	if json.Unmarshal(raw, &s) != nil {
		return nil
	}
	return &s
}

func (g *Guardians) selfOwner() string {
	if c := g.Src.DeviceCert(); c != nil {
		return c.Owner
	}
	return ""
}

// View is GET /guardians.
func (g *Guardians) View(ctx context.Context) any {
	v := GuardiansView{Mine: g.mine(), Held: g.Store.List(), Candidates: []GuardianEntry{}}
	_, err := cert.LoadOwnerIdentity(g.StateDir)
	v.Owner = err == nil
	self := g.selfOwner()
	for _, d := range g.N.Network().Devices {
		if d.Owner != "" && d.Owner != self && !g.N.Network().IsCutOff(d.PublicKey) {
			v.Candidates = append(v.Candidates, GuardianEntry{Device: d.Name, Owner: cert.Owner{ID: d.Owner, Name: d.OwnerName}.String()})
		}
	}
	return v
}

func (g *Guardians) send(ctx context.Context, method, device string, s *guardian.Share) error {
	d, ok := g.N.Network().Device(device)
	if !ok {
		return fmt.Errorf("no device %q in your view of the network", device)
	}
	var body []byte
	if s != nil {
		body, _ = json.Marshal(s)
	}
	url := "http://" + net.JoinHostPort(d.MeshIP, fmt.Sprint(GuardianPort)) + "/v1/guardian/hold"
	resp, err := g.Src.PeerRequest(ctx, method, url, body)
	if err != nil {
		return fmt.Errorf("%s: %w", device, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("%s: %s", device, strings.TrimSpace(string(msg)))
	}
	return nil
}

// Choose splits the owner key onto devices (one per person, none of the
// owner's own), any k of which can recover it. It replaces an earlier
// choice: guardians no longer chosen drop their old shares.
func (g *Guardians) Choose(ctx context.Context, devices []string, k int) (any, error) {
	o, err := cert.LoadOwnerIdentity(g.StateDir)
	if errors.Is(err, cert.ErrNotOwner) {
		return nil, errors.New("guardians are chosen on the device that holds your identity")
	}
	if err != nil {
		return nil, err
	}
	if k < 2 || len(devices) < k {
		return nil, fmt.Errorf("pick at least %d guardians for %d of them to be needed (at least 2)", max(k, 2), max(k, 2))
	}
	nw := g.N.Network()
	set := GuardianSet{K: k, N: len(devices), Created: time.Now().UTC()}
	people := map[string]string{}
	for _, name := range devices {
		d, ok := nw.Device(name)
		switch {
		case !ok:
			return nil, fmt.Errorf("no device %q in the network", name)
		case d.Owner == "" || d.Owner == o.Cert.Owner:
			return nil, fmt.Errorf("%s is yours, or nobody's: guardians are other people", name)
		case people[d.Owner] != "":
			return nil, fmt.Errorf("%s and %s belong to the same person: one device per guardian", people[d.Owner], name)
		}
		people[d.Owner] = name
		set.Devices = append(set.Devices, GuardianEntry{Device: name, Owner: cert.Owner{ID: d.Owner, Name: d.OwnerName}.String()})
	}
	var zkKey []byte
	if b, err := secretfile.Read(filepath.Join(g.StateDir, "zk.key")); err == nil && len(b) == 32 {
		zkKey = b
	}
	shares, err := guardian.Split(o, zkKey, k, len(devices))
	if err != nil {
		return nil, err
	}
	for i, name := range devices {
		if err := g.send(ctx, http.MethodPut, name, &shares[i]); err != nil {
			return nil, err
		}
	}
	if old := g.mine(); old != nil {
		for _, e := range old.Devices {
			if !slices.Contains(devices, e.Device) {
				g.send(ctx, http.MethodDelete, e.Device, nil)
			}
		}
	}
	raw, _ := json.MarshalIndent(set, "", "  ")
	if err := os.WriteFile(g.setPath(), raw, 0o600); err != nil {
		return nil, err
	}
	return set, nil
}

// Release hands this device's share for owner to the recovering device
// showing code (owner may be empty when only one share is held).
func (g *Guardians) Release(ctx context.Context, code, owner string) (any, error) {
	code = guardian.NormalizeCode(code)
	held := g.Store.List()
	var h *guardian.Held
	for i := range held {
		if owner == "" || held[i].Owner == owner || held[i].OwnerCert.OwnerName == owner {
			if h != nil {
				return nil, errors.New("you keep shares for several people: say whose")
			}
			h = &held[i]
		}
	}
	if h == nil {
		return nil, errors.New("you keep no share for them")
	}
	full, err := g.Store.Get(h.Owner)
	if err != nil {
		return nil, err
	}
	resp, err := g.Src.Request(ctx, http.MethodGet, "/v1/recover?code="+code, nil)
	if err != nil {
		return nil, err
	}
	var reqs []coord.RecoverRequest
	err = json.NewDecoder(resp.Body).Decode(&reqs)
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	if len(reqs) != 1 {
		return nil, fmt.Errorf("no recovery shows the code %s (or several do): check it with them", code)
	}
	rr := reqs[0]
	if guardian.Code(rr.Key) != code {
		return nil, errors.New("the coordinator's answer doesn't match the code")
	}
	sealed, err := guardian.Seal(full.Share, rr.Key)
	if err != nil {
		return nil, err
	}
	body, _ := json.Marshal(map[string][]byte{"sealed": sealed})
	resp, err = g.Src.Request(ctx, http.MethodPost, "/v1/recover/"+rr.ID+"/share", body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("%s", strings.TrimSpace(string(msg)))
	}
	return map[string]string{"owner": cert.Owner{ID: h.Owner, Name: h.OwnerCert.OwnerName}.String(), "to": rr.Name}, nil
}

// Drop forgets the share kept for owner.
func (g *Guardians) Drop(owner string) error { return g.Store.Drop(owner) }

// API adapts guardians to the agent API.
func (g *Guardians) API() agentapi.GuardiansControl { return g }

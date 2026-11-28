package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"github.com/I232826/Ratlines/pkg/blobstore"
	"github.com/I232826/Ratlines/pkg/node"
	"github.com/I232826/Ratlines/pkg/roles"
)

// StoragePort is where a machine that offers storage keeps others' cloud
// pieces, on its mesh address.
const StoragePort = 7174

// StorageOffer is this machine offered as a storage node by its owner,
// who alone decides: who may keep pieces on it (For), how much space it
// gives everyone together (GB) and each of them (PerPersonGB). The
// owner's own devices always may.
type StorageOffer struct {
	GB int `json:"gb"`
	// For: owner IDs, roles or "*" (everyone in the network); empty: only
	// the owner's own devices.
	For []string `json:"for,omitempty"`
	// PerPersonGB caps one person (0: only the total).
	PerPersonGB float64 `json:"per_person_gb,omitempty"`
}

// SetStorage offers (or, nil, withdraws) storage.
func (o *Offers) SetStorage(s *StorageOffer) error {
	if err := o.checkStorage(s); err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.state.Storage = s
	return o.saveAndSync()
}

// checkStorage: a sensible offer, that fits the disk (its free space and
// what's kept already).
func (o *Offers) checkStorage(s *StorageOffer) error {
	if s != nil && s.GB <= 0 {
		return fmt.Errorf("%w: how many GB?", ErrBadOffer)
	}
	if s != nil && (s.PerPersonGB < 0 || s.PerPersonGB > float64(s.GB)) {
		return fmt.Errorf("%w: a person can have between 0 and all of it", ErrBadOffer)
	}
	if s != nil && o.Disk != nil {
		if free, _, ok := o.Disk(); ok {
			var kept int64
			if o.StorageUsed != nil {
				kept = o.StorageUsed()
			}
			if room := (free + kept) >> 30; int64(s.GB) > room {
				return fmt.Errorf("%w: this disk has room for %d GB", ErrBadOffer, room)
			}
		}
	}
	return nil
}

// Storage is the storage offer, if any.
func (o *Offers) Storage() *StorageOffer {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.state.Storage == nil {
		return nil
	}
	s := *o.state.Storage
	return &s
}

func (a offersAPI) SetStorage(raw json.RawMessage) error {
	var s *StorageOffer
	if len(bytes.TrimSpace(raw)) == 0 {
		return a.o.SetStorage(nil)
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		return fmt.Errorf("%w: %v", ErrBadOffer, err)
	}
	return a.o.SetStorage(s)
}

// storageGrants announce who may use the machine's storage (its owner's
// devices, and whom the owner picked), so their devices find it.
// Callers hold o.mu.
func (o *Offers) storageGrants() []roles.Grant {
	if o.state.Storage == nil {
		return nil
	}
	self := o.n.Status().Name
	var out []roles.Grant
	if d, ok := o.n.Network().Device(self); ok && d.Owner != "" {
		out = append(out, roles.Grant{ID: "storage-owner", Share: roles.StorageShare, To: []string{d.Owner}, IssuedBy: self})
	}
	if len(o.state.Storage.For) > 0 {
		out = append(out, roles.Grant{ID: "storage-for", Share: roles.StorageShare, To: o.state.Storage.For, IssuedBy: self})
	}
	return out
}

// StorageHost serves this machine's storage offer while there is one.
type StorageHost struct {
	Offers *Offers
	N      *node.Node
	Dir    string // the pieces are kept in Dir/storage
	Logger *slog.Logger

	store *blobstore.Store
}

// who is the person behind a mesh connection (WireGuard only lets a peer
// send from its own mesh address), and whether they may use the storage.
func (h *StorageHost) who(r *http.Request) (string, bool) {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return "", false
	}
	nw := h.N.Network()
	for _, d := range nw.Devices {
		if d.MeshIP == ip {
			return roles.MemberKey(d.Member()), !nw.IsCutOff(d.PublicKey) && h.Offers.GrantedFor(roles.StorageShare, d.Member())
		}
	}
	return "", false
}

// perPerson is what one person may keep: the owner's own devices all of
// it, everyone else what the owner set.
func (h *StorageHost) perPerson(owner string) int64 {
	off := h.Offers.Storage()
	if off == nil || off.PerPersonGB <= 0 {
		return 0
	}
	if d, ok := h.N.Network().Device(h.N.Status().Name); ok && d.Owner == owner {
		return 0
	}
	return int64(off.PerPersonGB * (1 << 30))
}

// UsedBy is what the storage keeps for each person.
func (h *StorageHost) UsedBy() map[string]int64 {
	if h == nil || h.store == nil {
		return nil
	}
	return h.store.UsedBy()
}

// Used is what it keeps now (0 when not offered).
func (h *StorageHost) Used() int64 {
	if h == nil || h.store == nil {
		return 0
	}
	return h.store.Used()
}

// Run starts and stops the node as the owner offers and withdraws it.
func (h *StorageHost) Run(ctx context.Context) {
	var srv *http.Server
	var gb int
	stop := func() {
		if srv != nil {
			srv.Close()
			srv = nil
		}
	}
	defer stop()
	for ctx.Err() == nil {
		off := h.Offers.Storage()
		ip := h.N.Status().MeshIP
		if off == nil || ip == "" || (srv != nil && off.GB != gb) {
			stop()
		}
		if off == nil {
			h.clear() // withdrawn: what others kept here goes
		}
		if off != nil && ip != "" && srv == nil {
			st, err := blobstore.NewOffered(filepath.Join(h.Dir, "storage"), h.who, int64(off.GB)<<30, h.perPerson)
			if err == nil {
				var l net.Listener
				if l, err = net.Listen("tcp", net.JoinHostPort(ip, strconv.Itoa(StoragePort))); err == nil {
					h.store, gb = st, off.GB
					srv = &http.Server{Handler: st.Handler(), ReadHeaderTimeout: 15 * time.Second}
					go srv.Serve(l)
					h.Logger.Info("offering storage", "listen", l.Addr(), "gb", off.GB)
				}
			}
			if err != nil {
				h.Logger.Warn("storage offer", "err", err)
			}
		}
		sleepCtx(ctx, 5*time.Second)
	}
}

// clear deletes what others kept here, once the owner withdrew the
// offer (their devices rebuild it elsewhere where they can).
func (h *StorageHost) clear() {
	dir := filepath.Join(h.Dir, "storage")
	if _, err := os.Stat(dir); err != nil {
		return
	}
	h.store = nil
	if err := os.RemoveAll(dir); err != nil {
		h.Logger.Warn("storage withdrawn, but its pieces stay", "err", err)
		return
	}
	h.Logger.Info("storage offer withdrawn: what others kept here is deleted")
}

// StorageNodes are the storage nodes this device may use: machines whose
// owners granted it storage (its owner's own included), as base URLs.
func StorageNodes(n *node.Node) []string {
	nw := n.Network()
	me, ok := nw.Device(n.Status().Name)
	if !ok {
		return nil
	}
	now := time.Now()
	seen := map[string]bool{}
	var out []string
	for _, g := range nw.Policy.Grants {
		if g.Share != roles.StorageShare || !g.Valid(me.Member(), now) || seen[g.IssuedBy] {
			continue
		}
		d, ok := nw.Device(g.IssuedBy)
		if !ok || d.MeshIP == "" || nw.IsCutOff(d.PublicKey) {
			continue
		}
		seen[g.IssuedBy] = true
		out = append(out, "http://"+net.JoinHostPort(d.MeshIP, strconv.Itoa(StoragePort)))
	}
	sort.Strings(out)
	return out
}

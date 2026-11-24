package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"ratlines/pkg/blobstore"
	"ratlines/pkg/node"
	"ratlines/pkg/roles"
)

// StoragePort is where a machine that offers storage keeps others' cloud
// pieces, on its mesh address.
const StoragePort = 7174

// StorageOffer is this machine offered as a storage node by its owner.
// Who may keep pieces on it is decided by grants for roles.StorageShare;
// its owner's own devices always may.
type StorageOffer struct {
	// GB caps what it keeps for everyone together.
	GB int `json:"gb"`
}

// SetStorage offers (or, nil, withdraws) storage.
func (o *Offers) SetStorage(s *StorageOffer) error {
	if s != nil && s.GB <= 0 {
		return fmt.Errorf("%w: how many GB?", ErrBadOffer)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.state.Storage = s
	return o.saveAndSync()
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

// ownStorageGrant lets the owner's own devices use the machine's storage;
// announced so they find it. Callers hold o.mu.
func (o *Offers) ownStorageGrant() (roles.Grant, bool) {
	self := o.n.Status().Name
	d, ok := o.n.Network().Device(self)
	if o.state.Storage == nil || !ok || d.Owner == "" {
		return roles.Grant{}, false
	}
	return roles.Grant{ID: "storage-owner", Share: roles.StorageShare, To: []string{d.Owner}, IssuedBy: self}, true
}

// StorageHost serves this machine's storage offer while there is one.
type StorageHost struct {
	Offers *Offers
	N      *node.Node
	Dir    string // the pieces are kept in Dir/storage
	Logger *slog.Logger

	store *blobstore.Store
}

// caller is the device behind a mesh connection: WireGuard only lets a
// peer send from its own mesh address.
func (h *StorageHost) allowed(r *http.Request) bool {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	nw := h.N.Network()
	for _, d := range nw.Devices {
		if d.MeshIP == ip {
			return !nw.IsCutOff(d.PublicKey) && h.Offers.GrantedFor(roles.StorageShare, d.Member())
		}
	}
	return false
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
			h.Logger.Info("storage offer withdrawn")
		}
	}
	defer stop()
	for ctx.Err() == nil {
		off := h.Offers.Storage()
		ip := h.N.Status().MeshIP
		if off == nil || ip == "" || (srv != nil && off.GB != gb) {
			stop()
		}
		if off != nil && ip != "" && srv == nil {
			st, err := blobstore.NewOffered(filepath.Join(h.Dir, "storage"), h.allowed, int64(off.GB)<<30)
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

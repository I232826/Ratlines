package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/I232826/Ratlines/pkg/agentapi"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/mesh"
	"github.com/I232826/Ratlines/pkg/node"
	"github.com/I232826/Ratlines/pkg/roles"
)

// Offers is what this machine's owner offers from it and to whom, with
// the quotas counted here (roles/grant.go). Kept in stateDir/offers.json;
// only the owner, through the agent's socket, changes it.
type Offers struct {
	n    *node.Node
	path string
	// DNS answers name lookups for this owner's jobs (nil: none).
	DNS *JobDNS
	ctx context.Context
	// Totals reports cumulative bytes per mesh IP through this machine's
	// shares (the gateway); nil when it forwards nothing.
	Totals func() map[string]int64
	// NoCredit are owners without prepaid credit with this machine (nil:
	// credits are off); every grant stops serving them.
	NoCredit func() map[string]bool
	// CanPlay: this machine runs play sessions (the agent has a sandbox
	// user), so its owner can share it for gaming.
	CanPlay bool
	// CoOwners are this machine's co-owners (nil: none) with their shares
	// (parts of 1), Suspended whether one of them cut it off (coown.go).
	CoOwners  func() map[string]float64
	Suspended func() bool
	// StorageUsed reports what the storage offer keeps (nil: not serving),
	// StorageUsedBy per person.
	StorageUsed   func() int64
	StorageUsedBy func() map[string]int64
	// Disk reports the free and total space where storage is kept (nil
	// or !ok: unknown).
	Disk func() (free, total int64, ok bool)
	// Holds is who has this machine now, when it keeps its own calendar
	// (nil: a coordinator decides).
	Holds func() []roles.Hold

	mu    sync.Mutex
	state offersFile
	last  map[string]int64 // Totals at the last count
}

type offersFile struct {
	Netshares []roles.Netshare `json:"netshares"`
	Grants    []roles.Grant    `json:"grants"`
	// JobExits are this device's exit for its owner's sandboxes on other
	// hosts: one WireGuard handout per running job (COMPUTE.md).
	JobExits []roles.Handout `json:"job_exits,omitempty"`
	// Compute is what this machine offers for others' jobs (nil: none).
	Compute *ComputeOffer `json:"compute,omitempty"`
	// Play: this machine shared for gaming by its owner (nil: not shared).
	Play *PlayOffer `json:"play,omitempty"`
	// Storage: this machine as a storage node for the cloud (nil: none).
	Storage *StorageOffer `json:"storage,omitempty"`
	// Containers: small servers others keep on this machine (nil: none).
	Containers *ContainerOffer `json:"containers,omitempty"`
	// Usage: day ("2006-01-02") → grantee → bytes.
	Usage map[string]map[string]int64 `json:"usage"`
}

// OpenOffers loads stateDir/offers.json.
func OpenOffers(n *node.Node, stateDir string) *Offers {
	o := &Offers{n: n, path: filepath.Join(stateDir, "offers.json")}
	if raw, err := os.ReadFile(o.path); err == nil {
		_ = json.Unmarshal(raw, &o.state)
	}
	if o.state.Usage == nil {
		o.state.Usage = map[string]map[string]int64{}
	}
	// A play session's way out lives as long as this process remembers it
	// (JobClient.playExits); one from before a restart is nobody's.
	keep := o.state.JobExits[:0]
	for _, h := range o.state.JobExits {
		if !strings.HasPrefix(h.Name, "play-") {
			keep = append(keep, h)
		}
	}
	if len(keep) != len(o.state.JobExits) {
		o.state.JobExits = keep
		o.save()
	}
	return o
}

func (o *Offers) save() error {
	raw, err := json.MarshalIndent(o.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := o.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, o.path)
}

// used is what grantee moved in g's current period. Callers hold o.mu.
func (o *Offers) used(g roles.Grant, grantee string, now time.Time) int64 {
	pk := g.PeriodKey(now)
	var b int64
	for day, m := range o.state.Usage {
		if strings.HasPrefix(day, pk) {
			b += m[grantee]
		}
	}
	return b
}

// current is the offers to announce, with who is over quota. Callers
// hold o.mu.
func (o *Offers) current(now time.Time) *coord.Offers {
	out := &coord.Offers{Netshares: []roles.Netshare{}, Grants: []roles.Grant{}}
	if o.Suspended != nil && o.Suspended() {
		return out // a co-owner cut this machine off
	}
	var coOwners []string
	var shares map[string]float64
	if o.CoOwners != nil {
		shares = o.CoOwners()
		for id := range shares {
			coOwners = append(coOwners, id)
		}
		sort.Strings(coOwners)
	}
	self := o.n.Status().Name
	for _, s := range o.state.Netshares {
		s.Via, s.OfferedBy = self, self
		out.Netshares = append(out.Netshares, s)
	}
	if len(o.state.JobExits) > 0 {
		out.Netshares = append(out.Netshares, roles.Netshare{Name: jobExitShare(self), Via: self, OfferedBy: self, Kind: roles.ShareExit})
		out.Handouts = append(out.Handouts, o.state.JobExits...)
	}
	grants := append(append(slices.Clone(o.state.Grants), o.storageGrants()...), o.containerGrants()...)
	if len(coOwners) > 0 {
		// Co-owners use what's here without being granted it.
		share := func(id, name string, on bool) {
			if on {
				grants = append(grants, roles.Grant{ID: "coowners-" + id, Share: name, To: coOwners})
			}
		}
		share("compute", roles.ComputeShare, o.state.Compute != nil)
		share("containers", roles.ContainersShare, o.state.Containers != nil)
		share("storage", roles.StorageShare, o.state.Storage != nil)
		for _, s := range o.state.Netshares {
			share("share-"+s.Name, s.Name, true)
		}
	}
	for _, g := range grants {
		if !g.Expires.IsZero() && now.After(g.Expires.Add(24*time.Hour)) {
			continue // long expired: not worth announcing
		}
		if g.Share == roles.StorageShare && o.state.Storage == nil || g.Share == roles.ContainersShare && o.state.Containers == nil {
			continue // kept for when it's offered again
		}
		g.IssuedBy, g.Exhausted = self, nil
		if g.QuotaMB > 0 {
			for grantee := range o.grantees(now) {
				if o.used(g, grantee, now) >= g.QuotaMB*1_000_000 {
					g.Exhausted = append(g.Exhausted, grantee)
				}
			}
			sort.Strings(g.Exhausted)
		}
		if o.NoCredit != nil {
			for owner := range o.NoCredit() {
				for _, d := range o.n.Network().Devices {
					if d.Owner == owner && g.Covers(d.Member()) && !slices.Contains(g.Exhausted, owner) {
						g.Exhausted = append(g.Exhausted, owner)
						break
					}
				}
			}
			sort.Strings(g.Exhausted)
		}
		out.Grants = append(out.Grants, g)
	}
	if p := o.state.Play; p != nil {
		out.Resources = append(out.Resources, CoOwnedResource(p.Resource(self), shares))
		if o.Holds != nil {
			out.Holds = o.Holds()
		}
	}
	return out
}

// grantees is everyone with usage this month or today.
func (o *Offers) grantees(now time.Time) map[string]bool {
	out := map[string]bool{}
	month := now.UTC().Format("2006-01")
	for day, m := range o.state.Usage {
		if strings.HasPrefix(day, month) {
			for k := range m {
				out[k] = true
			}
		}
	}
	return out
}

// Current is what node.Config.Offers announces.
func (o *Offers) Current() *coord.Offers {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.current(time.Now())
}

// Count books traffic since the last count to its grantees.
func (o *Offers) Count(now time.Time) {
	if o.Totals == nil {
		return
	}
	tot := o.Totals()
	who := map[string]string{}
	for _, d := range o.n.Network().Devices {
		who[d.MeshIP] = roles.MemberKey(d.Member())
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	day := now.UTC().Format("2006-01-02")
	changed := false
	for ip, b := range tot {
		d := b - o.last[ip]
		if d <= 0 || who[ip] == "" {
			continue
		}
		if o.state.Usage[day] == nil {
			o.state.Usage[day] = map[string]int64{}
		}
		o.state.Usage[day][who[ip]] += d
		changed = true
	}
	o.last = tot
	cutoff := now.UTC().AddDate(0, 0, -62).Format("2006-01-02")
	for d := range o.state.Usage {
		if d < cutoff {
			delete(o.state.Usage, d)
		}
	}
	if changed {
		_ = o.save()
	}
}

// Run counts usage every 30 seconds, re-syncing when someone runs out of
// quota (or a new period gives it back) so the gateway acts at once.
func (o *Offers) Run(ctx context.Context) {
	o.mu.Lock()
	o.ctx = ctx
	o.mu.Unlock()
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	prev := ""
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			o.Count(now)
			cur := o.Current()
			raw, _ := json.Marshal(cur.Grants)
			if string(raw) != prev && prev != "" {
				go o.n.Sync(ctx)
			}
			prev = string(raw)
		}
	}
}

// OfferView is GET /offers.
type OfferView struct {
	Netshares  []roles.Netshare `json:"netshares"`
	Grants     []GrantView      `json:"grants"`
	Compute    *ComputeOffer    `json:"compute,omitempty"`
	Play       *PlayOffer       `json:"play,omitempty"`
	CanPlay    bool             `json:"can_play"`
	Storage    *StorageOffer    `json:"storage,omitempty"`
	Containers *ContainerOffer  `json:"containers,omitempty"`
	// StorageUsed is what it keeps now, in bytes; StorageUsedBy per person.
	StorageUsed   int64            `json:"storage_used,omitempty"`
	StorageUsedBy map[string]int64 `json:"storage_used_by,omitempty"`
	// DiskFree and DiskTotal: the disk storage is kept on, in bytes. What
	// can be offered is DiskFree and what's kept already.
	DiskFree  int64 `json:"disk_free,omitempty"`
	DiskTotal int64 `json:"disk_total,omitempty"`
	// PlaySpaceTaken: what players' spaces hold now (room for them is
	// DiskFree and this).
	PlaySpaceTaken int64 `json:"play_space_taken,omitempty"`
	// Cores and MemoryMB: this machine's CPU cores and memory (what
	// compute and container offers can give).
	Cores    int `json:"cores"`
	MemoryMB int `json:"memory_total_mb,omitempty"`
	// Me is this machine's owner (who always comes first on it).
	Me string `json:"me,omitempty"`
	// Names maps grantees' owner IDs to how people see them.
	Names map[string]string `json:"names"`
}

// GrantView is a grant with what each grantee used this period.
type GrantView struct {
	roles.Grant
	Used map[string]int64 `json:"used_bytes"`
}

// View builds GET /offers.
func (o *Offers) View() OfferView {
	now := time.Now()
	o.mu.Lock()
	defer o.mu.Unlock()
	cur := o.current(now)
	members := map[string]roles.Member{}
	for _, d := range o.n.Network().Devices {
		m := d.Member()
		members[roles.MemberKey(m)] = m
	}
	v := OfferView{Netshares: []roles.Netshare{}, Grants: []GrantView{}, Compute: o.state.Compute, Play: o.state.Play, CanPlay: o.CanPlay, Storage: o.state.Storage, Containers: o.state.Containers, Names: OwnerNames(o.n)}
	if o.StorageUsed != nil {
		v.StorageUsed = o.StorageUsed()
	}
	if o.StorageUsedBy != nil {
		v.StorageUsedBy = o.StorageUsedBy()
	}
	v.Cores, v.MemoryMB = runtime.NumCPU(), MemoryMB()
	v.PlaySpaceTaken = SpaceTaken(filepath.Dir(o.path))
	if o.Disk != nil {
		if free, total, ok := o.Disk(); ok {
			v.DiskFree, v.DiskTotal = free, total
		}
	}
	if me, ok := o.n.Network().Device(o.n.Status().Name); ok {
		v.Me = me.Owner
	}
	for _, sh := range cur.Netshares {
		if sh.Name != jobExitShare(o.n.Status().Name) { // internal: jobs' exits
			v.Netshares = append(v.Netshares, sh)
		}
	}
	for _, g := range cur.Grants {
		gv := GrantView{Grant: g, Used: map[string]int64{}}
		for grantee := range o.grantees(now) {
			m, ok := members[grantee]
			if !ok { // no longer in view (e.g. cut off): judge by the key alone
				m = roles.Member{Name: strings.TrimPrefix(grantee, "device:")}
				if !strings.HasPrefix(grantee, "device:") {
					m = roles.Member{Owner: grantee}
				}
			}
			if g.Covers(m) {
				if b := o.used(g, grantee, now); b > 0 {
					gv.Used[grantee] = b
				}
			}
		}
		v.Grants = append(v.Grants, gv)
	}
	return v
}

// ErrBadOffer is a request that doesn't make sense.
var ErrBadOffer = errors.New("bad offer")

// AddShare offers a share from this machine.
func (o *Offers) AddShare(s roles.Netshare) error {
	self := o.n.Status().Name
	s.Via, s.OfferedBy = self, self
	o.mu.Lock()
	defer o.mu.Unlock()
	shares := []roles.Netshare{}
	for _, x := range o.state.Netshares {
		if x.Name != s.Name {
			shares = append(shares, x)
		}
	}
	shares = append(shares, s)
	// Check it as part of the network's policy, so the coordinator won't
	// refuse it later.
	p := o.n.Network().Policy
	p.Netshares = append(append([]roles.Netshare{}, otherShares(p.Netshares, self)...), shares...)
	p.Grants = nil
	if err := p.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrBadOffer, err)
	}
	o.state.Netshares = shares
	return o.saveAndSync()
}

func otherShares(all []roles.Netshare, self string) []roles.Netshare {
	var out []roles.Netshare
	for _, s := range all {
		if s.OfferedBy != self {
			out = append(out, s)
		}
	}
	return out
}

// RemoveShare stops offering a share, and drops its grants.
func (o *Offers) RemoveShare(name string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	found := false
	var shares []roles.Netshare
	for _, s := range o.state.Netshares {
		if s.Name == name {
			found = true
			continue
		}
		shares = append(shares, s)
	}
	if !found {
		return fmt.Errorf("%w: not offered: %s", ErrBadOffer, name)
	}
	var grants []roles.Grant
	for _, g := range o.state.Grants {
		if g.Share != name {
			grants = append(grants, g)
		}
	}
	o.state.Netshares, o.state.Grants = shares, grants
	return o.saveAndSync()
}

// AddGrant grants an offered share; it returns the grant with its ID.
func (o *Offers) AddGrant(g roles.Grant) (roles.Grant, error) {
	b := make([]byte, 6)
	rand.Read(b)
	g.ID = hex.EncodeToString(b)
	o.mu.Lock()
	defer o.mu.Unlock()
	grants := append(append([]roles.Grant{}, o.state.Grants...), g)
	if err := roles.ValidateOffers(o.n.Status().Name, o.current(time.Now()).Netshares, grants); err != nil {
		return g, fmt.Errorf("%w: %v", ErrBadOffer, err)
	}
	o.state.Grants = grants
	return g, o.saveAndSync()
}

// RevokeGrant ends a grant now.
func (o *Offers) RevokeGrant(id string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	var grants []roles.Grant
	found := false
	for _, g := range o.state.Grants {
		if g.ID == id {
			found = true
			continue
		}
		grants = append(grants, g)
	}
	if !found {
		return fmt.Errorf("%w: no grant %s", ErrBadOffer, id)
	}
	o.state.Grants = grants
	return o.saveAndSync()
}

// saveAndSync saves and tells the network now. Callers hold o.mu.
func (o *Offers) saveAndSync() error {
	if err := o.save(); err != nil {
		return err
	}
	go o.n.Sync(context.Background())
	return nil
}

// API adapts Offers to the agent API.
func (o *Offers) API() agentapi.OffersControl { return offersAPI{o} }

type offersAPI struct{ o *Offers }

func (a offersAPI) View() any { return a.o.View() }

func (a offersAPI) AddShare(raw json.RawMessage) error {
	var s roles.Netshare
	if err := json.Unmarshal(raw, &s); err != nil || s.Name == "" {
		return fmt.Errorf("%w: a netshare as JSON, with a name", ErrBadOffer)
	}
	return a.o.AddShare(s)
}

func (a offersAPI) RemoveShare(name string) error { return a.o.RemoveShare(name) }

// AddGrant takes a grant, plus "expires_in" as a duration ("720h").
func (a offersAPI) AddGrant(raw json.RawMessage) (any, error) {
	var req struct {
		roles.Grant
		ExpiresIn string `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadOffer, err)
	}
	g := req.Grant
	if req.ExpiresIn != "" {
		d, err := time.ParseDuration(req.ExpiresIn)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("%w: expires_in like 720h", ErrBadOffer)
		}
		g.Expires = time.Now().Add(d).UTC()
	}
	return a.o.AddGrant(g)
}

func (a offersAPI) RevokeGrant(id string) error { return a.o.RevokeGrant(id) }

// jobExitShare is the exit share a device offers its owner's jobs. Nobody
// is granted it: only the jobs' handouts use it.
func jobExitShare(device string) string { return "jobs-" + device }

// JobExit is what a host needs to give a job its way out through this
// device (mesh.JobNet).
type JobExit struct {
	Name       string `json:"name"`
	PrivateKey string `json:"private_key"`
	Address    string `json:"address"`
	Peer       string `json:"peer"`     // this device's WireGuard key
	Endpoint   string `json:"endpoint"` // this device's mesh address and port
	// DNS is this device's resolver for the job (JobDNS): the job's only
	// nameserver.
	DNS string `json:"dns,omitempty"`
}

// jobExitNet is where job exits get their addresses (inside the handout
// range, above what the coordinator hands out first).
var jobExitNet = netip.MustParsePrefix("10.44.240.0/20")

// AddJobExit makes a job exit through this device. It needs the device to
// allow being an exit (-allow-exit): the jobs' traffic leaves through its
// own line, which is the point.
func (o *Offers) AddJobExit(name string) (JobExit, error) {
	if name == "" || len(name) > 64 {
		return JobExit{}, fmt.Errorf("%w: job exit needs a name", ErrBadOffer)
	}
	st := o.n.Status()
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return JobExit{}, err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	used := map[netip.Addr]bool{}
	for _, h := range o.n.Network().Policy.Handouts {
		if a, err := netip.ParseAddr(h.Address); err == nil {
			used[a] = true
		}
	}
	for _, h := range o.state.JobExits {
		if h.Name == name {
			return JobExit{}, fmt.Errorf("%w: job exit %q exists", ErrBadOffer, name)
		}
		if a, err := netip.ParseAddr(h.Address); err == nil {
			used[a] = true
		}
	}
	addr := jobExitNet.Addr().Next()
	for used[addr] && jobExitNet.Contains(addr) {
		addr = addr.Next()
	}
	if !jobExitNet.Contains(addr) {
		return JobExit{}, errors.New("no free job exit addresses")
	}
	h := roles.Handout{Name: name, Share: jobExitShare(st.Name), PublicKey: key.PublicKey().String(), Address: addr.String()}
	o.state.JobExits = append(o.state.JobExits, h)
	if err := o.saveAndSync(); err != nil {
		return JobExit{}, err
	}
	je := JobExit{Name: name, PrivateKey: key.String(), Address: addr.String(), Peer: st.PublicKey,
		Endpoint: netip.AddrPortFrom(netip.MustParseAddr(st.MeshIP), uint16(st.ListenPort)).String()}
	if o.DNS != nil && o.ctx != nil {
		o.DNS.Start(o.ctx, st.MeshIP)
		je.DNS = st.MeshIP
	}
	return je, nil
}

// RemoveJobExit closes a job's way out.
func (o *Offers) RemoveJobExit(name string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	var keep []roles.Handout
	found := false
	for _, h := range o.state.JobExits {
		if h.Name == name {
			found = true
			continue
		}
		keep = append(keep, h)
	}
	if !found {
		return fmt.Errorf("%w: no job exit %q", ErrBadOffer, name)
	}
	o.state.JobExits = keep
	return o.saveAndSync()
}

func (a offersAPI) AddJobExit(name string) (any, error) { return a.o.AddJobExit(name) }
func (a offersAPI) RemoveJobExit(name string) error     { return a.o.RemoveJobExit(name) }

// ComputeOffer is what a machine gives others' jobs (COMPUTE.md). Who may
// use it is decided by grants for roles.ComputeShare.
type ComputeOffer struct {
	// Per job, at most:
	CPUs       float64 `json:"cpus"`
	MemoryMB   int     `json:"memory_mb"`
	MaxMinutes int     `json:"max_minutes"`
	GPU        bool    `json:"gpu,omitempty"`
	// Jobs, at most, at once (default 2).
	Concurrent int `json:"concurrent,omitempty"`
	// Images allowed (prefixes, e.g. "docker.io/library/"); empty: any.
	Images []string `json:"images,omitempty"`
}

// SetCompute offers (or, nil, withdraws) compute.
func (o *Offers) SetCompute(c *ComputeOffer) error {
	if c != nil {
		if c.CPUs <= 0 || c.MemoryMB <= 0 || c.MaxMinutes <= 0 {
			return fmt.Errorf("%w: compute needs cpus, memory_mb and max_minutes", ErrBadOffer)
		}
		if err := fitsMachine(c.CPUs, c.MemoryMB); err != nil {
			return err
		}
		if c.Concurrent <= 0 {
			c.Concurrent = 2
		}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.state.Compute = c
	return o.saveAndSync()
}

// Compute is the compute offer, if any.
func (o *Offers) Compute() *ComputeOffer {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.state.Compute == nil {
		return nil
	}
	c := *o.state.Compute
	return &c
}

// ComputeGranted reports whether m may run jobs here now (a valid, not
// exhausted grant for roles.ComputeShare).
func (o *Offers) ComputeGranted(m roles.Member) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.state.Compute == nil {
		return false
	}
	now := time.Now()
	for _, g := range o.current(now).Grants {
		if g.Share == roles.ComputeShare && g.Valid(m, now) {
			return true
		}
	}
	return false
}

// JobNetFrom turns a guest's job exit into the host-side interface.
func JobNetFrom(je JobExit) (mesh.JobNet, error) {
	var jn mesh.JobNet
	var err error
	if jn.PrivateKey, err = wgtypes.ParseKey(je.PrivateKey); err != nil {
		return jn, fmt.Errorf("job exit: private key: %w", err)
	}
	if jn.Peer, err = wgtypes.ParseKey(je.Peer); err != nil {
		return jn, fmt.Errorf("job exit: peer: %w", err)
	}
	if jn.Address, err = netip.ParseAddr(je.Address); err != nil {
		return jn, fmt.Errorf("job exit: address: %w", err)
	}
	if jn.Endpoint, err = netip.ParseAddrPort(je.Endpoint); err != nil {
		return jn, fmt.Errorf("job exit: endpoint: %w", err)
	}
	name := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' {
			return r
		}
		return -1
	}, strings.ToLower(je.Name))
	if len(name) > 11 {
		name = name[:11]
	}
	jn.Name = "rlj-" + name
	return jn, nil
}

func (a offersAPI) SetPlay(raw json.RawMessage) error {
	var p *PlayOffer
	if len(bytes.TrimSpace(raw)) == 0 {
		return a.o.SetPlay(nil) // stop sharing
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return fmt.Errorf("%w: %v", ErrBadOffer, err)
	}
	return a.o.SetPlay(p)
}

func (a offersAPI) SetCompute(raw json.RawMessage) error {
	var c *ComputeOffer
	if err := json.Unmarshal(raw, &c); err != nil {
		return fmt.Errorf("%w: %v", ErrBadOffer, err)
	}
	return a.o.SetCompute(c)
}

// GrantedFor reports whether a grant for share lets m in now (quotas and
// credit counted, as announced).
func (o *Offers) GrantedFor(share string, m roles.Member) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	now := time.Now()
	for _, g := range o.current(now).Grants {
		if g.Share == share && g.Valid(m, now) {
			return true
		}
	}
	return false
}

// PlayOffer is this machine shared for gaming, as its owner set it up on
// the machine: nobody else decides about it.
type PlayOffer struct {
	Name string `json:"name"`
	// For: who may book it besides the owner (owner IDs, roles, "*");
	// empty: just the owner (to play on it from their other devices).
	For []string `json:"for"`
	// OnlyWhenOffered: others may play only while the owner switched
	// "offer" on, and never while someone is at the machine.
	OnlyWhenOffered bool `json:"only_when_offered,omitempty"`
	// WeeklyHours caps what one person may book a week (0: no cap).
	WeeklyHours       float64 `json:"weekly_hours,omitempty"`
	MaxSessionMinutes int     `json:"max_session_minutes,omitempty"`
	// TurnMinutes: everyone gets at most this in one go, waits in line for
	// the next turn, and others get theirs in between (0: off).
	TurnMinutes int            `json:"turn_minutes,omitempty"`
	Play        roles.PlaySpec `json:"play"`
	// PricePerHour others pay, from prepaid credit with this machine
	// (0: free), in Currency.
	PricePerHour float64 `json:"price_per_hour,omitempty"`
	Currency     string  `json:"currency,omitempty"`
	// Open: when others may have it (empty: any time), in TZ.
	Open []roles.Window `json:"open,omitempty"`
	TZ   string         `json:"tz,omitempty"`
	// SpaceGB is each player's space here (their games, saves, uploads;
	// 0: DefaultSpaceGB), SpaceTotalGB all players' together (0: no cap
	// beyond the disk). Hard limits (playspace.go).
	SpaceGB      int `json:"space_gb,omitempty"`
	SpaceTotalGB int `json:"space_total_gb,omitempty"`
}

// Resource is the offer as the network books it: the owner first, then
// whoever they chose.
func (p PlayOffer) Resource(self string) roles.Resource {
	spec := p.Play
	classes := []roles.Class{{Name: "owner", For: []string{roles.HostOwner}}}
	if len(p.For) > 0 { // nobody else: just its owner, from wherever they are
		classes = append(classes, roles.Class{Name: "guests", For: p.For, WeeklyHours: p.WeeklyHours})
	}
	return roles.Resource{Name: p.Name, Device: self, Volunteer: p.OnlyWhenOffered, MaxSessionMinutes: p.MaxSessionMinutes, TurnMinutes: p.TurnMinutes,
		PricePerHour: p.PricePerHour, Currency: p.Currency, Open: p.Open, TZ: p.TZ,
		Play: &spec, Classes: classes}
}

// CoOwnedResource gives a co-owned machine's owners a class of their own,
// right after its owner's (its own identity: nobody), each up to their share
// of the week.
func CoOwnedResource(r roles.Resource, shares map[string]float64) roles.Resource {
	if len(shares) == 0 {
		return r
	}
	c := roles.Class{Name: "co-owners", Hours: map[string]float64{}}
	for id, s := range shares {
		c.For = append(c.For, id)
		c.Hours[id] = max(1, math.Round(s*168*10)/10)
	}
	sort.Strings(c.For)
	r.Classes = append([]roles.Class{r.Classes[0], c}, r.Classes[1:]...)
	return r
}

// Play is the gaming offer, if any.
func (o *Offers) Play() *PlayOffer {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.state.Play == nil {
		return nil
	}
	p := *o.state.Play
	return &p
}

// SetPlay shares this machine for gaming (nil stops sharing it).
func (o *Offers) SetPlay(p *PlayOffer) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if p != nil {
		if !o.CanPlay {
			return fmt.Errorf("%w: this machine doesn't run play sessions (start its agent with -sandbox-user and load the play image)", ErrBadOffer)
		}
		if p.Name == "" {
			p.Name = o.n.Status().Name + "-play"
		}
		if p.For == nil {
			p.For = []string{} // just its owner
		}
		if p.Play.Image == "" {
			p.Play.Image = "localhost/ratlines-play:0"
		}
		if p.PricePerHour < 0 || p.PricePerHour > 1000 {
			return fmt.Errorf("%w: a price per hour from 0 to 1000", ErrBadOffer)
		}
		if p.SpaceGB < 0 || p.SpaceTotalGB < 0 || (p.SpaceTotalGB > 0 && p.SpaceGB > p.SpaceTotalGB) {
			return fmt.Errorf("%w: a player's space is between nothing and all players' space", ErrBadOffer)
		}
		if o.Disk != nil {
			if free, _, ok := o.Disk(); ok {
				// What players' spaces hold already counts as theirs.
				if room := int((free + SpaceTaken(filepath.Dir(o.path))) >> 30); p.SpaceGB > room || p.SpaceTotalGB > room {
					return fmt.Errorf("%w: this disk has room for %d GB", ErrBadOffer, room)
				}
			}
		}
		if p.PricePerHour > 0 && p.Currency == "" {
			p.Currency = "EUR"
		}
		for _, w := range p.Open {
			if err := w.Validate(); err != nil {
				return fmt.Errorf("%w: %v", ErrBadOffer, err)
			}
		}
		if p.TZ != "" {
			if _, err := time.LoadLocation(p.TZ); err != nil {
				return fmt.Errorf("%w: unknown time zone %q", ErrBadOffer, p.TZ)
			}
		}
		pol := roles.Policy{Roles: o.n.Network().Policy.Roles, Resources: []roles.Resource{p.Resource(o.n.Status().Name)}}
		if err := pol.Validate(); err != nil {
			return fmt.Errorf("%w: %v", ErrBadOffer, err)
		}
	}
	o.state.Play = p
	return o.saveAndSync()
}

// fitsMachine: no more cores or memory than this machine has.
func fitsMachine(cpus float64, memMB int) error {
	if n := runtime.NumCPU(); cpus > float64(n) {
		return fmt.Errorf("%w: this machine has %d cores", ErrBadOffer, n)
	}
	if m := MemoryMB(); m > 0 && memMB > m {
		return fmt.Errorf("%w: this machine has %d MB of memory", ErrBadOffer, m)
	}
	return nil
}

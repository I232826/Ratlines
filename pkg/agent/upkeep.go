package agent

import (
	"context"
	"encoding/json"
	"log/slog"
	"path/filepath"
	"sort"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/energy"
	"github.com/I232826/Ratlines/pkg/node"
)

// Upkeep measures this machine's power and books who used it, for
// monthly statements (SHARING.md: paying for upkeep).
type Upkeep struct {
	cfg    energy.Config
	ledger *energy.Ledger
	n      *node.Node
	// Usage reports bytes per source address since the last call (the
	// netshare gateway's counters); nil when this device shares nothing.
	Usage func() map[string]int64
	// CoOwners: the machine's co-owners and their shares (coown.go); its
	// own part is theirs, by shares.
	CoOwners func() map[string]float64
	logger   *slog.Logger
}

// split gives a co-owned machine's own part to its co-owners, by shares.
func (u *Upkeep) split(st energy.Statement) energy.Statement {
	if u.CoOwners == nil {
		return st
	}
	shares := u.CoOwners()
	if len(shares) == 0 {
		return st
	}
	ids := make([]string, 0, len(shares))
	for id := range shares {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var out []energy.Part
	for _, p := range st.Parts {
		if !p.Host {
			out = append(out, p)
			continue
		}
		left := p.Amount
		for i, id := range ids {
			amt := float64(int64(p.Amount*shares[id]*100+0.5)) / 100
			if i == len(ids)-1 {
				amt = float64(int64(left*100+0.5)) / 100
			}
			left -= amt
			out = append(out, energy.Part{Owner: id, Amount: amt, Host: true})
		}
	}
	st.Parts = out
	return st
}

// NewUpkeep loads the owner's settings (cfgPath) and the ledger kept in
// stateDir.
func NewUpkeep(cfgPath, stateDir string, n *node.Node, logger *slog.Logger) (*Upkeep, error) {
	cfg, err := energy.LoadConfig(cfgPath)
	if err != nil {
		return nil, err
	}
	return &Upkeep{cfg: cfg, ledger: energy.OpenLedger(filepath.Join(stateDir, "energy-ledger.json")), n: n, logger: logger}, nil
}

// Run samples power and books usage until ctx ends.
func (u *Upkeep) Run(ctx context.Context) {
	go (&energy.Sampler{Cfg: u.cfg, Ledger: u.ledger}).Run(ctx)
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		u.bookUsage()
	}
}

// bookUsage attributes the gateway's traffic to owners: a device's owner,
// "device:<name>" for one without, "handout:<name>" for handed-out configs.
func (u *Upkeep) bookUsage() {
	if u.Usage == nil {
		return
	}
	net := u.n.Network()
	who := map[string]string{}
	for _, d := range net.Devices {
		o := d.Owner
		if o == "" {
			o = "device:" + d.Name
		}
		who[d.MeshIP] = o
	}
	for _, h := range net.Policy.Handouts {
		who[h.Address] = "handout:" + h.Name
	}
	now := time.Now()
	for ip, b := range u.Usage() {
		if o, ok := who[ip]; ok {
			u.ledger.AddUsage(o, b, now)
		}
	}
}

func (u *Upkeep) hostOwner() string {
	st := u.n.Status()
	if d, ok := u.n.Network().Device(st.Name); ok && d.Owner != "" {
		return d.Owner
	}
	return "device:" + st.Name
}

// UpkeepView is GET /upkeep: power now, and this and last month's
// statements, with owners as people see them.
type UpkeepView struct {
	Watts       float64           `json:"watts"`
	Source      string            `json:"source"`
	LearnedBase float64           `json:"learned_base_watts,omitempty"`
	PricePerKWh float64           `json:"price_per_kwh"`
	ThisMonth   energy.Statement  `json:"this_month"`
	LastMonth   energy.Statement  `json:"last_month"`
	Names       map[string]string `json:"names"` // owner ID → "username #1234-5678"
}

// Statement is the current month's statement (reported to the coordinator).
func (u *Upkeep) Statement() energy.Statement {
	return u.split(u.ledger.Statement(time.Now().UTC().Format("2006-01"), u.cfg, u.hostOwner()))
}

// StatementJSON is Statement as JSON, for announcements.
func (u *Upkeep) StatementJSON() json.RawMessage {
	b, _ := json.Marshal(u.Statement())
	return b
}

// View builds GET /upkeep.
func (u *Upkeep) View() UpkeepView {
	now := time.Now().UTC()
	host := u.hostOwner()
	v := UpkeepView{
		Watts: u.ledger.LastWatts, Source: u.ledger.LastSource, LearnedBase: u.ledger.LearnedBase, PricePerKWh: u.cfg.PricePerKWh,
		ThisMonth: u.split(u.ledger.Statement(now.Format("2006-01"), u.cfg, host)),
		LastMonth: u.split(u.ledger.Statement(now.AddDate(0, -1, 0).Format("2006-01"), u.cfg, host)),
		Names:     OwnerNames(u.n),
	}
	return v
}

// OwnerNames maps the owner IDs this device knows to how people see them.
func OwnerNames(n *node.Node) map[string]string {
	out := map[string]string{}
	net := n.Network()
	for _, d := range net.Devices {
		if d.Owner != "" {
			out[d.Owner] = cert.Owner{ID: d.Owner, Name: d.OwnerName}.String()
		}
		out["device:"+d.Name] = d.Name + " (no owner set)"
	}
	// People whose devices are all off are people still.
	if seenBook != nil {
		for _, d := range seenBook.All() {
			if d.Owner != "" && out[d.Owner] == "" && !net.IsRevoked(d.PublicKey) {
				out[d.Owner] = cert.Owner{ID: d.Owner, Name: d.OwnerName}.String()
			}
		}
	}
	for _, h := range net.Policy.Handouts {
		out["handout:"+h.Name] = h.Name + " (handed-out config)"
	}
	return out
}

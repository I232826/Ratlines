package coord

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/I232826/ratlines/pkg/energy"
)

// Prepaid credits (SHARING.md 8). A guest tops up with a host — paying
// them outside Ratlines — and the host records it. Usage draws it down:
// the guest's share of the host's upkeep statement, with energy valued at
// most at the network's price ceiling. A charge counts only once the
// guest's own device accepts it (its agent does so when the charge
// matches the statement). Nobody ever owes anything: at zero, the host's
// grants stop serving the guest. Credits are per host.
//
//	GET  /v1/credits                  entries and balances the caller is part of (admin: all)
//	POST /v1/credits/topup            the host's device: {guest, amount, note}
//	POST /v1/credits/charge           the host's device: charge every guest what's due this month
//	POST /v1/credits/{id}/accept      the guest's device
//	POST /v1/credits/{id}/refuse      the guest's device

// Credit is one entry: a top-up or a charge, in cents.
type Credit struct {
	ID        string    `json:"id"`
	Host      string    `json:"host"`
	HostOwner string    `json:"host_owner"`
	Guest     string    `json:"guest"`
	Kind      string    `json:"kind"` // "topup" or "charge"
	Cents     int64     `json:"cents"`
	Currency  string    `json:"currency"`
	Month     string    `json:"month,omitempty"`
	Note      string    `json:"note,omitempty"`
	At        time.Time `json:"at"`
	State     string    `json:"state"` // "ok", "pending", "refused"
}

// Balance is a guest's credit with one host.
type Balance struct {
	Host      string `json:"host"`
	HostOwner string `json:"host_owner"`
	Guest     string `json:"guest"`
	Cents     int64  `json:"cents"`
	Pending   int64  `json:"pending"` // charges not accepted yet
	Currency  string `json:"currency"`
}

// Balances sums the ledger by host and guest.
func Balances(cs []Credit) []Balance {
	idx := map[string]int{}
	var out []Balance
	for _, c := range cs {
		k := c.Host + "\x00" + c.Guest
		i, ok := idx[k]
		if !ok {
			i = len(out)
			idx[k] = i
			out = append(out, Balance{Host: c.Host, HostOwner: c.HostOwner, Guest: c.Guest, Currency: c.Currency})
		}
		switch {
		case c.Kind == "topup":
			out[i].Cents += c.Cents
		case c.State == "ok":
			out[i].Cents -= c.Cents
		case c.State == "pending":
			out[i].Pending += c.Cents
		}
	}
	return out
}

// CappedShare is what guest may be charged for st: their part, with
// energy valued at most at maxKWh per kWh.
func CappedShare(st energy.Statement, guest string, maxKWh float64) float64 {
	var part float64
	for _, p := range st.Parts {
		if p.Owner == guest && !p.Host {
			part += p.Amount
		}
	}
	if part <= 0 || st.Total <= 0 {
		return 0
	}
	total := st.Total
	if maxKWh > 0 && st.KWh > 0 && st.Energy > st.KWh*maxKWh {
		total = st.Total - st.Energy + st.KWh*maxKWh
	}
	return part * total / st.Total
}

func cents(v float64) int64 { return int64(math.Floor(v*100 + 1e-6)) }

func newID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Server) handleCredits(w http.ResponseWriter, r *http.Request) {
	p, err := s.principal(r)
	if err != nil || (p.device == "" && !p.admin) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	s.mu.RLock()
	me, _ := s.net.Device(p.device)
	s.mu.RUnlock()
	path := strings.TrimPrefix(r.URL.Path, "/v1/credits")
	switch {
	case path == "" && r.Method == http.MethodGet:
		s.mu.RLock()
		var mine []Credit
		for _, c := range s.net.Credits {
			if p.admin || (me.Owner != "" && (c.Guest == me.Owner || c.HostOwner == me.Owner)) {
				mine = append(mine, c)
			}
		}
		s.mu.RUnlock()
		if mine == nil {
			mine = []Credit{}
		}
		writeJSONResp(w, map[string]any{"entries": mine, "balances": Balances(mine)})
	case path == "/topup" && r.Method == http.MethodPost:
		var req struct {
			Guest  string  `json:"guest"`
			Amount float64 `json:"amount"`
			Note   string  `json:"note"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req) != nil || req.Guest == "" || req.Amount <= 0 || req.Amount > 100000 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if me.Owner == "" || req.Guest == me.Owner {
			http.Error(w, "a host records top-ups from others", http.StatusForbidden)
			return
		}
		s.mu.Lock()
		cur := "EUR"
		if st, ok := s.upkeep[me.Name]; ok && st.Currency != "" {
			cur = st.Currency
		}
		for _, res := range s.net.Policy.Resources {
			if res.Device == me.Name && res.PricePerHour > 0 && res.Currency != "" {
				cur = res.Currency
			}
		}
		c := Credit{ID: newID(), Host: me.Name, HostOwner: me.Owner, Guest: req.Guest, Kind: "topup", Cents: cents(req.Amount),
			Currency: cur, Note: req.Note, At: time.Now().UTC(), State: "ok"}
		s.net.Credits = append(s.net.Credits, c)
		s.mu.Unlock()
		s.persist()
		writeJSONResp(w, c)
	case path == "/charge" && r.Method == http.MethodPost:
		s.mu.Lock()
		if me.Owner == "" {
			s.mu.Unlock()
			http.Error(w, "a device without an owner charges nobody", http.StatusConflict)
			return
		}
		// Priced play: its owner's own decision, whatever the network's
		// credit setting.
		made := s.chargePlay(me.Name, me.Owner, time.Now())
		st, ok := s.upkeep[me.Name]
		if !ok || !s.net.Policy.Profile.Features().Credits {
			st.Parts = nil // upkeep: only with credits on and a statement
		}
		ceiling := s.net.Policy.Profile.Features().MaxKWhPrice
		for _, part := range st.Parts {
			if part.Host || part.Owner == me.Owner || strings.Contains(part.Owner, ":") && !strings.HasPrefix(part.Owner, "login:") && !strings.HasPrefix(part.Owner, "user:") {
				continue // the host's own, devices without owners, handouts
			}
			due := cents(CappedShare(st, part.Owner, ceiling))
			var charged int64
			for _, c := range s.net.Credits {
				if c.Kind == "charge" && c.Host == me.Name && c.Guest == part.Owner && c.Month == st.Month && c.State != "refused" && !strings.HasPrefix(c.Note, "play:") {
					charged += c.Cents
				}
			}
			if due-charged < 1 {
				continue
			}
			c := Credit{ID: newID(), Host: me.Name, HostOwner: me.Owner, Guest: part.Owner, Kind: "charge", Cents: due - charged,
				Currency: st.Currency, Month: st.Month, At: time.Now().UTC(), State: "pending"}
			s.net.Credits = append(s.net.Credits, c)
			made = append(made, c)
		}
		s.mu.Unlock()
		if len(made) > 0 {
			s.persist()
		}
		if made == nil {
			made = []Credit{}
		}
		writeJSONResp(w, made)
	case (strings.HasSuffix(path, "/accept") || strings.HasSuffix(path, "/refuse")) && r.Method == http.MethodPost:
		id := strings.TrimPrefix(path, "/")
		id, action, _ := strings.Cut(id, "/")
		s.mu.Lock()
		i := slices.IndexFunc(s.net.Credits, func(c Credit) bool { return c.ID == id })
		if i < 0 || me.Owner == "" || s.net.Credits[i].Guest != me.Owner || s.net.Credits[i].State != "pending" {
			s.mu.Unlock()
			http.Error(w, "no pending charge of yours", http.StatusNotFound)
			return
		}
		s.net.Credits[i].State = map[string]string{"accept": "ok", "refuse": "refused"}[action]
		s.mu.Unlock()
		s.persist()
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

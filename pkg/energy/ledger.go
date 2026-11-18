package energy

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"sync"
	"time"
)

// Config is the host owner's upkeep settings (a JSON file).
type Config struct {
	// PricePerKWh in Currency; set by the owner, never guessed from where
	// the machine is.
	PricePerKWh float64 `json:"price_per_kwh"`
	Currency    string  `json:"currency,omitempty"`
	Meter       struct {
		// Kind: "estimate" (default), "shelly", "tasmota", "fritz", "ipmi",
		// "nut", "command".
		Kind    string   `json:"kind"`
		URL     string   `json:"url,omitempty"`      // shelly, tasmota, fritz (the box)
		User    string   `json:"user,omitempty"`     // fritz
		Pass    string   `json:"password,omitempty"` // fritz
		AIN     string   `json:"ain,omitempty"`      // fritz
		UPS     string   `json:"ups,omitempty"`      // nut, e.g. "ups@localhost"
		Command []string `json:"command,omitempty"`  // command: prints watts
	} `json:"meter"`
	// BaseWatts: what CPU/GPU sensors don't see (estimate only). Zero:
	// use the base learned from a wall meter, if any.
	BaseWatts float64 `json:"base_watts,omitempty"`
	// Wear spreads the purchase price over the expected life.
	Wear *struct {
		Price float64 `json:"price"`
		Years float64 `json:"years"`
	} `json:"wear,omitempty"`
	// InternetPerMonth: the part of the internet bill this machine carries.
	InternetPerMonth float64 `json:"internet_per_month,omitempty"`
	// Split: "even" (default: equal among everyone who used it, the host
	// owner included) or "usage" (guests pay GuestShare of the cost, in
	// proportion to their traffic; the owner the rest).
	Split      string  `json:"split,omitempty"`
	GuestShare float64 `json:"guest_share,omitempty"` // usage split; default 0.5
}

// LoadConfig reads a config file.
func LoadConfig(path string) (Config, error) {
	var c Config
	raw, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, fmt.Errorf("energy: %s: %w", path, err)
	}
	if c.Currency == "" {
		c.Currency = "EUR"
	}
	if c.Split == "" {
		c.Split = "even"
	}
	if c.Split != "even" && c.Split != "usage" {
		return c, fmt.Errorf("energy: split must be even or usage")
	}
	if c.GuestShare == 0 {
		c.GuestShare = 0.5
	}
	if c.PricePerKWh < 0 || c.GuestShare < 0 || c.GuestShare > 1 {
		return c, fmt.Errorf("energy: price and guest_share must be sensible")
	}
	return c, nil
}

// Meters builds what to read: the wall meter (if any) and the estimate,
// which runs alongside to learn the base load.
func (c Config) Meters(learnedBase float64) (wall Meter, est *Estimate) {
	base := c.BaseWatts
	if base == 0 {
		base = learnedBase
	}
	est = &Estimate{RAPL: &RAPL{}, GPU: &GPU{}, BaseWatts: base}
	m := c.Meter
	switch m.Kind {
	case "shelly":
		wall = Shelly{URL: m.URL}
	case "tasmota":
		wall = Tasmota{URL: m.URL}
	case "fritz":
		wall = &FritzDECT{Box: m.URL, User: m.User, Password: m.Pass, AIN: m.AIN}
	case "ipmi":
		wall = IPMI()
	case "nut":
		wall = NUT(m.UPS)
	case "command":
		wall = Command{Argv: m.Command, Label: "command"}
	}
	return wall, est
}

// Ledger accumulates energy per hour and usage per owner per month.
// Safe for concurrent use; persisted as JSON.
type Ledger struct {
	path string

	mu sync.Mutex
	// Wh by hour ("2006-01-02T15"), and whether measured at the wall.
	WhByHour    map[string]float64          `json:"wh_by_hour"`
	WallHours   map[string]bool             `json:"wall_hours,omitempty"`
	Usage       map[string]map[string]int64 `json:"usage"` // month → owner → bytes
	Users       map[string]map[string]bool  `json:"users"` // month → owners seen
	LearnedBase float64                     `json:"learned_base,omitempty"`
	LastWatts   float64                     `json:"last_watts"`
	LastSource  string                      `json:"last_source,omitempty"`
}

// OpenLedger loads (or starts) the ledger at path.
func OpenLedger(path string) *Ledger {
	l := &Ledger{path: path, WhByHour: map[string]float64{}, WallHours: map[string]bool{}, Usage: map[string]map[string]int64{}, Users: map[string]map[string]bool{}}
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, l)
	}
	if l.WhByHour == nil {
		l.WhByHour = map[string]float64{}
	}
	if l.WallHours == nil {
		l.WallHours = map[string]bool{}
	}
	if l.Usage == nil {
		l.Usage = map[string]map[string]int64{}
	}
	if l.Users == nil {
		l.Users = map[string]map[string]bool{}
	}
	return l
}

// Add books a reading held for dt.
func (l *Ledger) Add(r Reading, dt time.Duration, at time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	h := at.UTC().Format("2006-01-02T15")
	l.WhByHour[h] += r.Watts * dt.Hours()
	if r.Wall {
		l.WallHours[h] = true
	}
	l.LastWatts, l.LastSource = r.Watts, r.Source
}

// Learn folds a wall reading against the components' own reading into
// the base load (a slow average), for when no wall meter is there.
func (l *Ledger) Learn(wall, components float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	d := wall - components
	if d < 0 {
		return
	}
	if l.LearnedBase == 0 {
		l.LearnedBase = d
	} else {
		l.LearnedBase = 0.95*l.LearnedBase + 0.05*d
	}
}

// AddUsage books bytes a share user (owner) moved through this machine.
func (l *Ledger) AddUsage(owner string, bytes int64, at time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	m := at.UTC().Format("2006-01")
	if l.Usage[m] == nil {
		l.Usage[m] = map[string]int64{}
		l.Users[m] = map[string]bool{}
	}
	l.Usage[m][owner] += bytes
	l.Users[m][owner] = true
}

// Save writes the ledger.
func (l *Ledger) Save() error {
	l.mu.Lock()
	raw, err := json.Marshal(l)
	l.mu.Unlock()
	if err != nil || l.path == "" {
		return err
	}
	tmp := l.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, l.path)
}

// Part is one owner's share of a statement.
type Part struct {
	Owner  string  `json:"owner"`
	Bytes  int64   `json:"bytes,omitempty"`
	Amount float64 `json:"amount"`
	Host   bool    `json:"host,omitempty"` // the machine's own owner
}

// Statement is a month of upkeep for one machine.
type Statement struct {
	Month    string  `json:"month"`
	KWh      float64 `json:"kwh"`
	Measured string  `json:"measured"` // "wall", "estimate" or "mixed"
	Energy   float64 `json:"energy"`
	Wear     float64 `json:"wear"`
	Internet float64 `json:"internet"`
	Total    float64 `json:"total"`
	Currency string  `json:"currency"`
	Split    string  `json:"split"`
	Parts    []Part  `json:"parts"`
}

// Statement computes month ("2006-01") for a machine owned by hostOwner.
func (l *Ledger) Statement(month string, cfg Config, hostOwner string) Statement {
	l.mu.Lock()
	defer l.mu.Unlock()
	st := Statement{Month: month, Currency: cfg.Currency, Split: cfg.Split}
	wall, est := 0, 0
	for h, wh := range l.WhByHour {
		if h[:7] == month {
			st.KWh += wh / 1000
			if l.WallHours[h] {
				wall++
			} else {
				est++
			}
		}
	}
	switch {
	case wall > 0 && est == 0:
		st.Measured = "wall"
	case wall > 0:
		st.Measured = "mixed"
	default:
		st.Measured = "estimate"
	}
	st.Energy = round2(st.KWh * cfg.PricePerKWh)
	if cfg.Wear != nil && cfg.Wear.Years > 0 {
		st.Wear = round2(cfg.Wear.Price / (cfg.Wear.Years * 12))
	}
	st.Internet = round2(cfg.InternetPerMonth)
	st.Total = round2(st.Energy + st.Wear + st.Internet)

	guests := []string{}
	for o := range l.Users[month] {
		if o != hostOwner {
			guests = append(guests, o)
		}
	}
	sort.Strings(guests)
	switch {
	case len(guests) == 0:
		st.Parts = []Part{{Owner: hostOwner, Amount: st.Total, Host: true}}
	case cfg.Split == "usage":
		var total int64
		for _, g := range guests {
			total += l.Usage[month][g]
		}
		guestPot := st.Total * cfg.GuestShare
		st.Parts = append(st.Parts, Part{Owner: hostOwner, Amount: round2(st.Total - guestPot), Host: true})
		for _, g := range guests {
			b := l.Usage[month][g]
			amt := guestPot / float64(len(guests)) // no traffic counted: even
			if total > 0 {
				amt = guestPot * float64(b) / float64(total)
			}
			st.Parts = append(st.Parts, Part{Owner: g, Bytes: b, Amount: round2(amt)})
		}
	default: // even
		each := st.Total / float64(len(guests)+1)
		st.Parts = append(st.Parts, Part{Owner: hostOwner, Amount: round2(each), Host: true})
		for _, g := range guests {
			st.Parts = append(st.Parts, Part{Owner: g, Bytes: l.Usage[month][g], Amount: round2(each)})
		}
	}
	return st
}

func round2(v float64) float64 { return float64(int64(v*100+0.5)) / 100 }

// --- the sampler

// Sampler reads the meters every Interval into the ledger.
type Sampler struct {
	Cfg      Config
	Ledger   *Ledger
	Interval time.Duration
	// Now is the clock (tests).
	Now func() time.Time
}

var monthRE = regexp.MustCompile(`^\d{4}-\d{2}$`)

// ValidMonth checks a "2006-01" month.
func ValidMonth(m string) bool { return monthRE.MatchString(m) }

// Run samples until ctx ends, saving the ledger every few minutes.
func (s *Sampler) Run(ctx context.Context) {
	if s.Interval <= 0 {
		s.Interval = 10 * time.Second
	}
	now := s.Now
	if now == nil {
		now = time.Now
	}
	wall, est := s.Cfg.Meters(s.Ledger.LearnedBase)
	t := time.NewTicker(s.Interval)
	defer t.Stop()
	saved := now()
	for {
		select {
		case <-ctx.Done():
			_ = s.Ledger.Save()
			return
		case <-t.C:
		}
		s.Step(ctx, wall, est, now())
		if now().Sub(saved) > 5*time.Minute {
			_ = s.Ledger.Save()
			saved = now()
		}
	}
}

// Step takes one reading: the wall if possible (learning the base load
// from it), otherwise the estimate.
func (s *Sampler) Step(ctx context.Context, wall Meter, est *Estimate, at time.Time) {
	var comp float64
	compOK := false
	if est != nil {
		if cpu, err := est.RAPL.Watts(); err == nil {
			comp += cpu
			compOK = true
		}
		if gpu, err := est.GPU.Watts(ctx); err == nil {
			comp += gpu
		}
	}
	if wall != nil {
		if r, err := wall.Read(ctx); err == nil {
			s.Ledger.Add(r, s.Interval, at)
			if compOK {
				s.Ledger.Learn(r.Watts, comp)
			}
			return
		}
	}
	if est != nil {
		base := est.BaseWatts
		if base == 0 {
			base = s.Ledger.LearnedBase
		}
		if compOK || base > 0 {
			s.Ledger.Add(Reading{Watts: comp + base, Source: fmt.Sprintf("estimate (cpu+gpu %.0fW + base %.0fW)", comp, base)}, s.Interval, at)
		}
	}
}

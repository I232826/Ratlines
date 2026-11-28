package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/I232826/Ratlines/pkg/agentapi"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/node"
)

// Credits is prepaid credits on this device (SHARING.md 8; coord/credits.go):
// as a host it charges guests what's due and stops serving those whose
// credit ran out; as a guest it accepts charges that match the host's
// statement and leaves anything else to its owner.
type Credits struct {
	N      *node.Node
	Src    *coord.HTTPSource // coordinator mode (upkeep statements)
	Cal    *Calendars        // where credit is kept
	Host   bool              // this machine reports its upkeep
	Logger *slog.Logger

	mu       sync.Mutex
	noCredit map[string]bool
}

func (c *Credits) do(ctx context.Context, method, path string, body any, out any) error {
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	resp, err := c.Src.Request(ctx, method, path, raw)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("%s", strings.TrimSpace(string(msg)))
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

type creditsView struct {
	Me       string          `json:"me,omitempty"`
	Entries  []coord.Credit  `json:"entries"`
	Balances []coord.Balance `json:"balances"`
}

// NoCredit are the owners this host doesn't serve now (nil: credits off).
func (c *Credits) NoCredit() map[string]bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.noCredit
}

// Run checks every few minutes until ctx ends.
func (c *Credits) Run(ctx context.Context) {
	every := 5 * time.Minute
	if d, err := time.ParseDuration(os.Getenv("RATLINES_CREDITS_EVERY")); err == nil && d > 0 {
		every = d // tests
	}
	t := time.NewTicker(every)
	defer t.Stop()
	time.Sleep(min(20*time.Second, every))
	for {
		c.step(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (c *Credits) step(ctx context.Context) {
	self := c.N.Status().Name
	priced, mePriced := false, false // a machine's owner put a price on it: credits for that, whatever the network says
	for _, r := range c.N.Network().Policy.Resources {
		priced = priced || r.PricePerHour > 0
		mePriced = mePriced || (r.PricePerHour > 0 && r.Device == self)
	}
	creditsOn := c.N.Status().Profile.Credits && c.Src != nil
	if !creditsOn && !priced {
		c.mu.Lock()
		c.noCredit = nil
		c.mu.Unlock()
		return
	}
	me := c.Cal.Me()
	if own, ok := c.Cal.Own(); ok && ((c.Host && creditsOn) || mePriced) {
		own.do(ctx, http.MethodPost, "/v1/credits/charge", nil, nil)
	}
	var all creditsView
	for _, cal := range c.Cal.All() {
		var v creditsView
		if cal.do(ctx, http.MethodGet, "/v1/credits", nil, &v) != nil {
			continue
		}
		all.Entries = append(all.Entries, v.Entries...)
		all.Balances = append(all.Balances, v.Balances...)
		c.acceptPlay(ctx, cal, me, v.Entries)
	}
	// As a guest: accept what the host's upkeep statement says this owner
	// owes (with a coordinator).
	var mine coord.MyUpkeep
	if c.Src != nil && creditsOn && c.do(ctx, http.MethodGet, "/v1/upkeep", nil, &mine) == nil {
		owed := map[string]int64{} // host → cents due this month
		for _, o := range mine.Owes {
			owed[o.Host+"\x00"+o.Month] = int64(math.Floor(o.Amount*100 + 1e-6))
		}
		accepted := map[string]int64{}
		for _, e := range all.Entries {
			if e.Kind == "charge" && e.Guest == me && e.State == "ok" && !strings.HasPrefix(e.Note, "play:") {
				accepted[e.Host+"\x00"+e.Month] += e.Cents
			}
		}
		for _, e := range all.Entries {
			k := e.Host + "\x00" + e.Month
			if e.Kind != "charge" || e.Guest != me || e.State != "pending" || strings.HasPrefix(e.Note, "play:") {
				continue
			}
			if e.Cents <= owed[k]-accepted[k] {
				if c.do(ctx, http.MethodPost, "/v1/credits/"+e.ID+"/accept", nil, nil) == nil {
					accepted[k] += e.Cents
				}
			} else {
				c.Logger.Warn("credits: a charge is more than the host's statement says; left for you to decide", "host", e.Host, "cents", e.Cents)
			}
		}
	}
	// As a host: who has credit with this machine (upkeep credits; priced
	// play is limited at booking instead).
	if c.Host && creditsOn {
		have := map[string]bool{}
		for _, b := range all.Balances {
			if b.Host == self && b.Cents > 0 {
				have[b.Guest] = true
			}
		}
		no := map[string]bool{}
		for _, d := range c.N.Network().Devices {
			if d.Owner != "" && d.Owner != me && !have[d.Owner] {
				no[d.Owner] = true
			}
		}
		c.mu.Lock()
		c.noCredit = no
		c.mu.Unlock()
	}
}

// acceptPlay accepts this owner's play charges in cal that match the
// time they had the machine, at the price it announces.
func (c *Credits) acceptPlay(ctx context.Context, cal calendar, me string, entries []coord.Credit) {
	playDue := c.playDue(ctx, cal) // host/resource/month → cents for the time this owner had it
	for _, e := range entries {
		if e.Kind == "charge" && e.Guest == me && e.State == "ok" && strings.HasPrefix(e.Note, "play:") {
			playDue[e.Host+"\x00"+strings.TrimPrefix(e.Note, "play:")+"\x00"+e.Month] -= e.Cents
		}
	}
	for _, e := range entries {
		if e.Kind != "charge" || e.Guest != me || e.State != "pending" || !strings.HasPrefix(e.Note, "play:") {
			continue
		}
		k := e.Host + "\x00" + strings.TrimPrefix(e.Note, "play:") + "\x00" + e.Month
		if due, ok := playDue[k]; ok && e.Cents <= due {
			if cal.do(ctx, http.MethodPost, "/v1/credits/"+e.ID+"/accept", nil, nil) == nil {
				playDue[k] -= e.Cents
			}
		} else {
			c.Logger.Warn("credits: a play charge is more than the time you had the machine; left for you to decide", "host", e.Host, "cents", e.Cents)
		}
	}
}

// playDue is what this owner's time on priced machines comes to this
// month, by host, resource and month: the hours the network lists for
// them, at the price the machine announces.
func (c *Credits) playDue(ctx context.Context, cal calendar) map[string]int64 {
	var rs []struct {
		Name       string  `json:"name"`
		Host       string  `json:"host"`
		Price      float64 `json:"price_per_hour"`
		MonthHours float64 `json:"my_month_hours"`
	}
	out := map[string]int64{}
	if cal.do(ctx, http.MethodGet, "/v1/resources", nil, &rs) != nil {
		return out
	}
	month := time.Now().UTC().Format("2006-01")
	for _, r := range rs {
		if r.Price > 0 {
			out[r.Host+"\x00"+r.Name+"\x00"+month] = int64(math.Ceil(r.MonthHours*r.Price*100 - 1e-6))
		}
	}
	return out
}

// View is GET /credits: this owner's credit everywhere.
func (c *Credits) View(ctx context.Context) (any, error) {
	v := creditsView{Me: c.Cal.Me(), Entries: []coord.Credit{}, Balances: []coord.Balance{}}
	var firstErr error
	for _, cal := range c.Cal.All() {
		var one creditsView
		if err := cal.do(ctx, http.MethodGet, "/v1/credits", nil, &one); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		v.Entries = append(v.Entries, one.Entries...)
		v.Balances = append(v.Balances, one.Balances...)
	}
	if len(c.Cal.All()) > 0 && len(v.Entries) == 0 && firstErr != nil && c.Src != nil {
		return v, firstErr
	}
	return v, nil
}

// TopUp records that guest paid this machine amount.
func (c *Credits) TopUp(ctx context.Context, guest string, amount float64, note string) error {
	own, ok := c.Cal.Own()
	if !ok {
		return agentapi.ErrNotFound
	}
	return own.do(ctx, http.MethodPost, "/v1/credits/topup", map[string]any{"guest": guest, "amount": amount, "note": note}, nil)
}

// Decide accepts or refuses a pending charge, wherever it is kept.
func (c *Credits) Decide(ctx context.Context, id string, accept bool) error {
	a := "refuse"
	if accept {
		a = "accept"
	}
	var err error = agentapi.ErrNotFound
	for _, cal := range c.Cal.All() {
		if err = cal.do(ctx, http.MethodPost, "/v1/credits/"+id+"/"+a, nil, nil); err == nil {
			return nil
		}
	}
	return err
}

// API adapts it to the agent API.
func (c *Credits) API() agentapi.CreditsControl { return c }

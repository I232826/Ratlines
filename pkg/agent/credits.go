package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	"ratlines/pkg/agentapi"
	"ratlines/pkg/coord"
	"ratlines/pkg/node"
)

// Credits is prepaid credits on this device (SHARING.md 8; coord/credits.go):
// as a host it charges guests what's due and stops serving those whose
// credit ran out; as a guest it accepts charges that match the host's
// statement and leaves anything else to its owner.
type Credits struct {
	N      *node.Node
	Src    *coord.HTTPSource
	Host   bool // this machine reports its upkeep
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
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	time.Sleep(20 * time.Second)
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
	creditsOn := c.N.Status().Profile.Credits
	if !creditsOn && !priced {
		c.mu.Lock()
		c.noCredit = nil
		c.mu.Unlock()
		return
	}
	me := ""
	if dc := c.Src.DeviceCert(); dc != nil {
		me = dc.Owner
	}
	if (c.Host && creditsOn) || mePriced {
		c.do(ctx, http.MethodPost, "/v1/credits/charge", nil, nil)
	}
	var v creditsView
	if err := c.do(ctx, http.MethodGet, "/v1/credits", nil, &v); err != nil {
		return
	}
	// As a guest: accept what the host's statement says this owner owes.
	var mine coord.MyUpkeep
	if c.do(ctx, http.MethodGet, "/v1/upkeep", nil, &mine) == nil {
		owed := map[string]int64{} // host → cents due this month
		for _, o := range mine.Owes {
			owed[o.Host+"\x00"+o.Month] = int64(math.Floor(o.Amount*100 + 1e-6))
		}
		accepted := map[string]int64{}
		for _, e := range v.Entries {
			if e.Kind == "charge" && e.Guest == me && e.State == "ok" {
				accepted[e.Host+"\x00"+e.Month] += e.Cents
			}
		}
		playDue := c.playDue(ctx) // host/resource/month → cents for the time this owner had it
		for _, e := range v.Entries {
			if e.Kind == "charge" && e.Guest == me && strings.HasPrefix(e.Note, "play:") {
				k := e.Host + "\x00" + strings.TrimPrefix(e.Note, "play:") + "\x00" + e.Month
				if e.State == "ok" {
					playDue[k] -= e.Cents
				}
			}
		}
		for _, e := range v.Entries {
			if e.Kind == "charge" && e.Guest == me && e.State == "pending" && strings.HasPrefix(e.Note, "play:") {
				k := e.Host + "\x00" + strings.TrimPrefix(e.Note, "play:") + "\x00" + e.Month
				if due, ok := playDue[k]; ok && e.Cents <= due {
					if c.do(ctx, http.MethodPost, "/v1/credits/"+e.ID+"/accept", nil, nil) == nil {
						playDue[k] -= e.Cents
					}
				} else {
					c.Logger.Warn("credits: a play charge is more than the time you had the machine; left for you to decide", "host", e.Host, "cents", e.Cents)
				}
				continue
			}
			k := e.Host + "\x00" + e.Month
			if e.Kind != "charge" || e.Guest != me || e.State != "pending" {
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
		self := c.N.Status().Name
		have := map[string]bool{}
		for _, b := range v.Balances {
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

// playDue is what this owner's time on priced machines comes to this
// month, by host, resource and month: the hours the network lists for
// them, at the price the machine announces.
func (c *Credits) playDue(ctx context.Context) map[string]int64 {
	var rs []struct {
		Name       string  `json:"name"`
		Host       string  `json:"host"`
		Price      float64 `json:"price_per_hour"`
		MonthHours float64 `json:"my_month_hours"`
	}
	out := map[string]int64{}
	if c.do(ctx, http.MethodGet, "/v1/resources", nil, &rs) != nil {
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

// View is GET /credits.
func (c *Credits) View(ctx context.Context) (any, error) {
	var v creditsView
	err := c.do(ctx, http.MethodGet, "/v1/credits", nil, &v)
	if dc := c.Src.DeviceCert(); dc != nil {
		v.Me = dc.Owner
	}
	return v, err
}

// TopUp records that guest paid this host amount.
func (c *Credits) TopUp(ctx context.Context, guest string, amount float64, note string) error {
	return c.do(ctx, http.MethodPost, "/v1/credits/topup", map[string]any{"guest": guest, "amount": amount, "note": note}, nil)
}

// Decide accepts or refuses a pending charge.
func (c *Credits) Decide(ctx context.Context, id string, accept bool) error {
	a := "refuse"
	if accept {
		a = "accept"
	}
	return c.do(ctx, http.MethodPost, "/v1/credits/"+id+"/"+a, nil, nil)
}

// API adapts it to the agent API.
func (c *Credits) API() agentapi.CreditsControl { return c }

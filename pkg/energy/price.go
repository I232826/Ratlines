package energy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Suggesting a price for a machine's owner: what electricity costs where
// they are, and what the machine draws while someone plays on it. Both
// are suggestions the owner sees and changes; the country is looked up
// from the owner's own IP address, on their device, and never announced.

// Price is household electricity where the owner is.
type Price struct {
	Country  string  `json:"country"` // ISO 3166 alpha-2
	PerKWh   float64 `json:"per_kwh"`
	Currency string  `json:"currency"`
	Period   string  `json:"period"` // e.g. "2026-S1"
	Source   string  `json:"source"`
}

// CountryURL answers {"country": "DE"} for the caller's IP address (an
// open-source service that keeps no logs, github.com/hakanensari/country).
var CountryURL = "https://api.country.is/"

// EurostatURL is household electricity prices (all taxes, 2 500–4 999
// kWh a year), half-yearly, for the EU and its neighbours.
var EurostatURL = "https://ec.europa.eu/eurostat/api/dissemination/statistics/1.0/data/nrg_pc_204"

// LookupCountry is the country of the address this device goes out from.
func LookupCountry(ctx context.Context, c *http.Client) (string, error) {
	var v struct {
		Country string `json:"country"`
	}
	if err := fetchJSON(ctx, c, CountryURL, &v); err != nil {
		return "", err
	}
	if len(v.Country) != 2 {
		return "", fmt.Errorf("energy: no country for this address")
	}
	return strings.ToUpper(v.Country), nil
}

// HouseholdPrice is the latest Eurostat price for country, in EUR.
func HouseholdPrice(ctx context.Context, c *http.Client, country string) (Price, error) {
	geo := country
	if geo == "GR" {
		geo = "EL" // Eurostat's code for Greece
	}
	q := url.Values{"geo": {geo}, "nrg_cons": {"KWH2500-4999"}, "unit": {"KWH"}, "tax": {"I_TAX"}, "currency": {"EUR"}, "lastTimePeriod": {"1"}}
	var v struct {
		Value     map[string]float64 `json:"value"`
		Dimension struct {
			Time struct {
				Category struct {
					Index map[string]int `json:"index"`
				} `json:"category"`
			} `json:"time"`
		} `json:"dimension"`
	}
	if err := fetchJSON(ctx, c, EurostatURL+"?"+q.Encode(), &v); err != nil {
		return Price{}, err
	}
	p, ok := v.Value["0"]
	if !ok || p <= 0 {
		return Price{}, fmt.Errorf("energy: no published price for %s", country)
	}
	period := ""
	for k := range v.Dimension.Time.Category.Index {
		period = k
	}
	return Price{Country: country, PerKWh: p, Currency: "EUR", Period: period, Source: "Eurostat (household, all taxes)"}, nil
}

func fetchJSON(ctx context.Context, c *http.Client, u string, out any) error {
	if c == nil {
		c = &http.Client{Timeout: 20 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "ratlines")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("energy: %s: %s", req.URL.Host, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

// SuggestPrice looks the price up, at most once a day: kept in dir
// (price.json, readable only by root), so the country stays on the device.
func SuggestPrice(ctx context.Context, c *http.Client, dir string) (Price, error) {
	path := filepath.Join(dir, "price.json")
	var cached struct {
		Price
		At time.Time `json:"at"`
	}
	if raw, err := os.ReadFile(path); err == nil && json.Unmarshal(raw, &cached) == nil && time.Since(cached.At) < 24*time.Hour && cached.PerKWh > 0 {
		return cached.Price, nil
	}
	country, err := LookupCountry(ctx, c)
	if err != nil {
		return Price{}, err
	}
	p, err := HouseholdPrice(ctx, c, country)
	if err != nil {
		return Price{Country: country}, err
	}
	cached.Price, cached.At = p, time.Now()
	if raw, err := json.Marshal(cached); err == nil {
		_ = os.WriteFile(path, raw, 0o600)
	}
	return p, nil
}

// GamingWatts is what the machine may draw at most while someone plays:
// its GPUs' power limits, the CPU's long-term power limit, and a base for
// the rest (board, disks, fans, PSU losses). parts names each.
func GamingWatts(ctx context.Context, sysRoot string, smi func(context.Context) (string, error)) (watts float64, parts []string) {
	if sysRoot == "" {
		sysRoot = "/sys"
	}
	var gpu float64
	hw, _ := filepath.Glob(filepath.Join(sysRoot, "class", "drm", "card*", "device", "hwmon", "hwmon*", "power1_cap"))
	seen := map[string]bool{}
	for _, f := range hw {
		dev, _ := filepath.EvalSymlinks(filepath.Dir(filepath.Dir(filepath.Dir(f))))
		if seen[dev] {
			continue
		}
		seen[dev] = true
		if uw, err := readUint(f); err == nil && uw > 0 {
			gpu += float64(uw) / 1e6
		}
	}
	if smi == nil {
		smi = func(ctx context.Context) (string, error) {
			return runCmd(ctx, "nvidia-smi", "--query-gpu=power.limit", "--format=csv,noheader,nounits")
		}
	}
	if out, err := smi(ctx); err == nil {
		for _, l := range strings.Fields(out) {
			var w float64
			if _, err := fmt.Sscanf(l, "%g", &w); err == nil {
				gpu += w
			}
		}
	}
	if gpu > 0 {
		parts = append(parts, fmt.Sprintf("graphics card %.0f W", gpu))
	} else {
		gpu = 200 // nothing reports a limit: a mid-range card
		parts = append(parts, "graphics card ~200 W (guessed)")
	}
	var cpu float64
	pk, _ := filepath.Glob(filepath.Join(sysRoot, "class", "powercap", "intel-rapl:[0-9]", "constraint_0_power_limit_uw"))
	for _, f := range pk {
		if uw, err := readUint(f); err == nil && uw > 0 {
			cpu += float64(uw) / 1e6
		}
	}
	if cpu > 0 {
		parts = append(parts, fmt.Sprintf("processor %.0f W", cpu))
	} else {
		cpu = 90
		parts = append(parts, "processor ~90 W (guessed)")
	}
	const base = 60
	parts = append(parts, fmt.Sprintf("the rest %d W", base))
	return gpu + cpu + base, parts
}

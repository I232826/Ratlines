package main

import (
	"context"
	"os"
	"strings"
	"time"

	"github.com/I232826/ratlines/pkg/energy"
)

// energyAdvice is GET /energy/advice: the electricity price where this
// device is (from its own IP address, kept here) and what it draws at
// most while someone plays, for the owner's price calculator.
func energyAdvice(ctx context.Context, dir string) any {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	out := map[string]any{"tz": localZone()}
	if p, err := energy.SuggestPrice(ctx, nil, dir); err != nil {
		out["price_error"] = err.Error()
		if p.Country != "" {
			out["country"] = p.Country
		}
	} else {
		out["country"], out["price_per_kwh"], out["currency"], out["period"], out["source"] = p.Country, p.PerKWh, p.Currency, p.Period, p.Source
	}
	w, parts := energy.GamingWatts(ctx, "", nil)
	out["watts"], out["watts_parts"] = w, parts
	return out
}

// localZone is this machine's IANA time zone ("" if unknown).
func localZone() string {
	if tz := os.Getenv("TZ"); tz != "" && !strings.HasPrefix(tz, ":") {
		return tz
	}
	if raw, err := os.ReadFile("/etc/timezone"); err == nil {
		return strings.TrimSpace(string(raw))
	}
	if l, err := os.Readlink("/etc/localtime"); err == nil {
		if _, z, ok := strings.Cut(l, "zoneinfo/"); ok {
			return z
		}
	}
	return ""
}

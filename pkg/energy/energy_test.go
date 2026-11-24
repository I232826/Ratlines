package energy

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, path, v string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, []byte(v), 0o644); err != nil {
		t.Fatal(err)
	}
}

func near(a, b float64) bool { return math.Abs(a-b) < 0.01 }

func TestRAPL(t *testing.T) {
	root := t.TempDir()
	write(t, root+"/intel-rapl:0/energy_uj", "1000000")
	write(t, root+"/intel-rapl:0/max_energy_range_uj", "2000000")
	write(t, root+"/intel-rapl:0:0/energy_uj", "999999999") // a subdomain: ignored
	r := &RAPL{Root: root}
	if w, err := r.Watts(); err != nil || w != 0 {
		t.Fatalf("first read: %v %v", w, err)
	}
	r.last[root+"/intel-rapl:0"] = raplSample{uj: 1000000, max: 2000000, at: time.Now().Add(-2 * time.Second)}
	write(t, root+"/intel-rapl:0/energy_uj", "1100000") // +0.1 J over 2 s
	if w, _ := r.Watts(); math.Abs(w-0.05) > 0.01 {
		t.Fatalf("watts %v", w)
	}
	// Wraparound.
	r.last[root+"/intel-rapl:0"] = raplSample{uj: 1900000, max: 2000000, at: time.Now().Add(-1 * time.Second)}
	write(t, root+"/intel-rapl:0/energy_uj", "100000") // +0.2 J
	if w, _ := r.Watts(); math.Abs(w-0.2) > 0.02 {
		t.Fatalf("wrapped watts %v", w)
	}
}

func TestGPU(t *testing.T) {
	root := t.TempDir()
	write(t, root+"/card0/device/hwmon/hwmon6/power1_input", "31871000")   // dGPU, as on the dev PC
	write(t, root+"/card1/device/hwmon/hwmon5/power1_average", "12000000") // iGPU
	g := &GPU{DRMRoot: root, NvidiaSMI: func(context.Context) (string, error) { return "70.5\n", nil }}
	if w, _ := g.Watts(context.Background()); !near(w, 31.871+12+70.5) {
		t.Fatalf("gpu %v", w)
	}
}

func TestWallMeters(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/rpc/Switch.GetStatus", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"apower":123.4}`) })
	mux.HandleFunc("/cm", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"StatusSNS":{"ENERGY":{"Power":56}}}`)
	})
	mux.HandleFunc("/login_sid.lua", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("response") == "" {
			fmt.Fprint(w, `<SessionInfo><SID>0000000000000000</SID><Challenge>1234567z</Challenge></SessionInfo>`)
			return
		}
		// The documented AVM example: 1234567z + äbc → 9e224a41eeefa284df7bb0f26c2913e2
		if r.URL.Query().Get("response") != "1234567z-9e224a41eeefa284df7bb0f26c2913e2" {
			fmt.Fprint(w, `<SessionInfo><SID>0000000000000000</SID></SessionInfo>`)
			return
		}
		fmt.Fprint(w, `<SessionInfo><SID>abcdef0123456789</SID></SessionInfo>`)
	})
	mux.HandleFunc("/webservices/homeautoswitch.lua", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("sid") != "abcdef0123456789" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		fmt.Fprint(w, "41250\n") // mW
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	ctx := context.Background()
	if r, err := (Shelly{URL: srv.URL}).Read(ctx); err != nil || r.Watts != 123.4 || !r.Wall {
		t.Fatalf("shelly %+v %v", r, err)
	}
	if r, err := (Tasmota{URL: srv.URL}).Read(ctx); err != nil || r.Watts != 56 {
		t.Fatalf("tasmota %+v %v", r, err)
	}
	f := &FritzDECT{Box: srv.URL, User: "x", Password: "äbc", AIN: "087610000001"}
	if r, err := f.Read(ctx); err != nil || !near(r.Watts, 41.25) {
		t.Fatalf("fritz %+v %v", r, err)
	}
	if _, err := (&FritzDECT{Box: srv.URL, Password: "wrong", AIN: "1"}).Read(ctx); err == nil {
		t.Fatal("fritz accepted a wrong password")
	}
	if r, err := (Command{Argv: []string{"sh", "-c", "echo 'Instantaneous power reading:   187 Watts'"}, Pattern: IPMI().Pattern}).Read(ctx); err != nil || r.Watts != 187 {
		t.Fatalf("ipmi-like %+v %v", r, err)
	}
}

func TestStatements(t *testing.T) {
	cfgFile := filepath.Join(t.TempDir(), "e.json")
	write(t, cfgFile, `{"price_per_kwh":0.35,"wear":{"price":720,"years":3},"internet_per_month":5,"split":"usage","guest_share":0.6}`)
	cfg, err := LoadConfig(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	l := OpenLedger(filepath.Join(t.TempDir(), "ledger.json"))
	at := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	// 100 W for 10 hours = 1 kWh, at the wall.
	for i := 0; i < 10*360; i++ {
		l.Add(Reading{Watts: 100, Wall: true}, 10*time.Second, at.Add(time.Duration(i)*10*time.Second))
	}
	l.AddUsage("user:alice", 300, at)
	l.AddUsage("user:bob", 100, at)
	l.AddUsage("user:host", 999, at) // the host's own use doesn't count as a guest's
	st := l.Statement("2026-11", cfg, "user:host")
	if !near(st.KWh, 1) || st.Measured != "wall" || !near(st.Energy, 0.35) || !near(st.Wear, 20) || !near(st.Internet, 5) || !near(st.Total, 25.35) {
		t.Fatalf("statement %+v", st)
	}
	// usage: guests pay 60%, by traffic (3:1); the host 40%.
	got := map[string]float64{}
	sum := 0.0
	for _, p := range st.Parts {
		got[p.Owner] = p.Amount
		sum += p.Amount
	}
	if !near(got["user:host"], 10.14) || !near(got["user:alice"], 11.41) || !near(got["user:bob"], 3.80) || math.Abs(sum-st.Total) > 0.02 {
		t.Fatalf("parts %v (sum %v)", got, sum)
	}
	// even: three ways.
	cfg.Split = "even"
	st = l.Statement("2026-11", cfg, "user:host")
	for _, p := range st.Parts {
		if !near(p.Amount, 8.45) {
			t.Fatalf("even %+v", st.Parts)
		}
	}
	// Nobody else used it: the host carries it all. Another month: empty.
	if st := l.Statement("2026-12", cfg, "user:host"); st.KWh != 0 || len(st.Parts) != 1 || !st.Parts[0].Host {
		t.Fatalf("empty month %+v", st)
	}
	// Persisted.
	if err := l.Save(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(l.path)
	var back Ledger
	json.Unmarshal(raw, &back)
	if len(back.WhByHour) != 10 || back.Usage["2026-11"]["user:alice"] != 300 {
		t.Fatalf("saved %v %v", back.WhByHour, back.Usage)
	}
}

func TestLearnsBaseFromTheWall(t *testing.T) {
	root := t.TempDir()
	write(t, root+"/card0/device/hwmon/hwmon0/power1_input", "40000000") // 40 W GPU
	l := OpenLedger("")
	s := &Sampler{Ledger: l, Interval: 10 * time.Second}
	est := &Estimate{RAPL: &RAPL{Root: root}, GPU: &GPU{DRMRoot: root, NvidiaSMI: func(context.Context) (string, error) { return "", fmt.Errorf("none") }}}
	// No RAPL here, so nothing to learn from; with a wall meter only the wall counts.
	wall := Command{Argv: []string{"echo", "65"}}
	s.Step(context.Background(), wall, est, time.Now())
	if !near(l.LastWatts, 65) || !strings.Contains(l.LastSource, "echo") {
		t.Fatalf("wall reading: %v %s", l.LastWatts, l.LastSource)
	}
	// Learning: wall 65 W vs components 40 W → base 25 W.
	l.Learn(65, 40)
	if !near(l.LearnedBase, 25) {
		t.Fatalf("learned %v", l.LearnedBase)
	}
	// Plug gone: the estimate uses the learned base.
	s.Step(context.Background(), nil, est, time.Now())
	if !near(l.LastWatts, 65) {
		t.Fatalf("estimate with learned base: %v (%s)", l.LastWatts, l.LastSource)
	}
}

func TestGamingWatts(t *testing.T) {
	root := t.TempDir()
	for f, v := range map[string]string{
		"class/drm/card1/device/hwmon/hwmon3/power1_cap":            "220000000",
		"class/powercap/intel-rapl:0/constraint_0_power_limit_uw":   "88000000",
		"class/powercap/intel-rapl:0:0/constraint_0_power_limit_uw": "50000000", // a subdomain: not counted again
	} {
		os.MkdirAll(filepath.Join(root, filepath.Dir(f)), 0o755)
		os.WriteFile(filepath.Join(root, f), []byte(v+"\n"), 0o644)
	}
	w, parts := GamingWatts(context.Background(), root, func(context.Context) (string, error) { return "", fmt.Errorf("none") })
	if w != 220+88+60 || len(parts) != 3 {
		t.Fatalf("%v W %v", w, parts)
	}
}

func TestHouseholdPrice(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/country":
			w.Write([]byte(`{"ip":"192.0.2.1","country":"gr"}`))
		case r.URL.Query().Get("geo") == "EL":
			w.Write([]byte(`{"value":{"0":0.2312},"dimension":{"time":{"category":{"index":{"2026-S1":0}}}}}`))
		default:
			w.Write([]byte(`{"value":{}}`))
		}
	}))
	defer srv.Close()
	CountryURL, EurostatURL = srv.URL+"/country", srv.URL+"/data"
	dir := t.TempDir()
	p, err := SuggestPrice(context.Background(), nil, dir)
	if err != nil || p.Country != "GR" || p.PerKWh != 0.2312 || p.Period != "2026-S1" {
		t.Fatalf("%+v %v", p, err)
	}
	if info, err := os.Stat(filepath.Join(dir, "price.json")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("cache: %v %v", info, err)
	}
	if _, err := HouseholdPrice(context.Background(), nil, "US"); err == nil {
		t.Fatal("no price published for US, but got one")
	}
}

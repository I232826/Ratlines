// Package energy measures what a shared machine draws and turns it into
// upkeep statements (SHARING.md: "Paying for upkeep").
//
// A wall reading is best (smart plug, IPMI, UPS). Without one, the machine
// estimates: CPU package power (RAPL) plus GPU power, plus a base load for
// everything those don't see (PSU losses, disks, fans, board), learned
// once from a wall reading or set by the owner. No cloud service is
// involved in measuring. The price is the owner's; price.go can suggest
// one for the country the owner's own IP address is in, looked up on the
// owner's device and never shown to anyone else.
package energy

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Reading is one power measurement.
type Reading struct {
	Watts float64 `json:"watts"`
	// Wall: measured at the outlet. Otherwise an estimate.
	Wall   bool   `json:"wall"`
	Source string `json:"source"`
}

// Meter reads power.
type Meter interface {
	Read(ctx context.Context) (Reading, error)
}

// --- RAPL: CPU package energy counters (root only since 2020's PLATYPUS)

// RAPL reads the package domains under /sys/class/powercap and turns
// their energy counters into watts between reads.
type RAPL struct {
	Root string // default /sys/class/powercap

	mu   sync.Mutex
	last map[string]raplSample
}

type raplSample struct {
	uj  uint64
	max uint64
	at  time.Time
}

func readUint(path string) (uint64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
}

// Watts is the package power since the previous call (0 on the first).
func (r *RAPL) Watts() (float64, error) {
	root := r.Root
	if root == "" {
		root = "/sys/class/powercap"
	}
	// Top-level domains only (intel-rapl:0, :1 …): subdomains (core,
	// uncore, dram) are inside them and would count twice.
	doms, _ := filepath.Glob(filepath.Join(root, "intel-rapl:*"))
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.last == nil {
		r.last = map[string]raplSample{}
	}
	var watts float64
	found := false
	for _, d := range doms {
		if strings.Count(filepath.Base(d), ":") != 1 {
			continue
		}
		uj, err := readUint(filepath.Join(d, "energy_uj"))
		if err != nil {
			return 0, fmt.Errorf("energy: RAPL %s: %w (needs root)", d, err)
		}
		found = true
		max, _ := readUint(filepath.Join(d, "max_energy_range_uj"))
		now := time.Now()
		if prev, ok := r.last[d]; ok {
			delta := float64(0)
			if uj >= prev.uj {
				delta = float64(uj - prev.uj)
			} else if max > 0 { // wrapped
				delta = float64(max - prev.uj + uj)
			}
			if dt := now.Sub(prev.at).Seconds(); dt > 0 {
				watts += delta / 1e6 / dt
			}
		}
		r.last[d] = raplSample{uj: uj, max: max, at: now}
	}
	if !found {
		return 0, fmt.Errorf("energy: no RAPL domains")
	}
	return watts, nil
}

// --- GPUs

// GPU sums the power the GPUs report: amdgpu's hwmon sensors, or
// nvidia-smi.
type GPU struct {
	DRMRoot string // default /sys/class/drm
	// NvidiaSMI runs nvidia-smi; tests replace it. Nil: look for it.
	NvidiaSMI func(ctx context.Context) (string, error)
}

// Watts is the GPUs' draw now (0 with no GPU that reports power).
func (g *GPU) Watts(ctx context.Context) (float64, error) {
	root := g.DRMRoot
	if root == "" {
		root = "/sys/class/drm"
	}
	var watts float64
	hw, _ := filepath.Glob(filepath.Join(root, "card*", "device", "hwmon", "hwmon*"))
	seen := map[string]bool{}
	for _, h := range hw {
		if seen[h] {
			continue
		}
		seen[h] = true
		for _, f := range []string{"power1_input", "power1_average"} { // µW
			if uw, err := readUint(filepath.Join(h, f)); err == nil {
				watts += float64(uw) / 1e6
				break
			}
		}
	}
	smi := g.NvidiaSMI
	if smi == nil {
		smi = func(ctx context.Context) (string, error) {
			return runCmd(ctx, "nvidia-smi", "--query-gpu=power.draw", "--format=csv,noheader,nounits")
		}
	}
	if out, err := smi(ctx); err == nil {
		for _, l := range strings.Fields(out) {
			if w, err := strconv.ParseFloat(l, 64); err == nil {
				watts += w
			}
		}
	}
	return watts, nil
}

// --- the estimate

// Estimate is RAPL + GPUs + a base load.
type Estimate struct {
	RAPL *RAPL
	GPU  *GPU
	// BaseWatts covers what the components don't report.
	BaseWatts float64
}

func (e *Estimate) Read(ctx context.Context) (Reading, error) {
	w := e.BaseWatts
	parts := []string{}
	if e.RAPL != nil {
		if cpu, err := e.RAPL.Watts(); err == nil {
			w += cpu
			parts = append(parts, "cpu")
		}
	}
	if e.GPU != nil {
		if gpu, err := e.GPU.Watts(ctx); err == nil && gpu > 0 {
			w += gpu
			parts = append(parts, "gpu")
		}
	}
	if len(parts) == 0 && e.BaseWatts == 0 {
		return Reading{}, fmt.Errorf("energy: nothing to estimate from (no RAPL, no GPU sensor, no base load)")
	}
	src := "estimate(" + strings.Join(append(parts, fmt.Sprintf("base %.0fW", e.BaseWatts)), "+") + ")"
	return Reading{Watts: w, Source: src}, nil
}

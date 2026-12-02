package agent

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/I232826/Ratlines/pkg/coown"
)

// A machine's parts by what counts for their price (coown.Part): asked for
// when it's founded as co-owned, to fill in the terms. People look over
// them; what the machine can't tell (its power supply) stays empty.

// specSources are where the parts are read (tests replace them).
type specSources struct {
	sys, cpuinfo, meminfo string
	lspci                 func() string
	nvidia                func() string
}

func thisMachine() specSources {
	run := func(name string, args ...string) func() string {
		return func() string {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			out, _ := exec.CommandContext(ctx, name, args...).Output()
			return string(out)
		}
	}
	return specSources{sys: "/sys", cpuinfo: "/proc/cpuinfo", meminfo: "/proc/meminfo", lspci: run("lspci", "-Dmm"),
		nvidia: run("nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader,nounits")}
}

// Specs are this machine's parts.
func (m *Machine) Specs() any {
	if m.OnPhone {
		return []coown.Part{}
	}
	return thisMachine().parts()
}

func (s specSources) parts() []coown.Part {
	out := []coown.Part{}
	add := func(kind, spec string) {
		if spec = strings.TrimSpace(spec); spec != "" {
			out = append(out, coown.Part{Kind: kind, Spec: spec})
		}
	}
	dmi := readDMI(filepath.Join(s.sys, "firmware/dmi/tables/DMI"))
	add("Graphics card", s.gpu())
	add("Processor", s.cpu())
	add("RAM", s.ram(dmi))
	add("Disks", s.disks())
	board := s.read("class/dmi/id/board_name")
	if socket := dmi.socket(); socket != "" && board != "" && !strings.Contains(board, socket) {
		board = socket + ", " + board
	}
	add("Mainboard", board)
	return out
}

func (s specSources) read(p string) string {
	raw, err := os.ReadFile(filepath.Join(s.sys, p))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

var cpuNoise = regexp.MustCompile(`(?i)\((r|tm)\)|\bcpu\b|@.*$|\b\d+-core processor\b|\bprocessor\b|\bwith radeon.*$|\b(amd|intel)\b`)

func (s specSources) cpu() string {
	raw, err := os.ReadFile(s.cpuinfo)
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(raw), "\n") {
		if k, v, ok := strings.Cut(l, ":"); ok && strings.TrimSpace(k) == "model name" {
			return strings.Join(strings.Fields(cpuNoise.ReplaceAllString(v, " ")), " ")
		}
	}
	return ""
}

// chip is a graphics card's model as it's sold.
var chip = regexp.MustCompile(`(?i)\b(RX ?\d{3,4}(?: ?(?:XTX|XT|GRE))?|(?:RTX|GTX|GT) ?\d{3,4}(?: ?Ti)?(?: ?SUPER)?|Arc\s+[AB]\d{3})\b`)

func (s specSources) gpu() string {
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(s.nvidia()), "\n") {
		name, mem, ok := strings.Cut(l, ",")
		mb, err := strconv.Atoi(strings.TrimSpace(mem))
		if !ok || err != nil {
			continue
		}
		name = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(name), "NVIDIA "), "GeForce "))
		out = append(out, fmt.Sprintf("%s, %d GB", name, (mb+512)/1024))
	}
	for _, l := range strings.Split(s.lspci(), "\n") {
		f := fields(l)
		if len(f) < 4 || !strings.Contains(f[1], "VGA") && !strings.Contains(f[1], "3D") && !strings.Contains(f[1], "Display") {
			continue
		}
		if strings.Contains(f[2], "NVIDIA") && len(out) > 0 {
			continue // nvidia-smi said it better
		}
		vram, _ := strconv.ParseInt(s.read("bus/pci/devices/"+f[0]+"/mem_info_vram_total"), 10, 64)
		if strings.Contains(f[2], "Intel") && !strings.Contains(f[3], "Arc") || vram > 0 && vram < 2<<30 {
			continue // built into the processor
		}
		// The card's own name says which of a chip's versions it is.
		name := ""
		for _, t := range append(f[4:], f[3]) {
			if m := chip.FindAllString(t, -1); len(m) == 1 && !strings.Contains(t, "/") {
				name = m[0]
				break
			}
		}
		if name == "" {
			name = f[3]
			if i, j := strings.LastIndex(name, "["), strings.LastIndex(name, "]"); i >= 0 && j > i {
				name = name[i+1 : j]
			}
			name = strings.TrimPrefix(strings.TrimPrefix(name, "Radeon "), "GeForce ")
		}
		if vram > 0 {
			name += fmt.Sprintf(", %d GB", (vram+1<<29)>>30)
		}
		out = append(out, name)
	}
	return strings.Join(out, " + ")
}

// fields are the words and "quoted words" of a line of lspci -mm, without
// its options (-rc1, -p00).
func fields(l string) []string {
	var out []string
	for l = strings.TrimSpace(l); l != ""; l = strings.TrimSpace(l) {
		if l[0] == '"' {
			end := strings.IndexByte(l[1:], '"')
			if end < 0 {
				break
			}
			out, l = append(out, l[1:1+end]), l[end+2:]
			continue
		}
		w, rest, _ := strings.Cut(l, " ")
		if l = rest; w[0] != '-' {
			out = append(out, w)
		}
	}
	return out
}

// --- the firmware's tables (SMBIOS)

type dmiEntry struct {
	kind byte
	data []byte
	strs []string
}

type dmiTable []dmiEntry

func readDMI(path string) dmiTable {
	raw, err := os.ReadFile(path) // root only
	if err != nil {
		return nil
	}
	var out dmiTable
	for len(raw) >= 4 {
		l := int(raw[1])
		if l < 4 || l > len(raw) {
			break
		}
		e := dmiEntry{kind: raw[0], data: raw[:l]}
		rest := raw[l:]
		// Strings follow, each ended by 0, all by another.
		for len(rest) > 0 && rest[0] != 0 {
			i := strings.IndexByte(string(rest), 0)
			if i < 0 {
				return out
			}
			e.strs, rest = append(e.strs, strings.TrimSpace(string(rest[:i]))), rest[i+1:]
		}
		if len(e.strs) == 0 && len(rest) > 0 {
			rest = rest[1:]
		}
		if len(rest) > 0 {
			rest = rest[1:]
		}
		out, raw = append(out, e), rest
	}
	return out
}

func (e dmiEntry) str(at int) string {
	if at >= len(e.data) || e.data[at] == 0 || int(e.data[at]) > len(e.strs) {
		return ""
	}
	return e.strs[e.data[at]-1]
}

func (e dmiEntry) word(at int) int {
	if at+2 > len(e.data) {
		return 0
	}
	return int(binary.LittleEndian.Uint16(e.data[at:]))
}

func (t dmiTable) socket() string {
	for _, e := range t {
		if e.kind == 4 {
			if s := e.str(4); regexp.MustCompile(`^(AM\d|sTR\w+|LGA ?\d+|FCLGA\d+|FM\d\+?|SP\d)`).MatchString(s) {
				return s
			}
		}
	}
	return ""
}

var ramKinds = map[byte]string{0x13: "DDR2", 0x18: "DDR3", 0x1A: "DDR4", 0x1B: "LPDDR", 0x1C: "LPDDR2", 0x1D: "LPDDR3", 0x1E: "LPDDR4", 0x22: "DDR5", 0x23: "LPDDR5"}

func (s specSources) ram(t dmiTable) string {
	type stick struct {
		mb    int
		kind  string
		speed int
	}
	count := map[stick]int{}
	for _, e := range t {
		if e.kind != 17 || len(e.data) < 0x17 {
			continue
		}
		mb := e.word(0x0C)
		switch {
		case mb == 0 || mb == 0xFFFF:
			continue
		case mb == 0x7FFF && len(e.data) >= 0x20:
			mb = int(binary.LittleEndian.Uint32(e.data[0x1C:]) & 0x7FFFFFFF)
		case mb&0x8000 != 0: // in KB
			mb = (mb & 0x7FFF) / 1024
		}
		count[stick{mb, ramKinds[e.data[0x12]], e.word(0x15)}]++
	}
	var out []string
	for k, n := range count {
		var f []string
		if k.kind != "" {
			f = append(f, k.kind)
		}
		f = append(f, fmt.Sprintf("%d × %d GB", n, k.mb/1024))
		if k.speed > 0 && k.speed != 0xFFFF {
			f = append(f, strconv.Itoa(k.speed))
		}
		out = append(out, strings.Join(f, ", "))
	}
	sort.Strings(out)
	if len(out) > 0 {
		return strings.Join(out, " + ")
	}
	// Not told: at least how much.
	raw, _ := os.ReadFile(s.meminfo)
	for _, l := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(l, "MemTotal:"); ok {
			kb, _ := strconv.ParseInt(strings.Fields(v)[0], 10, 64)
			// What the kernel keeps for itself is missing: to the next even GB.
			return fmt.Sprintf("%d GB", (kb/(1<<20)+2)/2*2)
		}
	}
	return ""
}

func size(b int64) string {
	gb := float64(b) / 1e9
	if gb >= 950 {
		return strings.TrimSuffix(fmt.Sprintf("%.1f", gb/1000), ".0") + " TB"
	}
	return fmt.Sprintf("%.0f GB", gb)
}

func (s specSources) disks() string {
	ds, _ := os.ReadDir(filepath.Join(s.sys, "block"))
	count := map[string]int{}
	var order []string
	for _, d := range ds {
		n := d.Name()
		if !strings.HasPrefix(n, "sd") && !strings.HasPrefix(n, "nvme") && !strings.HasPrefix(n, "mmcblk") || strings.Contains(n, "boot") || s.read("block/"+n+"/removable") == "1" {
			continue
		}
		sectors, _ := strconv.ParseInt(s.read("block/"+n+"/size"), 10, 64)
		if sectors < 8e9/512 {
			continue
		}
		if l, err := filepath.EvalSymlinks(filepath.Join(s.sys, "block", n)); err == nil && strings.Contains(l, "/usb") {
			continue // plugged in from outside
		}
		spec := size(sectors * 512)
		switch {
		case strings.HasPrefix(n, "nvme"):
			spec += " NVMe SSD"
			if g := map[string]string{"8.0": "3", "16.0": "4", "32.0": "5"}[strings.Fields(s.read("block/"+n+"/device/device/max_link_speed") + " ?")[0]]; g != "" {
				spec += ", PCIe " + g
			}
		case strings.HasPrefix(n, "mmcblk"):
			spec += " eMMC"
		case s.read("block/"+n+"/queue/rotational") == "1":
			spec += " hard disk"
		default:
			spec += " SSD, SATA"
		}
		if count[spec]++; count[spec] == 1 {
			order = append(order, spec)
		}
	}
	for i, spec := range order {
		if n := count[spec]; n > 1 {
			order[i] = fmt.Sprintf("%d × %s", n, spec)
		}
	}
	return strings.Join(order, " + ")
}

package agent

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Home is where a machine that stays put belongs: the routers (by their
// hardware address) of the networks it's been reached in. Away from all of
// them, with no peer reaching it either, it has been carried off (the
// "moved" autopanic trigger); its own devices being off is no reason.

// HomeBook keeps the home routers in Dir/home.json.
type HomeBook struct {
	Path string
	macs []string
	read bool
}

const homeMax = 16

func (h *HomeBook) load() {
	if h.read {
		return
	}
	h.read = true
	if raw, err := os.ReadFile(h.Path); err == nil {
		json.Unmarshal(raw, &h.macs)
	}
}

// Known: home has been learned at all.
func (h *HomeBook) Known() bool { h.load(); return len(h.macs) > 0 }

// Has: mac is one of home's routers.
func (h *HomeBook) Has(mac string) bool { h.load(); return slices.Contains(h.macs, mac) }

// Learn adds mac to home (the newest kept, at most homeMax).
func (h *HomeBook) Learn(mac string) {
	h.load()
	if mac == "" || slices.Contains(h.macs, mac) {
		return
	}
	h.macs = append(h.macs, mac)
	if len(h.macs) > homeMax {
		h.macs = h.macs[len(h.macs)-homeMax:]
	}
	raw, _ := json.Marshal(h.macs)
	tmp := h.Path + ".new"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		os.Rename(tmp, h.Path)
	}
}

// NewHomeBook keeps home in stateDir.
func NewHomeBook(stateDir string) *HomeBook {
	return &HomeBook{Path: filepath.Join(stateDir, "home.json")}
}

// RouterMAC is the hardware address of the default route's gateway
// ("" with no default route, or not resolved yet: then it's asked for,
// so the next look finds it).
func RouterMAC() string {
	ip, dev := defaultGateway()
	if ip == nil {
		return ""
	}
	if mac := arpLookup(ip.String(), dev); mac != "" {
		return mac
	}
	// Nothing in the neighbour table yet: a datagram makes the kernel ask.
	if c, err := net.DialTimeout("udp4", net.JoinHostPort(ip.String(), "9"), time.Second); err == nil {
		c.Write([]byte{0})
		c.Close()
	}
	return ""
}

// defaultGateway reads /proc/net/route for the IPv4 default route.
func defaultGateway() (net.IP, string) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return nil, ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) < 4 || fl[1] != "00000000" || fl[0] == "Iface" {
			continue
		}
		b, err := hex.DecodeString(fl[2])
		if err != nil || len(b) != 4 || (b[0]|b[1]|b[2]|b[3]) == 0 {
			continue
		}
		return net.IPv4(b[3], b[2], b[1], b[0]), fl[0] // little-endian
	}
	return nil, ""
}

// arpLookup finds ip's hardware address on dev in /proc/net/arp.
func arpLookup(ip, dev string) string {
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		// IP address, HW type, Flags, HW address, Mask, Device
		if len(fl) >= 6 && fl[0] == ip && fl[5] == dev && fl[2] != "0x0" && fl[3] != "00:00:00:00:00:00" {
			return strings.ToLower(fl[3])
		}
	}
	return ""
}

package beacon

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Collect observes where the device is: addresses, router, Wi-Fi networks
// in reach, who's logged in, uptime, hardware. Each probe is best effort.
func Collect(ctx context.Context, device string) Report {
	r := Report{Device: device, At: time.Now().UTC(), Hardware: map[string]string{}}
	r.Hostname, _ = os.Hostname()
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			if s, err := strconv.ParseFloat(f[0], 64); err == nil {
				r.Uptime = (time.Duration(s) * time.Second).String()
			}
		}
	}
	if ifs, err := net.Interfaces(); err == nil {
		for _, i := range ifs {
			if i.Flags&net.FlagLoopback != 0 || strings.HasPrefix(i.Name, "rl") || strings.HasPrefix(i.Name, "wg") {
				continue
			}
			addrs, _ := i.Addrs()
			for _, a := range addrs {
				r.Addrs = append(r.Addrs, i.Name+" "+a.String())
			}
		}
	}
	r.Gateway = defaultGateway()
	if r.Gateway != "" {
		r.RouterMAC = arpMAC(r.Gateway)
	}
	r.WiFi = wifi(ctx)
	r.Users = users(ctx)
	for _, k := range []string{"sys_vendor", "product_name", "product_serial", "board_serial", "bios_version"} {
		if b, err := os.ReadFile(filepath.Join("/sys/class/dmi/id", k)); err == nil {
			if v := strings.TrimSpace(string(b)); v != "" {
				r.Hardware[k] = v
			}
		}
	}
	if ents, err := os.ReadDir("/sys/block"); err == nil {
		var disks []string
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), "loop") || strings.HasPrefix(e.Name(), "zram") || strings.HasPrefix(e.Name(), "ram") {
				continue
			}
			model, _ := os.ReadFile(filepath.Join("/sys/block", e.Name(), "device/model"))
			disks = append(disks, strings.TrimSpace(e.Name()+" "+strings.TrimSpace(string(model))))
		}
		if len(disks) > 0 {
			r.Hardware["disks"] = strings.Join(disks, ", ")
		}
	}
	return r
}

// defaultGateway reads /proc/net/route.
func defaultGateway() string {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) < 3 || fl[1] != "00000000" {
			continue
		}
		b, err := hex.DecodeString(fl[2])
		if err != nil || len(b) != 4 {
			continue
		}
		return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
	}
	return ""
}

// arpMAC is ip's hardware address from the neighbour table.
func arpMAC(ip string) string {
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if fl := strings.Fields(sc.Text()); len(fl) >= 4 && fl[0] == ip {
			return fl[3]
		}
	}
	return ""
}

func run(ctx context.Context, name string, args ...string) string {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		return ""
	}
	return string(out)
}

// wifi lists networks in reach (NetworkManager), strongest first.
func wifi(ctx context.Context) []WiFi {
	var out []WiFi
	for _, line := range strings.Split(run(ctx, "nmcli", "-t", "-f", "SSID,BSSID,SIGNAL", "dev", "wifi", "list", "--rescan", "auto"), "\n") {
		// nmcli -t escapes ':' inside fields as '\:'.
		f := strings.Split(strings.ReplaceAll(line, `\:`, "\x00"), ":")
		if len(f) < 3 {
			continue
		}
		for i := range f {
			f[i] = strings.ReplaceAll(f[i], "\x00", ":")
		}
		sig, _ := strconv.Atoi(f[len(f)-1])
		out = append(out, WiFi{SSID: f[0], BSSID: strings.Join(f[1:len(f)-1], ":"), Signal: sig})
		if len(out) == 30 {
			break
		}
	}
	return out
}

// users are who's logged in now.
func users(ctx context.Context) []string {
	var out []string
	for _, line := range strings.Split(run(ctx, "who"), "\n") {
		if f := strings.Fields(line); len(f) >= 2 {
			out = append(out, strings.Join(f, " "))
		}
	}
	return out
}

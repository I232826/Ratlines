package energy

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// Wall meters: what the machine draws at the outlet. All local, no cloud.

var httpc = &http.Client{Timeout: 5 * time.Second}

func getJSON(ctx context.Context, u string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := httpc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", u, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(out)
}

// Shelly plugs (Gen 1 /meter/0, Gen 2+ RPC Switch.GetStatus).
type Shelly struct{ URL string }

func (s Shelly) Read(ctx context.Context) (Reading, error) {
	base := strings.TrimRight(s.URL, "/")
	var g2 struct {
		APower *float64 `json:"apower"`
	}
	if err := getJSON(ctx, base+"/rpc/Switch.GetStatus?id=0", &g2); err == nil && g2.APower != nil {
		return Reading{Watts: *g2.APower, Wall: true, Source: "shelly"}, nil
	}
	var g1 struct {
		Power *float64 `json:"power"`
	}
	if err := getJSON(ctx, base+"/meter/0", &g1); err != nil || g1.Power == nil {
		return Reading{}, fmt.Errorf("energy: shelly %s: no power reading (%v)", base, err)
	}
	return Reading{Watts: *g1.Power, Wall: true, Source: "shelly"}, nil
}

// Tasmota plugs (Status 8: sensors).
type Tasmota struct{ URL string }

func (t Tasmota) Read(ctx context.Context) (Reading, error) {
	var st struct {
		StatusSNS struct {
			ENERGY struct {
				Power *float64 `json:"Power"`
			} `json:"ENERGY"`
		} `json:"StatusSNS"`
	}
	if err := getJSON(ctx, strings.TrimRight(t.URL, "/")+"/cm?cmnd=Status%208", &st); err != nil || st.StatusSNS.ENERGY.Power == nil {
		return Reading{}, fmt.Errorf("energy: tasmota %s: no power reading (%v)", t.URL, err)
	}
	return Reading{Watts: *st.StatusSNS.ENERGY.Power, Wall: true, Source: "tasmota"}, nil
}

// FritzDECT reads an AVM FRITZ!DECT 200/210 plug through the FRITZ!Box's
// own (local) AHA interface. The box's user and password come from the
// owner's config file.
type FritzDECT struct {
	Box, User, Password, AIN string

	sid string
}

func (f *FritzDECT) login(ctx context.Context) error {
	base := strings.TrimRight(f.Box, "/")
	type info struct {
		SID       string `xml:"SID"`
		Challenge string `xml:"Challenge"`
	}
	get := func(u string) (info, error) {
		var i info
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return i, err
		}
		resp, err := httpc.Do(req)
		if err != nil {
			return i, err
		}
		defer resp.Body.Close()
		return i, xml.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&i)
	}
	i, err := get(base + "/login_sid.lua")
	if err != nil {
		return err
	}
	// Response: challenge-md5(UTF-16LE of "challenge-password").
	u16 := utf16.Encode([]rune(i.Challenge + "-" + f.Password))
	b := make([]byte, 0, len(u16)*2)
	for _, c := range u16 {
		b = append(b, byte(c), byte(c>>8))
	}
	sum := md5.Sum(b)
	i, err = get(base + "/login_sid.lua?username=" + url.QueryEscape(f.User) + "&response=" + i.Challenge + "-" + hex.EncodeToString(sum[:]))
	if err != nil {
		return err
	}
	if i.SID == "" || i.SID == "0000000000000000" {
		return fmt.Errorf("energy: FRITZ!Box login refused")
	}
	f.sid = i.SID
	return nil
}

func (f *FritzDECT) Read(ctx context.Context) (Reading, error) {
	for attempt := 0; attempt < 2; attempt++ {
		if f.sid == "" {
			if err := f.login(ctx); err != nil {
				return Reading{}, err
			}
		}
		u := strings.TrimRight(f.Box, "/") + "/webservices/homeautoswitch.lua?switchcmd=getswitchpower&ain=" + url.QueryEscape(f.AIN) + "&sid=" + f.sid
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		resp, err := httpc.Do(req)
		if err != nil {
			return Reading{}, err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		resp.Body.Close()
		if resp.StatusCode == http.StatusForbidden {
			f.sid = "" // session expired: log in again
			continue
		}
		mw, err := strconv.ParseFloat(strings.TrimSpace(string(body)), 64)
		if err != nil {
			return Reading{}, fmt.Errorf("energy: FRITZ!DECT: %q", body)
		}
		return Reading{Watts: mw / 1000, Wall: true, Source: "fritz!dect"}, nil
	}
	return Reading{}, fmt.Errorf("energy: FRITZ!DECT: not logged in")
}

// --- command-based meters: IPMI, NUT, or anything that prints watts

func runCmd(ctx context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	return string(out), err
}

var firstNumber = regexp.MustCompile(`[-+]?\d+(\.\d+)?`)

// Command runs a command that prints the watts (the first number in its
// output), measured at the wall unless Estimate is set.
type Command struct {
	Argv     []string
	Label    string
	Estimate bool
	// Pattern, if set, picks the number from its first submatch.
	Pattern *regexp.Regexp
}

func (c Command) Read(ctx context.Context) (Reading, error) {
	if len(c.Argv) == 0 {
		return Reading{}, fmt.Errorf("energy: empty command")
	}
	out, err := runCmd(ctx, c.Argv[0], c.Argv[1:]...)
	if err != nil {
		return Reading{}, fmt.Errorf("energy: %s: %w", c.Argv[0], err)
	}
	var num string
	if c.Pattern != nil {
		if m := c.Pattern.FindStringSubmatch(out); len(m) > 1 {
			num = m[1]
		}
	} else {
		num = firstNumber.FindString(out)
	}
	w, err := strconv.ParseFloat(num, 64)
	if err != nil {
		return Reading{}, fmt.Errorf("energy: %s printed no number", c.Argv[0])
	}
	label := c.Label
	if label == "" {
		label = c.Argv[0]
	}
	return Reading{Watts: w, Wall: !c.Estimate, Source: label}, nil
}

// IPMI: a server's BMC reports the PSUs' input power.
func IPMI() Command {
	return Command{Argv: []string{"ipmitool", "dcmi", "power", "reading"}, Label: "ipmi",
		Pattern: regexp.MustCompile(`Instantaneous power reading:\s*([\d.]+)`)}
}

// NUT: a UPS's real power output, through Network UPS Tools.
func NUT(ups string) Command {
	return Command{Argv: []string{"upsc", ups, "ups.realpower"}, Label: "ups"}
}

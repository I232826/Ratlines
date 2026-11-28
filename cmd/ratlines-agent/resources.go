package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/I232826/ratlines/pkg/agentapi"
)

// runResourcesCLI handles -resources, -book, -release and -offer by
// asking the running agent.
func runResourcesCLI(sock string, list bool, book, at, release, offer string) error {
	c := agentapi.Client(sock)
	do := func(method, path string, body any) (*http.Response, error) {
		var rd *bytes.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			rd = bytes.NewReader(raw)
		} else {
			rd = bytes.NewReader(nil)
		}
		req, _ := http.NewRequest(method, "http://agent"+path, rd)
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			return nil, fmt.Errorf("can't reach the running agent: %w", err)
		}
		if err := agentapi.ReadError(resp); err != nil {
			resp.Body.Close()
			return nil, err
		}
		return resp, nil
	}
	switch {
	case offer != "":
		on := offer == "on"
		if !on && offer != "off" {
			return fmt.Errorf("-offer on or off")
		}
		resp, err := do(http.MethodPut, "/offer", map[string]bool{"offer": on})
		if err != nil {
			return err
		}
		resp.Body.Close()
		if on {
			fmt.Println("offering this machine to others while nobody is at it")
		} else {
			fmt.Println("not offering this machine; others' sessions end")
		}
	case release != "":
		resp, err := do(http.MethodDelete, "/bookings/"+release, nil)
		if err != nil {
			return err
		}
		resp.Body.Close()
		fmt.Println("released")
	case book != "":
		name, mins, _ := strings.Cut(book, ":")
		req := map[string]any{"resource": name}
		if mins != "" {
			m, err := strconv.Atoi(mins)
			if err != nil {
				return fmt.Errorf("-book NAME[:MINUTES]")
			}
			req["minutes"] = m
		}
		if at != "" {
			t, err := time.ParseInLocation("2006-01-02 15:04", at, time.Local)
			if err != nil {
				return fmt.Errorf("-at \"YYYY-MM-DD HH:MM\" (local time)")
			}
			req["from"] = t
		}
		resp, err := do(http.MethodPost, "/bookings", req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		var b struct {
			ID    string    `json:"id"`
			From  time.Time `json:"from"`
			Until time.Time `json:"until"`
			Class string    `json:"class"`
		}
		json.NewDecoder(resp.Body).Decode(&b)
		fmt.Printf("booked %s (%s) %s – %s, booking %s\n", name, b.Class, b.From.Local().Format("Mon 15:04"), b.Until.Local().Format("15:04"), b.ID)
	case list:
		resp, err := do(http.MethodGet, "/resources", nil)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		var rs []struct {
			Name    string `json:"name"`
			Host    string `json:"host"`
			MyClass string `json:"my_class"`
			Present bool   `json:"present"`
			Offered bool   `json:"offered"`
			Hold    *struct {
				Who   string    `json:"who"`
				Mine  bool      `json:"mine"`
				Until time.Time `json:"until"`
			} `json:"hold"`
			Bookings []struct {
				ID    string    `json:"id"`
				Who   string    `json:"who"`
				Mine  bool      `json:"mine"`
				From  time.Time `json:"from"`
				Until time.Time `json:"until"`
				Class string    `json:"class"`
			} `json:"bookings"`
			Shares []struct {
				Name    string   `json:"name"`
				Address string   `json:"address"`
				Ports   []string `json:"ports"`
			} `json:"share_details"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&rs); err != nil {
			return err
		}
		if len(rs) == 0 {
			fmt.Println("no resources you can book")
		}
		for _, r := range rs {
			state := "free"
			switch {
			case r.Present:
				state = "someone is at it"
			case r.Hold != nil && r.Hold.Mine:
				state = "yours until " + r.Hold.Until.Local().Format("15:04")
			case r.Hold != nil:
				state = "in use by " + r.Hold.Who + " until " + r.Hold.Until.Local().Format("15:04")
			case !r.Offered:
				state = "not offered right now"
			}
			fmt.Printf("%s on %s — %s (your class: %s)\n", r.Name, r.Host, state, r.MyClass)
			for _, b := range r.Bookings {
				who := b.Who
				if b.Mine {
					who = "you"
				}
				fmt.Printf("  %s – %s  %s (%s)  %s\n", b.From.Local().Format("Mon 02 15:04"), b.Until.Local().Format("15:04"), who, b.Class, b.ID)
			}
		}
	}
	return nil
}

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/I232826/Ratlines/pkg/agentapi"
)

type offersCLI struct {
	list                bool
	add, remove, revoke string
	grant, to, period   string
	quotaMB             int64
	expires             time.Duration
}

func runOffersCLI(sock string, o offersCLI) error {
	c := agentapi.Client(sock)
	do := func(method, path string, body []byte) ([]byte, error) {
		req, _ := http.NewRequest(method, "http://agent"+path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			return nil, fmt.Errorf("can't reach the running agent: %w", err)
		}
		defer resp.Body.Close()
		if err := agentapi.ReadError(resp); err != nil {
			return nil, err
		}
		return io.ReadAll(resp.Body)
	}
	switch {
	case o.add != "":
		if _, err := do(http.MethodPost, "/offers", []byte(o.add)); err != nil {
			return err
		}
		fmt.Println("offered; nobody may use it until you -grant it")
	case o.remove != "":
		if _, err := do(http.MethodDelete, "/offers/"+o.remove, nil); err != nil {
			return err
		}
		fmt.Println("no longer offered")
	case o.revoke != "":
		if _, err := do(http.MethodDelete, "/grants/"+o.revoke, nil); err != nil {
			return err
		}
		fmt.Println("grant revoked")
	case o.grant != "":
		if o.to == "" {
			return fmt.Errorf("-grant SHARE needs -to (owner IDs, device:NAME or roles)")
		}
		req := map[string]any{"share": o.grant, "to": strings.Split(o.to, ","), "quota_mb": o.quotaMB, "period": o.period}
		if o.expires > 0 {
			req["expires_in"] = o.expires.String()
		}
		raw, _ := json.Marshal(req)
		out, err := do(http.MethodPost, "/grants", raw)
		if err != nil {
			return err
		}
		var g struct {
			ID string `json:"id"`
		}
		json.Unmarshal(out, &g)
		fmt.Println("granted, grant", g.ID)
	case o.list:
		out, err := do(http.MethodGet, "/offers", nil)
		if err != nil {
			return err
		}
		var v struct {
			Netshares []struct {
				Name, Kind, Target, Address string
				Ports                       []string
			} `json:"netshares"`
			Grants []struct {
				ID        string           `json:"id"`
				Share     string           `json:"share"`
				To        []string         `json:"to"`
				QuotaMB   int64            `json:"quota_mb"`
				Period    string           `json:"period"`
				Expires   time.Time        `json:"expires"`
				Exhausted []string         `json:"exhausted"`
				Used      map[string]int64 `json:"used_bytes"`
			} `json:"grants"`
		}
		if err := json.Unmarshal(out, &v); err != nil {
			return err
		}
		if len(v.Netshares) == 0 {
			fmt.Println("this machine offers nothing (-add-offer)")
		}
		for _, s := range v.Netshares {
			fmt.Printf("%s: %s %s %s\n", s.Name, s.Kind, s.Target, strings.Join(s.Ports, " "))
			for _, g := range v.Grants {
				if g.Share != s.Name {
					continue
				}
				q := "no quota"
				if g.QuotaMB > 0 {
					p := g.Period
					if p == "" {
						p = "month"
					}
					q = fmt.Sprintf("%d MB a %s", g.QuotaMB, p)
				}
				exp := ""
				if !g.Expires.IsZero() {
					exp = ", until " + g.Expires.Local().Format("2006-01-02 15:04")
				}
				fmt.Printf("  grant %s to %s (%s%s)\n", g.ID, strings.Join(g.To, ", "), q, exp)
				for who, b := range g.Used {
					over := ""
					for _, x := range g.Exhausted {
						if x == who {
							over = " — quota used up"
						}
					}
					fmt.Printf("    %s used %.1f MB%s\n", who, float64(b)/1e6, over)
				}
			}
		}
	}
	return nil
}

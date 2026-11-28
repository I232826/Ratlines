package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/I232826/ratlines/pkg/agentapi"
	"github.com/I232826/ratlines/pkg/coord"
	"github.com/I232826/ratlines/pkg/node"
)

// BookingPort is where a machine that shares itself keeps its own
// calendar and credit, on its mesh address (decentralized mode).
const BookingPort = 7175

// Calendars finds where bookings and credit are kept: with a coordinator,
// there; without one, on each machine that shares itself.
type Calendars struct {
	N    *node.Node
	Src  *coord.HTTPSource // coordinator mode
	Peer coord.Peer        // decentralized mode
}

// calendar is one place bookings are kept. Host is the machine ("" for
// the coordinator, which keeps everyone's).
type calendar struct {
	Host string
	do   func(ctx context.Context, method, path string, in, out any) error
}

// Decentral reports whether every machine keeps its own calendar.
func (c *Calendars) Decentral() bool { return c.Src == nil && c.Peer != nil }

// Me is this device's owner.
func (c *Calendars) Me() string {
	var p coord.Peer = c.Peer
	if c.Src != nil {
		p = c.Src
	}
	if p != nil && p.DeviceCert() != nil {
		return p.DeviceCert().Owner
	}
	return ""
}

// All is every calendar there is.
func (c *Calendars) All() []calendar {
	if c.Src != nil {
		return []calendar{{do: coordChat{c.Src}.do}}
	}
	if c.Peer == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []calendar
	for _, r := range c.N.Network().Policy.Resources {
		if !seen[r.Device] {
			seen[r.Device] = true
			out = append(out, c.machine(r.Device))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// Of is the calendar resource is booked in.
func (c *Calendars) Of(resource string) (calendar, bool) {
	if c.Src != nil {
		return c.All()[0], true
	}
	if r, ok := c.N.Network().Policy.Resource(resource); ok && c.Peer != nil {
		return c.machine(r.Device), true
	}
	return calendar{}, false
}

// Own is where this machine's own credit is recorded.
func (c *Calendars) Own() (calendar, bool) {
	if c.Src != nil {
		return c.All()[0], true
	}
	if c.Peer == nil {
		return calendar{}, false
	}
	return c.machine(c.N.Status().Name), true
}

func (c *Calendars) machine(name string) calendar {
	return calendar{Host: name, do: func(ctx context.Context, method, path string, in, out any) error {
		d, ok := c.N.Network().Device(name)
		if !ok || d.MeshIP == "" {
			return fmt.Errorf("%s isn't in your view of the network", name)
		}
		var body []byte
		if in != nil {
			body, _ = json.Marshal(in)
		}
		resp, err := c.Peer.PeerRequest(ctx, method, "http://"+net.JoinHostPort(d.MeshIP, strconv.Itoa(BookingPort))+path, body)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
			switch resp.StatusCode {
			case http.StatusNotFound:
				return fmt.Errorf("%w: %s", agentapi.ErrNotFound, strings.TrimSpace(string(msg)))
			case http.StatusForbidden, http.StatusUnauthorized:
				return fmt.Errorf("%w: %s", agentapi.ErrForbidden, strings.TrimSpace(string(msg)))
			}
			return errors.New(strings.TrimSpace(string(msg)))
		}
		if out != nil {
			return json.NewDecoder(resp.Body).Decode(out)
		}
		return nil
	}}
}

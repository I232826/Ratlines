package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/I232826/Ratlines/pkg/agentapi"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/node"
	"github.com/I232826/Ratlines/pkg/presence"
)

// Resources is this device's side of exclusive resources: as the machine
// (presence at the keyboard, the owner's volunteer offer) and as someone
// booking (through the coordinator).
type Resources struct {
	n    *node.Node
	ctx  context.Context
	path string
	src  *coord.HTTPSource // nil outside coordinator mode
	// Cal finds where bookings are kept (set by the agent).
	Cal *Calendars

	mu      sync.Mutex
	offer   bool
	watcher *presence.Watcher
}

// NewResources keeps the offer switch in stateDir.
func NewResources(ctx context.Context, n *node.Node, src coord.Source, stateDir string) *Resources {
	r := &Resources{n: n, ctx: ctx, path: filepath.Join(stateDir, "offer.json")}
	if hs, ok := src.(*coord.HTTPSource); ok {
		r.src = hs
	}
	if raw, err := os.ReadFile(r.path); err == nil {
		var v struct {
			Offer bool `json:"offer"`
		}
		if json.Unmarshal(raw, &v) == nil {
			r.offer = v.Offer
		}
	}
	return r
}

// hosting reports whether this device is an exclusive resource's machine.
func (r *Resources) hosting() bool {
	self := r.n.Status().Name
	for _, res := range r.n.Network().Policy.Resources {
		if res.Device == self {
			return true
		}
	}
	return false
}

// Presence is what this machine reports, or nil when it is no resource.
// Input is watched from the first time it is one.
func (r *Resources) Presence() *coord.Presence {
	if !r.hosting() {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.watcher == nil {
		r.watcher = presence.Watch(r.ctx)
	}
	return &coord.Presence{LastInput: r.watcher.Last(), Offer: r.offer}
}

// Offer is GET /offer.
func (r *Resources) Offer() any {
	v := struct {
		Offer     bool `json:"offer"`
		IsMachine bool `json:"is_machine"`
		LastInput any  `json:"last_input,omitempty"`
	}{IsMachine: r.hosting()}
	r.mu.Lock()
	defer r.mu.Unlock()
	v.Offer = r.offer
	if r.watcher != nil && !r.watcher.Last().IsZero() {
		v.LastInput = r.watcher.Last()
	}
	return v
}

// SetOffer switches volunteer mode: offer this machine to others while
// nobody is at it.
func (r *Resources) SetOffer(on bool) error {
	r.mu.Lock()
	r.offer = on
	r.mu.Unlock()
	raw, _ := json.Marshal(map[string]bool{"offer": on})
	if err := os.WriteFile(r.path, raw, 0o600); err != nil {
		return err
	}
	go r.n.Sync(r.ctx) // tell the coordinator now, not at the next sync
	return nil
}

// List is GET /resources: what this device's owner may book, from every
// calendar.
func (r *Resources) List(ctx context.Context) (any, error) {
	if r.Cal == nil {
		return nil, agentapi.ErrNotFound
	}
	cals := r.Cal.All()
	if len(cals) == 0 {
		if r.Cal.Src == nil && r.Cal.Peer == nil {
			return nil, agentapi.ErrNotFound
		}
		return []json.RawMessage{}, nil
	}
	out := []json.RawMessage{}
	var firstErr error
	for _, cal := range cals {
		var some []json.RawMessage
		if err := cal.do(ctx, http.MethodGet, "/v1/resources", nil, &some); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue // that machine is away: the others still show
		}
		out = append(out, some...)
	}
	if len(out) == 0 && firstErr != nil && r.Cal.Src != nil {
		return nil, firstErr
	}
	return out, nil
}

// Book is POST /bookings, in the calendar the resource is kept in.
func (r *Resources) Book(ctx context.Context, req json.RawMessage) (any, error) {
	if r.Cal == nil {
		return nil, agentapi.ErrNotFound
	}
	var which struct {
		Resource string `json:"resource"`
	}
	json.Unmarshal(req, &which)
	cal, ok := r.Cal.Of(which.Resource)
	if !ok {
		return nil, agentapi.ErrNotFound
	}
	var out json.RawMessage
	if err := cal.do(ctx, http.MethodPost, "/v1/bookings", req, &out); err != nil {
		return nil, err
	}
	go r.n.Sync(r.ctx) // pick up the hold now
	return out, nil
}

// Release is DELETE /bookings/{id} ("line:<resource>" leaves its line).
func (r *Resources) Release(ctx context.Context, id string) error {
	if r.Cal == nil {
		return agentapi.ErrNotFound
	}
	cals := r.Cal.All()
	if res, ok := strings.CutPrefix(id, "line:"); ok {
		if cal, ok := r.Cal.Of(res); ok {
			cals = []calendar{cal}
		}
	}
	var err error = agentapi.ErrNotFound
	for _, cal := range cals {
		if err = cal.do(ctx, http.MethodDelete, "/v1/bookings/"+url.PathEscape(id), nil, nil); err == nil {
			go r.n.Sync(r.ctx)
			return nil
		}
	}
	return err
}

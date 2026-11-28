package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"time"

	"github.com/I232826/ratlines/pkg/coord"
	"github.com/I232826/ratlines/pkg/node"
	"github.com/I232826/ratlines/pkg/roles"
)

// Attester reports the addresses this server sees its peers at (address
// attestation, SHARING.md 8b), when its roles carry the attest
// capability and the profile turns attestation on.
type Attester struct {
	N   *node.Node
	Src *coord.HTTPSource
}

// Run reports every few minutes until ctx ends.
func (a *Attester) Run(ctx context.Context) {
	t := time.NewTicker(3 * time.Minute)
	defer t.Stop()
	for {
		a.step(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (a *Attester) step(ctx context.Context) {
	st := a.N.Status()
	if !st.Profile.Attestation || !a.N.Network().Policy.Resolve(st.Roles).Has(roles.CapAttest) {
		return
	}
	seen := map[string]string{}
	for _, p := range st.Peers {
		if p.Relayed || p.Endpoint == "" || time.Since(p.LastHandshake) > 10*time.Minute {
			continue // only what WireGuard itself sees, now
		}
		if host, _, err := net.SplitHostPort(p.Endpoint); err == nil {
			seen[p.Name] = host
		}
	}
	if len(seen) == 0 {
		return
	}
	raw, _ := json.Marshal(seen)
	if resp, err := a.Src.Request(ctx, http.MethodPost, "/v1/attest", raw); err == nil {
		resp.Body.Close()
	}
}

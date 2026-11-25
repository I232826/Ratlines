package blobstore

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
)

// owners is whose each piece is, on a machine that offers storage itself:
// so each person's space is counted, and only they delete their pieces.
type owners struct {
	path string
	mu   sync.Mutex
	m    map[string]pieceOwner // hash → owner
}

type pieceOwner struct {
	Owner string `json:"o"`
	Size  int64  `json:"s"`
}

func openOwners(dir string) *owners {
	o := &owners{path: filepath.Join(dir, "owners.json"), m: map[string]pieceOwner{}}
	if raw, err := os.ReadFile(o.path); err == nil {
		_ = json.Unmarshal(raw, &o.m)
	}
	return o
}

func (o *owners) save() {
	raw, _ := json.Marshal(o.m)
	tmp := o.path + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		os.Rename(tmp, o.path)
	}
}

func (o *owners) add(hash, owner string, size int64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.m[hash] = pieceOwner{owner, size}
	o.save()
}

func (o *owners) forget(hash string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.m, hash)
	o.save()
}

// mayDelete: only the piece's owner (pieces from before owners were kept
// can go by anyone allowed).
func (o *owners) mayDelete(hash, owner string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	p, ok := o.m[hash]
	return !ok || p.Owner == owner
}

func (o *owners) usedBy(owner string) int64 {
	o.mu.Lock()
	defer o.mu.Unlock()
	var n int64
	for _, p := range o.m {
		if p.Owner == owner {
			n += p.Size
		}
	}
	return n
}

func (o *owners) totals() map[string]int64 {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := map[string]int64{}
	for _, p := range o.m {
		out[p.Owner] += p.Size
	}
	return out
}

type callerKey struct{}

func withCaller(ctx context.Context, owner string) context.Context {
	return context.WithValue(ctx, callerKey{}, owner)
}

func callerOf(ctx context.Context) string {
	s, _ := ctx.Value(callerKey{}).(string)
	return s
}

package agent

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/node"
	"github.com/I232826/Ratlines/pkg/roles"
)

// BookHost is a machine keeping its own calendar (decentralized mode):
// bookings, the line and credit for the machine, kept on the machine and
// asked over the mesh. Its holds go out with its offers, signed by it.
type BookHost struct {
	N         *node.Node
	Offers    *Offers
	Resources *Resources
	Dir       string // keeps calendar.json
	Anchors   cert.TrustAnchors
	Logger    *slog.Logger

	mu    sync.Mutex
	srv   *coord.Server
	holds []roles.Hold
}

// Holds is who has the machine now (announced with its offers).
func (b *BookHost) Holds() []roles.Hold {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.holds
}

func (b *BookHost) own() []roles.Resource {
	if p := b.Offers.Play(); p != nil {
		r := p.Resource(b.N.Status().Name)
		if b.Offers.CoOwners != nil {
			r.Classes[0].For = append(r.Classes[0].For, b.Offers.CoOwners()...)
		}
		return []roles.Resource{r}
	}
	return nil
}

// Run keeps the calendar until ctx ends.
func (b *BookHost) Run(ctx context.Context) {
	path := filepath.Join(b.Dir, "calendar.json")
	var start coord.Network
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &start)
	}
	srv := coord.NewServer(start, "", path)
	srv.SetTrustAnchors(b.Anchors)
	b.mu.Lock()
	b.srv = srv
	b.mu.Unlock()
	go b.serve(ctx, srv)
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	var last string
	rx := map[string]int64{}
	for {
		self := b.N.Status().Name
		// Traffic from a guest counts as them using it: the machine sees
		// what each peer sends it (more than WireGuard's keepalives).
		now := time.Now()
		for _, p := range b.N.Status().Peers {
			if rx[p.MeshIP] > 0 && p.RxBytes-rx[p.MeshIP] > 4096 {
				srv.SetActivity(p.MeshIP, now)
			}
			rx[p.MeshIP] = p.RxBytes
		}
		srv.SyncView(b.N.Network(), b.own())
		if p := b.Resources.Presence(); p != nil {
			srv.SetPresence(self, *p)
		}
		srv.RefreshHolds(now)
		holds := srv.Holds()
		raw, _ := json.Marshal(holds)
		if string(raw) != last {
			b.mu.Lock()
			b.holds = holds
			b.mu.Unlock()
			if last != "" {
				go b.N.Sync(ctx) // tell everyone who has it now
			}
			last = string(raw)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// serve listens on the mesh address while the machine has one.
func (b *BookHost) serve(ctx context.Context, srv *coord.Server) {
	for ctx.Err() == nil {
		ip := b.N.Status().MeshIP
		if ip == "" {
			sleepCtx(ctx, 5*time.Second)
			continue
		}
		l, err := net.Listen("tcp", net.JoinHostPort(ip, strconv.Itoa(BookingPort)))
		if err != nil {
			b.Logger.Warn("calendar", "err", err)
			sleepCtx(ctx, 10*time.Second)
			continue
		}
		b.Logger.Info("keeping this machine's calendar", "listen", l.Addr())
		hs := &http.Server{Handler: srv.MachineHandler(), ReadHeaderTimeout: 15 * time.Second}
		go func() { <-ctx.Done(); hs.Close() }()
		hs.Serve(l)
	}
}

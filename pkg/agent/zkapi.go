package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/I232826/Ratlines/pkg/vault"
	"github.com/I232826/Ratlines/pkg/zk"
)

// ZKAPI is the zero-knowledge cloud for the agent's socket (the desktop
// app's Files page). Its nodes are the ones given with -zk-nodes plus
// whatever machines grant this device storage, looked up on every use.
type ZKAPI struct {
	s      *zk.Store // its Key: the identity's cloud key, read on first use
	static []string
	found  func() []string
}

func (z ZKAPI) nodes() []string {
	seen := map[string]bool{}
	var nodes []string
	for _, n := range append(append([]string(nil), z.static...), z.found()...) {
		if n = strings.TrimRight(n, "/"); !seen[n] {
			seen[n] = true
			nodes = append(nodes, n)
		}
	}
	return nodes
}

// Storage is GET /zk/storage: the machines offering this device storage,
// and how many answer (a quick dial each).
func (z ZKAPI) Storage(ctx context.Context) any {
	ns := z.nodes()
	var wg sync.WaitGroup
	var mu sync.Mutex
	usable := 0
	for _, n := range ns {
		u, err := url.Parse(n)
		if err != nil {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := net.Dialer{Timeout: 2 * time.Second}
			if c, err := d.DialContext(ctx, "tcp", u.Host); err == nil {
				c.Close()
				mu.Lock()
				usable++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	_, err := vault.CloudKey(z.s.Dir)
	return map[string]any{"nodes": len(ns), "usable": usable, "identity": err == nil}
}

func (z ZKAPI) store() (*zk.Store, error) {
	if z.s.Key == nil {
		k, err := vault.CloudKey(z.s.Dir)
		if err != nil {
			return nil, fmt.Errorf("this device doesn't carry your identity, so it can't open your cloud: add it from a device that does, or restore your backup on it")
		}
		z.s.Key = k
	}
	nodes := z.nodes()
	if len(nodes) == 0 {
		z.s.SetNodes(nil) // so storage offered again counts as new (what was there is gone)
		return nil, ErrNoStorage
	}
	if z.s.SetNodes(nodes) {
		// A machine stopped (or started) offering storage: rebuild what it
		// held elsewhere, drop what can't be.
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		_, err := z.s.Reconcile(ctx)
		cancel()
		if err != nil && !strings.Contains(err.Error(), "no node took") {
			return nil, err
		}
	}
	return z.s, nil
}

// ErrNoStorage: nobody offers this device storage (right now).
var ErrNoStorage = errors.New("no storage yet: nobody offers you storage (a machine's owner offers it under Machines)")

func (z ZKAPI) List() (any, error) {
	s, err := z.store()
	if err != nil {
		return nil, err
	}
	return s.List()
}

func (z ZKAPI) Put(ctx context.Context, name string, r io.Reader) error {
	s, err := z.store()
	if err != nil {
		return err
	}
	return s.Put(ctx, name, r)
}

func (z ZKAPI) Get(ctx context.Context, name string, w io.Writer) error {
	s, err := z.store()
	if err != nil {
		return err
	}
	return s.Get(ctx, name, w)
}

func (z ZKAPI) Delete(ctx context.Context, name string) error {
	s, err := z.store()
	if err != nil {
		return err
	}
	return s.Delete(ctx, name)
}

func (z ZKAPI) MakeDir(ctx context.Context, path string) error {
	s, err := z.store()
	if err != nil {
		return err
	}
	return s.MakeDir(ctx, path)
}

func (z ZKAPI) Move(ctx context.Context, from, to string) error {
	s, err := z.store()
	if err != nil {
		return err
	}
	return s.Move(ctx, from, to)
}

// NewZKAPI is the agent's store: -zk-nodes and the storage it's granted.
func NewZKAPI(stateDir, nodes string, k, m int, client *http.Client, found func() []string) *ZKAPI {
	var ns []string
	for _, n := range strings.Split(nodes, ",") {
		if n = strings.TrimSpace(n); n != "" {
			ns = append(ns, n)
		}
	}
	s := &zk.Store{Token: os.Getenv("RATLINES_STORAGE_TOKEN"), K: k, M: m, Dir: stateDir, HTTP: client}
	if m == 0 {
		s.M = -1
	}
	return &ZKAPI{s: s, static: ns, found: found}
}

// SetKey switches to a newer cloud key (another device of the owner made
// it and re-encrypted the file list).
func (z ZKAPI) SetKey(k *[32]byte) { z.s.SetKey(k) }

// Rekey re-encrypts the file list with k (this device makes the new key).
func (z ZKAPI) Rekey(ctx context.Context, k *[32]byte) error {
	s, err := z.store()
	if err != nil {
		return err
	}
	return s.Rekey(ctx, k)
}

// Keep checks the private cloud now and then: a few minutes after start,
// then every day (at a time of its own, so the owner's devices don't all
// at once). The storage machines must prove they still hold every piece;
// lost ones are rebuilt on others.
func (z ZKAPI) Keep(ctx context.Context, logger *slog.Logger) {
	wait := 10*time.Minute + time.Duration(mrand.Int64N(int64(20*time.Minute)))
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = 24*time.Hour + time.Duration(mrand.Int64N(int64(2*time.Hour)))
		s, err := z.store()
		if err != nil {
			continue // no identity here, or no storage yet
		}
		cctx, cancel := context.WithTimeout(ctx, 2*time.Hour)
		rep, err := s.Check(cctx)
		cancel()
		switch {
		case err != nil:
			logger.Warn("cloud check", "err", err)
		case len(rep.Lost) > 0:
			logger.Error("cloud check: pieces lost for good", "lost", rep.Lost)
		case len(rep.Failed) > 0:
			logger.Info("cloud check: rebuilt lost pieces", "pieces", rep.Pieces, "rebuilt", rep.Repaired)
		default:
			logger.Info("cloud check: every piece where it should be", "pieces", rep.Pieces)
		}
	}
}

// Nodes is GET /zk/nodes: the storage machines this device may use in
// this network (as this device reaches them).
func (z ZKAPI) Nodes() []string { return append(append([]string(nil), z.static...), z.found()...) }

// OtherNetworksNodes are the storage machines this device may use in its
// other networks (their agents' control sockets in runDir: b.sock, …),
// so one private cloud spans them all. Asked at most every 30 seconds.
func OtherNetworksNodes(runDir string) func() []string {
	var mu sync.Mutex
	var cached []string
	var at time.Time
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(at) < 30*time.Second {
			return cached
		}
		at = time.Now()
		cached = nil
		socks, _ := filepath.Glob(filepath.Join(runDir, "[b-p].sock"))
		for _, sock := range socks {
			c := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "unix", sock)
				}}}
			resp, err := c.Get("http://agent/zk/nodes")
			if err != nil {
				continue
			}
			var l []string
			json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&l)
			resp.Body.Close()
			cached = append(cached, l...)
		}
		return cached
	}
}

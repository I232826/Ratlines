package agent

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"net/http"
	"os"
	"strings"
	"time"

	"ratlines/pkg/vault"
	"ratlines/pkg/zk"
)

// ZKAPI is the zero-knowledge cloud for the agent's socket (the desktop
// app's Files page). Its nodes are the ones given with -zk-nodes plus
// whatever machines grant this device storage, looked up on every use.
type ZKAPI struct {
	s      *zk.Store // its Key: the identity's cloud key, read on first use
	static []string
	found  func() []string
}

func (z ZKAPI) store() (*zk.Store, error) {
	if z.s.Key == nil {
		k, err := vault.CloudKey(z.s.Dir)
		if err != nil {
			return nil, fmt.Errorf("this device doesn't carry your identity, so it can't open your cloud: add it from a device that does, or restore your backup on it")
		}
		z.s.Key = k
	}
	seen := map[string]bool{}
	var nodes []string
	for _, n := range append(append([]string(nil), z.static...), z.found()...) {
		if n = strings.TrimRight(n, "/"); !seen[n] {
			seen[n] = true
			nodes = append(nodes, n)
		}
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("no storage yet: nobody offers you storage (a machine's owner offers it under Machines)")
	}
	z.s.SetNodes(nodes)
	return z.s, nil
}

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

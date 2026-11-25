package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ratlines/pkg/vault"
	"ratlines/pkg/zk"
)

type zkCLI struct {
	put, name, get, out, rm, nodes string
	ls, check                      bool
	k, m                           int
}

func runZK(stateDir string, c zkCLI) error {
	var nodes []string
	for _, n := range strings.Split(c.nodes, ",") {
		if n = strings.TrimSpace(n); n != "" {
			nodes = append(nodes, n)
		}
	}
	if len(nodes) == 0 {
		return fmt.Errorf("no storage nodes: -zk-nodes http://10.44.0.11:7070,… (or RATLINES_STORAGE_NODES)")
	}
	key, err := vault.CloudKey(stateDir)
	if err != nil {
		return fmt.Errorf("this device doesn't carry your identity, so it can't open your cloud")
	}
	s := &zk.Store{Nodes: nodes, Token: os.Getenv("RATLINES_STORAGE_TOKEN"), K: c.k, M: c.m, Dir: stateDir, Key: key}
	if c.m == 0 {
		s.M = -1 // no parity, asked for explicitly
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	switch {
	case c.put != "":
		f, err := os.Open(c.put)
		if err != nil {
			return err
		}
		defer f.Close()
		name := c.name
		if name == "" {
			name = filepath.Base(c.put)
		}
		if err := s.Put(ctx, name, f); err != nil {
			return err
		}
		fmt.Printf("stored %s: any %d of %d pieces bring it back\n", name, s.K, s.K+s.M)
	case c.get != "":
		var w io.Writer = os.Stdout
		if c.out != "" {
			f, err := os.OpenFile(c.out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				return err
			}
			defer f.Close()
			w = f
		}
		return s.Get(ctx, c.get, w)
	case c.rm != "":
		return s.Delete(ctx, c.rm)
	case c.ls:
		l, err := s.List()
		if err != nil {
			return err
		}
		for _, e := range l {
			fmt.Printf("%-40s %12d  %s\n", e.Name, e.Size, e.Added.Local().Format("2006-01-02 15:04"))
		}
	case c.check:
		rep, err := s.Check(ctx)
		if err != nil {
			return err
		}
		fmt.Printf("%d pieces: %d proved, %d failed, %d rebuilt\n", rep.Pieces, rep.Proved, len(rep.Failed), rep.Repaired)
		for _, f := range rep.Failed {
			fmt.Println("  failed:", f)
		}
		if len(rep.Lost) > 0 {
			return fmt.Errorf("can't rebuild: %s", strings.Join(rep.Lost, ", "))
		}
	}
	return nil
}

// zkAPI is the zero-knowledge cloud for the agent's socket (the desktop
// app's Files page). Its nodes are the ones given with -zk-nodes plus
// whatever machines grant this device storage, looked up on every use.
type zkAPI struct {
	s      *zk.Store // its Key: the identity's cloud key, read on first use
	static []string
	found  func() []string
}

func (z zkAPI) store() (*zk.Store, error) {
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

func (z zkAPI) List() (any, error) {
	s, err := z.store()
	if err != nil {
		return nil, err
	}
	return s.List()
}

func (z zkAPI) Put(ctx context.Context, name string, r io.Reader) error {
	s, err := z.store()
	if err != nil {
		return err
	}
	return s.Put(ctx, name, r)
}

func (z zkAPI) Get(ctx context.Context, name string, w io.Writer) error {
	s, err := z.store()
	if err != nil {
		return err
	}
	return s.Get(ctx, name, w)
}

func (z zkAPI) Delete(ctx context.Context, name string) error {
	s, err := z.store()
	if err != nil {
		return err
	}
	return s.Delete(ctx, name)
}

// newZKAPI is the agent's store: -zk-nodes and the storage it's granted.
func newZKAPI(stateDir, nodes string, k, m int, client *http.Client, found func() []string) *zkAPI {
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
	return &zkAPI{s: s, static: ns, found: found}
}

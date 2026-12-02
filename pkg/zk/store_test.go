package zk

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/I232826/Ratlines/pkg/blobstore"
)

func nodes(t *testing.T, n int) ([]string, []string, []*httptest.Server) {
	var urls, dirs []string
	var srvs []*httptest.Server
	for i := 0; i < n; i++ {
		dir := t.TempDir()
		bs, err := blobstore.New(dir, "tok")
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(bs.Handler())
		t.Cleanup(srv.Close)
		urls, dirs, srvs = append(urls, srv.URL), append(dirs, dir), append(srvs, srv)
	}
	return urls, dirs, srvs
}

func TestStoreSurvivesLostNodesAndRepairs(t *testing.T) {
	ctx := context.Background()
	urls, dirs, srvs := nodes(t, 6)
	home := t.TempDir()
	s := &Store{Nodes: urls[:5], Token: "tok", K: 3, M: 2, Dir: home}
	data := make([]byte, SegmentSize+12345) // two segments
	rand.New(rand.NewSource(2)).Read(data)
	if err := s.Put(ctx, "photos.tar", bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	// Nodes never see the plaintext or the name.
	for _, d := range dirs {
		filepath.Walk(d, func(p string, info os.FileInfo, err error) error {
			if info != nil && !info.IsDir() {
				b, _ := os.ReadFile(p)
				if bytes.Contains(b, data[:64]) || bytes.Contains(b, []byte("photos.tar")) {
					t.Fatalf("plaintext on a node: %s", p)
				}
			}
			return nil
		})
	}
	// A fresh client with the same key and root finds it.
	s2 := &Store{Nodes: urls[:5], Token: "tok", K: 3, M: 2, Dir: home}
	if l, err := s2.List(); err != nil || len(l) != 1 || l[0].Size != int64(len(data)) {
		t.Fatalf("list: %v %v", l, err)
	}
	// Two nodes vanish: still readable.
	srvs[0].Close()
	srvs[1].Close()
	var out bytes.Buffer
	if err := s2.Get(ctx, "photos.tar", &out); err != nil || !bytes.Equal(out.Bytes(), data) {
		t.Fatalf("get with two nodes gone: %v", err)
	}
	// Check with a new node: the pieces on the lost nodes are rebuilt.
	s2.Nodes = append(s2.Nodes, urls[5])
	rep, err := s2.Check(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Failed) == 0 || rep.Repaired != len(rep.Failed) || len(rep.Lost) != 0 {
		t.Fatalf("check: %+v", rep)
	}
	// Then a node silently loses its pieces: caught by the proofs and
	// rebuilt again.
	filepath.Walk(dirs[2], func(p string, info os.FileInfo, err error) error {
		if info != nil && !info.IsDir() && strings.Contains(p, "blobs") {
			os.Remove(p)
		}
		return nil
	})
	rep, err = s2.Check(ctx)
	if err != nil || len(rep.Failed) == 0 || len(rep.Lost) != 0 || rep.Repaired != len(rep.Failed) {
		t.Fatalf("silent loss: %+v %v", rep, err)
	}
	if rep, _ = s2.Check(ctx); len(rep.Failed) != 0 {
		t.Fatalf("still failing after repair: %+v", rep)
	}
	out.Reset()
	if err := s2.Get(ctx, "photos.tar", &out); err != nil || !bytes.Equal(out.Bytes(), data) {
		t.Fatalf("get after repairs: %v", err)
	}
	// A wrong key opens nothing.
	other := t.TempDir()
	b, _ := os.ReadFile(filepath.Join(home, "zk.root"))
	os.WriteFile(filepath.Join(other, "zk.root"), b, 0o600)
	if _, err := (&Store{Nodes: urls, Token: "tok", Dir: other}).List(); err == nil {
		t.Fatal("a different key opened the manifest")
	}
	if err := s2.Delete(ctx, "photos.tar"); err != nil {
		t.Fatal(err)
	}
	if l, _ := s2.List(); len(l) != 0 {
		t.Fatal("not deleted")
	}
}

func TestKeyAloneFindsTheFiles(t *testing.T) {
	ctx := context.Background()
	urls, _, _ := nodes(t, 3)
	home := t.TempDir()
	s := &Store{Nodes: urls, Token: "tok", K: 2, M: 1, Dir: home}
	if err := s.Put(ctx, "a.txt", strings.NewReader("first")); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, "b.txt", strings.NewReader("second")); err != nil {
		t.Fatal(err)
	}
	key, _ := os.ReadFile(filepath.Join(home, "zk.key"))

	// A new device with only the key (as recovered by guardians).
	fresh := t.TempDir()
	os.WriteFile(filepath.Join(fresh, "zk.key"), key, 0o600)
	s2 := &Store{Nodes: urls, Token: "tok", K: 2, M: 1, Dir: fresh}
	l, err := s2.List()
	if err != nil || len(l) != 2 {
		t.Fatalf("list from the key alone: %v %v", l, err)
	}
	var out bytes.Buffer
	if err := s2.Get(ctx, "b.txt", &out); err != nil || out.String() != "second" {
		t.Fatalf("get: %q %v", out.String(), err)
	}
	if _, err := os.Stat(filepath.Join(fresh, "zk.root")); err != nil {
		t.Fatal("the found root isn't remembered")
	}

	// Someone else's key finds nothing, and a forged slot is refused.
	other := t.TempDir()
	os.WriteFile(filepath.Join(other, "zk.key"), bytes.Repeat([]byte{9}, 32), 0o600)
	s3 := &Store{Nodes: urls, Token: "tok", K: 2, M: 1, Dir: other}
	if l, err := s3.List(); err != nil || len(l) != 0 {
		t.Fatalf("another key: %v %v", l, err)
	}
	pub := s.slotKey().Public().(ed25519.PublicKey)
	forged, _ := json.Marshal(blobstore.Slot{Seq: 1 << 62, Data: []byte("x"), Sig: make([]byte, 64)})
	resp, err := s.req(ctx, http.MethodPut, urls[0]+"/slots/"+hex.EncodeToString(pub), forged)
	if err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("forged slot accepted: %v %v", err, resp.Status)
	}
}

func TestRekey(t *testing.T) {
	ctx := context.Background()
	urls, _, _ := nodes(t, 3)
	var k1, k2 [32]byte
	k1[0], k2[0] = 1, 2
	home := t.TempDir()
	s := &Store{Nodes: urls, Token: "tok", K: 2, M: 1, Dir: home, Key: &k1}
	data := []byte("the plans for the burrow")
	if err := s.Put(ctx, "plans.txt", bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	oldRoot, _ := os.ReadFile(filepath.Join(home, "zk.root")) // what a lost device keeps
	if err := s.Rekey(ctx, &k2); err != nil {
		t.Fatal(err)
	}
	// Another device with the new key and no zk.root finds it by the slot.
	other := &Store{Nodes: urls, Token: "tok", K: 2, M: 1, Dir: t.TempDir(), Key: &k2}
	var out bytes.Buffer
	if err := other.Get(ctx, "plans.txt", &out); err != nil || out.String() != string(data) {
		t.Fatalf("new key: %v %q", err, out.String())
	}
	// The lost device's key finds nothing any more.
	lost := &Store{Nodes: urls, Token: "tok", K: 2, M: 1, Dir: t.TempDir(), Key: &k1}
	if l, err := lost.List(); err == nil && len(l) > 0 {
		t.Fatalf("the old key still lists %v", l)
	}
	// Even with the old zk.root, the old list is gone.
	sd := t.TempDir()
	os.WriteFile(filepath.Join(sd, "zk.root"), oldRoot, 0o600)
	stale := &Store{Nodes: urls, Token: "tok", K: 2, M: 1, Dir: sd, Key: &k1}
	if l, err := stale.List(); err == nil && len(l) > 0 {
		t.Fatalf("stale: %v", l)
	}
}

func TestReconcileWithdrawnNodes(t *testing.T) {
	ctx := context.Background()
	urls, _, srvs := nodes(t, 4)
	home := t.TempDir()
	s := &Store{Nodes: urls[:3], Token: "tok", K: 2, M: 1, Dir: home}
	data := []byte(strings.Repeat("kept safe ", 1000))
	if err := s.Put(ctx, "a.txt", bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	// One machine withdraws (its pieces are gone); another joins: the
	// piece it held is rebuilt there.
	srvs[0].Close()
	if !s.SetNodes([]string{urls[1], urls[2], urls[3]}) {
		t.Fatal("no change seen")
	}
	if dropped, err := s.Reconcile(ctx); err != nil || len(dropped) > 0 {
		t.Fatalf("reconcile: %v %v", dropped, err)
	}
	var out bytes.Buffer
	if err := s.Get(ctx, "a.txt", &out); err != nil || !bytes.Equal(out.Bytes(), data) {
		t.Fatalf("after rebuild: %v", err)
	}
	// Two more go: too few pieces left. It can't be opened now, but stays
	// listed: the machines may only be off.
	srvs[1].Close()
	srvs[2].Close()
	s.SetNodes([]string{urls[3]})
	dropped, err := s.Reconcile(ctx)
	if err != nil || len(dropped) != 1 {
		t.Fatalf("expected a.txt short of pieces: %v %v", dropped, err)
	}
	if l, _ := s.List(); len(l) != 1 {
		t.Fatalf("the file left the list: %v", l)
	}
	// A restarted device finds the list on the machine that's left.
	s2 := &Store{Nodes: []string{urls[3]}, Token: "tok", K: 2, M: 1, Dir: home}
	if l, err := s2.List(); err != nil || len(l) != 1 {
		t.Fatalf("restarted: %v %v", l, err)
	}
	// With another machine only, it starts an empty list instead of failing.
	srvs[3].Close()
	more, _, _ := nodes(t, 1)
	s3 := &Store{Nodes: more, Token: "tok", K: 2, M: 1, Dir: home}
	if l, err := s3.List(); err != nil || len(l) != 0 {
		t.Fatalf("another machine: %v %v", l, err)
	}
}

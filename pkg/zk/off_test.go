package zk

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/I232826/Ratlines/pkg/blobstore"
)

// machine is a storage machine that can be switched off and on again, with
// what it keeps.
type machine struct {
	url string
	off atomic.Bool
	bs  atomic.Pointer[blobstore.Store]
}

// withdraw is its owner withdrawing the offer and offering again: empty.
func (m *machine) withdraw(t *testing.T) {
	bs, err := blobstore.New(t.TempDir(), "tok")
	must(t, err)
	m.bs.Store(bs)
}

func machines(t *testing.T, n int) []*machine {
	var out []*machine
	for range n {
		m := &machine{}
		m.withdraw(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if m.off.Load() {
				panic(http.ErrAbortHandler)
			}
			m.bs.Load().Handler().ServeHTTP(w, r)
		}))
		t.Cleanup(srv.Close)
		m.url = srv.URL
		out = append(out, m)
	}
	return out
}

// on is what a device sees: the machines that are on.
func on(ms []*machine) (urls []string) {
	for _, m := range ms {
		if !m.off.Load() {
			urls = append(urls, m.url)
		}
	}
	return
}

// look has s notice which machines are on, as the agent does.
func look(s *Store, ms []*machine) {
	if s.SetNodes(on(ms)) {
		s.Reconcile(context.Background())
	}
}

// Machines that are only off take no file with them: it stays listed, and
// opens again when they're back.
func TestMachinesOffLoseNothing(t *testing.T) {
	ctx := context.Background()
	ms := machines(t, 3)
	a := device(t, on(ms))
	must(t, a.Put(ctx, "f", strings.NewReader("still here")))
	ms[0].off.Store(true)
	ms[1].off.Store(true)
	look(a, ms)
	if got := names(t, a); got != "f" {
		t.Fatalf("two of three off: %q", got)
	}
	ms[0].off.Store(false)
	ms[1].off.Store(false)
	look(a, ms)
	text(t, a, "f", "still here")
	text(t, device(t, on(ms)), "f", "still here")
}

// The machines with the file list are off while another one offers
// storage: what's stored there meanwhile and what was before end up in
// one list.
func TestListsMachineOff(t *testing.T) {
	ctx := context.Background()
	for _, restarted := range []bool{false, true} {
		t.Run(fmt.Sprint("restarted ", restarted), func(t *testing.T) {
			ms := machines(t, 2)
			ms[1].off.Store(true)
			a := device(t, on(ms))
			a.K, a.M = 1, 1
			must(t, a.Put(ctx, "before", strings.NewReader("before")))
			ms[0].off.Store(true)
			ms[1].off.Store(false)
			if restarted {
				n := device(t, on(ms))
				n.Dir, n.K, n.M = a.Dir, 1, 1
				a = n
			}
			look(a, ms)
			must(t, a.Put(ctx, "meanwhile", strings.NewReader("meanwhile")))
			ms[0].off.Store(false)
			look(a, ms)
			if got := names(t, a); got != "before meanwhile" {
				t.Fatalf("a: %q", got)
			}
			b := device(t, on(ms))
			if got := names(t, b); got != "before meanwhile" {
				t.Fatalf("another device: %q", got)
			}
			text(t, b, "before", "before")
			text(t, b, "meanwhile", "meanwhile")
		})
	}
}

// A device that only reaches a machine with an old list goes on from
// there; meeting the newer one, neither loses anything.
func TestGoingOnFromAnOldList(t *testing.T) {
	ctx := context.Background()
	ms := machines(t, 2)
	a := device(t, on(ms))
	a.K, a.M = 1, 1
	must(t, a.Put(ctx, "1", strings.NewReader("x")))
	ms[1].off.Store(true)
	look(a, ms)
	must(t, a.Put(ctx, "2", strings.NewReader("x")))
	must(t, a.Put(ctx, "3", strings.NewReader("x")))
	ms[0].off.Store(true)
	ms[1].off.Store(false)
	b := device(t, on(ms))
	b.K, b.M = 1, 1
	must(t, b.Put(ctx, "b", strings.NewReader("x")))
	ms[0].off.Store(false)
	look(b, ms)
	look(a, ms)
	for i, s := range []*Store{b, a, device(t, on(ms))} {
		if got := names(t, s); got != "1 2 3 b" {
			t.Fatalf("%d: %q", i, got)
		}
	}
}

// A device still on the old version saves its stale list over the newest:
// nothing is lost, and what was deleted stays deleted.
func TestOldVersionSavesOverIt(t *testing.T) {
	ctx := context.Background()
	urls, _, _ := nodes(t, 3)
	a := device(t, urls)
	must(t, a.Put(ctx, "1", strings.NewReader("x")))
	must(t, a.Put(ctx, "deleted", strings.NewReader("x")))
	old := device(t, urls)
	must(t, old.fresh(ctx))
	must(t, a.Put(ctx, "2", strings.NewReader("x")))
	must(t, a.Delete(ctx, "deleted"))
	oldSave(t, old, 1<<62)
	if got := names(t, a); got != "1 2" {
		t.Fatalf("a: %q", got)
	}
	if got := names(t, device(t, urls)); got != "1 2" {
		t.Fatalf("another device: %q", got)
	}
}

// Storage withdrawn and offered again is empty: the machines say so, and
// files that are really gone leave the list. One that's only off keeps its
// files listed, next to them.
func TestReallyGoneLeavesTheList(t *testing.T) {
	ctx := context.Background()
	ms := machines(t, 2)
	ms[1].off.Store(true)
	a := device(t, on(ms))
	a.K, a.M = 1, 1
	must(t, a.Put(ctx, "gone", strings.NewReader("x")))
	ms[0].off.Store(true)
	ms[1].off.Store(false)
	look(a, ms)
	must(t, a.Put(ctx, "off", strings.NewReader("only off")))
	// The first is back, empty; the second is off now.
	ms[0].withdraw(t)
	ms[0].off.Store(false)
	ms[1].off.Store(true)
	look(a, ms)
	if got := names(t, a); got != "off" {
		t.Fatalf("list: %q", got)
	}
	must(t, a.Put(ctx, "new", strings.NewReader("x")))
	ms[1].off.Store(false)
	look(a, ms)
	if got := names(t, a); got != "new off" {
		t.Fatalf("all back: %q", got)
	}
	text(t, a, "off", "only off")
}

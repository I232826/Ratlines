package zk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// device is another device of the same owner: the same cloud key.
func device(t *testing.T, urls []string) *Store {
	k := [32]byte{7}
	return &Store{Nodes: append([]string(nil), urls...), Token: "tok", K: 2, M: 1, Dir: t.TempDir(), Key: &k}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func text(t *testing.T, s *Store, name, want string) {
	t.Helper()
	var out bytes.Buffer
	if err := s.Get(context.Background(), name, &out); err != nil || out.String() != want {
		t.Fatalf("%s: %q, %v", name, out.String(), err)
	}
}

// What one device changes the others see, and nobody's change undoes
// another's: files, folders, moves, deletions, the daily check.
func TestDevicesShareTheList(t *testing.T) {
	ctx := context.Background()
	urls, _, _ := nodes(t, 3)
	a, b := device(t, urls), device(t, urls)
	must(t, a.Put(ctx, "1-a", strings.NewReader("one")))
	if got := names(t, b); got != "1-a" {
		t.Fatalf("b: %q", got)
	}
	must(t, a.Put(ctx, "2-a", strings.NewReader("two")))
	must(t, b.Put(ctx, "3-b", strings.NewReader("three"))) // b last looked before 2-a
	for _, s := range []*Store{a, b, device(t, urls)} {
		if got := names(t, s); got != "1-a 2-a 3-b" {
			t.Fatalf("after both: %q", got)
		}
	}
	text(t, a, "3-b", "three")
	must(t, b.Delete(ctx, "1-a"))
	must(t, a.MakeDir(ctx, "d")) // must not bring 1-a back
	must(t, b.Move(ctx, "2-a", "d/2"))
	if _, err := a.Check(ctx); err != nil { // nor undo the move
		t.Fatal(err)
	}
	for _, s := range []*Store{a, b, device(t, urls)} {
		if got := names(t, s); got != "3-b d d/2" {
			t.Fatalf("after changes: %q", got)
		}
	}
	text(t, a, "d/2", "two")
	// A restarted device too.
	a2 := device(t, urls)
	a2.Dir = a.Dir
	if got := names(t, a2); got != "3-b d d/2" {
		t.Fatalf("restarted: %q", got)
	}
}

// Many devices saving at the same time: every file is kept.
func TestDevicesSavingAtOnce(t *testing.T) {
	ctx := context.Background()
	urls, dirs, _ := nodes(t, 3)
	var wg sync.WaitGroup
	for d := range 4 {
		s := device(t, urls)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 4 {
				if err := s.Put(ctx, fmt.Sprintf("%d-%d", d, i), strings.NewReader("x")); err != nil {
					t.Errorf("%d-%d: %v", d, i, err)
				}
			}
		}()
	}
	wg.Wait()
	if n := len(strings.Fields(names(t, device(t, urls)))); n != 16 {
		t.Fatalf("%d of 16 files kept", n)
	}
	// And no old list is left lying on the machines: 16 files of one
	// segment (a piece each), one list.
	for _, d := range dirs {
		n := 0
		filepath.Walk(d, func(p string, fi os.FileInfo, _ error) error {
			if fi != nil && !fi.IsDir() && !strings.Contains(p, "slots") {
				n++
			}
			return nil
		})
		if n != 17 {
			t.Errorf("%d pieces on a machine, want 17", n)
		}
	}
}

// Devices that don't reach the same machines still end up with one list.
func TestDevicesReachingDifferentMachines(t *testing.T) {
	ctx := context.Background()
	urls, _, _ := nodes(t, 3)
	a, b := device(t, urls[:2]), device(t, urls[1:])
	for i := range 3 {
		must(t, a.Put(ctx, fmt.Sprintf("a%d", i), strings.NewReader("x")))
		must(t, b.Put(ctx, fmt.Sprintf("b%d", i), strings.NewReader("x")))
	}
	a.SetNodes(urls)
	if got := names(t, a); got != "a0 a1 a2 b0 b1 b2" {
		t.Fatalf("list: %q", got)
	}
}

// An upload lands on the list as it is then, not as it was when it began.
func TestUploadOntoAnotherDevicesList(t *testing.T) {
	ctx := context.Background()
	urls, _, _ := nodes(t, 3)
	a, b := device(t, urls), device(t, urls)
	r, done := start(t, a, "big")
	must(t, b.Put(ctx, "meanwhile", strings.NewReader("x")))
	close(r.goOn)
	must(t, <-done)
	if got := names(t, b); got != "big meanwhile" {
		t.Fatalf("list: %q", got)
	}
}

// oldSave saves the list as agents did before: blindly, with the clock as
// its number.
func oldSave(t *testing.T, s *Store, seq uint64) {
	t.Helper()
	raw, _ := json.Marshal(Manifest{Files: s.man.Files, Dirs: s.man.Dirs})
	ct := seal(s.key[:], raw)
	ref := rootRef{Hash: hashOf(ct), Seq: seq}
	for _, n := range s.Nodes {
		must(t, s.put(context.Background(), n, ct))
		ref.Nodes = append(ref.Nodes, n)
	}
	s.publishRoot(context.Background(), ref)
	b, _ := json.Marshal(rootRef{Hash: ref.Hash, Nodes: ref.Nodes})
	must(t, os.WriteFile(filepath.Join(s.Dir, "zk.root"), b, 0o600))
}

// Two lists grown apart before are joined once: what only one lists comes
// back if it's still there; what was deleted doesn't.
func TestListsGrownApartAreJoined(t *testing.T) {
	ctx := context.Background()
	urls, _, _ := nodes(t, 3)
	a := device(t, urls)
	must(t, a.Put(ctx, "both", strings.NewReader("both")))
	must(t, a.Put(ctx, "deleted", strings.NewReader("x")))
	must(t, a.Put(ctx, "only-a", strings.NewReader("only a's")))
	must(t, a.Put(ctx, "same", strings.NewReader("a's")))
	far := uint64(time.Now().Add(365 * 24 * time.Hour).UnixNano()) // a clock far ahead, too
	oldSave(t, a, far)
	// b, with an older list, deleted one, added one, and saved over it.
	b := device(t, urls)
	must(t, b.fresh(ctx))
	gone := b.man.Files["deleted"]
	delete(b.man.Files, "deleted")
	delete(b.man.Files, "only-a")
	delete(b.man.Files, "same")
	b.deletePieces(ctx, gone)
	other := device(t, urls[:])
	other.Key = &[32]byte{9} // only to make pieces for b's own "same"
	must(t, other.Put(ctx, "same", strings.NewReader("b's")))
	b.man.Files["same"] = other.man.Files["same"]
	oldSave(t, b, far+1)

	restart := func(s *Store) *Store {
		n := device(t, urls)
		n.Dir = s.Dir
		return n
	}
	a, b = restart(a), restart(b)
	if got := names(t, a); got != "both only-a same same (2)" {
		t.Fatalf("a: %q", got)
	}
	if got := names(t, b); got != "both only-a same same (2)" {
		t.Fatalf("b: %q", got)
	}
	text(t, b, "only-a", "only a's")
	text(t, b, "same", "b's")
	text(t, b, "same (2)", "a's")
	// Only once: deleting it now is for good.
	must(t, b.Delete(ctx, "only-a"))
	if got := names(t, restart(a)); got != "both same same (2)" {
		t.Fatalf("after deleting: %q", got)
	}
}

// A device that doesn't have the new cloud key yet changes nothing.
func TestOldKeyChangesNothing(t *testing.T) {
	ctx := context.Background()
	urls, _, _ := nodes(t, 3)
	a, b := device(t, urls), device(t, urls)
	must(t, a.Put(ctx, "f", strings.NewReader("x")))
	names(t, b)
	k := [32]byte{8}
	must(t, a.Rekey(ctx, &k))
	if err := b.Put(ctx, "g", strings.NewReader("x")); !errors.Is(err, errRekeyed) {
		t.Fatalf("with the old key: %v", err)
	}
	b.SetKey(&k)
	must(t, b.Put(ctx, "g", strings.NewReader("x")))
	if got := names(t, a); got != "f g" {
		t.Fatalf("list: %q", got)
	}
}

// A machine that hangs doesn't hold up the list.
func TestHangingMachine(t *testing.T) {
	urls, _, _ := nodes(t, 2)
	stop := make(chan struct{})
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		<-stop
	}))
	t.Cleanup(hang.Close)
	t.Cleanup(func() { close(stop) })
	a := device(t, urls)
	must(t, a.Put(context.Background(), "f", strings.NewReader("x")))
	a.SetNodes(append(urls, hang.URL))
	start := time.Now()
	if got := names(t, a); got != "f" {
		t.Fatalf("list: %q", got)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("took %v", d)
	}
}

// No machine answers: the list as last known still shows, and a change
// fails without leaving a trace.
func TestNoMachineAnswers(t *testing.T) {
	ctx := context.Background()
	urls, _, srvs := nodes(t, 2)
	a := device(t, urls)
	must(t, a.Put(ctx, "f", strings.NewReader("x")))
	for _, s := range srvs {
		s.Close()
	}
	if err := a.MakeDir(ctx, "d"); err == nil {
		t.Fatal("saved nowhere, and said it did")
	}
	if got := names(t, a); got != "f" {
		t.Fatalf("list: %q", got)
	}
}

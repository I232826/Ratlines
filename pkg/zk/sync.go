package zk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	mrand "math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// An owner's devices share one file list, and several may change it. The
// list's address is in a slot that only takes a higher number than it
// holds (blobstore/slots.go), so:
//
//   - before anything, a device takes over the newest list (fresh);
//   - a changed list gets the number after the one it was made from. If
//     another device was faster the machines refuse it (errConflict), and
//     the change is made again on that device's list (change).

var (
	// errConflict: another device saved the list meanwhile.
	errConflict = errors.New("zk: another of your devices is changing the cloud too; try again")
	// errRekeyed: the list was moved to a new cloud key.
	errRekeyed = errors.New("zk: the cloud has a new key, which this device doesn't have yet")
	// errBehind: there's a newer list, but none of its machines gives it.
	errBehind = errors.New("zk: the newest file list can't be fetched right now")
)

// slotWait is how long the machines have to say where the newest list is;
// slotGrace how long the others get once one has (what one of them would
// have said is caught when saving).
const (
	slotWait  = 5 * time.Second
	slotGrace = time.Second
)

// slotSeen is the list's address as one machine has it.
type slotSeen struct {
	seq   uint64
	ref   rootRef
	empty bool // the key was given up (Rekey)
}

// slots asks every machine for the list's address, all at once. Callers
// hold s.mu.
func (s *Store) slots(ctx context.Context) []slotSeen {
	ctx, cancel := context.WithTimeout(ctx, slotWait)
	defer cancel()
	priv := s.slotKey()
	type answer struct {
		seen slotSeen
		ok   bool // a slot
		said bool // it answered at all
	}
	ch := make(chan answer, len(s.Nodes))
	for _, n := range s.Nodes {
		url := s.slotURL(n, priv)
		key := s.key
		go func() {
			seen, ok, said := s.slotAt(ctx, url, priv, key)
			ch <- answer{seen, ok, said}
		}()
	}
	var out []slotSeen
	var grace <-chan time.Time
	for range s.Nodes {
		select {
		case a := <-ch:
			if a.ok {
				out = append(out, a.seen)
			}
			if a.said && grace == nil {
				grace = time.After(slotGrace)
			}
		case <-grace:
			return out
		}
	}
	return out
}

// newest is the newest list among seen, leaving out the ones this device
// itself failed to make the list (litter).
func (s *Store) newest(seen []slotSeen) (best *slotSeen) {
	for i := range seen {
		x := &seen[i]
		if slices.ContainsFunc(s.litter, func(l rootRef) bool { return l.Hash == x.ref.Hash && !x.empty }) {
			continue
		}
		if best == nil || x.seq > best.seq || x.seq == best.seq && x.ref.Hash > best.ref.Hash {
			best = x
		}
	}
	return best
}

// findRoot is where the newest list is.
func (s *Store) findRoot(ctx context.Context) (rootRef, bool) {
	best := s.newest(s.slots(ctx))
	if best == nil || best.empty {
		return rootRef{}, false
	}
	return best.ref, true
}

// fresh takes over the newest file list, if another device made one. With
// no machine answering, what's here stands. Callers hold s.mu.
func (s *Store) fresh(ctx context.Context) error {
	for try := 0; ; try++ {
		if err := s.init(); err != nil {
			return err
		}
		best := s.newest(s.slots(ctx))
		switch {
		case best == nil:
			return nil
		case best.empty:
			if best.seq > s.root.Seq {
				return errRekeyed
			}
			return nil
		case best.ref.Hash == s.root.Hash:
			if s.root.Seq < best.seq {
				s.root.Seq = best.seq
				s.writeRoot()
			}
			return nil
		case best.seq <= s.root.Seq:
			return nil // ours is newer (a machine has an old address)
		}
		man, err := s.load(ctx, best.ref)
		if err != nil {
			if !slices.ContainsFunc(best.ref.Nodes, func(n string) bool { return slices.Contains(s.Nodes, n) }) {
				s.root.Seq = best.seq // it went with its machines
				return nil
			}
			// Replaced by a yet newer one just now, most likely.
			if try < 4 && sleep(ctx, 50*time.Millisecond) {
				continue
			}
			return fmt.Errorf("%w (%v)", errBehind, err)
		}
		old, oldRef := s.man, s.root
		s.man, s.root = man, best.ref
		if oldRef.Hash == "" || oldRef.Seq != 0 {
			s.writeRoot()
			return nil
		}
		// This device's list is from before devices took over each other's:
		// the two may have grown apart. Once: what only this one has, and is
		// still there, joins the newest.
		if !s.join(ctx, old) {
			s.writeRoot()
			return nil
		}
		s.litter = append(s.litter, oldRef) // ours goes once the joined one is in place
		err = s.saveManifest(ctx)
		if err == nil {
			return nil
		}
		// Not saved: zk.root still says where ours is; from the start again.
		s.litter = slices.DeleteFunc(s.litter, func(l rootRef) bool { return l.Hash == oldRef.Hash })
		s.man, s.root = nil, rootRef{}
		if !errors.Is(err, errConflict) || try >= 5 {
			return err
		}
	}
}

// join adds what old lists and s.man doesn't, if its pieces are still
// there (a deleted file's aren't). It reports whether it added anything.
func (s *Store) join(ctx context.Context, old *Manifest) bool {
	have := map[string]bool{}
	for _, f := range s.man.Files {
		have[string(f.Key)] = true
	}
	added := false
	for _, name := range slices.Sorted(maps.Keys(old.Files)) {
		f := old.Files[name]
		if have[string(f.Key)] || !s.whole(ctx, f) {
			continue
		}
		as := name
		for i := 2; s.fits(as) != nil && i < 100; i++ {
			as = fmt.Sprintf("%s (%d)", name, i)
		}
		if s.fits(as) != nil {
			continue
		}
		s.man.Files[as] = f
		added = true
	}
	return added
}

// whole: enough of f's pieces are still on their machines.
func (s *Store) whole(ctx context.Context, f *File) bool {
	for _, sg := range f.Segments {
		n := 0
		for _, p := range sg.Pieces {
			if n < sg.K && slices.Contains(s.Nodes, p.Node) && s.holds(ctx, p) {
				n++
			}
		}
		if n < sg.K {
			return false
		}
	}
	return true
}

// load fetches and opens the list at ref.
func (s *Store) load(ctx context.Context, ref rootRef) (*Manifest, error) {
	blob, err := s.fetchAny(ctx, ref.Hash, ref.Nodes)
	if err != nil {
		return nil, err
	}
	plain, err := open(s.key[:], blob)
	if err != nil {
		return nil, fmt.Errorf("zk: manifest doesn't open with this key: %w", err)
	}
	man := &Manifest{Files: map[string]*File{}}
	return man, json.Unmarshal(plain, man)
}

// change makes a change to the newest list and saves it; apply is called
// again, on the newer list, whenever another device was faster. Nothing
// changes when it fails. Callers hold s.mu.
func (s *Store) change(ctx context.Context, apply func() error) error {
	for try := 0; ; try++ {
		if err := s.fresh(ctx); err != nil {
			return err
		}
		files, dirs := s.snapshot()
		err := apply()
		if err == nil {
			if err = s.saveManifest(ctx); err == nil {
				return nil
			}
		}
		s.restore(files, dirs)
		if !errors.Is(err, errConflict) || try >= 12 {
			return err
		}
		// Not in step with the other one.
		if !sleep(ctx, time.Duration(20+mrand.IntN(60*(try+1)))*time.Millisecond) {
			return ctx.Err()
		}
	}
}

// sleep waits for d; false: ctx ended first.
func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// saveSegments saves where files' pieces are now (after checks and
// repairs, done on the list as it was then), and takes dropped off the
// list. A file is known by its key: another device may have moved it.
func (s *Store) saveSegments(ctx context.Context, files []*File, dropped []*File) error {
	mine, gone := map[string]*File{}, map[string]bool{}
	for _, f := range files {
		mine[string(f.Key)] = f
	}
	for _, f := range dropped {
		gone[string(f.Key)] = true
	}
	return s.change(ctx, func() error {
		for name, f := range maps.Clone(s.man.Files) {
			if gone[string(f.Key)] {
				delete(s.man.Files, name)
			} else if m := mine[string(f.Key)]; m != nil && m != f {
				c := *f
				c.Segments = m.Segments
				s.man.Files[name] = &c
			}
		}
		return nil
	})
}

// saveManifest stores the encrypted list on every node it can reach, makes
// it the list (in place of s.root), and remembers where it is. Callers
// hold s.mu.
func (s *Store) saveManifest(ctx context.Context) error {
	raw, err := json.Marshal(s.man)
	if err != nil {
		return err
	}
	ct := seal(s.key[:], raw)
	ref := rootRef{Hash: hashOf(ct), Seq: s.root.Seq + 1}
	for _, n := range s.Nodes {
		if s.put(ctx, n, ct) == nil {
			ref.Nodes = append(ref.Nodes, n)
		}
	}
	if len(ref.Nodes) < 2 && len(s.Nodes) >= 2 {
		err = fmt.Errorf("zk: could store the file list on only %d node(s)", len(ref.Nodes))
	} else if len(ref.Nodes) == 0 {
		err = errors.New("zk: no node took the file list")
	}
	if err != nil {
		s.dropList(context.WithoutCancel(ctx), ref)
		return err
	}
	took, conflict := s.publishRoot(ctx, ref)
	if conflict {
		// Some machine may point to it already: it goes once another list
		// is in place.
		s.litter = append(s.litter, ref)
		return errConflict
	}
	old := s.root
	s.root = ref
	if err := s.writeRoot(); err != nil && took == 0 {
		s.root = old
		s.dropList(context.WithoutCancel(ctx), ref)
		return err
	}
	for _, l := range append(s.litter, old) {
		s.dropList(ctx, l)
	}
	s.litter = nil
	return nil
}

// dropList deletes a list that isn't the list any more.
func (s *Store) dropList(ctx context.Context, ref rootRef) {
	if ref.Hash == "" || ref.Hash == s.root.Hash {
		return
	}
	for _, n := range ref.Nodes {
		if resp, err := s.req(ctx, http.MethodDelete, n+"/blobs/"+ref.Hash, nil); err == nil {
			resp.Body.Close()
		}
	}
}

// writeRoot remembers where the list is.
func (s *Store) writeRoot() error {
	b, _ := json.Marshal(s.root)
	p := filepath.Join(s.Dir, "zk.root")
	if have, err := os.ReadFile(p); err == nil && bytes.Equal(have, b) {
		return nil
	}
	if err := os.WriteFile(p+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(p+".tmp", p)
}

// sortedNodes are the machines in the same order on every device, so two
// devices saving at once meet at the same one first.
func (s *Store) sortedNodes() []string {
	ns := slices.Clone(s.Nodes)
	slices.SortFunc(ns, strings.Compare)
	return ns
}

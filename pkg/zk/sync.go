package zk

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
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
//     the change is made again on that device's list (change);
//   - a list knows the ones it was made from, so one that went its own way
//     (its machines were off) is told from an old one, and joined.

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

// lineMax is how many versions back a list knows where it came from.
const lineMax = 256

// knows: o is m, or one m was made from.
func (m *Manifest) knows(o *Manifest) bool {
	return o.Ver != "" && (m.Ver == o.Ver || slices.Contains(m.Line, o.Ver))
}

// fresh takes over the newest file list, if another device made one. A
// list that went its own way (made while this one's machines were off, or
// by a device still saving blindly) is joined, not dropped. With no
// machine answering, what's here stands. Callers hold s.mu.
func (s *Store) fresh(ctx context.Context) error {
	for try := 0; ; try++ {
		if err := s.init(); err != nil {
			return err
		}
		was, wasRef := s.man, s.root
		seen := s.slots(ctx)
		best := s.newest(seen)
		if best == nil {
			return nil
		}
		if best.empty {
			if best.seq > s.root.Seq {
				return errRekeyed
			}
			return nil
		}
		var apart []*Manifest // lists that went their own way
		var apartRefs []rootRef
		switch {
		case best.ref.Hash == s.root.Hash:
			s.root.Seq = max(s.root.Seq, best.seq)
		case best.seq > s.root.Seq:
			man, err := s.load(ctx, best.ref)
			if err != nil && slices.ContainsFunc(best.ref.Nodes, func(n string) bool { return slices.Contains(s.Nodes, n) }) {
				// Replaced by a yet newer one just now, most likely.
				if try < 4 && sleep(ctx, 50*time.Millisecond) {
					continue
				}
				return fmt.Errorf("%w (%v)", errBehind, err)
			}
			if err != nil {
				// Its machines are off; ours goes on, and they meet later.
				s.root.Seq = best.seq
				break
			}
			if !man.knows(was) && len(was.Files)+len(was.Dirs) > 0 {
				apart, apartRefs = append(apart, was), append(apartRefs, wasRef)
			}
			s.man, s.root = man, best.ref
		}
		for _, x := range seen {
			if x.empty || x.ref.Hash == s.root.Hash || s.behind[x.ref.Hash] ||
				slices.ContainsFunc(append(apartRefs, s.litter...), func(l rootRef) bool { return l.Hash == x.ref.Hash }) {
				continue
			}
			man, err := s.load(ctx, x.ref)
			if err != nil {
				continue // an old list, long deleted (or not to be had now)
			}
			if s.man.knows(man) {
				s.setBehind(x.ref)
				continue
			}
			apart, apartRefs = append(apart, man), append(apartRefs, x.ref)
			s.root.Seq = max(s.root.Seq, x.seq)
		}
		joined := false
		if len(apart) > 0 {
			s.man = s.man.clone()
			for _, o := range apart {
				joined = s.join(ctx, o) || joined
			}
		}
		if !joined {
			for _, r := range apartRefs {
				s.setBehind(r) // nothing in it that isn't here
			}
			s.writeRoot()
			return nil
		}
		n := len(s.litter)
		s.litter = append(s.litter, apartRefs...)
		err := s.saveManifest(ctx)
		if err == nil {
			return nil
		}
		// Not saved: as it was, the next one tries again.
		s.litter = slices.Delete(s.litter, n, n+len(apartRefs))
		s.man, s.root = was, wasRef
		if !errors.Is(err, errConflict) || try >= 8 {
			return fmt.Errorf("%w (%v)", errBehind, err)
		}
		if !sleep(ctx, time.Duration(20+mrand.IntN(60*(try+1)))*time.Millisecond) {
			return ctx.Err()
		}
	}
}

// setBehind remembers that the list at ref has nothing this one hasn't.
func (s *Store) setBehind(ref rootRef) {
	if s.behind == nil {
		s.behind = map[string]bool{}
	}
	s.behind[ref.Hash] = true
}

func (m *Manifest) clone() *Manifest {
	c := *m
	c.Files, c.Dirs, c.Line = maps.Clone(m.Files), maps.Clone(m.Dirs), slices.Clone(m.Line)
	return &c
}

// join makes s.man what it and o list together (a file is known by its
// key). Of what only one of them lists, files whose pieces are gone stay
// out: deleted. It reports whether that changed s.man.
func (s *Store) join(ctx context.Context, o *Manifest) bool {
	have, theirs := map[string]bool{}, map[string]bool{}
	for _, f := range o.Files {
		theirs[string(f.Key)] = true
	}
	added := false
	for name, f := range maps.Clone(s.man.Files) {
		have[string(f.Key)] = true
		if !theirs[string(f.Key)] && s.gone(ctx, f) {
			delete(s.man.Files, name)
			added = true
		}
	}
	for _, name := range slices.Sorted(maps.Keys(o.Files)) {
		f := o.Files[name]
		if have[string(f.Key)] || s.gone(ctx, f) {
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
	for p, at := range o.Dirs {
		if !s.isDir(p) && s.fits(p) == nil {
			if s.man.Dirs == nil {
				s.man.Dirs = map[string]time.Time{}
			}
			s.man.Dirs[p] = at
			added = true
		}
	}
	if added {
		for _, v := range append(slices.Clone(o.Line), o.Ver) {
			if v != "" && !slices.Contains(s.man.Line, v) {
				s.man.Line = append(s.man.Line, v)
			}
		}
	}
	return added
}

// gone: so many of f's pieces are no longer on their machines, which say
// so themselves, that it can't come back. A machine that's off says
// nothing.
func (s *Store) gone(ctx context.Context, f *File) bool {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for _, sg := range f.Segments {
		left := len(sg.Pieces)
		for _, p := range sg.Pieces {
			if !slices.Contains(s.Nodes, p.Node) {
				continue
			}
			resp, err := s.req(ctx, http.MethodHead, p.Node+"/blobs/"+p.Hash, nil)
			if err != nil {
				continue
			}
			resp.Body.Close()
			if resp.StatusCode == http.StatusNotFound {
				left--
			}
		}
		if left < sg.K {
			return true
		}
	}
	return false
}

// load fetches and opens the list at ref.
func (s *Store) load(ctx context.Context, ref rootRef) (*Manifest, error) {
	// Only from machines that are on: one that isn't answers in a minute.
	var from []string
	for _, n := range ref.Nodes {
		if slices.Contains(s.Nodes, n) {
			from = append(from, n)
		}
	}
	blob, err := s.fetchAny(ctx, ref.Hash, from)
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
// repairs, done on the list as it was then), and takes those lost for good
// off it. A file is known by its key: another device may have moved it.
func (s *Store) saveSegments(ctx context.Context, files, lost []*File) error {
	mine, gone := map[string]*File{}, map[string]bool{}
	for _, f := range lost {
		gone[string(f.Key)] = true
	}
	for _, f := range files {
		mine[string(f.Key)] = f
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
	ver := make([]byte, 8)
	rand.Read(ver)
	man := *s.man
	if man.Ver != "" {
		man.Line = append(slices.Clone(man.Line), man.Ver)
	}
	man.Line = man.Line[max(0, len(man.Line)-lineMax):]
	man.Ver = hex.EncodeToString(ver)
	raw, err := json.Marshal(man)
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
	old, oldMan := s.root, *s.man
	s.root, s.man.Ver, s.man.Line = ref, man.Ver, man.Line
	if err := s.writeRoot(); err != nil && took == 0 {
		s.root, s.man.Ver, s.man.Line = old, oldMan.Ver, oldMan.Line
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

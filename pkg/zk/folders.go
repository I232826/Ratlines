package zk

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"
)

// Folders: a file's name is its path, names joined by "/" ("photos/2026/
// beach.jpg"). A folder is there while something is in it, or when made
// on its own (Manifest.Dirs), so an empty one stays. Moving and renaming
// change only the list: the pieces stay where they are.

// CleanPath is p as the cloud keeps it: no leading, trailing or doubled
// "/", no "." or "..".
func CleanPath(p string) (string, error) {
	var out []string
	for _, c := range strings.Split(p, "/") {
		switch {
		case c == "":
		case c == "." || c == ".." || strings.ContainsRune(c, 0):
			return "", fmt.Errorf("zk: %q isn't a name", c)
		default:
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return "", errors.New("zk: no name")
	}
	return strings.Join(out, "/"), nil
}

// isDir: p is a folder (made, or something is in it). Callers hold s.mu.
func (s *Store) isDir(p string) bool {
	if _, ok := s.man.Dirs[p]; ok {
		return true
	}
	pre := p + "/"
	for n := range s.man.Files {
		if strings.HasPrefix(n, pre) {
			return true
		}
	}
	for d := range s.man.Dirs {
		if strings.HasPrefix(d, pre) {
			return true
		}
	}
	for u := range s.going { // something is on its way into it
		if !u.gone && strings.HasPrefix(u.name, pre) {
			return true
		}
	}
	return false
}

// fits: something can be at p: nothing there yet, and no file on the way.
func (s *Store) fits(p string) error {
	if _, ok := s.man.Files[p]; ok {
		return fmt.Errorf("there's already a file called %s", p)
	}
	if s.isDir(p) {
		return fmt.Errorf("there's already a folder called %s", p)
	}
	for d := p; strings.Contains(d, "/"); {
		d = d[:strings.LastIndex(d, "/")]
		if _, ok := s.man.Files[d]; ok {
			return fmt.Errorf("%s is a file, not a folder", d)
		}
	}
	return nil
}

// snapshot and restore undo a change to the list that couldn't be saved.
func (s *Store) snapshot() (map[string]*File, map[string]time.Time) {
	return maps.Clone(s.man.Files), maps.Clone(s.man.Dirs)
}

func (s *Store) restore(f map[string]*File, d map[string]time.Time) { s.man.Files, s.man.Dirs = f, d }

// MakeDir makes the folder p (and the ones it's in).
func (s *Store) MakeDir(ctx context.Context, p string) error {
	p, err := CleanPath(p)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.fresh(ctx); err != nil {
		return err
	}
	if s.isDir(p) {
		return nil
	}
	return s.change(ctx, func() error {
		if s.isDir(p) {
			return nil
		}
		if err := s.fits(p); err != nil {
			return err
		}
		if s.man.Dirs == nil {
			s.man.Dirs = map[string]time.Time{}
		}
		s.man.Dirs[p] = time.Now().UTC()
		return nil
	})
}

// Move renames or moves a file or a folder (with all in it) to to, which
// must be free.
func (s *Store) Move(ctx context.Context, from, to string) error {
	from, err := CleanPath(from)
	if err != nil {
		return err
	}
	if to, err = CleanPath(to); err != nil {
		return err
	}
	if from == to {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.change(ctx, func() error { return s.move(from, to) }); err != nil {
		return err
	}
	// What's still going up into it (or replacing it) goes along.
	for u := range s.going {
		if u.name == from {
			u.name = to
		} else if rest, ok := strings.CutPrefix(u.name, from+"/"); ok {
			u.name = to + "/" + rest
		}
	}
	return nil
}

// move changes the list for Move.
func (s *Store) move(from, to string) error {
	f, d := s.snapshot()
	if file, ok := s.man.Files[from]; ok {
		if err := s.fits(to); err != nil {
			return err
		}
		delete(s.man.Files, from)
		s.man.Files[to] = file
	} else if s.isDir(from) {
		if strings.HasPrefix(to+"/", from+"/") {
			return errors.New("a folder can't go into itself")
		}
		if err := s.fits(to); err != nil {
			return err
		}
		pre := from + "/"
		for n, file := range f {
			if rest, ok := strings.CutPrefix(n, pre); ok {
				delete(s.man.Files, n)
				s.man.Files[to+"/"+rest] = file
			}
		}
		for n, t := range d {
			if n == from {
				delete(s.man.Dirs, n)
				s.man.Dirs[to] = t
			} else if rest, ok := strings.CutPrefix(n, pre); ok {
				delete(s.man.Dirs, n)
				s.man.Dirs[to+"/"+rest] = t
			}
		}
	} else {
		return fmt.Errorf("zk: no file or folder %q", from)
	}
	return nil
}

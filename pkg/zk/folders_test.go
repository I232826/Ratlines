package zk

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// Folders: made on their own (and kept while empty), implied by what's in
// them, moved and renamed with all in it (only the list changes), deleted
// with all in it, and remembered by a fresh client.
func TestFolders(t *testing.T) {
	ctx := context.Background()
	urls, _, _ := nodes(t, 3)
	home := t.TempDir()
	s := &Store{Nodes: urls, Token: "tok", K: 2, M: 1, Dir: home}
	put := func(name, body string) {
		t.Helper()
		if err := s.Put(ctx, name, strings.NewReader(body)); err != nil {
			t.Fatalf("put %s: %v", name, err)
		}
	}
	list := func(s *Store) map[string]Entry {
		t.Helper()
		l, err := s.List()
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]Entry{}
		for _, e := range l {
			m[e.Name] = e
		}
		return m
	}
	put("photos/2026/beach.jpg", "sand")
	put("/photos//cat.jpg", "meow") // cleaned
	if err := s.MakeDir(ctx, "empty/inner"); err != nil {
		t.Fatal(err)
	}
	m := list(s)
	if e := m["photos"]; !e.Dir || e.Files != 2 || e.Size != 8 {
		t.Fatalf("photos: %+v", e)
	}
	for _, want := range []string{"photos/2026", "photos/cat.jpg", "empty", "empty/inner"} {
		if _, ok := m[want]; !ok {
			t.Fatalf("%s isn't listed: %v", want, m)
		}
	}
	// Nothing can go where something is, or under a file.
	for _, bad := range []string{"photos", "photos/cat.jpg/x", "../x", "a/./b"} {
		if err := s.Put(ctx, bad, strings.NewReader("x")); err == nil {
			t.Fatalf("put %q went through", bad)
		}
	}
	if err := s.Move(ctx, "photos", "photos/2026/deeper"); err == nil {
		t.Fatal("a folder went into itself")
	}
	if err := s.Move(ctx, "photos/cat.jpg", "photos/2026/beach.jpg"); err == nil {
		t.Fatal("a move replaced a file")
	}
	// Rename a folder: all in it comes along, and opens.
	if err := s.Move(ctx, "photos", "pictures"); err != nil {
		t.Fatal(err)
	}
	if err := s.Move(ctx, "empty", "pictures/empty"); err != nil {
		t.Fatal(err)
	}
	s2 := &Store{Nodes: urls, Token: "tok", K: 2, M: 1, Dir: home}
	m = list(s2)
	if _, ok := m["photos"]; ok {
		t.Fatal("the old folder is still listed")
	}
	if _, ok := m["pictures/empty/inner"]; !ok {
		t.Fatalf("the empty folder didn't come along: %v", m)
	}
	var out bytes.Buffer
	if err := s2.Get(ctx, "pictures/2026/beach.jpg", &out); err != nil || out.String() != "sand" {
		t.Fatalf("moved file: %q %v", out.String(), err)
	}
	// Delete a folder: all in it goes.
	if err := s2.Delete(ctx, "pictures/2026"); err != nil {
		t.Fatal(err)
	}
	m = list(s2)
	if _, ok := m["pictures/2026/beach.jpg"]; ok {
		t.Fatal("a file in a deleted folder is still there")
	}
	if e := m["pictures"]; e.Files != 1 {
		t.Fatalf("pictures after: %+v", e)
	}
}

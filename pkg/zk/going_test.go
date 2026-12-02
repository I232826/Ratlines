package zk

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// slow gives a first full segment, then waits for go on before the rest.
type slow struct {
	first *bytes.Reader
	rest  *bytes.Reader
	began chan struct{}
	goOn  chan struct{}
	told  bool
}

func newSlow() *slow {
	return &slow{first: bytes.NewReader(bytes.Repeat([]byte{7}, SegmentSize)), rest: bytes.NewReader([]byte("the end")),
		began: make(chan struct{}), goOn: make(chan struct{})}
}

func (s *slow) Read(p []byte) (int, error) {
	if n, err := s.first.Read(p); err != io.EOF {
		return n, err
	}
	if !s.told {
		s.told = true
		close(s.began)
	}
	<-s.goOn
	return s.rest.Read(p)
}

// start begins uploading name, and returns once it's halfway.
func start(t *testing.T, s *Store, name string) (*slow, chan error) {
	t.Helper()
	r, done := newSlow(), make(chan error, 1)
	go func() { done <- s.Put(context.Background(), name, r) }()
	select {
	case <-r.began:
	case err := <-done:
		t.Fatalf("ended early: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the upload didn't get going")
	}
	return r, done
}

func names(t *testing.T, s *Store) string {
	t.Helper()
	l, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range l {
		out = append(out, e.Name)
	}
	return strings.Join(out, " ")
}

// While a file goes up, everything else works: listing, folders, other
// files, downloads, deleting, moving.
func TestUploadBlocksNothing(t *testing.T) {
	ctx := context.Background()
	urls, _, _ := nodes(t, 3)
	s := &Store{Nodes: urls, Token: "tok", K: 2, M: 1, Dir: t.TempDir()}
	r, done := start(t, s, "big.bin")
	others := make(chan error, 1)
	go func() {
		others <- errors.Join(
			s.MakeDir(ctx, "docs"),
			s.Put(ctx, "docs/a.txt", strings.NewReader("a")),
			s.Move(ctx, "docs/a.txt", "b.txt"),
			s.Get(ctx, "b.txt", io.Discard),
			s.Delete(ctx, "docs"),
		)
	}()
	select {
	case err := <-others:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("other actions wait for the upload")
	}
	if got := names(t, s); got != "b.txt" {
		t.Fatalf("meanwhile: %q", got)
	}
	close(r.goOn)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := names(t, s); got != "b.txt big.bin" {
		t.Fatalf("after: %q", got)
	}
	var out bytes.Buffer
	if err := s.Get(ctx, "big.bin", &out); err != nil || out.Len() != SegmentSize+len("the end") {
		t.Fatalf("the upload came out wrong: %d bytes, %v", out.Len(), err)
	}
}

// Its folder moves meanwhile: the file arrives where the folder is now.
func TestUploadFollowsItsFolder(t *testing.T) {
	ctx := context.Background()
	urls, _, _ := nodes(t, 3)
	s := &Store{Nodes: urls, Token: "tok", K: 2, M: 1, Dir: t.TempDir()}
	r, done := start(t, s, "new/sub/big.bin") // the folder is there only through it
	if err := s.Move(ctx, "new", "old"); err != nil {
		t.Fatal(err)
	}
	close(r.goOn)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := names(t, s); got != "old old/sub old/sub/big.bin" {
		t.Fatalf("after: %q", got)
	}
}

// Its folder is deleted meanwhile: it stops, and leaves nothing.
func TestUploadStopsWithItsFolder(t *testing.T) {
	ctx := context.Background()
	urls, dirs, _ := nodes(t, 3)
	s := &Store{Nodes: urls, Token: "tok", K: 2, M: 1, Dir: t.TempDir()}
	if err := s.MakeDir(ctx, "keep"); err != nil {
		t.Fatal(err)
	}
	count := func() (n int) {
		for _, d := range dirs {
			filepath.Walk(d, func(_ string, fi os.FileInfo, _ error) error {
				if fi != nil && !fi.IsDir() {
					n++
				}
				return nil
			})
		}
		return n
	}
	before := count()
	r, done := start(t, s, "trip/big.bin")
	if err := s.Delete(ctx, "trip"); err != nil {
		t.Fatal(err)
	}
	close(r.goOn)
	if err := <-done; !errors.Is(err, errGone) {
		t.Fatalf("it went on: %v", err)
	}
	if got := names(t, s); got != "keep" {
		t.Fatalf("after: %q", got)
	}
	if after := count(); after != before {
		t.Fatalf("pieces left behind: %d before, %d after", before, after)
	}
}

// The name is taken meanwhile by a folder: the upload fails, the folder stays.
func TestUploadNameTakenMeanwhile(t *testing.T) {
	ctx := context.Background()
	urls, _, _ := nodes(t, 3)
	s := &Store{Nodes: urls, Token: "tok", K: 2, M: 1, Dir: t.TempDir()}
	r, done := start(t, s, "x")
	if err := s.MakeDir(ctx, "x"); err != nil {
		t.Fatal(err)
	}
	close(r.goOn)
	if err := <-done; err == nil {
		t.Fatal("a file took a folder's name")
	}
	if got := names(t, s); got != "x" {
		t.Fatalf("after: %q", got)
	}
}

// A machine stops offering storage while a file goes up: what went to it
// is rebuilt elsewhere before the file is listed.
func TestUploadMachineLeavesMeanwhile(t *testing.T) {
	ctx := context.Background()
	urls, _, srvs := nodes(t, 4)
	s := &Store{Nodes: urls, Token: "tok", K: 2, M: 1, Dir: t.TempDir()}
	r, done := start(t, s, "big.bin")
	s.SetNodes(urls[1:])
	close(r.goOn)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for _, sg := range s.man.Files["big.bin"].Segments {
		for _, p := range sg.Pieces {
			if p.Node == urls[0] {
				t.Fatal("a piece is still listed on the machine that left")
			}
		}
	}
	srvs[0].Close()
	var out bytes.Buffer
	if err := s.Get(ctx, "big.bin", &out); err != nil || out.Len() != SegmentSize+len("the end") {
		t.Fatalf("%d bytes, %v", out.Len(), err)
	}
}

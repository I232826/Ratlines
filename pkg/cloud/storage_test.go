package cloud

import (
	"bytes"
	"context"
	"crypto/rand"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ratlines/pkg/blobstore"
)

type testNode struct {
	dir string
	srv *httptest.Server
}

func startNodes(t *testing.T, n int) []*testNode {
	t.Helper()
	var out []*testNode
	for i := 0; i < n; i++ {
		dir := t.TempDir()
		st, err := blobstore.New(dir, "node-token")
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(st.Handler())
		t.Cleanup(srv.Close)
		out = append(out, &testNode{dir, srv})
	}
	return out
}

func newTestStorage(t *testing.T, nodes []*testNode, replicas int) (*Storage, Meta) {
	t.Helper()
	meta := NewMemMeta()
	var urls []string
	for _, n := range nodes {
		urls = append(urls, n.srv.URL)
	}
	var mk [32]byte
	rand.Read(mk[:])
	s, err := NewStorage(meta, urls, "node-token", replicas, mk, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.CheckHealth(context.Background())
	return s, meta
}

func randomData(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func download(t *testing.T, s *Storage, meta Meta, uid, fid int64) ([]byte, error) {
	t.Helper()
	f, chunks, err := meta.File(context.Background(), uid, fid)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	err = s.Download(context.Background(), f, chunks, &buf)
	return buf.Bytes(), err
}

func TestUploadSpreadsCopiesAndSurvivesNodeLoss(t *testing.T) {
	ctx := context.Background()
	nodes := startNodes(t, 3)
	s, meta := newTestStorage(t, nodes, 2)
	meta.CreateUser(ctx, "rat", []byte("x"))
	u, _ := meta.UserByName(ctx, "rat")

	data := randomData(2*ChunkSize + 12345) // three chunks
	f, err := s.Upload(ctx, u.ID, "photos.tar", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	_, chunks, _ := meta.File(ctx, u.ID, f.ID)
	if len(chunks) != 3 {
		t.Fatalf("%d chunks, want 3", len(chunks))
	}
	for _, c := range chunks {
		if p, _ := meta.Placements(ctx, c.Hash); len(p) != 2 {
			t.Errorf("chunk %d has %d copies, want 2", c.Index, len(p))
		}
	}
	if got, err := download(t, s, meta, u.ID, f.ID); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("round trip failed: %v", err)
	}

	// Storage nodes hold only ciphertext.
	sample := string(data[1000:1064])
	for _, n := range nodes {
		filepath.Walk(n.dir, func(p string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() {
				raw, _ := os.ReadFile(p)
				if strings.Contains(string(raw), sample) {
					t.Errorf("plaintext found on a storage node: %s", p)
				}
			}
			return nil
		})
	}

	// Lose a node: every chunk still has a copy elsewhere.
	nodes[0].srv.Close()
	s.CheckHealth(ctx)
	if got, err := download(t, s, meta, u.ID, f.ID); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("download after losing a node failed: %v", err)
	}

	// Repair brings every chunk back to 2 healthy copies...
	rep, err := s.Repair(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Lost != 0 {
		t.Fatalf("repair reports lost chunks: %+v", rep)
	}
	for _, c := range chunks {
		p, _ := meta.Placements(ctx, c.Hash)
		up := 0
		for _, n := range p {
			if s.isUp(n) {
				up++
			}
		}
		if up != 2 {
			t.Errorf("after repair chunk %d has %d healthy copies, want 2", c.Index, up)
		}
	}
	// ...so a second loss is survivable too.
	nodes[1].srv.Close()
	s.CheckHealth(ctx)
	if got, err := download(t, s, meta, u.ID, f.ID); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("download after losing a second node (post-repair) failed: %v", err)
	}
}

func TestCorruptedCopyIsSkipped(t *testing.T) {
	ctx := context.Background()
	nodes := startNodes(t, 2)
	s, meta := newTestStorage(t, nodes, 2)
	meta.CreateUser(ctx, "rat", nil)
	u, _ := meta.UserByName(ctx, "rat")
	data := randomData(1000)
	f, _ := s.Upload(ctx, u.ID, "notes.txt", bytes.NewReader(data))

	// Flip bytes in one node's copy.
	filepath.Walk(nodes[0].dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			raw, _ := os.ReadFile(p)
			raw[len(raw)/2] ^= 0xff
			os.WriteFile(p, raw, 0o600)
		}
		return nil
	})
	if got, err := download(t, s, meta, u.ID, f.ID); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("a corrupted copy broke the download instead of falling back: %v", err)
	}
}

func TestDeleteRemovesBlobs(t *testing.T) {
	ctx := context.Background()
	nodes := startNodes(t, 2)
	s, meta := newTestStorage(t, nodes, 2)
	meta.CreateUser(ctx, "rat", nil)
	u, _ := meta.UserByName(ctx, "rat")
	f, _ := s.Upload(ctx, u.ID, "tmp.bin", bytes.NewReader(randomData(5000)))
	if err := s.Delete(ctx, u.ID, f.ID); err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		filepath.Walk(filepath.Join(n.dir, "blobs"), func(p string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() {
				t.Errorf("blob left behind: %s", p)
			}
			return nil
		})
	}
	if _, _, err := meta.File(ctx, u.ID, f.ID); err != ErrNotFound {
		t.Error("file still listed after delete")
	}
}

func TestOtherUsersCantReachFiles(t *testing.T) {
	ctx := context.Background()
	s, meta := newTestStorage(t, startNodes(t, 2), 2)
	meta.CreateUser(ctx, "rat", nil)
	meta.CreateUser(ctx, "mouse", nil)
	rat, _ := meta.UserByName(ctx, "rat")
	mouse, _ := meta.UserByName(ctx, "mouse")
	f, _ := s.Upload(ctx, rat.ID, "diary.txt", bytes.NewReader([]byte("dear diary")))
	if _, err := download(t, s, meta, mouse.ID, f.ID); err == nil {
		t.Error("another account could download the file")
	}
	if err := s.Delete(ctx, mouse.ID, f.ID); err == nil {
		t.Error("another account could delete the file")
	}
}

func TestWrongMasterKeyCantDecrypt(t *testing.T) {
	ctx := context.Background()
	nodes := startNodes(t, 2)
	s, meta := newTestStorage(t, nodes, 2)
	meta.CreateUser(ctx, "rat", nil)
	u, _ := meta.UserByName(ctx, "rat")
	f, _ := s.Upload(ctx, u.ID, "x", bytes.NewReader([]byte("secret")))
	var wrong [32]byte
	rand.Read(wrong[:])
	other, _ := NewStorage(meta, []string{nodes[0].srv.URL, nodes[1].srv.URL}, "node-token", 2, wrong, nil)
	other.CheckHealth(ctx)
	if _, err := download(t, other, meta, u.ID, f.ID); err == nil {
		t.Error("decrypted with the wrong master key (the database alone must not be enough)")
	}
}

func TestUploadWithNoNodesFails(t *testing.T) {
	ctx := context.Background()
	nodes := startNodes(t, 1)
	s, meta := newTestStorage(t, nodes, 2)
	nodes[0].srv.Close()
	s.CheckHealth(ctx)
	meta.CreateUser(ctx, "rat", nil)
	u, _ := meta.UserByName(ctx, "rat")
	if _, err := s.Upload(ctx, u.ID, "x", bytes.NewReader([]byte("data"))); err == nil {
		t.Error("upload succeeded with every storage node down")
	}
	if files, _ := meta.Files(ctx, u.ID); len(files) != 0 {
		t.Error("a failed upload left a file record")
	}
}

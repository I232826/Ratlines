// Package cloud is Ratlines' own small file cloud: accounts and a web
// interface, with file contents spread over the mesh's storage nodes.
//
// Files are cut into chunks; each chunk is encrypted with the file's own
// key and stored on several storage nodes (Replicas, default 2), so any
// one node can be lost. A repair loop notices dead nodes and copies their
// chunks from a surviving copy to another node. Metadata — accounts,
// sessions, files, chunks and which node holds what — lives in MariaDB.
package cloud

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

// User is a cloud account: one per owner in the network (certificates
// only: people sign in by approving on one of their devices).
type User struct {
	ID    int64
	Name  string
	Owner string
}

// File is a stored file.
type File struct {
	ID         int64     `json:"id"`
	UserID     int64     `json:"-"`
	Name       string    `json:"name"`
	Size       int64     `json:"size"`
	Created    time.Time `json:"created"`
	WrappedKey []byte    `json:"-"` // file key, sealed with the server's master key
}

// Chunk is one encrypted piece of a file, named by its hash.
type Chunk struct {
	Index int
	Hash  string
	Size  int // encrypted size
}

var (
	ErrNotFound = errors.New("not found")
	ErrExists   = errors.New("already exists")
)

// Meta stores the cloud's metadata.
type Meta interface {
	// UserForOwner is the owner's account, made (named name) on first use.
	UserForOwner(ctx context.Context, owner, name string) (User, error)
	// LinkOwner ties an existing account (from before certificates) to an
	// owner.
	LinkOwner(ctx context.Context, name, owner string) error

	CreateSession(ctx context.Context, token string, userID int64, expires time.Time) error
	SessionUser(ctx context.Context, token string) (User, error)
	DeleteSession(ctx context.Context, token string) error

	// CreateFile stores a file, its chunks and their placements atomically.
	CreateFile(ctx context.Context, f File, chunks []Chunk, placed map[string][]string) (int64, error)
	Files(ctx context.Context, userID int64) ([]File, error)
	File(ctx context.Context, userID, fileID int64) (File, []Chunk, error)
	// DeleteFile removes a file and returns the chunk hashes it used,
	// with their placements, so the blobs can be removed from the nodes.
	DeleteFile(ctx context.Context, userID, fileID int64) (map[string][]string, error)

	Placements(ctx context.Context, hash string) ([]string, error)
	AllPlacements(ctx context.Context) (map[string][]string, error)
	AddPlacement(ctx context.Context, hash, node string) error
	RemovePlacement(ctx context.Context, hash, node string) error
}

// --- in-memory Meta, for tests

type memMeta struct {
	mu       sync.Mutex
	users    map[string]User
	nextUser int64
	sessions map[string]memSession
	files    map[int64]File
	chunks   map[int64][]Chunk
	placed   map[string]map[string]bool
	nextFile int64
}

type memSession struct {
	user    int64
	expires time.Time
}

// NewMemMeta returns an in-memory Meta (tests and experiments only).
func NewMemMeta() Meta {
	return &memMeta{users: map[string]User{}, sessions: map[string]memSession{}, files: map[int64]File{},
		chunks: map[int64][]Chunk{}, placed: map[string]map[string]bool{}}
}

func (m *memMeta) UserForOwner(_ context.Context, owner, name string) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if u.Owner == owner {
			return u, nil
		}
	}
	base := name
	for i := 2; ; i++ {
		if _, ok := m.users[name]; !ok {
			break
		}
		name = fmt.Sprintf("%s (%d)", base, i)
	}
	m.nextUser++
	u := User{ID: m.nextUser, Name: name, Owner: owner}
	m.users[name] = u
	return u, nil
}

func (m *memMeta) LinkOwner(_ context.Context, name, owner string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[name]
	if !ok {
		return ErrNotFound
	}
	for _, x := range m.users {
		if x.Owner == owner && x.Name != name {
			return ErrExists
		}
	}
	u.Owner = owner
	m.users[name] = u
	return nil
}

func (m *memMeta) CreateSession(_ context.Context, tok string, uid int64, exp time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[tok] = memSession{uid, exp}
	return nil
}

func (m *memMeta) SessionUser(_ context.Context, tok string) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[tok]
	if !ok || time.Now().After(s.expires) {
		return User{}, ErrNotFound
	}
	for _, u := range m.users {
		if u.ID == s.user {
			return u, nil
		}
	}
	return User{}, ErrNotFound
}

func (m *memMeta) DeleteSession(_ context.Context, tok string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, tok)
	return nil
}

func (m *memMeta) CreateFile(_ context.Context, f File, chunks []Chunk, placed map[string][]string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, x := range m.files {
		if x.UserID == f.UserID && x.Name == f.Name {
			return 0, ErrExists
		}
	}
	m.nextFile++
	f.ID = m.nextFile
	m.files[f.ID] = f
	m.chunks[f.ID] = append([]Chunk(nil), chunks...)
	for h, nodes := range placed {
		if m.placed[h] == nil {
			m.placed[h] = map[string]bool{}
		}
		for _, n := range nodes {
			m.placed[h][n] = true
		}
	}
	return f.ID, nil
}

func (m *memMeta) Files(_ context.Context, uid int64) ([]File, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []File
	for _, f := range m.files {
		if f.UserID == uid {
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *memMeta) File(_ context.Context, uid, fid int64) (File, []Chunk, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.files[fid]
	if !ok || f.UserID != uid {
		return File{}, nil, ErrNotFound
	}
	return f, append([]Chunk(nil), m.chunks[fid]...), nil
}

func (m *memMeta) DeleteFile(_ context.Context, uid, fid int64) (map[string][]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.files[fid]
	if !ok || f.UserID != uid {
		return nil, ErrNotFound
	}
	out := map[string][]string{}
	for _, c := range m.chunks[fid] {
		for n := range m.placed[c.Hash] {
			out[c.Hash] = append(out[c.Hash], n)
		}
		delete(m.placed, c.Hash)
	}
	delete(m.files, fid)
	delete(m.chunks, fid)
	return out, nil
}

func (m *memMeta) Placements(_ context.Context, h string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for n := range m.placed[h] {
		out = append(out, n)
	}
	sort.Strings(out)
	return out, nil
}

func (m *memMeta) AllPlacements(_ context.Context) (map[string][]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string][]string{}
	for h, nodes := range m.placed {
		for n := range nodes {
			out[h] = append(out[h], n)
		}
	}
	return out, nil
}

func (m *memMeta) AddPlacement(_ context.Context, h, n string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.placed[h] == nil {
		m.placed[h] = map[string]bool{}
	}
	m.placed[h][n] = true
	return nil
}

func (m *memMeta) RemovePlacement(_ context.Context, h, n string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.placed[h], n)
	return nil
}

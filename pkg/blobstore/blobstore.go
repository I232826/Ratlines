// Package blobstore is what a storage node runs: a content-addressed
// store for the cloud's encrypted chunks.
//
// A blob's name is the SHA-256 of its bytes, checked on write, so a node
// can't be handed a chunk under the wrong name, and the cloud server
// verifies the hash again on every read, so a node that corrupts or swaps
// a chunk is caught. Chunks are encrypted by the cloud server before they
// get here: a storage node never sees file contents or names.
//
//	PUT    /blobs/{sha256}   store (idempotent)
//	GET    /blobs/{sha256}   fetch
//	HEAD   /blobs/{sha256}   exists?
//	DELETE /blobs/{sha256}   remove
//	POST   /prove/{sha256}   body: a hex nonce → hex SHA-256(nonce ‖ blob):
//	                         proof the node still holds the blob
//	GET    /health           {"free": bytes, "blobs": n}
//	PUT    /slots/{key}      a small record signed by key (slots.go)
//	GET    /slots/{key}
//
// Every request needs the shared bearer token the cloud server holds, or,
// on a machine that offers storage itself (NewOffered), a grant.
package blobstore

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
)

// MaxBlob caps one chunk (the cloud server uses 4 MiB plus encryption overhead).
const MaxBlob = 8 << 20

// Store serves blobs from a directory.
type Store struct {
	dir   string
	token string
	// keepFree refuses writes that would leave less than this free.
	keepFree uint64
	// who, when set, decides instead of the token (a machine's own
	// storage offer): the caller's owner, and whether they may use it.
	who func(*http.Request) (string, bool)
	// perOwner is how much one owner may keep (0: no limit of their own).
	perOwner func(owner string) int64
	owners   *owners
	// maxBytes caps what the node keeps (0: the disk); used tracks it.
	maxBytes int64
	used     atomic.Int64
}

// New opens (and creates) dir.
func New(dir, token string) (*Store, error) {
	if token == "" {
		return nil, fmt.Errorf("blobstore: a token is required")
	}
	if err := os.MkdirAll(filepath.Join(dir, "blobs"), 0o700); err != nil {
		return nil, err
	}
	return &Store{dir: dir, token: token, keepFree: 512 << 20}, nil
}

// NewOffered opens dir for a machine that offers storage itself: who
// says whose request it is and whether they may use it; it keeps at most
// maxBytes for everyone (0: the disk) and perOwner for each person.
func NewOffered(dir string, who func(*http.Request) (string, bool), maxBytes int64, perOwner func(string) int64) (*Store, error) {
	if who == nil {
		return nil, fmt.Errorf("blobstore: who may use it?")
	}
	if err := os.MkdirAll(filepath.Join(dir, "blobs"), 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, who: who, perOwner: perOwner, maxBytes: maxBytes, keepFree: 512 << 20, owners: openOwners(dir)}
	n, _ := s.count()
	s.used.Store(n)
	return s, nil
}

// count is the blobs' total size and number.
func (s *Store) count() (int64, int) {
	var b int64
	n := 0
	filepath.WalkDir(filepath.Join(s.dir, "blobs"), func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && !strings.HasPrefix(d.Name(), ".") {
			if info, err := d.Info(); err == nil {
				b += info.Size()
			}
			n++
		}
		return nil
	})
	return b, n
}

// UsedBy is what the node keeps for each owner (machines offering storage
// themselves).
func (s *Store) UsedBy() map[string]int64 {
	if s.owners == nil {
		return nil
	}
	return s.owners.totals()
}

// Used is what the node keeps now.
func (s *Store) Used() int64 { return s.used.Load() }

func (s *Store) path(hash string) string {
	return filepath.Join(s.dir, "blobs", hash[:2], hash)
}

func validHash(h string) bool {
	if len(h) != 64 {
		return false
	}
	_, err := hex.DecodeString(h)
	return err == nil && strings.ToLower(h) == h
}

// Handler serves the API.
func (s *Store) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		caller := ""
		if s.who != nil {
			owner, ok := s.who(r)
			if !ok {
				http.Error(w, "not granted", http.StatusForbidden)
				return
			}
			caller = owner
			r = r.WithContext(withCaller(r.Context(), owner))
		} else if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+s.token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/health" {
			s.health(w)
			return
		}
		if id, ok := strings.CutPrefix(r.URL.Path, "/slots/"); ok {
			s.slot(w, r, id)
			return
		}
		if h, ok := strings.CutPrefix(r.URL.Path, "/prove/"); ok && r.Method == http.MethodPost && validHash(h) {
			s.prove(w, r, h)
			return
		}
		hash, ok := strings.CutPrefix(r.URL.Path, "/blobs/")
		if !ok || !validHash(hash) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		switch r.Method {
		case http.MethodPut:
			s.put(w, r, hash)
		case http.MethodGet, http.MethodHead:
			f, err := os.Open(s.path(hash))
			if err != nil {
				http.Error(w, "no such blob", http.StatusNotFound)
				return
			}
			defer f.Close()
			info, _ := f.Stat()
			w.Header().Set("Content-Length", fmt.Sprint(info.Size()))
			w.Header().Set("Content-Type", "application/octet-stream")
			if r.Method == http.MethodGet {
				io.Copy(w, f)
			}
		case http.MethodDelete:
			if s.owners != nil && !s.owners.mayDelete(hash, caller) {
				http.Error(w, "that piece isn't yours", http.StatusForbidden)
				return
			}
			info, statErr := os.Stat(s.path(hash))
			if err := os.Remove(s.path(hash)); err != nil && !os.IsNotExist(err) {
				http.Error(w, "delete failed", http.StatusInternalServerError)
				return
			}
			if statErr == nil {
				s.used.Add(-info.Size())
				if s.owners != nil {
					s.owners.forget(hash)
				}
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
}

func (s *Store) put(w http.ResponseWriter, r *http.Request, hash string) {
	if _, err := os.Stat(s.path(hash)); err == nil {
		io.Copy(io.Discard, io.LimitReader(r.Body, MaxBlob))
		w.WriteHeader(http.StatusNoContent) // already have it
		return
	}
	if free, err := freeBytes(s.dir); err == nil && free < s.keepFree+MaxBlob {
		http.Error(w, "storage node is full", http.StatusInsufficientStorage)
		return
	}
	need := r.ContentLength
	if need <= 0 || need > MaxBlob {
		need = MaxBlob
	}
	if s.maxBytes > 0 && s.used.Load()+need > s.maxBytes {
		http.Error(w, "storage node is full", http.StatusInsufficientStorage)
		return
	}
	owner := callerOf(r.Context())
	if s.owners != nil && s.perOwner != nil {
		if limit := s.perOwner(owner); limit > 0 && s.owners.usedBy(owner)+need > limit {
			http.Error(w, "your space on this machine is full", http.StatusInsufficientStorage)
			return
		}
	}
	if err := os.MkdirAll(filepath.Dir(s.path(hash)), 0o700); err != nil {
		http.Error(w, "write failed", http.StatusInternalServerError)
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path(hash)), ".incoming-*")
	if err != nil {
		http.Error(w, "write failed", http.StatusInternalServerError)
		return
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r.Body, MaxBlob+1))
	if err == nil {
		err = tmp.Sync()
	}
	tmp.Close()
	if err != nil {
		http.Error(w, "write failed", http.StatusInternalServerError)
		return
	}
	if n > MaxBlob {
		http.Error(w, "blob too large", http.StatusRequestEntityTooLarge)
		return
	}
	if hex.EncodeToString(h.Sum(nil)) != hash {
		http.Error(w, "content doesn't match its hash", http.StatusBadRequest)
		return
	}
	if err := os.Rename(tmp.Name(), s.path(hash)); err != nil {
		http.Error(w, "write failed", http.StatusInternalServerError)
		return
	}
	s.used.Add(n)
	if s.owners != nil {
		s.owners.add(hash, owner, n)
	}
	w.WriteHeader(http.StatusCreated)
}

// Health is what /health reports.
type Health struct {
	Free  uint64 `json:"free"`
	Blobs int    `json:"blobs"`
}

func (s *Store) health(w http.ResponseWriter) {
	free, _ := freeBytes(s.dir)
	_, n := s.count()
	if s.maxBytes > 0 {
		left := uint64(max(0, s.maxBytes-s.used.Load()))
		free = min(free, left)
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(Health{Free: free, Blobs: n})
}

func freeBytes(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}

// prove answers a storage challenge: only a node holding the blob can
// hash it together with a nonce it has never seen.
func (s *Store) prove(w http.ResponseWriter, r *http.Request, hash string) {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 128))
	nonce, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(nonce) < 16 {
		http.Error(w, "nonce: at least 16 bytes, hex", http.StatusBadRequest)
		return
	}
	f, err := os.Open(s.path(hash))
	if err != nil {
		http.Error(w, "no such blob", http.StatusNotFound)
		return
	}
	defer f.Close()
	h := sha256.New()
	h.Write(nonce)
	if _, err := io.Copy(h, f); err != nil {
		http.Error(w, "read failed", http.StatusInternalServerError)
		return
	}
	fmt.Fprint(w, hex.EncodeToString(h.Sum(nil)))
}

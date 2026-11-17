package cloud

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// ChunkSize is how much plaintext goes into one chunk.
const ChunkSize = 4 << 20

// Storage spreads encrypted chunks over storage nodes and keeps
// Replicas copies of each.
type Storage struct {
	meta      Meta
	nodes     []string // base URLs, e.g. http://10.44.0.5:7070
	token     string
	replicas  int
	masterKey [32]byte
	client    *http.Client
	logger    *slog.Logger

	mu     sync.Mutex
	health map[string]nodeHealth
}

type nodeHealth struct {
	up     bool
	free   uint64
	lastOK time.Time
}

// NewStorage sets up chunk storage. masterKey seals each file's key, so
// the metadata database alone can't decrypt anything.
func NewStorage(meta Meta, nodes []string, token string, replicas int, masterKey [32]byte, logger *slog.Logger) (*Storage, error) {
	if len(nodes) == 0 {
		return nil, errors.New("cloud: no storage nodes configured")
	}
	if replicas < 1 {
		replicas = 2
	}
	if logger == nil {
		logger = slog.Default()
	}
	clean := make([]string, len(nodes))
	for i, n := range nodes {
		clean[i] = strings.TrimRight(n, "/")
	}
	return &Storage{meta: meta, nodes: clean, token: token, replicas: replicas, masterKey: masterKey,
		client: &http.Client{Timeout: 60 * time.Second}, logger: logger, health: map[string]nodeHealth{}}, nil
}

// --- node health

// CheckHealth asks every node for /health.
func (s *Storage) CheckHealth(ctx context.Context) {
	var wg sync.WaitGroup
	for _, n := range s.nodes {
		wg.Add(1)
		go func(n string) {
			defer wg.Done()
			var h struct{ Free uint64 }
			err := s.call(ctx, http.MethodGet, n+"/health", nil, func(r io.Reader) error { return json.NewDecoder(r).Decode(&h) })
			s.mu.Lock()
			prev := s.health[n]
			if err == nil {
				s.health[n] = nodeHealth{up: true, free: h.Free, lastOK: time.Now()}
				if !prev.up {
					s.logger.Info("storage node up", "node", n)
				}
			} else {
				prev.up = false
				s.health[n] = prev
				if prev.lastOK.IsZero() || time.Since(prev.lastOK) < 2*time.Minute {
					s.logger.Warn("storage node down", "node", n, "err", err)
				}
			}
			s.mu.Unlock()
		}(n)
	}
	wg.Wait()
}

func (s *Storage) isUp(n string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.health[n].up
}

// pick returns up to k healthy nodes not in exclude, most free space
// first; offset rotates ties so chunks spread across nodes.
func (s *Storage) pick(k int, exclude map[string]bool, offset int) []string {
	s.mu.Lock()
	var cand []string
	for _, n := range s.nodes {
		if s.health[n].up && !exclude[n] {
			cand = append(cand, n)
		}
	}
	free := map[string]uint64{}
	for _, n := range cand {
		free[n] = s.health[n].free / (1 << 30) // compare in GiB so near-equal nodes tie
	}
	s.mu.Unlock()
	if len(cand) == 0 {
		return nil
	}
	rot := offset % len(cand)
	cand = append(cand[rot:], cand[:rot]...)
	sort.SliceStable(cand, func(i, j int) bool { return free[cand[i]] > free[cand[j]] })
	if len(cand) > k {
		cand = cand[:k]
	}
	return cand
}

// NodeStatus is one node's state, for the UI.
type NodeStatus struct {
	URL    string    `json:"url"`
	Up     bool      `json:"up"`
	Free   uint64    `json:"free"`
	LastOK time.Time `json:"last_ok"`
}

// Status reports every node.
func (s *Storage) Status() []NodeStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]NodeStatus, 0, len(s.nodes))
	for _, n := range s.nodes {
		h := s.health[n]
		out = append(out, NodeStatus{URL: n, Up: h.up, Free: h.free, LastOK: h.lastOK})
	}
	return out
}

// --- encryption

func (s *Storage) sealFileKey(fk []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(s.masterKey[:])
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	rand.Read(nonce)
	return aead.Seal(nonce, nonce, fk, []byte("ratlines-cloud-file-key-v1")), nil
}

func (s *Storage) openFileKey(wrapped []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(s.masterKey[:])
	if err != nil {
		return nil, err
	}
	if len(wrapped) < aead.NonceSize() {
		return nil, errors.New("cloud: bad wrapped key")
	}
	return aead.Open(nil, wrapped[:aead.NonceSize()], wrapped[aead.NonceSize():], []byte("ratlines-cloud-file-key-v1"))
}

// chunkAD binds a chunk to its position, so chunks can't be reordered.
func chunkAD(idx int) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, uint64(idx))
	return append([]byte("ratlines-cloud-chunk-v1"), b...)
}

// --- upload / download / delete

// ErrNoNodes means no storage node is reachable.
var ErrNoNodes = errors.New("no storage node is reachable")

// Upload stores r as name for user. Each chunk goes to Replicas
// distinct nodes; if fewer are up, it goes to as many as are (at least
// one) and the repair loop adds the missing copies once nodes return.
func (s *Storage) Upload(ctx context.Context, userID int64, name string, r io.Reader) (File, error) {
	fk := make([]byte, chacha20poly1305.KeySize)
	rand.Read(fk)
	aead, _ := chacha20poly1305.NewX(fk)
	wrapped, err := s.sealFileKey(fk)
	if err != nil {
		return File{}, err
	}

	var chunks []Chunk
	placed := map[string][]string{}
	var written []string // "node hash", for cleanup on failure
	cleanup := func() {
		for _, nh := range written {
			n, h, _ := strings.Cut(nh, " ")
			s.call(context.Background(), http.MethodDelete, n+"/blobs/"+h, nil, nil)
		}
	}
	var size int64
	buf := make([]byte, ChunkSize)
	for idx := 0; ; idx++ {
		n, rerr := io.ReadFull(r, buf)
		if n > 0 {
			size += int64(n)
			nonce := make([]byte, aead.NonceSize())
			rand.Read(nonce)
			ct := aead.Seal(nonce, nonce, buf[:n], chunkAD(idx))
			sum := sha256.Sum256(ct)
			hash := hex.EncodeToString(sum[:])
			nodes := s.pick(s.replicas, nil, idx)
			if len(nodes) == 0 {
				cleanup()
				return File{}, ErrNoNodes
			}
			got := s.putAll(ctx, nodes, hash, ct)
			if len(got) == 0 {
				cleanup()
				return File{}, fmt.Errorf("cloud: no storage node accepted chunk %d", idx)
			}
			for _, g := range got {
				written = append(written, g+" "+hash)
			}
			placed[hash] = got
			chunks = append(chunks, Chunk{Index: idx, Hash: hash, Size: len(ct)})
		}
		if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
			break
		}
		if rerr != nil {
			cleanup()
			return File{}, rerr
		}
	}
	f := File{UserID: userID, Name: name, Size: size, Created: time.Now().UTC(), WrappedKey: wrapped}
	id, err := s.meta.CreateFile(ctx, f, chunks, placed)
	if err != nil {
		cleanup()
		return File{}, err
	}
	f.ID = id
	return f, nil
}

func (s *Storage) putAll(ctx context.Context, nodes []string, hash string, data []byte) []string {
	var mu sync.Mutex
	var ok []string
	var wg sync.WaitGroup
	for _, n := range nodes {
		wg.Add(1)
		go func(n string) {
			defer wg.Done()
			if err := s.call(ctx, http.MethodPut, n+"/blobs/"+hash, data, nil); err != nil {
				s.logger.Warn("chunk write failed", "node", n, "err", err)
				return
			}
			mu.Lock()
			ok = append(ok, n)
			mu.Unlock()
		}(n)
	}
	wg.Wait()
	sort.Strings(ok)
	return ok
}

// fetch gets a chunk from any node holding it, checking its hash.
func (s *Storage) fetch(ctx context.Context, hash string) ([]byte, error) {
	holders, err := s.meta.Placements(ctx, hash)
	if err != nil {
		return nil, err
	}
	sort.SliceStable(holders, func(i, j int) bool { return s.isUp(holders[i]) && !s.isUp(holders[j]) })
	var lastErr error = fmt.Errorf("no copy of chunk %s is recorded", hash[:12])
	for _, n := range holders {
		var data []byte
		err := s.call(ctx, http.MethodGet, n+"/blobs/"+hash, nil, func(r io.Reader) error {
			var err error
			data, err = io.ReadAll(io.LimitReader(r, ChunkSize+1024))
			return err
		})
		if err != nil {
			lastErr = err
			continue
		}
		if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != hash {
			lastErr = fmt.Errorf("node %s returned a corrupted copy", n)
			s.logger.Warn("corrupted chunk copy", "node", n, "chunk", hash[:12])
			continue
		}
		return data, nil
	}
	return nil, lastErr
}

// Download writes a file's plaintext to w.
func (s *Storage) Download(ctx context.Context, f File, chunks []Chunk, w io.Writer) error {
	fk, err := s.openFileKey(f.WrappedKey)
	if err != nil {
		return fmt.Errorf("cloud: can't open the file key (wrong master key?): %w", err)
	}
	aead, _ := chacha20poly1305.NewX(fk)
	for _, c := range chunks {
		ct, err := s.fetch(ctx, c.Hash)
		if err != nil {
			return fmt.Errorf("chunk %d unavailable: %w", c.Index, err)
		}
		if len(ct) < aead.NonceSize() {
			return fmt.Errorf("chunk %d malformed", c.Index)
		}
		plain, err := aead.Open(nil, ct[:aead.NonceSize()], ct[aead.NonceSize():], chunkAD(c.Index))
		if err != nil {
			return fmt.Errorf("chunk %d doesn't decrypt", c.Index)
		}
		if _, err := w.Write(plain); err != nil {
			return err
		}
	}
	return nil
}

// Delete removes a file and its chunks from every node holding them.
func (s *Storage) Delete(ctx context.Context, userID, fileID int64) error {
	placed, err := s.meta.DeleteFile(ctx, userID, fileID)
	if err != nil {
		return err
	}
	for h, nodes := range placed {
		for _, n := range nodes {
			if err := s.call(ctx, http.MethodDelete, n+"/blobs/"+h, nil, nil); err != nil {
				s.logger.Debug("chunk delete failed (node down?); left as garbage", "node", n, "err", err)
			}
		}
	}
	return nil
}

// --- repair

// RepairReport says what a repair pass found and did.
type RepairReport struct {
	Chunks          int // chunks checked
	UnderReplicated int // below Replicas healthy copies before repair
	Copied          int // new copies made
	Lost            int // no healthy copy left anywhere
}

// Repair makes sure every chunk has Replicas copies on healthy nodes,
// copying from a surviving copy where a node has gone away. Copies on
// down nodes aren't deleted from the records: if the node comes back,
// they count again.
func (s *Storage) Repair(ctx context.Context) (RepairReport, error) {
	var rep RepairReport
	all, err := s.meta.AllPlacements(ctx)
	if err != nil {
		return rep, err
	}
	i := 0
	for hash, holders := range all {
		rep.Chunks++
		healthy := map[string]bool{}
		for _, n := range holders {
			if s.isUp(n) {
				healthy[n] = true
			}
		}
		if len(healthy) >= s.replicas {
			continue
		}
		rep.UnderReplicated++
		if len(healthy) == 0 {
			rep.Lost++
			continue
		}
		exclude := map[string]bool{}
		for _, n := range holders {
			exclude[n] = true
		}
		targets := s.pick(s.replicas-len(healthy), exclude, i)
		i++
		if len(targets) == 0 {
			continue
		}
		data, err := s.fetch(ctx, hash)
		if err != nil {
			continue
		}
		for _, n := range s.putAll(ctx, targets, hash, data) {
			if err := s.meta.AddPlacement(ctx, hash, n); err == nil {
				rep.Copied++
			}
		}
	}
	if rep.Copied > 0 || rep.Lost > 0 {
		s.logger.Info("storage repair", "chunks", rep.Chunks, "under_replicated", rep.UnderReplicated, "copied", rep.Copied, "lost", rep.Lost)
	}
	return rep, nil
}

// Run checks node health and repairs on every interval until ctx ends.
func (s *Storage) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	s.CheckHealth(ctx)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.CheckHealth(ctx)
			if _, err := s.Repair(ctx); err != nil {
				s.logger.Warn("storage repair failed", "err", err)
			}
		}
	}
}

// --- HTTP to nodes

func (s *Storage) call(ctx context.Context, method, url string, body []byte, read func(io.Reader) error) error {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return fmt.Errorf("%s %s: %s %s", method, url, resp.Status, strings.TrimSpace(string(msg)))
	}
	if read != nil {
		return read(resp.Body)
	}
	return nil
}

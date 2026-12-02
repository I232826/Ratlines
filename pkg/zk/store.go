package zk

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
	"github.com/I232826/Ratlines/pkg/secretfile"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// SegmentSize is how much plaintext is coded together.
const SegmentSize = 4 << 20

// Store is one owner's encrypted, erasure-coded files on storage nodes.
// Everything secret stays on the device: the key (in Dir) and the
// manifest's address. Nodes hold pieces they can't read.
type Store struct {
	// Nodes are storage nodes' base URLs (blobstore), e.g. http://10.44.0.11:7070.
	Nodes []string
	Token string
	// K data and M parity pieces per segment: any K rebuild it, so up to M
	// nodes may vanish. Defaults 3 and 2.
	K, M int
	Dir  string // holds zk.root (and zk.key, unless Key is given)
	// Key is the identity's cloud key; nil: a key of the store's own in Dir.
	Key  *[32]byte
	HTTP *http.Client

	mu  sync.Mutex
	key [32]byte
	man *Manifest
	// going are the uploads sending their pieces now (without mu held).
	going map[*upload]bool
}

// upload is a file on its way up: it isn't in the list yet, but what
// happens to its folder meanwhile happens to it. Guarded by Store.mu.
type upload struct {
	name string
	gone bool // its folder was deleted: it stops
}

// errGone stops an upload whose folder was deleted meanwhile.
var errGone = errors.New("the folder it was going into was deleted")

// SetNodes replaces the storage nodes (as machines start and stop
// offering storage); pieces already stored keep their own node. It
// reports whether the set changed (then Reconcile).
func (s *Store) SetNodes(nodes []string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := map[string]bool{}
	for _, n := range s.Nodes {
		old[n] = true
	}
	changed := len(old) != len(nodes)
	for _, n := range nodes {
		changed = changed || !old[strings.TrimRight(n, "/")]
	}
	s.Nodes = append([]string(nil), nodes...)
	for i := range s.Nodes {
		s.Nodes[i] = strings.TrimRight(s.Nodes[i], "/")
	}
	return changed
}

// holds asks p's node whether it still has p (a proof with a fresh nonce;
// only whether it can answer counts).
func (s *Store) holds(ctx context.Context, p Piece) bool {
	n := make([]byte, 16)
	rand.Read(n)
	_, err := s.prove(ctx, p.Node, p.Hash, hex.EncodeToString(n))
	return err == nil
}

// Reconcile follows machines that stopped offering storage (their owner
// withdrew it, and their pieces are gone): pieces they held are rebuilt
// on the remaining nodes from the others; a file that can't be rebuilt
// leaves the list. It reports the files dropped.
func (s *Store) Reconcile(ctx context.Context) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.init(); err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, n := range s.Nodes {
		have[n] = true
	}
	var dropped []string
	changed := false
	for name, f := range s.man.Files {
		ok := true
		for si := range f.Segments {
			sg := &f.Segments[si]
			var gone []int
			for pi, p := range sg.Pieces {
				if !have[p.Node] || !s.holds(ctx, p) {
					gone = append(gone, pi)
				}
			}
			if len(gone) == 0 {
				continue
			}
			changed = true
			if len(sg.Pieces)-len(gone) < sg.K {
				ok = false
				break
			}
			if _, err := s.repair(ctx, sg, gone); err != nil {
				ok = false
				break
			}
		}
		if !ok {
			delete(s.man.Files, name)
			s.deletePieces(ctx, f) // what's left of it, on the remaining nodes
			dropped = append(dropped, name)
		}
	}
	if changed {
		return dropped, s.saveManifest(ctx)
	}
	return dropped, nil
}

// Manifest lists the files; it is stored encrypted like everything else.
type Manifest struct {
	Files map[string]*File `json:"files"`
	// Dirs are folders made on their own (they stay while empty).
	Dirs map[string]time.Time `json:"dirs,omitempty"`
}

// File is one stored file.
type File struct {
	Size     int64     `json:"size"`
	Key      []byte    `json:"key"` // the file's own key
	Added    time.Time `json:"added"`
	Segments []Segment `json:"segments"`
}

// Segment is SegmentSize of the file, encrypted and coded into pieces.
type Segment struct {
	CipherLen int     `json:"cipher_len"`
	K         int     `json:"k"`
	Pieces    []Piece `json:"pieces"` // K data, then parity
}

// Piece is one coded piece on one node, with challenges kept back to
// test that the node still has it.
type Piece struct {
	Hash   string  `json:"hash"`
	Node   string  `json:"node"`
	Proofs []Proof `json:"proofs"`
}

// Proof is a challenge and its answer, computed when the piece was made.
type Proof struct {
	Nonce  string `json:"nonce"`
	Answer string `json:"answer"`
}

const proofsPerPiece = 6

func (s *Store) init() error {
	if s.K <= 0 {
		s.K = 3
	}
	if s.M < 0 {
		s.M = 0
	} else if s.M == 0 {
		s.M = 2
	}
	if s.HTTP == nil {
		s.HTTP = &http.Client{Timeout: 60 * time.Second}
	}
	if len(s.Nodes) == 0 {
		return errors.New("zk: no storage nodes")
	}
	for i := range s.Nodes {
		s.Nodes[i] = strings.TrimRight(s.Nodes[i], "/")
	}
	if s.man != nil {
		return nil
	}
	kp := filepath.Join(s.Dir, "zk.key")
	raw, err := secretfile.Read(kp)
	if s.Key != nil {
		raw, err = s.Key[:], nil
	}
	switch {
	case err == nil && len(raw) == 32:
		copy(s.key[:], raw)
	case os.IsNotExist(err):
		rand.Read(s.key[:])
		if err := secretfile.Write(kp, s.key[:], 0o600); err != nil {
			return err
		}
	default:
		return fmt.Errorf("zk: key %s unreadable", kp)
	}
	s.man = &Manifest{Files: map[string]*File{}}
	var r rootRef
	root, err := os.ReadFile(filepath.Join(s.Dir, "zk.root"))
	if err != nil {
		// A key without its file list (restored from a backup): the
		// nodes' slot says where the list is.
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		found, ok := s.findRoot(ctx)
		cancel()
		if !ok {
			return nil // nothing stored yet
		}
		r = found
		b, _ := json.Marshal(r)
		os.WriteFile(filepath.Join(s.Dir, "zk.root"), b, 0o600)
	} else if err := json.Unmarshal(root, &r); err != nil {
		return err
	}
	blob, err := s.fetchAny(context.Background(), r.Hash, r.Nodes)
	if err != nil {
		// Where the list was may be gone (its machines withdrew their
		// storage): the slots on the nodes there are now say where it
		// is; if none of the old places is still a node, it's lost with
		// them, and a new list starts.
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		found, ok := s.findRoot(ctx)
		cancel()
		if ok && found.Hash != r.Hash {
			if blob, err = s.fetchAny(context.Background(), found.Hash, found.Nodes); err == nil {
				r = found
			}
		}
		if err != nil {
			still := false
			for _, n := range r.Nodes {
				still = still || slices.Contains(s.Nodes, n)
			}
			if still {
				s.man = nil
				return fmt.Errorf("zk: manifest: %w", err)
			}
			os.Remove(filepath.Join(s.Dir, "zk.root"))
			return nil // the empty list
		}
	}
	plain, err := open(s.key[:], blob)
	if err != nil {
		s.man = nil
		return fmt.Errorf("zk: manifest doesn't open with this key: %w", err)
	}
	return json.Unmarshal(plain, s.man)
}

// rootRef is where the encrypted manifest lives (kept on the device).
type rootRef struct {
	Hash  string   `json:"hash"`
	Nodes []string `json:"nodes"`
}

// seal encrypts with XChaCha20-Poly1305 (random nonce in front).
func seal(key, plain []byte) []byte {
	a, _ := chacha20poly1305.NewX(key)
	nonce := make([]byte, a.NonceSize(), a.NonceSize()+len(plain)+a.Overhead())
	rand.Read(nonce)
	return a.Seal(nonce, nonce, plain, nil)
}

func open(key, ct []byte) ([]byte, error) {
	a, _ := chacha20poly1305.NewX(key)
	if len(ct) < a.NonceSize() {
		return nil, errors.New("short")
	}
	return a.Open(nil, ct[:a.NonceSize()], ct[a.NonceSize():], nil)
}

func hashOf(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// --- node calls

func (s *Store) req(ctx context.Context, method, url string, body []byte) (*http.Response, error) {
	r, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Authorization", "Bearer "+s.Token)
	return s.HTTP.Do(r)
}

func (s *Store) put(ctx context.Context, node string, b []byte) error {
	resp, err := s.req(ctx, http.MethodPut, node+"/blobs/"+hashOf(b), b)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s: %s", node, resp.Status)
	}
	return nil
}

// fetch gets a piece and checks it is what was stored.
func (s *Store) fetch(ctx context.Context, node, hash string) ([]byte, error) {
	resp, err := s.req(ctx, http.MethodGet, node+"/blobs/"+hash, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", node, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	if hashOf(b) != hash {
		return nil, fmt.Errorf("%s returned a corrupted piece", node)
	}
	return b, nil
}

func (s *Store) fetchAny(ctx context.Context, hash string, nodes []string) ([]byte, error) {
	var last error = errors.New("no nodes")
	for _, n := range nodes {
		b, err := s.fetch(ctx, n, hash)
		if err == nil {
			return b, nil
		}
		last = err
	}
	return nil, last
}

func (s *Store) prove(ctx context.Context, node, hash, nonce string) (string, error) {
	resp, err := s.req(ctx, http.MethodPost, node+"/prove/"+hash, []byte(nonce))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: %s", node, resp.Status)
	}
	return strings.TrimSpace(string(b)), nil
}

func makeProofs(b []byte) []Proof {
	out := make([]Proof, proofsPerPiece)
	for i := range out {
		n := make([]byte, 16)
		rand.Read(n)
		h := sha256.New()
		h.Write(n)
		h.Write(b)
		out[i] = Proof{Nonce: hex.EncodeToString(n), Answer: hex.EncodeToString(h.Sum(nil))}
	}
	return out
}

// --- files

// split pads ct to K equal shards (the length is kept in the segment).
func split(ct []byte, k int) [][]byte {
	n := (len(ct) + k - 1) / k
	if n == 0 {
		n = 1
	}
	padded := make([]byte, n*k)
	copy(padded, ct)
	out := make([][]byte, k)
	for i := range out {
		out[i] = padded[i*n : (i+1)*n]
	}
	return out
}

// place picks a node for each of n pieces: all different when there are
// enough nodes, starting at a rotating offset.
func place(all []string, n, offset int, avoid map[string]bool) []string {
	var nodes []string
	for _, x := range all {
		if !avoid[x] {
			nodes = append(nodes, x)
		}
	}
	if len(nodes) == 0 {
		nodes = all
	}
	out := make([]string, n)
	for i := range out {
		out[i] = nodes[(offset+i)%len(nodes)]
	}
	return out
}

// Put stores r as name (replacing any file of that name). Its pieces go up
// without the lock, so everything else goes on meanwhile; the list is
// locked only to check the name and, once all is up, to add the file.
func (s *Store) Put(ctx context.Context, name string, r io.Reader) error {
	name, err := CleanPath(name)
	if err != nil {
		return err
	}
	s.mu.Lock()
	err = s.init()
	if err == nil {
		if _, ok := s.man.Files[name]; !ok {
			err = s.fits(name)
		}
	}
	if err != nil {
		s.mu.Unlock()
		return err
	}
	u := &upload{name: name}
	if s.going == nil {
		s.going = map[*upload]bool{}
	}
	s.going[u] = true
	nodes, k, m := slices.Clone(s.Nodes), s.K, s.M
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.going, u)
		s.mu.Unlock()
	}()
	f := &File{Key: make([]byte, 32), Added: time.Now().UTC()}
	rand.Read(f.Key)
	// Stopped midway (cancelled, the connection gone): what went up of it
	// comes off the nodes again.
	stopped := func(err error) error {
		s.deletePieces(context.WithoutCancel(ctx), f)
		return err
	}
	buf := make([]byte, SegmentSize)
	for seg := 0; ; seg++ {
		n, err := io.ReadFull(r, buf)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return stopped(err)
		}
		if n > 0 {
			s.mu.Lock()
			gone := u.gone
			s.mu.Unlock()
			if gone {
				return stopped(errGone)
			}
			sg, perr := s.putSegment(ctx, f.Key, seg, buf[:n], nodes, k, m)
			f.Segments = append(f.Segments, sg) // what's up of a failed one comes off too
			if perr != nil {
				return stopped(perr)
			}
			f.Size += int64(n)
		}
		if err != nil {
			break
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Meanwhile its folder may have moved or gone, the name may be taken,
	// the key or the machines may be others.
	if u.gone {
		return stopped(errGone)
	}
	if err := s.init(); err != nil {
		return stopped(err)
	}
	name = u.name
	if _, ok := s.man.Files[name]; !ok {
		if err := s.fits(name); err != nil {
			return stopped(err)
		}
	}
	if err := s.offGone(ctx, f); err != nil {
		return stopped(err)
	}
	old := s.man.Files[name]
	s.man.Files[name] = f
	if err := s.saveManifest(ctx); err != nil {
		if old != nil {
			s.man.Files[name] = old
		} else {
			delete(s.man.Files, name)
		}
		return stopped(err)
	}
	if old != nil {
		s.deletePieces(ctx, old)
	}
	return nil
}

// offGone rebuilds what f has on machines that stopped offering storage
// while it went up (Reconcile saw only the files in the list). Callers
// hold s.mu.
func (s *Store) offGone(ctx context.Context, f *File) error {
	for si := range f.Segments {
		sg := &f.Segments[si]
		var gone []int
		for pi, p := range sg.Pieces {
			if !slices.Contains(s.Nodes, p.Node) {
				gone = append(gone, pi)
			}
		}
		if len(gone) == 0 {
			continue
		}
		if len(sg.Pieces)-len(gone) < sg.K {
			return errors.New("too many storage machines left while it went up")
		}
		if _, err := s.repair(ctx, sg, gone); err != nil {
			return err
		}
	}
	return nil
}

func segAD(seg int) []byte {
	ad := make([]byte, 8)
	binary.BigEndian.PutUint64(ad, uint64(seg))
	return ad
}

// putSegment stores one segment on nodes, k pieces and m parity. It needs no
// lock. On an error the segment holds the pieces that did go up.
func (s *Store) putSegment(ctx context.Context, key []byte, seg int, plain []byte, nodes []string, k, m int) (Segment, error) {
	a, _ := chacha20poly1305.NewX(key)
	nonce := make([]byte, a.NonceSize())
	rand.Read(nonce)
	// The segment number is bound in, so segments can't be reordered.
	ct := a.Seal(nonce, nonce, plain, segAD(seg))
	data := split(ct, k)
	parity, err := Encode(data, m)
	if err != nil {
		return Segment{}, err
	}
	shards := append(data, parity...)
	on := place(nodes, len(shards), seg, nil)
	sg := Segment{CipherLen: len(ct), K: k}
	for i, sh := range shards {
		if err := s.put(ctx, on[i], sh); err != nil {
			return sg, fmt.Errorf("zk: storing a piece: %w", err)
		}
		sg.Pieces = append(sg.Pieces, Piece{Hash: hashOf(sh), Node: on[i], Proofs: makeProofs(sh)})
	}
	return sg, nil
}

// shards fetches a segment's pieces, rebuilding missing ones; it reports
// which pieces were missing or bad.
func (s *Store) shards(ctx context.Context, sg Segment) ([][]byte, []int, error) {
	sh := make([][]byte, len(sg.Pieces))
	var bad []int
	got := 0
	for i, p := range sg.Pieces {
		if got >= sg.K { // enough to rebuild the rest
			break
		}
		b, err := s.fetch(ctx, p.Node, p.Hash)
		if err != nil {
			bad = append(bad, i)
			continue
		}
		sh[i] = b
		got++
	}
	if err := Reconstruct(sh, sg.K); err != nil {
		return nil, bad, err
	}
	return sh, bad, nil
}

func (s *Store) openSegment(key []byte, seg int, sg Segment, sh [][]byte) ([]byte, error) {
	ct := bytes.Join(sh[:sg.K], nil)[:sg.CipherLen]
	a, _ := chacha20poly1305.NewX(key)
	if len(ct) < a.NonceSize() {
		return nil, errors.New("zk: short segment")
	}
	return a.Open(nil, ct[:a.NonceSize()], ct[a.NonceSize():], segAD(seg))
}

// Get writes the file to w.
func (s *Store) Get(ctx context.Context, name string, w io.Writer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.init(); err != nil {
		return err
	}
	f, ok := s.man.Files[name]
	if !ok {
		return fmt.Errorf("zk: no file %q", name)
	}
	for i, sg := range f.Segments {
		sh, _, err := s.shards(ctx, sg)
		if err != nil {
			return err
		}
		plain, err := s.openSegment(f.Key, i, sg, sh)
		if err != nil {
			return fmt.Errorf("zk: segment %d doesn't decrypt: %w", i, err)
		}
		if _, err := w.Write(plain); err != nil {
			return err
		}
	}
	return nil
}

// Entry is a file or folder as listed (Name: its path).
type Entry struct {
	Name  string    `json:"name"`
	Size  int64     `json:"size"` // a folder: all in it
	Added time.Time `json:"added"`
	Dir   bool      `json:"dir,omitempty"`
	Files int       `json:"files,omitempty"` // a folder: how many files in it, all the way down
}

// List lists every file and folder.
func (s *Store) List() ([]Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.init(); err != nil {
		return nil, err
	}
	out := []Entry{}
	dirs := map[string]*Entry{}
	dir := func(p string) *Entry {
		if e := dirs[p]; e != nil {
			return e
		}
		e := &Entry{Name: p, Dir: true, Added: s.man.Dirs[p]}
		dirs[p] = e
		return e
	}
	for p := range s.man.Dirs {
		for d := p; ; d = d[:strings.LastIndex(d, "/")] {
			dir(d)
			if !strings.Contains(d, "/") {
				break
			}
		}
	}
	for n, f := range s.man.Files {
		out = append(out, Entry{Name: n, Size: f.Size, Added: f.Added})
		for d := n; strings.Contains(d, "/"); {
			d = d[:strings.LastIndex(d, "/")]
			e := dir(d)
			e.Size += f.Size
			e.Files++
			if f.Added.After(e.Added) {
				e.Added = f.Added
			}
		}
	}
	for _, e := range dirs {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Delete removes a file and its pieces, or a folder with all in it.
func (s *Store) Delete(ctx context.Context, name string) error {
	name, err := CleanPath(name)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.init(); err != nil {
		return err
	}
	files, dirs := s.snapshot()
	var gone []*File
	goneUnder := "" // a folder: what's still going up into it stops
	if f, ok := s.man.Files[name]; ok {
		delete(s.man.Files, name)
		gone = append(gone, f)
	} else if s.isDir(name) {
		pre := name + "/"
		for n, f := range files {
			if strings.HasPrefix(n, pre) {
				delete(s.man.Files, n)
				gone = append(gone, f)
			}
		}
		for n := range dirs {
			if n == name || strings.HasPrefix(n, pre) {
				delete(s.man.Dirs, n)
			}
		}
		goneUnder = pre
	} else {
		return fmt.Errorf("zk: no file %q", name)
	}
	if err := s.saveManifest(ctx); err != nil {
		s.restore(files, dirs)
		return err
	}
	for u := range s.going {
		if goneUnder != "" && strings.HasPrefix(u.name, goneUnder) {
			u.gone = true
		}
	}
	for _, f := range gone {
		s.deletePieces(ctx, f)
	}
	return nil
}

func (s *Store) deletePieces(ctx context.Context, f *File) {
	for _, sg := range f.Segments {
		for _, p := range sg.Pieces {
			if resp, err := s.req(ctx, http.MethodDelete, p.Node+"/blobs/"+p.Hash, nil); err == nil {
				resp.Body.Close()
			}
		}
	}
}

// saveManifest stores the encrypted manifest on every node it can reach
// and remembers where. Callers hold s.mu.
func (s *Store) saveManifest(ctx context.Context) error {
	raw, err := json.Marshal(s.man)
	if err != nil {
		return err
	}
	ct := seal(s.key[:], raw)
	ref := rootRef{Hash: hashOf(ct)}
	for _, n := range s.Nodes {
		if s.put(ctx, n, ct) == nil {
			ref.Nodes = append(ref.Nodes, n)
		}
	}
	if len(ref.Nodes) < 2 && len(s.Nodes) >= 2 {
		return fmt.Errorf("zk: could store the file list on only %d node(s)", len(ref.Nodes))
	}
	if len(ref.Nodes) == 0 {
		return errors.New("zk: no node took the file list")
	}
	var old rootRef
	if b, err := os.ReadFile(filepath.Join(s.Dir, "zk.root")); err == nil {
		json.Unmarshal(b, &old)
	}
	b, _ := json.Marshal(ref)
	tmp := filepath.Join(s.Dir, "zk.root.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(s.Dir, "zk.root")); err != nil {
		return err
	}
	s.publishRoot(ctx, ref)
	if old.Hash != "" && old.Hash != ref.Hash {
		for _, n := range old.Nodes {
			if resp, err := s.req(ctx, http.MethodDelete, n+"/blobs/"+old.Hash, nil); err == nil {
				resp.Body.Close()
			}
		}
	}
	return nil
}

// --- proofs and repair

// Report is what Check found and did.
type Report struct {
	Pieces   int      `json:"pieces"`
	Proved   int      `json:"proved"`
	Failed   []string `json:"failed,omitempty"` // "file#segment/piece@node: why"
	Repaired int      `json:"repaired"`
	Lost     []string `json:"lost,omitempty"` // files that can't be rebuilt
}

// Check challenges every node for every piece (one kept-back challenge
// each; a piece out of challenges is fetched whole and given new ones),
// and rebuilds failed pieces onto other nodes.
func (s *Store) Check(ctx context.Context) (Report, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var rep Report
	if err := s.init(); err != nil {
		return rep, err
	}
	changed := false
	names := make([]string, 0, len(s.man.Files))
	for n := range s.man.Files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		f := s.man.Files[name]
		for si := range f.Segments {
			sg := &f.Segments[si]
			var failed []int
			for pi := range sg.Pieces {
				p := &sg.Pieces[pi]
				rep.Pieces++
				ok, why := s.challenge(ctx, p)
				changed = true // a challenge was used up (or renewed)
				if ok {
					rep.Proved++
					continue
				}
				failed = append(failed, pi)
				rep.Failed = append(rep.Failed, fmt.Sprintf("%s#%d/%d@%s: %s", name, si, pi, p.Node, why))
			}
			if len(failed) == 0 {
				continue
			}
			n, err := s.repair(ctx, sg, failed)
			rep.Repaired += n
			if err != nil {
				rep.Lost = append(rep.Lost, name)
			}
		}
	}
	if changed {
		if err := s.saveManifest(ctx); err != nil {
			return rep, err
		}
	}
	return rep, nil
}

// challenge tests one piece. Callers hold s.mu.
func (s *Store) challenge(ctx context.Context, p *Piece) (bool, string) {
	if len(p.Proofs) == 0 {
		b, err := s.fetch(ctx, p.Node, p.Hash)
		if err != nil {
			return false, err.Error()
		}
		p.Proofs = makeProofs(b)
		return true, ""
	}
	pr := p.Proofs[0]
	p.Proofs = p.Proofs[1:]
	ans, err := s.prove(ctx, p.Node, p.Hash, pr.Nonce)
	if err != nil {
		return false, err.Error()
	}
	if ans != pr.Answer {
		return false, "wrong proof (the piece is gone or altered)"
	}
	return true, ""
}

// repair rebuilds the failed pieces of a segment and stores them on
// nodes that hold none of its pieces, where possible.
func (s *Store) repair(ctx context.Context, sg *Segment, failed []int) (int, error) {
	sh := make([][]byte, len(sg.Pieces))
	bad := map[int]bool{}
	for _, i := range failed {
		bad[i] = true
	}
	have := 0
	for i, p := range sg.Pieces {
		if bad[i] || have >= sg.K {
			continue
		}
		b, err := s.fetch(ctx, p.Node, p.Hash)
		if err != nil {
			bad[i] = true
			continue
		}
		sh[i] = b
		have++
	}
	if err := Reconstruct(sh, sg.K); err != nil {
		return 0, err
	}
	used := map[string]bool{}
	for i, p := range sg.Pieces {
		if !bad[i] {
			used[p.Node] = true
		}
	}
	fixed := 0
	for i := range sg.Pieces {
		if !bad[i] {
			continue
		}
		var lastErr error
		// Nodes holding none of this segment first; if none of those works,
		// any node (less spread beats a lost piece).
		cands := append(place(s.Nodes, len(s.Nodes), i, used), s.Nodes...)
		for _, n := range cands {
			if n == sg.Pieces[i].Node && len(s.Nodes) > 1 {
				continue // the node that lost it
			}
			if err := s.put(ctx, n, sh[i]); err != nil {
				lastErr = err
				continue
			}
			sg.Pieces[i].Node, sg.Pieces[i].Proofs = n, makeProofs(sh[i])
			used[n] = true
			fixed++
			lastErr = nil
			break
		}
		if lastErr != nil {
			return fixed, lastErr
		}
	}
	return fixed, nil
}

// Package backup saves a device's identity — its state directory's keys,
// certificate and chat replica — so it can be recovered after the disk
// dies, and above all so an owner's signing key can't simply be lost.
//
// Two forms:
//
//   - A passphrase backup: one file, encrypted with a key derived from a
//     passphrase (Argon2id, then XChaCha20-Poly1305).
//   - Shares: the identity split k-of-n with Shamir's secret sharing, for
//     handing to n devices or people. Any k shares recover it, so up to
//     n-k can be lost; fewer than k reveal nothing about it.
//
// Both are text files ("armored"), so they can be printed, copied by hand
// or pasted into a password manager.
package backup

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"ratlines/pkg/secretfile"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// Files are what make up a device's identity in its state directory, in
// the order they matter. Anything else there (the control socket, a
// storage node's chunks) is not identity and isn't backed up.
var Files = []string{
	"signing.key",      // Ed25519: signs requests, gossip, certificates (an owner's is the trust anchor)
	"private.key",      // WireGuard: the mesh identity
	"device.cert",      // the owner-signed binding of the two
	"p2p_host.key",     // libp2p peer ID, decentralized mode
	"listen-port",      // this device's WireGuard port
	"chat.json",        // the chat replica, with this device's wrapped room keys
	"known-peers.json", // where peers were last seen
	"devices.json",     // the device records last heard (decentralized mode)
	"zk.key",           // the key to this device's files in the zero-knowledge cloud
	"zk.root",          // where that cloud's (encrypted) file list is
}

// Bundle is a device identity in transit.
type Bundle struct {
	Version int               `json:"version"`
	Device  string            `json:"device,omitempty"`
	Created time.Time         `json:"created"`
	Files   map[string][]byte `json:"files"`
}

// Collect reads the identity files present in stateDir.
func Collect(stateDir string) (*Bundle, error) {
	b := &Bundle{Version: 1, Created: time.Now().UTC().Truncate(time.Second), Files: map[string][]byte{}}
	for _, name := range Files {
		// Key files are read unsealed (the backup is protected its own way).
		raw, err := secretfile.Read(filepath.Join(stateDir, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		b.Files[name] = raw
	}
	if b.Files["signing.key"] == nil && b.Files["private.key"] == nil {
		return nil, fmt.Errorf("no identity in %s (neither signing.key nor private.key)", stateDir)
	}
	if c := b.Files["device.cert"]; c != nil {
		var cert struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(c, &cert) == nil {
			b.Device = cert.Name
		}
	}
	return b, nil
}

// Names lists the bundle's files in Files order.
func (b *Bundle) Names() []string {
	var out []string
	for _, n := range Files {
		if _, ok := b.Files[n]; ok {
			out = append(out, n)
		}
	}
	return out
}

// ErrExists is returned by Restore when stateDir already holds an
// identity and overwrite is false.
var ErrExists = errors.New("this state directory already has an identity")

// Restore writes the bundle into stateDir (0600 files in a 0700 dir).
// It refuses to replace an existing identity unless overwrite is set.
func (b *Bundle) Restore(stateDir string, overwrite bool) error {
	for name := range b.Files {
		if !known(name) {
			return fmt.Errorf("backup holds an unexpected file %q", name)
		}
	}
	if !overwrite {
		for _, n := range []string{"signing.key", "private.key"} {
			if _, err := os.Stat(filepath.Join(stateDir, n)); err == nil {
				return fmt.Errorf("%w (%s)", ErrExists, filepath.Join(stateDir, n))
			}
		}
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	for _, name := range b.Names() {
		path := filepath.Join(stateDir, name)
		tmp := path + ".recover"
		if err := os.WriteFile(tmp, b.Files[name], 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmp, path); err != nil {
			os.Remove(tmp)
			return err
		}
	}
	return nil
}

func known(name string) bool {
	for _, n := range Files {
		if n == name {
			return true
		}
	}
	return false
}

// --- armor

const (
	magic     = "RLB1"
	kindPass  = 'P'
	kindShare = 'S'
	armorHead = "-----BEGIN RATLINES BACKUP-----"
	armorTail = "-----END RATLINES BACKUP-----"
)

// armor wraps payload as text. The headers are for people reading the
// file; nothing trusts them (the payload carries everything).
func armor(headers [][2]string, payload []byte) []byte {
	var buf bytes.Buffer
	buf.WriteString(armorHead + "\n")
	for _, h := range headers {
		fmt.Fprintf(&buf, "%s: %s\n", h[0], h[1])
	}
	buf.WriteString("\n")
	enc := base64.StdEncoding.EncodeToString(payload)
	for len(enc) > 64 {
		buf.WriteString(enc[:64] + "\n")
		enc = enc[64:]
	}
	buf.WriteString(enc + "\n" + armorTail + "\n")
	return buf.Bytes()
}

func dearmor(text []byte) ([]byte, error) {
	s := string(text)
	i := strings.Index(s, armorHead)
	j := strings.Index(s, armorTail)
	if i < 0 || j < i {
		return nil, errors.New("not a Ratlines backup")
	}
	body := s[i+len(armorHead) : j]
	if k := strings.Index(body, "\n\n"); k >= 0 {
		body = body[k+2:]
	}
	payload, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(body), ""))
	if err != nil || len(payload) < len(magic)+1 || string(payload[:len(magic)]) != magic {
		return nil, errors.New("damaged Ratlines backup")
	}
	return payload, nil
}

func headers(b *Bundle, kind string) [][2]string {
	h := [][2]string{{"Kind", kind}}
	if b.Device != "" {
		h = append(h, [2]string{"Device", b.Device})
	}
	return append(h, [2]string{"Created", b.Created.Format(time.RFC3339)})
}

// --- passphrase backups

// Argon2id cost: 64 MiB, 3 passes. A few hundred ms on a laptop, still
// fine on a phone, expensive to guess at.
const (
	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 4
)

// MinPassphrase is the shortest passphrase Seal accepts.
const MinPassphrase = 10

// Seal encrypts b with passphrase.
func Seal(b *Bundle, passphrase []byte) ([]byte, error) {
	if len([]rune(string(passphrase))) < MinPassphrase {
		return nil, fmt.Errorf("the passphrase needs at least %d characters", MinPassphrase)
	}
	plain, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	hdr := make([]byte, 0, 64)
	hdr = append(hdr, magic...)
	hdr = append(hdr, kindPass)
	hdr = binary.BigEndian.AppendUint32(hdr, argonTime)
	hdr = binary.BigEndian.AppendUint32(hdr, argonMemory)
	hdr = append(hdr, argonThreads)
	salt := make([]byte, 16)
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	hdr = append(hdr, salt...)
	hdr = append(hdr, nonce...)
	key := argon2.IDKey(passphrase, salt, argonTime, argonMemory, argonThreads, chacha20poly1305.KeySize)
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	return armor(headers(b, "passphrase"), aead.Seal(hdr, nonce, plain, hdr)), nil
}

// ErrPassphrase means the passphrase was wrong (or the file was altered).
var ErrPassphrase = errors.New("wrong passphrase, or the backup was altered")

func openSealed(payload, passphrase []byte) (*Bundle, error) {
	const hdrLen = len(magic) + 1 + 4 + 4 + 1 + 16 + chacha20poly1305.NonceSizeX
	if len(payload) < hdrLen {
		return nil, errors.New("damaged Ratlines backup")
	}
	p := payload[len(magic)+1:]
	t, m, threads := binary.BigEndian.Uint32(p), binary.BigEndian.Uint32(p[4:]), p[8]
	// Refuse silly costs from a tampered file rather than allocating them.
	if t == 0 || t > 64 || m < 8*1024 || m > 4*1024*1024 || threads == 0 {
		return nil, errors.New("damaged Ratlines backup (key derivation settings)")
	}
	salt, nonce := p[9:25], p[25:25+chacha20poly1305.NonceSizeX]
	key := argon2.IDKey(passphrase, salt, t, m, threads, chacha20poly1305.KeySize)
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, nonce, payload[hdrLen:], payload[:hdrLen])
	if err != nil {
		return nil, ErrPassphrase
	}
	defer clear(plain)
	return decode(plain)
}

func decode(plain []byte) (*Bundle, error) {
	var b Bundle
	if err := json.Unmarshal(plain, &b); err != nil || b.Version != 1 || b.Files == nil {
		return nil, errors.New("the backup's contents aren't readable")
	}
	return &b, nil
}

// --- shares

// Split cuts b into n shares, any k of which recover it.
func Split(b *Bundle, k, n int) ([][]byte, error) {
	plain, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	ys, err := split(plain, k, n)
	if err != nil {
		return nil, err
	}
	set := make([]byte, 8)
	if _, err := rand.Read(set); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(plain)
	out := make([][]byte, n)
	for i, y := range ys {
		p := make([]byte, 0, len(magic)+1+8+3+32+len(y))
		p = append(p, magic...)
		p = append(p, kindShare)
		p = append(p, set...)
		p = append(p, byte(k), byte(n), byte(i+1))
		p = append(p, sum[:]...)
		p = append(p, y...)
		h := headers(b, fmt.Sprintf("share %d of %d (any %d recover it)", i+1, n, k))
		h = append(h, [2]string{"Set", fmt.Sprintf("%x", set)})
		out[i] = armor(h, p)
		clear(y)
	}
	return out, nil
}

type share struct {
	set     [8]byte
	k, n, x byte
	sum     [32]byte
	y       []byte
}

func parseShare(payload []byte) (share, error) {
	var s share
	const hdr = len(magic) + 1 + 8 + 3 + 32
	if len(payload) <= hdr {
		return s, errors.New("damaged share")
	}
	p := payload[len(magic)+1:]
	copy(s.set[:], p)
	s.k, s.n, s.x = p[8], p[9], p[10]
	copy(s.sum[:], p[11:43])
	s.y = p[43:]
	if s.k < 2 || s.n < s.k || s.x == 0 || s.x > s.n {
		return s, errors.New("damaged share")
	}
	return s, nil
}

// Kind tells what a backup file is: "passphrase" or "share".
func Kind(file []byte) (string, error) {
	p, err := dearmor(file)
	if err != nil {
		return "", err
	}
	switch p[len(magic)] {
	case kindPass:
		return "passphrase", nil
	case kindShare:
		return "share", nil
	}
	return "", errors.New("unknown kind of Ratlines backup")
}

// Open recovers a bundle from either one passphrase backup (passphrase
// is called to get the passphrase) or enough shares of one set.
func Open(files [][]byte, passphrase func() ([]byte, error)) (*Bundle, error) {
	if len(files) == 0 {
		return nil, errors.New("no backup given")
	}
	var shares []share
	for _, f := range files {
		p, err := dearmor(f)
		if err != nil {
			return nil, err
		}
		switch p[len(magic)] {
		case kindPass:
			if len(files) != 1 {
				return nil, errors.New("give one passphrase backup, or only shares")
			}
			pass, err := passphrase()
			if err != nil {
				return nil, err
			}
			defer clear(pass)
			return openSealed(p, pass)
		case kindShare:
			s, err := parseShare(p)
			if err != nil {
				return nil, err
			}
			shares = append(shares, s)
		default:
			return nil, errors.New("unknown kind of Ratlines backup")
		}
	}
	first := shares[0]
	xs, ys := []byte{}, [][]byte{}
	seen := map[byte]bool{}
	for _, s := range shares {
		if s.set != first.set {
			return nil, errors.New("these shares come from different backups")
		}
		if seen[s.x] {
			continue // the same share twice: harmless, ignore it
		}
		seen[s.x] = true
		xs, ys = append(xs, s.x), append(ys, s.y)
	}
	if len(xs) < int(first.k) {
		have := make([]int, 0, len(xs))
		for _, x := range xs {
			have = append(have, int(x))
		}
		sort.Ints(have)
		return nil, fmt.Errorf("need %d different shares of this backup, have %d (%v)", first.k, len(xs), have)
	}
	// Any k of them should do. If a combination doesn't check out, one of
	// its shares is damaged; with spares, try the other combinations.
	var b *Bundle
	tries := 0
	eachSubset(len(xs), int(first.k), func(idx []int) bool {
		if tries++; tries > 5000 {
			return false
		}
		sx, sy := make([]byte, len(idx)), make([][]byte, len(idx))
		for i, j := range idx {
			sx[i], sy[i] = xs[j], ys[j]
		}
		plain, err := combine(sx, sy)
		if err != nil {
			return true
		}
		defer clear(plain)
		sum := sha256.Sum256(plain)
		if subtle.ConstantTimeCompare(sum[:], first.sum[:]) != 1 {
			return true
		}
		b, err = decode(plain)
		return err != nil
	})
	if b == nil {
		return nil, errors.New("the shares don't fit together (one is damaged or altered); bring another")
	}
	return b, nil
}

// eachSubset calls f with every k-element subset of 0..n-1 (as sorted
// indexes) until f returns false.
func eachSubset(n, k int, f func([]int) bool) {
	idx := make([]int, k)
	for i := range idx {
		idx[i] = i
	}
	for {
		if !f(append([]int(nil), idx...)) {
			return
		}
		i := k - 1
		for i >= 0 && idx[i] == n-k+i {
			i--
		}
		if i < 0 {
			return
		}
		idx[i]++
		for j := i + 1; j < k; j++ {
			idx[j] = idx[j-1] + 1
		}
	}
}

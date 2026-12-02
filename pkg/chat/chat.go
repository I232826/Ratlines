// Package chat is the replicated chat state for decentralized mode: a
// conflict-free set of signed operations that every node merges by
// union, so any two nodes holding the same operations show the same
// chat, whatever order the operations arrived in.
//
// Three kinds of operation, each signed by the device that made it:
//
//   - msg:  a message. Immutable; its ID is prefixed with the author's
//     device name, so no device can overwrite another's message.
//   - del:  a tombstone for a message. Delete wins over the message.
//   - room: a room's settings (description, read/post/manage role lists,
//     deleted). Last writer wins, by timestamp, ties broken by signature.
//
// Validation on arrival only checks things that cannot change with
// arrival order: the signature chain (owner -> device cert -> op), that
// the author is the cert holder, and the author's certified capabilities.
// Room lists and revocation are applied when building a view, so they
// never make two replicas disagree about which operations they hold.
package chat

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/roles"
)

// DefaultRoom always exists and cannot be deleted.
const DefaultRoom = "ask-the-network"

// Limits keep a single malicious-but-certified device from bloating
// every replica.
const (
	MaxBodyLen  = 4000
	MaxNameLen  = 64
	MaxDescLen  = 200
	MaxEntries  = 100000
	maxRoleList = 32
)

// Kind is the type of an operation.
type Kind string

const (
	KindMessage Kind = "msg"
	KindDelete  Kind = "del"
	KindRoom    Kind = "room"
	// KindKey introduces a room key (one epoch), wrapped for each reader.
	KindKey Kind = "key"
	// KindGrant wraps an existing room key for one more reader.
	KindGrant Kind = "grant"
)

// RoomConfig is a room's settings. Empty role lists mean "no extra
// restriction" beyond channel access and capabilities.
type RoomConfig struct {
	Description string   `json:"description,omitempty"`
	Read        []string `json:"read,omitempty"`
	Post        []string `json:"post,omitempty"`
	Manage      []string `json:"manage,omitempty"`
	Deleted     bool     `json:"deleted,omitempty"`
}

// Op is the signed payload of one chat operation.
type Op struct {
	Kind   Kind        `json:"kind"`
	ID     string      `json:"id"` // msg: "<author>/<random>"; del: target message ID; room: room name
	Room   string      `json:"room"`
	Author string      `json:"author"`
	Body   string      `json:"body,omitempty"`
	At     int64       `json:"at"` // unix milliseconds, author's clock
	Config *RoomConfig `json:"config,omitempty"`

	// Encrypted messages carry Cipher (sealed with room key KeyID)
	// instead of Body.
	Cipher string `json:"cipher,omitempty"`
	KeyID  string `json:"key_id,omitempty"`
	// key ops: the epoch and the key wrapped per reader (WireGuard
	// public key -> wrap). grant ops: KeyID, Recipient and Wrapped.
	Epoch     int               `json:"epoch,omitempty"`
	Wraps     map[string]string `json:"wraps,omitempty"`
	Recipient string            `json:"recipient,omitempty"`
	Wrapped   string            `json:"wrapped,omitempty"`
}

// Key identifies the slot an operation occupies in the set.
func (o Op) Key() string { return string(o.Kind) + ":" + o.ID }

// NewMessageID returns a fresh message ID owned by author.
func NewMessageID(author string) string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return author + "/" + hex.EncodeToString(b[:])
}

// Entry is a stored operation with the signed record proving it.
type Entry struct {
	Op     Op
	Signed cert.SignedRecord
}

// Sign wraps an operation as a signed record from this device.
func Sign(op Op, deviceCert cert.Certificate, signer *cert.SigningIdentity) (cert.SignedRecord, error) {
	raw, err := json.Marshal(op)
	if err != nil {
		return cert.SignedRecord{}, err
	}
	return cert.SignRecord(raw, deviceCert, signer)
}

// Validator holds what an operation is checked against: the locally
// configured trust anchors and role policy (never taken from the network).
type Validator struct {
	Anchors cert.TrustAnchors
	Policy  roles.Policy
	// NoDelete takes messages and keys only: nobody deletes another's, or
	// changes the room.
	NoDelete bool
}

// Check verifies a signed operation and returns it parsed. It checks
// only order-independent facts; see the package comment.
func (v Validator) Check(sr cert.SignedRecord) (Op, error) {
	if err := sr.VerifyRecord(v.Anchors); err != nil {
		return Op{}, err
	}
	var op Op
	if err := json.Unmarshal(sr.Record, &op); err != nil {
		return Op{}, fmt.Errorf("chat: bad op: %w", err)
	}
	if op.Author != sr.Cert.Name {
		return Op{}, fmt.Errorf("chat: op author %q is not the signer %q", op.Author, sr.Cert.Name)
	}
	if err := validName(op.Room); err != nil {
		return Op{}, err
	}
	g := v.Policy.Resolve(sr.Cert.Roles)

	if v.NoDelete && (op.Kind == KindDelete || op.Kind == KindRoom) {
		return op, fmt.Errorf("chat: that isn't taken here")
	}
	switch op.Kind {
	case KindMessage:
		if !strings.HasPrefix(op.ID, op.Author+"/") || len(op.ID) > MaxNameLen+40 {
			return Op{}, fmt.Errorf("chat: message ID %q is not owned by %q", op.ID, op.Author)
		}
		switch {
		case op.Cipher != "":
			if op.Body != "" || !validKeyID(op.KeyID) || len(op.Cipher) > maxCipherLen {
				return Op{}, fmt.Errorf("chat: malformed encrypted message")
			}
		case op.Body == "" || len(op.Body) > MaxBodyLen || !utf8.ValidString(op.Body):
			return Op{}, fmt.Errorf("chat: message body empty, too long or not UTF-8")
		}
		if !g.Has(roles.CapChatPost) || !g.CanAccessChannel(op.Room) {
			return Op{}, fmt.Errorf("chat: %q may not post in %q", op.Author, op.Room)
		}
	case KindDelete:
		if op.ID == "" || len(op.ID) > MaxNameLen+40 {
			return Op{}, fmt.Errorf("chat: bad delete target")
		}
		if !g.Has(roles.CapChatManage) || !g.CanAccessChannel(op.Room) {
			return Op{}, fmt.Errorf("chat: %q may not delete in %q", op.Author, op.Room)
		}
	case KindRoom:
		if op.ID != op.Room || op.Config == nil {
			return Op{}, fmt.Errorf("chat: malformed room op")
		}
		c := op.Config
		if len(c.Description) > MaxDescLen || len(c.Read) > maxRoleList || len(c.Post) > maxRoleList || len(c.Manage) > maxRoleList {
			return Op{}, fmt.Errorf("chat: room settings too large")
		}
		if c.Deleted && op.Room == DefaultRoom {
			return Op{}, fmt.Errorf("chat: the default room cannot be deleted")
		}
		if !g.Has(roles.CapAdmin) {
			return Op{}, fmt.Errorf("chat: %q may not change room settings", op.Author)
		}
	case KindKey:
		if !validKeyID(op.ID) || op.Epoch < 1 || len(op.Wraps) == 0 || len(op.Wraps) > maxWraps {
			return Op{}, fmt.Errorf("chat: malformed room key")
		}
		for recipient, w := range op.Wraps {
			if _, err := wgtypes.ParseKey(recipient); err != nil || len(w) > maxWrapLen {
				return Op{}, fmt.Errorf("chat: malformed key wrap")
			}
		}
		if !g.Has(roles.CapChatPost) || !g.CanAccessChannel(op.Room) {
			return Op{}, fmt.Errorf("chat: %q may not key %q", op.Author, op.Room)
		}
	case KindGrant:
		if !validKeyID(op.KeyID) || op.ID != op.KeyID+":"+op.Recipient || len(op.Wrapped) > maxWrapLen {
			return Op{}, fmt.Errorf("chat: malformed key grant")
		}
		if _, err := wgtypes.ParseKey(op.Recipient); err != nil {
			return Op{}, fmt.Errorf("chat: malformed key grant")
		}
		if !g.Has(roles.CapChatPost) || !g.CanAccessChannel(op.Room) {
			return Op{}, fmt.Errorf("chat: %q may not grant keys for %q", op.Author, op.Room)
		}
	default:
		return Op{}, fmt.Errorf("chat: unknown op kind %q", op.Kind)
	}
	return op, nil
}

const (
	maxWraps     = 256
	maxWrapLen   = 120
	maxCipherLen = (MaxBodyLen + 64) * 4 / 3
)

func validKeyID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func validName(name string) error {
	if name == "" || len(name) > MaxNameLen {
		return fmt.Errorf("chat: room name must be 1-%d characters", MaxNameLen)
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return fmt.Errorf("chat: room name %q: use a-z, 0-9, - _ .", name)
		}
	}
	return nil
}

// Store is one node's replica.
type Store struct {
	v    Validator
	path string // "" = memory only

	mu      sync.RWMutex
	entries map[string]Entry

	// keyring: this device's WireGuard private key, and room keys it
	// has unwrapped, by key ID.
	self *wgtypes.Key
	keys map[string]RoomKey
}

// SetIdentity gives the store this device's WireGuard private key, so it
// can open room keys wrapped for it (and so read encrypted messages).
func (s *Store) SetIdentity(priv wgtypes.Key) {
	s.mu.Lock()
	s.self = &priv
	s.keys = map[string]RoomKey{}
	s.mu.Unlock()
}

// NewStore opens a replica, loading path if it exists. Entries on disk
// are re-validated, so a tampered file can't inject anything.
func NewStore(v Validator, path string) (*Store, error) {
	s := &Store{v: v, path: path, entries: make(map[string]Entry)}
	if path == "" {
		return s, nil
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("chat: read store: %w", err)
	}
	var saved []cert.SignedRecord
	if err := json.Unmarshal(raw, &saved); err != nil {
		return nil, fmt.Errorf("chat: parse store %s: %w", path, err)
	}
	for _, sr := range saved {
		if op, err := v.Check(sr); err == nil {
			s.merge(op, sr)
		}
	}
	return s, nil
}

// Add validates and merges a signed operation. It reports whether the
// replica changed.
func (s *Store) Add(sr cert.SignedRecord) (bool, error) {
	op, err := s.v.Check(sr)
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	if _, exists := s.entries[op.Key()]; !exists && len(s.entries) >= MaxEntries {
		s.mu.Unlock()
		return false, fmt.Errorf("chat: store is full")
	}
	changed := s.merge(op, sr)
	s.mu.Unlock()
	if changed {
		if err := s.save(); err != nil {
			return true, err
		}
	}
	return changed, nil
}

// AddAll merges a batch (e.g. from a sync) and saves once. Invalid ops
// are skipped and counted, not fatal: one bad entry from a peer must not
// block the rest.
func (s *Store) AddAll(batch []cert.SignedRecord) (added, rejected int, err error) {
	s.mu.Lock()
	for _, sr := range batch {
		op, cerr := s.v.Check(sr)
		if cerr != nil {
			rejected++
			continue
		}
		if _, exists := s.entries[op.Key()]; !exists && len(s.entries) >= MaxEntries {
			rejected++
			continue
		}
		if s.merge(op, sr) {
			added++
		}
	}
	s.mu.Unlock()
	if added > 0 {
		err = s.save()
	}
	return added, rejected, err
}

// merge applies the CRDT rule for one slot. Caller holds the lock (or
// owns s exclusively).
func (s *Store) merge(op Op, sr cert.SignedRecord) bool {
	key := op.Key()
	cur, exists := s.entries[key]
	if exists && !wins(op, sr, cur) {
		return false
	}
	s.entries[key] = Entry{Op: op, Signed: sr}
	return true
}

// wins reports whether (op, sr) replaces cur in the same slot. Messages
// and deletes are immutable; two different ops claiming one slot (only
// possible from one author, since IDs are author-prefixed) resolve to the
// smaller signature, so every replica picks the same one. Room settings
// are last-writer-wins.
func wins(op Op, sr cert.SignedRecord, cur Entry) bool {
	if sr.Signature == cur.Signed.Signature {
		return false
	}
	if op.Kind == KindRoom && op.At != cur.Op.At {
		return op.At > cur.Op.At
	}
	if op.Kind == KindRoom {
		return sr.Signature > cur.Signed.Signature
	}
	return sr.Signature < cur.Signed.Signature
}

func (s *Store) save() error {
	if s.path == "" {
		return nil
	}
	s.mu.RLock()
	out := make([]cert.SignedRecord, 0, len(s.entries))
	for _, e := range s.entries {
		out = append(out, e.Signed)
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Signature < out[j].Signature })
	raw, err := json.Marshal(out)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("chat: save: %w", err)
	}
	return os.Rename(tmp, s.path)
}

// Fingerprints maps each slot to the signature currently in it. Two
// replicas hold the same op for a slot exactly when these match.
func (s *Store) Fingerprints(keep func(Entry) bool) map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]string, len(s.entries))
	for k, e := range s.entries {
		if keep == nil || keep(e) {
			out[k] = e.Signed.Signature
		}
	}
	return out
}

// Missing returns the signed ops a peer with fingerprints theirs lacks
// or holds a different version of, among those keep allows.
func (s *Store) Missing(theirs map[string]string, keep func(Entry) bool) []cert.SignedRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []cert.SignedRecord
	for k, e := range s.entries {
		if theirs[k] == e.Signed.Signature {
			continue
		}
		if keep == nil || keep(e) {
			out = append(out, e.Signed)
		}
	}
	return out
}

// Len is the number of slots held.
func (s *Store) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.entries)
}

// ---------------------------------------------------------------------
// Views

// Viewer is whoever a view is built for.
type Viewer struct {
	Roles  []string
	Grants roles.Grants
}

// ViewerFor resolves a device's certified roles against the policy.
func ViewerFor(policy roles.Policy, certRoles []string) Viewer {
	return Viewer{Roles: certRoles, Grants: policy.Resolve(certRoles)}
}

func (v Viewer) admin() bool { return v.Grants.Has(roles.CapAdmin) }

func rolesAllowed(allowed, have []string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, a := range allowed {
		for _, h := range have {
			if a == h {
				return true
			}
		}
	}
	return false
}

// Room is a room as a viewer sees it.
type Room struct {
	Name         string     `json:"name"`
	Config       RoomConfig `json:"config"`
	MessageCount int        `json:"message_count"`
}

// Message is a visible message.
type Message struct {
	ID     string `json:"id"`
	Room   string `json:"room"`
	Author string `json:"author"` // the device
	// Owner is whose device it was, as its certificate said when it wrote.
	Owner  cert.Owner `json:"owner,omitzero"`
	Body   string     `json:"body"`
	SentAt time.Time  `json:"sent_at"`
	// Encrypted says the message was end-to-end encrypted; Unreadable
	// that this device doesn't hold its key (yet).
	Encrypted  bool `json:"encrypted,omitempty"`
	Unreadable bool `json:"unreadable,omitempty"`
}

// Revoked reports whether a device's WireGuard key has been revoked.
type Revoked func(publicKey string) bool

// roomConfigs returns the current settings of every known room. Caller
// holds the read lock.
func (s *Store) roomConfigs() map[string]RoomConfig {
	out := map[string]RoomConfig{DefaultRoom: {Description: "Ask questions, get answers from the network"}}
	for _, e := range s.entries {
		if e.Op.Kind == KindRoom {
			c := *e.Op.Config
			if e.Op.Room == DefaultRoom {
				c.Deleted = false
			}
			out[e.Op.Room] = c
		}
	}
	return out
}

// CanRead reports whether viewer may read room under its current settings.
func (s *Store) CanRead(v Viewer, room string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return canRead(v, room, s.roomConfigs())
}

func canRead(v Viewer, room string, cfgs map[string]RoomConfig) bool {
	if v.admin() {
		return true
	}
	c := cfgs[room] // unknown room: no extra restriction yet
	return v.Grants.CanAccessChannel(room) && rolesAllowed(c.Read, v.Roles)
}

// SyncFilter returns the predicate selecting which ops may be sent to a
// peer: everything in rooms the peer may read (an admin peer gets all).
func (s *Store) SyncFilter(peer Viewer) func(Entry) bool {
	s.mu.RLock()
	cfgs := s.roomConfigs()
	s.mu.RUnlock()
	return func(e Entry) bool { return canRead(peer, e.Op.Room, cfgs) }
}

// Rooms lists the rooms viewer may read, with visible message counts.
func (s *Store) Rooms(v Viewer, revoked Revoked) []Room {
	s.mu.Lock() // visible() may cache unwrapped keys
	defer s.mu.Unlock()
	cfgs := s.roomConfigs()
	var out []Room
	for name, c := range cfgs {
		if c.Deleted || !canRead(v, name, cfgs) {
			continue
		}
		out = append(out, Room{Name: name, Config: c, MessageCount: len(s.visible(name, cfgs, revoked))})
	}
	sort.Slice(out, func(i, j int) bool {
		if (out[i].Name == DefaultRoom) != (out[j].Name == DefaultRoom) {
			return out[i].Name == DefaultRoom
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// Messages returns room's visible messages, oldest first, or false if
// viewer may not read it.
func (s *Store) Messages(v Viewer, room string, revoked Revoked) ([]Message, bool) {
	s.mu.Lock() // visible() may cache unwrapped keys
	defer s.mu.Unlock()
	cfgs := s.roomConfigs()
	c, known := cfgs[room]
	if !known || c.Deleted || !canRead(v, room, cfgs) {
		return nil, false
	}
	return s.visible(room, cfgs, revoked), true
}

// visible applies the read-time rules: the author must (still) be
// allowed to post here and not be revoked, and the message must not have
// been deleted by someone allowed to manage the room. Caller holds the
// write lock (decryption caches unwrapped keys).
func (s *Store) visible(room string, cfgs map[string]RoomConfig, revoked Revoked) []Message {
	c := cfgs[room]
	deleted := map[string]bool{}
	for _, e := range s.entries {
		if e.Op.Kind == KindDelete && e.Op.Room == room &&
			rolesAllowed(c.Manage, e.Signed.Cert.Roles) && !isRevoked(revoked, e.Signed.Cert.PublicKey) {
			deleted[e.Op.ID] = true
		}
	}
	out := []Message{}
	for _, e := range s.entries {
		if e.Op.Kind != KindMessage || e.Op.Room != room || deleted[e.Op.ID] {
			continue
		}
		if !rolesAllowed(c.Post, e.Signed.Cert.Roles) || isRevoked(revoked, e.Signed.Cert.PublicKey) {
			continue
		}
		m := Message{ID: e.Op.ID, Room: room, Author: e.Op.Author, Owner: cert.Owner{ID: e.Signed.Cert.Owner, Name: e.Signed.Cert.OwnerName}, Body: e.Op.Body, SentAt: time.UnixMilli(e.Op.At).UTC()}
		if e.Op.Cipher != "" {
			m.Encrypted = true
			if k, ok := s.openKeyLocked(e.Op.KeyID); ok {
				if body, err := OpenMessage(e.Op, k); err == nil {
					m.Body = body
				} else {
					m.Unreadable = true
				}
			} else {
				m.Unreadable = true
			}
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].SentAt.Equal(out[j].SentAt) {
			return out[i].SentAt.Before(out[j].SentAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func isRevoked(r Revoked, key string) bool { return r != nil && r(key) }

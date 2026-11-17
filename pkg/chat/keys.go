package chat

import (
	"crypto/rand"
	"encoding/hex"
	"sort"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Member is a device the local node knows of, for deciding who should
// hold a room's key.
type Member struct {
	Name   string
	Key    wgtypes.Key // WireGuard public key (keys are wrapped to it)
	Roles  []string    // certified roles
	CutOff bool        // revoked or quarantined
}

// openKeyLocked returns room key keyID if a key or grant op wraps it for
// this device. Caller holds the write lock (it fills the cache).
func (s *Store) openKeyLocked(keyID string) (RoomKey, bool) {
	if s.self == nil {
		return RoomKey{}, false
	}
	if k, ok := s.keys[keyID]; ok {
		return k, true
	}
	me := s.self.PublicKey().String()
	var wraps []string
	if e, ok := s.entries[string(KindKey)+":"+keyID]; ok {
		if w := e.Op.Wraps[me]; w != "" {
			wraps = append(wraps, w)
		}
	}
	if e, ok := s.entries[string(KindGrant)+":"+keyID+":"+me]; ok {
		wraps = append(wraps, e.Op.Wrapped)
	}
	for _, w := range wraps {
		if k, err := UnwrapKey(w, *s.self); err == nil {
			s.keys[keyID] = k
			return k, true
		}
	}
	return RoomKey{}, false
}

// holders returns who a room key was given to: its wraps plus grants.
// Caller holds the lock.
func (s *Store) holdersLocked(key Op) map[string]bool {
	out := make(map[string]bool, len(key.Wraps))
	for r := range key.Wraps {
		out[r] = true
	}
	for _, e := range s.entries {
		if e.Op.Kind == KindGrant && e.Op.KeyID == key.ID {
			out[e.Op.Recipient] = true
		}
	}
	return out
}

// roomKeysLocked returns the room's key ops, newest epoch first (ties:
// smallest ID first, so every replica picks the same "current" key).
func (s *Store) roomKeysLocked(room string) []Op {
	var out []Op
	for _, e := range s.entries {
		if e.Op.Kind == KindKey && e.Op.Room == room {
			out = append(out, e.Op)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Epoch != out[j].Epoch {
			return out[i].Epoch > out[j].Epoch
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// PlanKeys works out what must be published so room's readers hold the
// right key, and returns the key to encrypt with (when post is true).
//
//   - If there is no current key this device can open, or someone who
//     held it has since been cut off or lost read access, a new epoch's
//     key is made for exactly the current readers: from then on, the
//     removed member can't read new messages. (Only a known member being
//     cut off or losing access counts — a device that's merely offline
//     still holds the key.)
//   - Otherwise every reader who doesn't yet hold the room's keys is
//     granted them, so new members can read the history.
//
// The returned ops are unsigned; the caller signs and publishes them,
// key ops before the message that uses them. Without post, no new key
// is made (only grants).
func (s *Store) PlanKeys(room string, self Member, members []Member, revoked Revoked, post bool) (pre []Op, keyID string, key RoomKey, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.self == nil {
		return nil, "", key, nil // no identity: plaintext
	}
	cfgs := s.roomConfigs()
	isReader := func(m Member) bool {
		if m.CutOff || isRevoked(revoked, m.Key.String()) {
			return false
		}
		return canRead(ViewerFor(s.v.Policy, m.Roles), room, cfgs)
	}
	known := map[string]Member{self.Key.String(): self}
	readers := map[string]Member{self.Key.String(): self}
	for _, m := range members {
		known[m.Key.String()] = m
		if isReader(m) {
			readers[m.Key.String()] = m
		}
	}

	keys := s.roomKeysLocked(room)
	var cur *Op
	var curKey RoomKey
	for i := range keys {
		if k, ok := s.openKeyLocked(keys[i].ID); ok {
			cur, curKey = &keys[i], k
			break
		}
	}

	rotate := cur == nil
	if cur != nil {
		for holder := range s.holdersLocked(*cur) {
			m, isKnown := known[holder]
			if isRevoked(revoked, holder) || isKnown && !isReader(m) {
				rotate = true
				break
			}
		}
	}

	if rotate {
		if !post {
			return nil, "", key, nil
		}
		k, err := NewRoomKey()
		if err != nil {
			return nil, "", key, err
		}
		epoch := 1
		if len(keys) > 0 {
			epoch = keys[0].Epoch + 1
		}
		op := Op{Kind: KindKey, ID: newKeyID(), Room: room, Epoch: epoch, Wraps: map[string]string{}}
		for pub, m := range readers {
			w, err := WrapKey(k, m.Key)
			if err != nil {
				return nil, "", key, err
			}
			op.Wraps[pub] = w
			if len(op.Wraps) == maxWraps {
				break
			}
		}
		s.keys[op.ID] = k
		return []Op{op}, op.ID, k, nil
	}

	// Grant every key we hold to readers who lack it (history included).
	for _, ko := range keys {
		k, ok := s.openKeyLocked(ko.ID)
		if !ok {
			continue
		}
		have := s.holdersLocked(ko)
		for pub, m := range readers {
			if have[pub] {
				continue
			}
			w, err := WrapKey(k, m.Key)
			if err != nil {
				return nil, "", key, err
			}
			pre = append(pre, Op{Kind: KindGrant, ID: ko.ID + ":" + pub, Room: room, KeyID: ko.ID, Recipient: pub, Wrapped: w})
		}
	}
	return pre, cur.ID, curKey, nil
}

// KnownRooms lists every room this replica has key ops or messages for.
func (s *Store) KnownRooms() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := map[string]bool{DefaultRoom: true}
	for _, e := range s.entries {
		seen[e.Op.Room] = true
	}
	out := make([]string, 0, len(seen))
	for r := range seen {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

func newKeyID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// selfMember is a convenience for callers holding a device cert.
func SelfMember(name string, priv wgtypes.Key, certRoles []string) Member {
	return Member{Name: name, Key: priv.PublicKey(), Roles: certRoles}
}

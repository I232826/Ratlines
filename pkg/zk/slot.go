package zk

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/hkdf"

	"github.com/I232826/Ratlines/pkg/blobstore"
)

// The file list's address also goes into a signed slot on every node
// (blobstore/slots.go), under a key derived from zk.key: so the key alone
// finds the files again, as after restoring a backup, when zk.root is
// gone with the device. The slot's contents are sealed with zk.key, so a
// node learns nothing from it.

func (s *Store) slotKey() ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	io.ReadFull(hkdf.New(sha256.New, s.key[:], nil, []byte("ratlines-zk-root-slot")), seed)
	return ed25519.NewKeyFromSeed(seed)
}

func (s *Store) slotURL(node string, priv ed25519.PrivateKey) string {
	return node + "/slots/" + hex.EncodeToString(priv.Public().(ed25519.PublicKey))
}

// publishRoot puts ref in the slot on every node it can. It reports how
// many took it, and whether one refused it: it holds a list just as new or
// newer, another device's.
func (s *Store) publishRoot(ctx context.Context, ref rootRef) (took int, conflict bool) {
	priv := s.slotKey()
	pub := priv.Public().(ed25519.PublicKey)
	raw, _ := json.Marshal(rootRef{Hash: ref.Hash, Nodes: ref.Nodes})
	sl := blobstore.Slot{Seq: ref.Seq, Data: seal(s.key[:], raw)}
	sl.Sig = ed25519.Sign(priv, blobstore.SlotMessage(pub, sl.Seq, sl.Data))
	body, _ := json.Marshal(sl)
	for _, node := range s.sortedNodes() {
		resp, err := s.req(ctx, http.MethodPut, s.slotURL(node, priv), body)
		if err != nil {
			continue
		}
		resp.Body.Close()
		switch {
		case resp.StatusCode < 300:
			took++
		case resp.StatusCode == http.StatusConflict:
			return took, true
		}
	}
	return took, false
}

// slotAt reads one machine's slot: what it holds, whether it's a valid
// one, and whether the machine answered at all.
func (s *Store) slotAt(ctx context.Context, url string, priv ed25519.PrivateKey, key [32]byte) (seen slotSeen, ok, said bool) {
	resp, err := s.req(ctx, http.MethodGet, url, nil)
	if err != nil {
		return seen, false, false
	}
	defer resp.Body.Close()
	var sl blobstore.Slot
	err = json.NewDecoder(io.LimitReader(resp.Body, 3*blobstore.MaxSlot)).Decode(&sl)
	if err != nil || resp.StatusCode != http.StatusOK || sl.Verify(priv.Public().(ed25519.PublicKey)) != nil {
		return seen, false, true
	}
	seen.seq = sl.Seq
	if len(sl.Data) == 0 {
		seen.empty = true
		return seen, true, true
	}
	plain, err := open(key[:], sl.Data)
	if err != nil || json.Unmarshal(plain, &seen.ref) != nil || seen.ref.Hash == "" {
		return seen, false, true
	}
	seen.ref.Seq = sl.Seq
	return seen, true, true
}

// Rekey moves the store to newKey (a new cloud key, after a device that
// had the old one was lost): the file list is encrypted anew and stored,
// the old copy deleted, and the old key's slot emptied, so the old key
// finds nothing any more. The files' own keys are inside the list, so
// they're protected with it; their pieces stay as they are.
func (s *Store) Rekey(ctx context.Context, newKey *[32]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.fresh(ctx); err != nil {
		return err
	}
	old, oldKey := s.key, s.Key
	oldPriv := s.slotKey()
	s.key = *newKey
	s.Key = newKey
	if err := s.saveManifest(ctx); err != nil {
		s.key, s.Key = old, oldKey
		return err
	}
	// The old slot: a newer, empty record, signed with the old slot key.
	pub := oldPriv.Public().(ed25519.PublicKey)
	sl := blobstore.Slot{Seq: max(uint64(time.Now().UnixNano()), s.root.Seq), Data: []byte{}}
	sl.Sig = ed25519.Sign(oldPriv, blobstore.SlotMessage(pub, sl.Seq, sl.Data))
	body, _ := json.Marshal(sl)
	for _, node := range s.Nodes {
		if resp, err := s.req(ctx, http.MethodPut, s.slotURL(node, oldPriv), body); err == nil {
			resp.Body.Close()
		}
	}
	return nil
}

// SetKey switches to key; the file list is found again with it.
func (s *Store) SetKey(key *[32]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Key, s.key, s.man, s.root, s.litter = key, *key, nil, rootRef{}, nil
	os.Remove(filepath.Join(s.Dir, "zk.root")) // the new key's slot says where the list is
}

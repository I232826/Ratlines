package zk

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"golang.org/x/crypto/hkdf"

	"ratlines/pkg/blobstore"
)

// The file list's address also goes into a signed slot on every node
// (blobstore/slots.go), under a key derived from zk.key: so the key alone
// finds the files again, as after recovery by guardians, when zk.root is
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

// publishRoot puts ref in the slot on every node it can (best effort: the
// device keeps zk.root itself). It reports how many took it.
func (s *Store) publishRoot(ctx context.Context, ref rootRef) int {
	priv := s.slotKey()
	pub := priv.Public().(ed25519.PublicKey)
	raw, _ := json.Marshal(ref)
	sl := blobstore.Slot{Seq: uint64(time.Now().UnixNano()), Data: seal(s.key[:], raw)}
	sl.Sig = ed25519.Sign(priv, blobstore.SlotMessage(pub, sl.Seq, sl.Data))
	body, _ := json.Marshal(sl)
	n := 0
	for _, node := range s.Nodes {
		if resp, err := s.req(ctx, http.MethodPut, s.slotURL(node, priv), body); err == nil {
			if resp.StatusCode < 300 {
				n++
			}
			resp.Body.Close()
		}
	}
	return n
}

// findRoot asks every node for the slot and takes the newest valid record.
func (s *Store) findRoot(ctx context.Context) (rootRef, bool) {
	priv := s.slotKey()
	pub := priv.Public().(ed25519.PublicKey)
	var best blobstore.Slot
	for _, node := range s.Nodes {
		resp, err := s.req(ctx, http.MethodGet, s.slotURL(node, priv), nil)
		if err != nil {
			continue
		}
		var sl blobstore.Slot
		err = json.NewDecoder(io.LimitReader(resp.Body, 3*blobstore.MaxSlot)).Decode(&sl)
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK || sl.Verify(pub) != nil {
			continue
		}
		if sl.Seq > best.Seq {
			best = sl
		}
	}
	if best.Seq == 0 {
		return rootRef{}, false
	}
	plain, err := open(s.key[:], best.Data)
	var ref rootRef
	if err != nil || json.Unmarshal(plain, &ref) != nil || ref.Hash == "" {
		return rootRef{}, false
	}
	return ref, true
}

package blobstore

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
)

// Slots are the one changing thing a node keeps: a small record under a
// public key, replaced only by a newer one signed with that key. The
// zero-knowledge cloud keeps where its (encrypted) file list is in one, so
// the list is found again from the key alone (after recovery by guardians).
// A node can withhold a slot or serve an older one, not forge one; clients
// ask every node and take the newest.
//
//	PUT /slots/{ed25519 public key, hex}   {"seq": n, "data": "...", "sig": "..."}
//	GET /slots/{key}

// Slot is a signed record.
type Slot struct {
	Seq  uint64 `json:"seq"`
	Data []byte `json:"data"`
	Sig  []byte `json:"sig"`
}

// MaxSlot caps a slot's data.
const MaxSlot = 4096

// SlotMessage is what a slot's key signs.
func SlotMessage(key []byte, seq uint64, data []byte) []byte {
	m := append([]byte("ratlines-slot\x00"), key...)
	m = binary.BigEndian.AppendUint64(m, seq)
	return append(m, data...)
}

// Verify checks the slot's signature for key.
func (sl Slot) Verify(key []byte) error {
	if len(key) != ed25519.PublicKeySize || len(sl.Data) > MaxSlot || !ed25519.Verify(key, SlotMessage(key, sl.Seq, sl.Data), sl.Sig) {
		return errors.New("blobstore: slot signature invalid")
	}
	return nil
}

var slotMu sync.Mutex

func (s *Store) slot(w http.ResponseWriter, r *http.Request, id string) {
	key, err := hex.DecodeString(id)
	if err != nil || len(key) != ed25519.PublicKeySize {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	p := filepath.Join(s.dir, "slots", id)
	switch r.Method {
	case http.MethodGet:
		b, err := os.ReadFile(p)
		if err != nil {
			http.Error(w, "no such slot", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(b)
	case http.MethodPut:
		var sl Slot
		if json.NewDecoder(io.LimitReader(r.Body, 3*MaxSlot)).Decode(&sl) != nil || sl.Verify(key) != nil {
			http.Error(w, "bad or unsigned slot", http.StatusBadRequest)
			return
		}
		slotMu.Lock()
		defer slotMu.Unlock()
		if b, err := os.ReadFile(p); err == nil {
			var old Slot
			if json.Unmarshal(b, &old) == nil && old.Seq >= sl.Seq {
				http.Error(w, "the slot holds a newer record", http.StatusConflict)
				return
			}
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			http.Error(w, "store failed", http.StatusInternalServerError)
			return
		}
		b, _ := json.Marshal(sl)
		tmp := p + ".tmp"
		if os.WriteFile(tmp, b, 0o600) != nil || os.Rename(tmp, p) != nil {
			http.Error(w, "store failed", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

package agent

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/I232826/Ratlines/pkg/agentapi"
	"github.com/I232826/Ratlines/pkg/chat"
	"github.com/I232826/Ratlines/pkg/p2p"
)

// Inventory is the network's list of things: devices, parts, cables,
// whatever people enter, whether they run Ratlines or not. Nothing reports
// to it by itself. Everyone in the network reads it and enters things;
// each changes and removes their own. It's a replica on every device, like
// chat (entries are signed, encrypted to the network's devices, and merge
// in whatever order they come).
type Inventory struct {
	store       *chat.Store
	sync        *p2p.ChatSync
	self        chat.Viewer
	owner, name string
}

// InventoryItem is one thing.
type InventoryItem struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Kind  string `json:"kind,omitempty"`
	Whose string `json:"whose,omitempty"`
	Where string `json:"where,omitempty"`
	// Status: "in use", "spare", "lent", "broken".
	Status string `json:"status,omitempty"`
	LentTo string `json:"lent_to,omitempty"`
	Notes  string `json:"notes,omitempty"`
	// Machine is the Ratlines machine it is, if someone said so.
	Machine string `json:"machine,omitempty"`
	Gone    bool   `json:"gone,omitempty"`

	// Who entered it, and when it was last changed.
	By      string `json:"by,omitempty"`
	Mine    bool   `json:"mine,omitempty"`
	Updated int64  `json:"updated,omitempty"`
}

var inventoryStatus = map[string]bool{"": true, "in use": true, "spare": true, "lent": true, "broken": true}

const inventoryRoom = chat.DefaultRoom

// List is everything in it.
func (v *Inventory) List() (any, error) {
	return v.items()
}

func (v *Inventory) items() ([]InventoryItem, error) {
	// Things stay listed when the device that entered them is gone.
	msgs, ok := v.store.Messages(v.self, inventoryRoom, nil)
	if !ok {
		return nil, errors.New("this device doesn't see the inventory")
	}
	newest := map[string]InventoryItem{}
	for _, m := range msgs {
		var it InventoryItem
		if m.Owner.ID == "" || json.Unmarshal([]byte(m.Body), &it) != nil || it.ID == "" || it.Name == "" && !it.Gone || !inventoryStatus[it.Status] {
			continue
		}
		// A person's entries are theirs alone, whoever names the same ID.
		key, at := m.Owner.ID+"\x00"+it.ID, m.SentAt.UnixMilli()
		if old, have := newest[key]; have && old.Updated > at {
			continue
		}
		it.By, it.Mine, it.Updated = m.Owner.String(), m.Owner.ID == v.owner, at
		newest[key] = it
	}
	out := []InventoryItem{}
	for _, it := range newest {
		if !it.Gone {
			out = append(out, it)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name)
		if a != b {
			return a < b
		}
		return out[i].By+out[i].ID < out[j].By+out[j].ID
	})
	return out, nil
}

func (v *Inventory) post(it InventoryItem) error {
	it.By, it.Mine, it.Updated = "", false, 0
	raw, err := json.Marshal(it)
	if err != nil {
		return err
	}
	if len(raw) > chat.MaxBodyLen {
		return errors.New("that's too long")
	}
	at := time.Now().UnixMilli()
	if l, err := v.items(); err == nil {
		for _, old := range l { // after what it changes, whatever the clocks say
			if old.Mine && old.ID == it.ID && old.Updated >= at {
				at = old.Updated + 1
			}
		}
	}
	_, err = v.sync.Publish(chat.Op{Kind: chat.KindMessage, ID: chat.NewMessageID(v.sync.Name()), Room: inventoryRoom, Body: string(raw), At: at})
	return err
}

// Put enters a thing (no ID), or changes one of this owner's.
func (v *Inventory) Put(raw json.RawMessage) (any, error) {
	var it InventoryItem
	if json.Unmarshal(raw, &it) != nil {
		return nil, errors.New("that can't be read")
	}
	it.Gone = false
	for _, f := range []*string{&it.Name, &it.Kind, &it.Whose, &it.Where, &it.Status, &it.LentTo, &it.Notes, &it.Machine} {
		*f = strings.TrimSpace(*f)
		if utf8.RuneCountInString(*f) > 1000 {
			return nil, errors.New("that's too long")
		}
	}
	switch {
	case v.owner == "":
		return nil, errors.New("this device has no owner to enter it for")
	case it.Name == "":
		return nil, errors.New("what is it?")
	case !inventoryStatus[it.Status]:
		return nil, errors.New("in use, spare, lent or broken")
	}
	if it.Status != "lent" {
		it.LentTo = ""
	}
	if it.ID == "" {
		it.ID = chat.NewMessageID(v.sync.Name())
		it.ID = it.ID[strings.LastIndex(it.ID, "/")+1:]
		if it.Whose == "" {
			it.Whose = v.name
		}
	} else if err := v.mine(it.ID); err != nil {
		return nil, err
	}
	if err := v.post(it); err != nil {
		return nil, err
	}
	return map[string]string{"id": it.ID}, nil
}

func (v *Inventory) mine(id string) error {
	l, err := v.items()
	if err != nil {
		return err
	}
	for _, it := range l {
		if it.ID == id && it.Mine {
			return nil
		}
	}
	return errors.New("only who entered it changes it")
}

// Remove takes one of this owner's things off the list.
func (v *Inventory) Remove(id string) error {
	if err := v.mine(id); err != nil {
		return err
	}
	return v.post(InventoryItem{ID: id, Gone: true})
}

var _ agentapi.InventoryControl = (*Inventory)(nil)

package agent

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/chat"
	"github.com/I232826/Ratlines/pkg/roles"
)

// entries of people merge on every device; each changes only their own.
func TestInventoryMerge(t *testing.T) {
	key := func() *cert.SigningIdentity { k, _ := cert.NewSigningIdentity(); return k }
	root := key()
	ta, _ := cert.NewTrustAnchors([]string{root.PublicKeyHex()})
	pol := roles.Policy{Roles: []roles.Role{{Name: "member", Capabilities: []roles.Capability{roles.CapChatPost}, Channels: []string{"*"}}}}
	type dev struct {
		c cert.Certificate
		k *cert.SigningIdentity
	}
	person := func(name string, device ...string) (out []dev) {
		ok := key()
		oc, err := cert.SignOwnerCert(cert.Owner{ID: cert.UserOwnerID(ok), Name: name}, ok.PublicKeyHex(), []string{"member"}, time.Time{}, root)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range device {
			k := key()
			c, err := cert.SignDeviceCert(d, "wg-"+d, k.PublicKeyHex(), []string{"member"}, time.Time{}, oc, ok)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, dev{c, k})
		}
		return out
	}
	a, b := person("rafe", "pc", "phone"), person("bea", "laptop")
	store, err := chat.NewStore(chat.Validator{Anchors: ta, Policy: pol, NoDelete: true}, filepath.Join(t.TempDir(), "i.json"))
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UnixMilli()
	put := func(d dev, it InventoryItem, when int64) error {
		raw, _ := json.Marshal(it)
		sr, err := chat.Sign(chat.Op{Kind: chat.KindMessage, ID: chat.NewMessageID(d.c.Name), Room: inventoryRoom, Author: d.c.Name, Body: string(raw), At: when}, d.c, d.k)
		if err != nil {
			t.Fatal(err)
		}
		_, err = store.Add(sr)
		return err
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(put(a[1], InventoryItem{ID: "1", Name: "cable box, sorted", Status: "spare"}, at+10)) // changed on the phone
	must(put(a[0], InventoryItem{ID: "1", Name: "cable box"}, at))                             // heard of later
	must(put(b[0], InventoryItem{ID: "1", Name: "bea's drill", Status: "lent", LentTo: "cem"}, at))
	must(put(b[0], InventoryItem{ID: "1", Gone: true}, at-5)) // older than it
	must(put(a[0], InventoryItem{ID: "2", Name: "old phone"}, at))
	must(put(a[0], InventoryItem{ID: "2", Gone: true}, at+1))
	must(put(a[0], InventoryItem{ID: "3", Name: "x", Status: "on fire"}, at))                                         // not a status
	must(put(a[0], InventoryItem{ID: "4", Name: "s4 active", Status: "broken"}, at))                                  // an older entry
	must(put(b[0], InventoryItem{ID: "5", Name: "surface", Condition: "smoking", Tasks: []string{"try fedora"}}, at)) // not a condition
	v := &Inventory{store: store, self: chat.ViewerFor(pol, []string{"member"}), owner: a[0].c.Owner}
	l, err := v.items()
	must(err)
	if len(l) != 4 || l[0].Name != "bea's drill" || l[0].Mine || l[1].Name != "cable box, sorted" || !l[1].Mine {
		t.Fatal(l)
	}
	if s4 := l[2]; s4.Name != "s4 active" || s4.Status != "" || s4.Condition != "broken" {
		t.Fatal("broken is a condition now:", s4)
	}
	if sf := l[3]; sf.Condition != "" || len(sf.Tasks) != 1 {
		t.Fatal(sf)
	}
	if v.mine("2") == nil || v.mine("1") != nil {
		t.Fatal("whose is whose")
	}
	// Nobody deletes another's entry, or changes the list itself.
	for _, op := range []chat.Op{{Kind: chat.KindDelete, ID: "laptop/x", Room: inventoryRoom, Author: "pc", At: at},
		{Kind: chat.KindRoom, ID: inventoryRoom, Room: inventoryRoom, Author: "pc", At: at, Config: &chat.RoomConfig{Deleted: true}}} {
		sr, _ := chat.Sign(op, a[0].c, a[0].k)
		if _, err := store.Add(sr); err == nil {
			t.Fatal(op.Kind, "was taken")
		}
	}
}

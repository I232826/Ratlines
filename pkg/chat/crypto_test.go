package chat

import (
	"encoding/json"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/I232826/ratlines/pkg/cert"
	"github.com/I232826/ratlines/pkg/roles"
)

func TestKeyWrapRoundTrip(t *testing.T) {
	k, _ := NewRoomKey()
	alice, _ := wgtypes.GeneratePrivateKey()
	bob, _ := wgtypes.GeneratePrivateKey()
	w, err := WrapKey(k, alice.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := UnwrapKey(w, alice); err != nil || got != k {
		t.Fatalf("alice can't open her wrap: %v", err)
	}
	if _, err := UnwrapKey(w, bob); err == nil {
		t.Error("bob opened a wrap made for alice")
	}
}

func TestSealedMessageIsBoundToItsContext(t *testing.T) {
	k, _ := NewRoomKey()
	op := Op{Kind: KindMessage, ID: "pc/1", Room: "ops", Author: "pc", At: 42, KeyID: strings.Repeat("a", 32)}
	if err := SealMessage(&op, k, "secret plans"); err != nil {
		t.Fatal(err)
	}
	if op.Body != "" || strings.Contains(op.Cipher, "secret") {
		t.Fatal("plaintext left in the op")
	}
	if body, err := OpenMessage(op, k); err != nil || body != "secret plans" {
		t.Fatalf("open: %q %v", body, err)
	}
	for _, tamper := range []func(*Op){
		func(o *Op) { o.Room = "general" },
		func(o *Op) { o.Author = "srv" },
		func(o *Op) { o.At = 43 },
		func(o *Op) { o.ID = "pc/2" },
	} {
		moved := op
		tamper(&moved)
		if _, err := OpenMessage(moved, k); err == nil {
			t.Errorf("ciphertext still opened after changing its context: %+v", moved)
		}
	}
}

// --- store-level tests with real WireGuard identities

type cdev struct {
	name   string
	priv   wgtypes.Key
	cert   cert.Certificate
	signer *cert.SigningIdentity
	store  *Store
}

type cnet struct {
	t     *testing.T
	owner *cert.SigningIdentity
	v     Validator
	devs  map[string]*cdev
	at    int64
}

func newCNet(t *testing.T, names map[string]string) *cnet {
	t.Helper()
	owner, _ := cert.NewSigningIdentity()
	anchors, _ := cert.NewTrustAnchors([]string{owner.PublicKeyHex()})
	n := &cnet{t: t, owner: owner, v: Validator{Anchors: anchors, Policy: roles.DefaultPolicy()}, devs: map[string]*cdev{}, at: 1_700_000_000_000}
	for name, role := range names {
		n.add(name, role, owner)
	}
	return n
}

func (n *cnet) add(name, role string, owner *cert.SigningIdentity) *cdev {
	priv, _ := wgtypes.GeneratePrivateKey()
	sig, _ := cert.NewSigningIdentity()
	c, err := cert.SignCertificate(name, priv.PublicKey().String(), sig.PublicKeyHex(), []string{role}, time.Time{}, owner)
	if err != nil {
		n.t.Fatal(err)
	}
	st, _ := NewStore(n.v, filepath.Join(n.t.TempDir(), "chat.json"))
	st.SetIdentity(priv)
	d := &cdev{name, priv, c, sig, st}
	n.devs[name] = d
	return d
}

func (n *cnet) members(skip ...string) []Member {
	var out []Member
	for _, d := range n.devs {
		if contains(skip, d.name) {
			continue
		}
		out = append(out, Member{Name: d.name, Key: d.priv.PublicKey(), Roles: d.cert.Roles})
	}
	return out
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// post is what ChatSync.Publish does for a message: plan keys, publish
// them, seal, publish the message. It returns every signed op.
func (n *cnet) post(author, room, body string, members []Member, revoked Revoked) []cert.SignedRecord {
	n.t.Helper()
	d := n.devs[author]
	self := Member{Name: author, Key: d.priv.PublicKey(), Roles: d.cert.Roles}
	pre, keyID, key, err := d.store.PlanKeys(room, self, members, revoked, true)
	if err != nil {
		n.t.Fatal(err)
	}
	var out []cert.SignedRecord
	for _, op := range pre {
		out = append(out, n.sign(d, op))
	}
	n.at += 1000
	msg := Op{Kind: KindMessage, ID: NewMessageID(author), Room: room, Author: author, At: n.at, KeyID: keyID}
	if err := SealMessage(&msg, key, body); err != nil {
		n.t.Fatal(err)
	}
	out = append(out, n.sign(d, msg))
	return out
}

func (n *cnet) sign(d *cdev, op Op) cert.SignedRecord {
	op.Author = d.name
	if op.At == 0 {
		n.at += 1000
		op.At = n.at
	}
	sr, err := Sign(op, d.cert, d.signer)
	if err != nil {
		n.t.Fatal(err)
	}
	if _, err := d.store.Add(sr); err != nil {
		n.t.Fatalf("own op rejected: %v", err)
	}
	return sr
}

func (n *cnet) deliver(to string, ops []cert.SignedRecord) {
	n.devs[to].store.AddAll(ops)
}

func (n *cnet) read(who, room string, revoked Revoked) []Message {
	d := n.devs[who]
	ms, _ := d.store.Messages(ViewerFor(n.v.Policy, d.cert.Roles), room, revoked)
	return ms
}

func readable(ms []Message) []string {
	out := []string{}
	for _, m := range ms {
		if !m.Unreadable {
			out = append(out, m.Body)
		}
	}
	return out
}

func TestEncryptedChatOnlyReadersCanRead(t *testing.T) {
	n := newCNet(t, map[string]string{"pc": "desktop", "phone": "mobile", "visitor": "guest"})
	ops := n.post("pc", DefaultRoom, "meet at 6", n.members(), nil)
	n.deliver("phone", ops)
	n.deliver("visitor", ops) // even if a guest somehow got the ops...

	if got := readable(n.read("phone", DefaultRoom, nil)); !reflect.DeepEqual(got, []string{"meet at 6"}) {
		t.Errorf("phone reads %v", got)
	}
	ms := n.read("pc", DefaultRoom, nil)
	if len(ms) != 1 || !ms[0].Encrypted {
		t.Error("message isn't marked encrypted")
	}
	// ...the guest has no channel access, so wasn't given the key.
	gst := n.devs["visitor"].store
	gst.mu.Lock()
	_, opened := gst.openKeyLocked(ms[0].ID)
	for id := range gst.entries {
		if strings.HasPrefix(id, "key:") {
			_, opened = gst.openKeyLocked(strings.TrimPrefix(id, "key:"))
		}
	}
	gst.mu.Unlock()
	if opened {
		t.Error("the guest could open the room key")
	}

	// Nothing readable on disk.
	for name, d := range n.devs {
		raw, _ := os.ReadFile(d.store.path)
		if strings.Contains(string(raw), "meet at 6") {
			t.Errorf("%s's chat file holds the plaintext", name)
		}
	}
}

func TestRevokedMemberLosesNewMessages(t *testing.T) {
	n := newCNet(t, map[string]string{"pc": "desktop", "phone": "mobile", "srv": "server"})
	first := n.post("pc", DefaultRoom, "before", n.members(), nil)
	n.deliver("phone", first)
	n.deliver("srv", first)

	phoneKey := n.devs["phone"].priv.PublicKey().String()
	revoked := func(k string) bool { return k == phoneKey }
	second := n.post("pc", DefaultRoom, "after", n.members(), revoked)
	n.deliver("phone", second)
	n.deliver("srv", second)

	var newKey Op
	for _, sr := range second {
		var op Op
		json.Unmarshal(sr.Record, &op)
		if op.Kind == KindKey {
			newKey = op
		}
	}
	if newKey.Epoch != 2 {
		t.Fatalf("revoking a holder should rotate to epoch 2, got key op %+v", newKey)
	}
	if _, ok := newKey.Wraps[phoneKey]; ok {
		t.Error("the new key was wrapped for the revoked phone")
	}
	if got := readable(n.read("srv", DefaultRoom, nil)); !reflect.DeepEqual(got, []string{"before", "after"}) {
		t.Errorf("srv reads %v", got)
	}
	// The phone (reading without the revocation filter, as a stolen
	// device would) can still read what it had, but not what came after.
	if got := readable(n.read("phone", DefaultRoom, nil)); !reflect.DeepEqual(got, []string{"before"}) {
		t.Errorf("revoked phone reads %v; want only the message from before", got)
	}
}

func TestOfflineMemberDoesNotForceRotation(t *testing.T) {
	n := newCNet(t, map[string]string{"pc": "desktop", "phone": "mobile"})
	first := n.post("pc", DefaultRoom, "one", n.members(), nil)
	n.deliver("phone", first)
	// The phone drops out of the member list (offline, record expired).
	second := n.post("pc", DefaultRoom, "two", n.members("phone"), nil)
	for _, sr := range second {
		var op Op
		json.Unmarshal(sr.Record, &op)
		if op.Kind == KindKey {
			t.Fatal("a member merely going offline triggered a key rotation")
		}
	}
	n.deliver("phone", second)
	if got := readable(n.read("phone", DefaultRoom, nil)); len(got) != 2 {
		t.Errorf("phone reads %v after coming back", got)
	}
}

func TestNewMemberIsGrantedHistory(t *testing.T) {
	n := newCNet(t, map[string]string{"pc": "desktop", "phone": "mobile"})
	var all []cert.SignedRecord
	all = append(all, n.post("pc", DefaultRoom, "history", n.members(), nil)...)

	// A laptop joins later.
	laptop := n.add("laptop", "desktop", n.owner)
	n.deliver("laptop", all)
	if got := readable(n.read("laptop", DefaultRoom, nil)); len(got) != 0 {
		t.Fatalf("laptop read %v before being granted anything", got)
	}

	pc := n.devs["pc"]
	self := Member{Name: "pc", Key: pc.priv.PublicKey(), Roles: pc.cert.Roles}
	pre, _, _, err := pc.store.PlanKeys(DefaultRoom, self, n.members(), nil, false)
	if err != nil || len(pre) != 1 || pre[0].Kind != KindGrant || pre[0].Recipient != laptop.priv.PublicKey().String() {
		t.Fatalf("expected one grant for the laptop, got %+v (%v)", pre, err)
	}
	grant := n.sign(pc, pre[0])
	n.deliver("laptop", []cert.SignedRecord{grant})
	if got := readable(n.read("laptop", DefaultRoom, nil)); !reflect.DeepEqual(got, []string{"history"}) {
		t.Errorf("laptop reads %v after the grant", got)
	}
	// Once granted, nothing more to do.
	if pre, _, _, _ := pc.store.PlanKeys(DefaultRoom, self, n.members(), nil, false); len(pre) != 0 {
		t.Errorf("still planning %d ops after everyone holds the key", len(pre))
	}
}

func TestEncryptedOpsStillMergeInAnyOrder(t *testing.T) {
	n := newCNet(t, map[string]string{"pc": "desktop", "phone": "mobile", "srv": "server"})
	var all []cert.SignedRecord
	all = append(all, n.post("pc", DefaultRoom, "a", n.members(), nil)...)
	all = append(all, n.post("phone", DefaultRoom, "b", n.members(), nil)...)
	all = append(all, n.post("srv", DefaultRoom, "c", n.members(), nil)...)

	var want []string
	for i := 0; i < 20; i++ {
		ops := append([]cert.SignedRecord(nil), all...)
		rand.Shuffle(len(ops), func(a, b int) { ops[a], ops[b] = ops[b], ops[a] })
		st, _ := NewStore(n.v, "")
		st.SetIdentity(n.devs["srv"].priv)
		for _, sr := range ops {
			st.Add(sr)
		}
		ms, _ := st.Messages(ViewerFor(n.v.Policy, []string{"server"}), DefaultRoom, nil)
		got := readable(ms)
		if i == 0 {
			want = got
			if len(want) != 3 {
				t.Fatalf("srv reads %v", want)
			}
		} else if !reflect.DeepEqual(got, want) {
			t.Fatalf("order %d: %v, want %v", i, got, want)
		}
	}
}

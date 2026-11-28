package chat

import (
	"encoding/json"
	"math/rand/v2"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/I232826/ratlines/pkg/cert"
	"github.com/I232826/ratlines/pkg/roles"
)

type dev struct {
	name   string
	cert   cert.Certificate
	signer *cert.SigningIdentity
}

type fixture struct {
	t    *testing.T
	v    Validator
	devs map[string]dev
	at   int64
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	owner, _ := cert.NewSigningIdentity()
	anchors, _ := cert.NewTrustAnchors([]string{owner.PublicKeyHex()})
	f := &fixture{t: t, v: Validator{Anchors: anchors, Policy: roles.DefaultPolicy()}, devs: map[string]dev{}, at: 1_700_000_000_000}
	for name, role := range map[string]string{"boss": "owner", "srv": "server", "pc": "desktop", "phone": "mobile", "visitor": "guest"} {
		k, _ := cert.NewSigningIdentity()
		c, err := cert.SignCertificate(name, "wg-"+name, k.PublicKeyHex(), []string{role}, time.Time{}, owner)
		if err != nil {
			t.Fatal(err)
		}
		f.devs[name] = dev{name, c, k}
	}
	return f
}

func (f *fixture) sign(author string, op Op) cert.SignedRecord {
	f.t.Helper()
	d := f.devs[author]
	op.Author = author
	if op.At == 0 {
		f.at += 1000
		op.At = f.at
	}
	sr, err := Sign(op, d.cert, d.signer)
	if err != nil {
		f.t.Fatal(err)
	}
	return sr
}

func (f *fixture) msg(author, room, body string) cert.SignedRecord {
	return f.sign(author, Op{Kind: KindMessage, ID: NewMessageID(author), Room: room, Body: body})
}

func (f *fixture) viewer(name string) Viewer {
	return ViewerFor(f.v.Policy, f.devs[name].cert.Roles)
}

func (f *fixture) store() *Store {
	s, err := NewStore(f.v, "")
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

func bodies(ms []Message) []string {
	out := []string{}
	for _, m := range ms {
		out = append(out, m.Body)
	}
	return out
}

func TestCheckRejectsWhatIsNotAllowed(t *testing.T) {
	f := newFixture(t)
	s := f.store()
	cases := map[string]cert.SignedRecord{
		"guest posting (no chat_post, no channels)": f.msg("visitor", DefaultRoom, "hi"),
		"mobile deleting (no chat_manage)":          f.sign("phone", Op{Kind: KindDelete, ID: "pc/x", Room: DefaultRoom}),
		"non-admin changing room settings":          f.sign("srv", Op{Kind: KindRoom, ID: "ops", Room: "ops", Config: &RoomConfig{}}),
		"message ID owned by someone else":          f.sign("pc", Op{Kind: KindMessage, ID: "srv/abc", Room: DefaultRoom, Body: "x"}),
		"empty body":                                f.sign("pc", Op{Kind: KindMessage, ID: "pc/abc", Room: DefaultRoom}),
		"bad room name":                             f.sign("pc", Op{Kind: KindMessage, ID: "pc/abc", Room: "Bad Room!", Body: "x"}),
		"deleting the default room":                 f.sign("boss", Op{Kind: KindRoom, ID: DefaultRoom, Room: DefaultRoom, Config: &RoomConfig{Deleted: true}}),
	}
	for what, sr := range cases {
		if _, err := s.Add(sr); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}

	// Author field lying about who signed it.
	d := f.devs["pc"]
	raw, _ := json.Marshal(Op{Kind: KindMessage, ID: "srv/abc", Room: DefaultRoom, Author: "srv", Body: "x", At: 1})
	forged, _ := cert.SignRecord(raw, d.cert, d.signer)
	if _, err := s.Add(forged); err == nil {
		t.Error("op claiming another author: accepted")
	}

	// Signed by a key that isn't the one the cert binds.
	stolen, _ := cert.SignRecord(raw, f.devs["srv"].cert, d.signer)
	if _, err := s.Add(stolen); err == nil {
		t.Error("op signed with the wrong key: accepted")
	}
	if s.Len() != 0 {
		t.Errorf("store holds %d entries after only rejected ops", s.Len())
	}
}

// The CRDT property: any order of the same ops gives the same state.
func TestMergeIsOrderIndependent(t *testing.T) {
	f := newFixture(t)
	m1 := f.msg("pc", DefaultRoom, "one")
	m2 := f.msg("phone", DefaultRoom, "two")
	m3 := f.msg("srv", "ops", "three")
	roomA := f.sign("boss", Op{Kind: KindRoom, ID: "ops", Room: "ops", Config: &RoomConfig{Description: "old"}})
	roomB := f.sign("boss", Op{Kind: KindRoom, ID: "ops", Room: "ops", Config: &RoomConfig{Description: "new", Post: []string{"server"}}})
	m4 := f.msg("pc", "ops", "desktop in ops: hidden by the post list")
	var del cert.SignedRecord
	{
		var op Op
		json.Unmarshal(m2.Record, &op)
		del = f.sign("boss", Op{Kind: KindDelete, ID: op.ID, Room: DefaultRoom})
	}
	all := []cert.SignedRecord{m1, m2, m3, roomA, roomB, m4, del, m1, roomA}

	var want any
	for i := 0; i < 30; i++ {
		ops := append([]cert.SignedRecord(nil), all...)
		rand.Shuffle(len(ops), func(a, b int) { ops[a], ops[b] = ops[b], ops[a] })
		s := f.store()
		for _, sr := range ops {
			s.Add(sr)
		}
		boss := f.viewer("boss")
		def, _ := s.Messages(boss, DefaultRoom, nil)
		ops2, _ := s.Messages(boss, "ops", nil)
		got := []any{bodies(def), bodies(ops2), s.Rooms(boss, nil), s.Fingerprints(nil)}
		if i == 0 {
			want = got
			if !reflect.DeepEqual(bodies(def), []string{"one"}) {
				t.Fatalf("default room: %v; want [one] (two was deleted)", bodies(def))
			}
			if !reflect.DeepEqual(bodies(ops2), []string{"three"}) {
				t.Fatalf("ops: %v; want [three] (newest settings: servers post)", bodies(ops2))
			}
			continue
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("order %d produced a different state:\n got  %v\n want %v", i, got, want)
		}
	}
}

func TestReadListsHideRooms(t *testing.T) {
	f := newFixture(t)
	s := f.store()
	s.Add(f.sign("boss", Op{Kind: KindRoom, ID: "ops", Room: "ops", Config: &RoomConfig{Read: []string{"server"}}}))
	s.Add(f.msg("srv", "ops", "secret"))

	if _, ok := s.Messages(f.viewer("phone"), "ops", nil); ok {
		t.Error("mobile can read a server-only room")
	}
	for _, r := range s.Rooms(f.viewer("phone"), nil) {
		if r.Name == "ops" {
			t.Error("mobile sees a server-only room in the list")
		}
	}
	if ms, ok := s.Messages(f.viewer("srv"), "ops", nil); !ok || len(ms) != 1 {
		t.Errorf("server can't read its own room: %v %v", ms, ok)
	}
	if len(s.Rooms(f.viewer("visitor"), nil)) != 0 {
		t.Error("guest (no channels) sees rooms")
	}

	// Sync filter: what a peer may be sent.
	phoneGets := s.Missing(nil, s.SyncFilter(f.viewer("phone")))
	if len(phoneGets) != 0 {
		t.Errorf("a mobile peer would be sent %d ops from a server-only room", len(phoneGets))
	}
	if n := len(s.Missing(nil, s.SyncFilter(f.viewer("srv")))); n != 2 {
		t.Errorf("a server peer would be sent %d ops, want 2", n)
	}
}

func TestDeleteOnlyCountsFromManagers(t *testing.T) {
	f := newFixture(t)
	s := f.store()
	m := f.msg("pc", DefaultRoom, "keep me")
	var op Op
	json.Unmarshal(m.Record, &op)
	s.Add(m)
	// boss may delete in general, but this room's manage list says servers only.
	s.Add(f.sign("boss", Op{Kind: KindRoom, ID: DefaultRoom, Room: DefaultRoom, Config: &RoomConfig{Manage: []string{"server"}}}))
	s.Add(f.sign("boss", Op{Kind: KindDelete, ID: op.ID, Room: DefaultRoom}))
	if ms, _ := s.Messages(f.viewer("pc"), DefaultRoom, nil); len(ms) != 1 {
		t.Error("a delete from someone outside the room's manage list took effect")
	}
}

func TestRevokedAuthorsDisappear(t *testing.T) {
	f := newFixture(t)
	s := f.store()
	s.Add(f.msg("pc", DefaultRoom, "from pc"))
	s.Add(f.msg("phone", DefaultRoom, "from phone"))
	revoked := func(k string) bool { return k == "wg-phone" }
	ms, _ := s.Messages(f.viewer("srv"), DefaultRoom, revoked)
	if !reflect.DeepEqual(bodies(ms), []string{"from pc"}) {
		t.Errorf("got %v; a revoked device's messages should be hidden", bodies(ms))
	}
}

func TestStorePersistsAndRevalidates(t *testing.T) {
	f := newFixture(t)
	path := filepath.Join(t.TempDir(), "chat.json")
	s, _ := NewStore(f.v, path)
	s.Add(f.msg("pc", DefaultRoom, "persisted"))

	again, err := NewStore(f.v, path)
	if err != nil {
		t.Fatal(err)
	}
	if ms, _ := again.Messages(f.viewer("pc"), DefaultRoom, nil); !reflect.DeepEqual(bodies(ms), []string{"persisted"}) {
		t.Errorf("after reload: %v", bodies(ms))
	}

	// A store file read with different trust anchors keeps nothing.
	other, _ := cert.NewSigningIdentity()
	anchors, _ := cert.NewTrustAnchors([]string{other.PublicKeyHex()})
	strict, _ := NewStore(Validator{Anchors: anchors, Policy: f.v.Policy}, path)
	if strict.Len() != 0 {
		t.Error("entries signed under other anchors survived a reload")
	}
}

func TestMissingSendsOnlyDifferences(t *testing.T) {
	f := newFixture(t)
	a, b := f.store(), f.store()
	shared := f.msg("pc", DefaultRoom, "shared")
	a.Add(shared)
	b.Add(shared)
	onlyA := f.msg("srv", DefaultRoom, "only a")
	a.Add(onlyA)

	diff := a.Missing(b.Fingerprints(nil), nil)
	if len(diff) != 1 || diff[0].Signature != onlyA.Signature {
		t.Fatalf("diff = %d entries; want just the one b lacks", len(diff))
	}
	for _, sr := range diff {
		b.Add(sr)
	}
	if !reflect.DeepEqual(a.Fingerprints(nil), b.Fingerprints(nil)) {
		t.Error("replicas differ after exchanging the diff")
	}
}

package p2p

import (
	"context"
	"testing"
	"time"

	"github.com/I232826/ratlines/pkg/chat"
	"github.com/I232826/ratlines/pkg/roles"
)

type chatPeer struct {
	node  *Node
	store *chat.Store
	sync  *ChatSync
	view  chat.Viewer
}

func startChatPeer(t *testing.T, ctx context.Context, psk string, bootstrap []string, owner testOwner, name, role string) chatPeer {
	t.Helper()
	n := startNode(t, ctx, psk, bootstrap)
	dev := owner.issueDevice(t, name, "wg-"+name, role)
	policy := roles.DefaultPolicy()
	store, err := chat.NewStore(chat.Validator{Anchors: owner.anchors, Policy: policy}, "")
	if err != nil {
		t.Fatal(err)
	}
	cs := NewChatSync(ctx, n, store, ChatSyncConfig{
		DeviceCert: dev.cert, Signer: dev.signer, Anchors: owner.anchors, Policy: policy,
		Interval: 300 * time.Millisecond,
	}, quietLogger())
	return chatPeer{node: n, store: store, sync: cs, view: chat.ViewerFor(policy, []string{role})}
}

func (p chatPeer) bodies(room string) []string {
	ms, _ := p.store.Messages(p.view, room, nil)
	out := []string{}
	for _, m := range ms {
		out = append(out, m.Body)
	}
	return out
}

func TestChatSyncSpreadsAndFilters(t *testing.T) {
	if testing.Short() {
		t.Skip("spins up real libp2p hosts")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	psk, _ := GeneratePSK()
	owner := newTestOwner(t)

	hub := startChatPeer(t, ctx, psk, nil, owner, "boss", "owner")
	pc := startChatPeer(t, ctx, psk, hub.node.Addrs(), owner, "pc", "desktop")
	phone := startChatPeer(t, ctx, psk, hub.node.Addrs(), owner, "phone", "mobile")
	guest := startChatPeer(t, ctx, psk, hub.node.Addrs(), owner, "visitor", "guest")
	waitFor(t, "peers to connect", func() bool { return len(hub.node.Peers()) >= 3 })

	// A server-only room, set up by the owner device.
	if _, err := hub.sync.Publish(chat.Op{Kind: chat.KindRoom, ID: "ops", Room: "ops", Config: &chat.RoomConfig{Read: []string{"server"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := hub.sync.Publish(chat.Op{Kind: chat.KindMessage, ID: chat.NewMessageID("boss"), Room: "ops", Body: "server eyes only"}); err != nil {
		t.Fatal(err)
	}
	if _, err := pc.sync.Publish(chat.Op{Kind: chat.KindMessage, ID: chat.NewMessageID("pc"), Room: chat.DefaultRoom, Body: "hello from pc"}); err != nil {
		t.Fatal(err)
	}

	// pc -> hub -> phone: two hops, no direct pc-phone sync needed.
	waitFor(t, "phone to get pc's message", func() bool {
		b := phone.bodies(chat.DefaultRoom)
		return len(b) == 1 && b[0] == "hello from pc"
	})

	// Give the guest several rounds; it must never receive anything.
	time.Sleep(2 * time.Second)
	if n := guest.store.Len(); n != 0 {
		t.Errorf("guest (no channel access) received %d chat ops", n)
	}
	// The phone must not have been sent the server-only room at all.
	for _, k := range keys(phone.store.Fingerprints(nil)) {
		if k == "room:ops" {
			t.Error("phone was sent the server-only room's settings")
		}
	}
	if b := phone.bodies("ops"); len(b) != 0 {
		t.Errorf("phone holds server-only messages: %v", b)
	}

	// A guest can't post either: its own store rejects the op.
	if _, err := guest.sync.Publish(chat.Op{Kind: chat.KindMessage, ID: chat.NewMessageID("visitor"), Room: chat.DefaultRoom, Body: "spam"}); err == nil {
		t.Error("guest was able to publish a message")
	}
}

func TestChatSyncLateJoinerCatchesUp(t *testing.T) {
	if testing.Short() {
		t.Skip("spins up real libp2p hosts")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	psk, _ := GeneratePSK()
	owner := newTestOwner(t)

	srv := startChatPeer(t, ctx, psk, nil, owner, "srv", "server")
	for _, body := range []string{"first", "second", "third"} {
		if _, err := srv.sync.Publish(chat.Op{Kind: chat.KindMessage, ID: chat.NewMessageID("srv"), Room: chat.DefaultRoom, Body: body}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Joins after everything was said: pubsub would have missed it all.
	late := startChatPeer(t, ctx, psk, srv.node.Addrs(), owner, "pc", "desktop")
	waitFor(t, "late joiner to catch up", func() bool { return len(late.bodies(chat.DefaultRoom)) == 3 })
	if b := late.bodies(chat.DefaultRoom); b[0] != "first" || b[2] != "third" {
		t.Errorf("history out of order: %v", b)
	}
}

func TestChatHelloRejectsWrongConnection(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	psk, _ := GeneratePSK()
	owner := newTestOwner(t)
	a := startChatPeer(t, ctx, psk, nil, owner, "pc", "desktop")
	b := startChatPeer(t, ctx, psk, nil, owner, "phone", "mobile")
	c := startChatPeer(t, ctx, psk, nil, owner, "srv", "server")

	// a's hello addressed to b, replayed by c towards b.
	h := a.sync.hello(b.node.ID())
	if _, err := b.sync.verifyHello(h, c.node.ID()); err == nil {
		t.Error("a hello replayed from another peer was accepted")
	}
	if _, err := b.sync.verifyHello(h, a.node.ID()); err != nil {
		t.Errorf("genuine hello rejected: %v", err)
	}
	// From an untrusted owner.
	rogueOwner := newTestOwner(t)
	rogue := startChatPeer(t, ctx, psk, nil, rogueOwner, "boss", "owner")
	if _, err := b.sync.verifyHello(rogue.sync.hello(b.node.ID()), rogue.node.ID()); err == nil {
		t.Error("hello with a cert from an untrusted owner was accepted")
	}
}

func keys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

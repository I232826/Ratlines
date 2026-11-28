package p2p

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/I232826/Ratlines/pkg/bluetooth"
	"github.com/I232826/Ratlines/pkg/chat"
	"github.com/I232826/Ratlines/pkg/roles"
)

type btPeer struct {
	name string
	node *Node
	g    *Gossip
	cp   chatPeer
	bt   *BTSync
}

// startBTPeer starts a node with gossip, chat and Bluetooth on air.
// bootstrap nil means no IP connectivity at all.
func startBTPeer(t *testing.T, ctx context.Context, air *bluetooth.Air, psk string, bootstrap []string, owner testOwner, name, role string) btPeer {
	t.Helper()
	n := startNode(t, ctx, psk, bootstrap)
	dev := owner.issueDevice(t, name, "key-"+name, role)
	policy := roles.DefaultPolicy()
	g, err := NewGossip(ctx, n, rec(name, "key-"+name, "10.44.0."+map[string]string{"a": "1", "b": "2", "c": "3", "d": "4"}[name], role), policy, owner.gossipConfig(dev), quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.Close() })
	store, err := chat.NewStore(chat.Validator{Anchors: owner.anchors, Policy: policy}, "")
	if err != nil {
		t.Fatal(err)
	}
	cs := NewChatSync(ctx, n, store, ChatSyncConfig{
		DeviceCert: dev.cert, Signer: dev.signer, Anchors: owner.anchors, Policy: policy,
		Revoked: g.IsCutOff, Interval: 300 * time.Millisecond,
	}, quietLogger())
	bt, err := StartBluetooth(ctx, n, g, cs, air.Radio("bt-"+name), 200*time.Millisecond, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Publish(ctx); err != nil {
		t.Fatal(err)
	}
	return btPeer{name: name, node: n, g: g, cp: chatPeer{node: n, store: store, sync: cs, view: chat.ViewerFor(policy, []string{role})}, bt: bt}
}

// knows makes x hold y's current signed record, as if learned over the
// mesh before it went down.
func knows(t *testing.T, x, y btPeer) {
	t.Helper()
	y.g.mu.RLock()
	raw := y.g.signed[y.name]
	y.g.mu.RUnlock()
	if !x.g.ingest(raw, "test", false) {
		t.Fatalf("%s didn't take %s's record", x.name, y.name)
	}
}

func has(g *Gossip, name string) bool {
	n, _ := g.Fetch(context.Background())
	_, ok := devices(n)[name]
	return ok
}

// TestBluetoothBridgesAnIsolatedDevice: a has no IP at all, only
// Bluetooth to b; b and c talk over IP. State, revocations and chat flow
// both ways through b.
func TestBluetoothBridgesAnIsolatedDevice(t *testing.T) {
	if testing.Short() {
		t.Skip("spins up real libp2p hosts")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	psk, _ := GeneratePSK()
	owner := newTestOwner(t)
	air := bluetooth.NewAir()

	b := startBTPeer(t, ctx, air, psk, nil, owner, "b", "desktop")
	c := startBTPeer(t, ctx, air, psk, b.node.Addrs(), owner, "c", "owner")
	a := startBTPeer(t, ctx, air, psk, nil, owner, "a", "mobile")
	waitFor(t, "b and c over IP", func() bool { return has(b.g, "c") && has(c.g, "b") })
	air.Link("bt-a", "bt-b")
	knows(t, a, b)
	knows(t, b, a)

	waitFor(t, "a to hear of c over Bluetooth", func() bool { return has(a.g, "c") })
	waitFor(t, "c to hear of a through b", func() bool { return has(c.g, "a") })

	// A revocation by c (an owner) reaches the device only Bluetooth can.
	if err := c.g.Revoke("key-lost-laptop", "stolen"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the revocation to reach a", func() bool { return a.g.IsRevoked("key-lost-laptop") })

	// Chat both ways.
	if _, err := a.cp.sync.Publish(chat.Op{Kind: chat.KindMessage, ID: chat.NewMessageID("a"), Room: chat.DefaultRoom, Body: "no signal out here"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.cp.sync.Publish(chat.Op{Kind: chat.KindMessage, ID: chat.NewMessageID("c"), Room: chat.DefaultRoom, Body: "we hear you"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "chat to cross the bridge", func() bool {
		return slices.Contains(c.cp.bodies(chat.DefaultRoom), "no signal out here") && slices.Contains(a.cp.bodies(chat.DefaultRoom), "we hear you")
	})

	// a's record stays fresh in c's view while a is only on Bluetooth.
	time.Sleep(time.Second)
	c.g.mu.RLock()
	heard := c.g.heard["a"]
	c.g.mu.RUnlock()
	if time.Since(heard) > RecordTTL {
		t.Fatalf("c last heard of a %v ago", time.Since(heard))
	}
}

// TestBluetoothChain: no IP anywhere; a–b–c in a line. a's state reaches
// c through b (store and forward), and a gives up dialing c (out of
// range) with growing backoff.
func TestBluetoothChain(t *testing.T) {
	if testing.Short() {
		t.Skip("spins up real libp2p hosts")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	psk, _ := GeneratePSK()
	owner := newTestOwner(t)
	air := bluetooth.NewAir()
	air.DialDelay = 50 * time.Millisecond

	a := startBTPeer(t, ctx, air, psk, nil, owner, "a", "owner")
	b := startBTPeer(t, ctx, air, psk, nil, owner, "b", "desktop")
	c := startBTPeer(t, ctx, air, psk, nil, owner, "c", "mobile")
	air.Link("bt-a", "bt-b")
	air.Link("bt-b", "bt-c")
	knows(t, a, b)
	knows(t, b, a)
	knows(t, b, c)
	knows(t, c, b)
	knows(t, a, c) // a knows c's address but c is out of its range

	waitFor(t, "c to hear of a two hops away", func() bool { return has(c.g, "a") })
	waitFor(t, "a to hear c's newer records", func() bool {
		a.g.mu.RLock()
		defer a.g.mu.RUnlock()
		return a.g.records["c"].BTAddr == "bt-c" && time.Since(a.g.heard["c"]) < 5*time.Second
	})
	if err := a.g.Quarantine("key-c", "testing"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the quarantine to reach b", func() bool { return b.g.IsQuarantined("key-c") })

	// Whichever of a and c dials the other (the tie-break picks one) is
	// out of range, and backs off further each time.
	waitFor(t, "backoff for the out-of-range peer", func() bool {
		for _, x := range []struct {
			p    btPeer
			addr string
		}{{a, "bt-c"}, {c, "bt-a"}} {
			x.p.bt.mu.Lock()
			w := x.p.bt.backoff[x.addr].wait
			x.p.bt.mu.Unlock()
			if w > 2*x.p.bt.interval {
				return true
			}
		}
		return false
	})

	// c is quarantined now: b turns it away over Bluetooth too.
	if err := b.bt.verifyHello(c.bt.hello(b.node.ID()), c.node.ID()); err == nil {
		t.Fatal("quarantined device passed the Bluetooth hello")
	}
}

// TestRecordsOnlyMoveForward: an old record arriving late (relayed, or
// replayed) doesn't replace a newer one.
func TestRecordsOnlyMoveForward(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	psk, _ := GeneratePSK()
	owner := newTestOwner(t)
	air := bluetooth.NewAir()
	a := startBTPeer(t, ctx, air, psk, nil, owner, "a", "owner")
	b := startBTPeer(t, ctx, air, psk, nil, owner, "b", "desktop")

	b.g.mu.RLock()
	old := b.g.signed["b"]
	b.g.mu.RUnlock()
	time.Sleep(5 * time.Millisecond)
	b.g.SetEndpoint("192.0.2.7:51820")
	if err := b.g.Publish(ctx); err != nil {
		t.Fatal(err)
	}
	knows(t, a, b)
	if a.g.ingest(old, "late", true) {
		t.Fatal("an older record replaced a newer one")
	}
	a.g.mu.RLock()
	defer a.g.mu.RUnlock()
	if a.g.records["b"].Endpoint != "192.0.2.7:51820" {
		t.Fatalf("record went backwards: %+v", a.g.records["b"])
	}
}

// TestBluetoothOverLE runs the whole thing over the kernel's
// Bluetooth stack: two adapters (hci0, hci1), no IP between the nodes.
// RATLINES_BT_TEST=1 to run; see testnet/run-bluetooth-hw.sh.
func TestBluetoothOverLE(t *testing.T) {
	if os.Getenv("RATLINES_BT_TEST") == "" {
		t.Skip("set RATLINES_BT_TEST=1 with two Bluetooth adapters up")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	psk, _ := GeneratePSK()
	owner := newTestOwner(t)
	start := func(name, role, adapter string) btPeer {
		r, err := bluetooth.Open(adapter)
		if err != nil {
			t.Fatal(err)
		}
		n := startNode(t, ctx, psk, nil)
		dev := owner.issueDevice(t, name, "key-"+name, role)
		policy := roles.DefaultPolicy()
		g, err := NewGossip(ctx, n, rec(name, "key-"+name, map[string]string{"a": "10.44.0.1", "b": "10.44.0.2"}[name], role), policy, owner.gossipConfig(dev), quietLogger())
		if err != nil {
			t.Fatal(err)
		}
		store, _ := chat.NewStore(chat.Validator{Anchors: owner.anchors, Policy: policy}, "")
		cs := NewChatSync(ctx, n, store, ChatSyncConfig{DeviceCert: dev.cert, Signer: dev.signer, Anchors: owner.anchors, Policy: policy, Revoked: g.IsCutOff}, quietLogger())
		bt, err := StartBluetooth(ctx, n, g, cs, r, time.Second, quietLogger())
		if err != nil {
			t.Fatal(err)
		}
		if err := g.Publish(ctx); err != nil {
			t.Fatal(err)
		}
		return btPeer{name: name, node: n, g: g, cp: chatPeer{node: n, store: store, sync: cs, view: chat.ViewerFor(policy, []string{role})}, bt: bt}
	}
	a := start("a", "owner", "hci0")
	b := start("b", "desktop", "hci1")
	knows(t, a, b)
	knows(t, b, a)
	if err := a.g.Revoke("key-gone", "lost"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.cp.sync.Publish(chat.Op{Kind: chat.KindMessage, ID: chat.NewMessageID("b"), Room: chat.DefaultRoom, Body: "over the air"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the revocation to cross LE", func() bool { return b.g.IsRevoked("key-gone") })
	waitFor(t, "chat to cross LE", func() bool { return slices.Contains(a.cp.bodies(chat.DefaultRoom), "over the air") })
	t.Logf("a (%s) and b (%s) synced over Bluetooth: %+v", a.bt.Addr(), b.bt.Addr(), a.bt.Peers())
}

// TestBluetoothBridge: the Android arrangement. The phone's radio is a
// Bridge (dial-only, no address); a simulated app does the Bluetooth part
// over the air and hands connections to Go through the bridge's socket.
func TestBluetoothBridge(t *testing.T) {
	if testing.Short() {
		t.Skip("spins up real libp2p hosts")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	psk, _ := GeneratePSK()
	owner := newTestOwner(t)
	air := bluetooth.NewAir()

	bridge, err := bluetooth.NewBridge()
	if err != nil {
		t.Fatal(err)
	}
	defer bridge.Close()
	// The "app": take requests, dial over the air, splice into the bridge.
	appRadio := air.Radio("phone-hw")
	stray := 0
	var dials atomic.Int32
	go func() {
		for ctx.Err() == nil {
			req := bridge.Next(200 * time.Millisecond)
			if req == nil {
				continue
			}
			if req.Addr == "probe" {
				continue
			}
			bt, err := appRadio.Dial(ctx, req.Addr)
			if err != nil {
				bridge.Fail(req.Token, err.Error())
				continue
			}
			dials.Add(1)
			local, err := net.Dial("unix", req.Socket)
			if err != nil {
				bt.Close()
				bridge.Fail(req.Token, err.Error())
				continue
			}
			local.Write([]byte(req.Token))
			go func() { io.Copy(local, bt); local.Close() }()
			go func() { io.Copy(bt, local); bt.Close() }()
		}
	}()
	// Someone else on the device connecting with a made-up token gets nowhere.
	if c, err := net.Dial("unix", "@"+strings.TrimPrefix(bridgeSocket(t, bridge), "@")); err == nil {
		c.Write([]byte(strings.Repeat("0", 32)))
		buf := make([]byte, 1)
		c.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := c.Read(buf); err == nil {
			stray++
		}
		c.Close()
	}

	// The phone (bridge) and a Linux device (air radio "bt-srv") in range.
	srv := startBTPeer(t, ctx, air, psk, nil, owner, "a", "owner")
	phone := startBTPeerWith(t, ctx, bridge, psk, owner, "b", "mobile")
	air.Link("phone-hw", "bt-a")
	knows(t, phone, srv)
	knows(t, srv, phone)

	if err := srv.g.Revoke("key-lost", "gone"); err != nil {
		t.Fatal(err)
	}
	if _, err := phone.cp.sync.Publish(chat.Op{Kind: chat.KindMessage, ID: chat.NewMessageID("b"), Room: chat.DefaultRoom, Body: "from the phone"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the revocation to reach the phone", func() bool { return phone.g.IsRevoked("key-lost") })
	waitFor(t, "the phone's chat to reach the server", func() bool { return slices.Contains(srv.cp.bodies(chat.DefaultRoom), "from the phone") })
	// The link is held: later news arrives over it, without dialing again.
	if _, err := srv.cp.sync.Publish(chat.Op{Kind: chat.KindMessage, ID: chat.NewMessageID("a"), Room: chat.DefaultRoom, Body: "later"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "later news over the held link", func() bool { return slices.Contains(phone.cp.bodies(chat.DefaultRoom), "later") })
	if n := dials.Load(); n != 1 {
		t.Fatalf("%d Bluetooth connections, want 1 held one", n)
	}
	phone.g.mu.RLock()
	addr := phone.g.self.BTAddr
	phone.g.mu.RUnlock()
	if addr != "" {
		t.Fatalf("the phone advertised a Bluetooth address: %q", addr)
	}
	if stray != 0 {
		t.Fatal("a connection with a made-up token was served")
	}
}

func bridgeSocket(t *testing.T, b *bluetooth.Bridge) string {
	t.Helper()
	// Ask for a dial and read the socket from the request, then fail it.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	go b.Dial(ctx, "probe")
	req := b.Next(time.Second)
	if req == nil {
		t.Fatal("no request")
	}
	b.Fail(req.Token, "probe")
	return req.Socket
}

// startBTPeerWith is startBTPeer with a given radio.
func startBTPeerWith(t *testing.T, ctx context.Context, radio bluetooth.Radio, psk string, owner testOwner, name, role string) btPeer {
	t.Helper()
	n := startNode(t, ctx, psk, nil)
	dev := owner.issueDevice(t, name, "key-"+name, role)
	policy := roles.DefaultPolicy()
	g, err := NewGossip(ctx, n, rec(name, "key-"+name, map[string]string{"a": "10.44.0.1", "b": "10.44.0.2"}[name], role), policy, owner.gossipConfig(dev), quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.Close() })
	store, _ := chat.NewStore(chat.Validator{Anchors: owner.anchors, Policy: policy}, "")
	cs := NewChatSync(ctx, n, store, ChatSyncConfig{DeviceCert: dev.cert, Signer: dev.signer, Anchors: owner.anchors, Policy: policy, Revoked: g.IsCutOff, Interval: 300 * time.Millisecond}, quietLogger())
	bt, err := StartBluetooth(ctx, n, g, cs, radio, 200*time.Millisecond, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Publish(ctx); err != nil {
		t.Fatal(err)
	}
	return btPeer{name: name, node: n, g: g, cp: chatPeer{node: n, store: store, sync: cs, view: chat.ViewerFor(policy, []string{role})}, bt: bt}
}

// TestRecordsSurviveRestart: a device that restarts offline still knows
// its peers, Bluetooth addresses included.
func TestRecordsSurviveRestart(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	psk, _ := GeneratePSK()
	owner := newTestOwner(t)
	air := bluetooth.NewAir()
	a := startBTPeer(t, ctx, air, psk, nil, owner, "a", "owner")
	b := startBTPeer(t, ctx, air, psk, nil, owner, "b", "desktop")
	file := filepath.Join(t.TempDir(), "devices.json")
	b.g.stateFile = file
	knows(t, b, a)
	b.g.saveRecords()

	n := startNode(t, ctx, psk, nil)
	dev := owner.issueDevice(t, "b", "key-b", "desktop")
	gc := owner.gossipConfig(dev)
	gc.StateFile = file
	g, err := NewGossip(ctx, n, rec("b", "key-b", "10.44.0.2", "desktop"), roles.DefaultPolicy(), gc, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	peers := g.BTPeers()
	if len(peers) != 1 || peers[0].Name != "a" || peers[0].Addr != "bt-a" {
		t.Fatalf("after restart: %+v", peers)
	}
}

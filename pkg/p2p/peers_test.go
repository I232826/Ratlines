package p2p

import (
	"context"
	"testing"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

func TestPeerBookRemembersAndPersists(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	psk, _ := GeneratePSK()
	dir := t.TempDir()
	cfg := Config{StateDir: dir, NetworkKey: psk, ListenAddrs: []string{"/ip4/127.0.0.1/tcp/0"}}

	n, err := NewNode(ctx, cfg, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	_, pub, _ := crypto.GenerateEd25519Key(nil)
	other, _ := peer.IDFromPublicKey(pub)
	o := other.String()

	n.Remember([]string{
		"/ip4/127.0.0.1/tcp/4001/p2p/" + o,              // loopback: useless to anyone else
		"/ip4/0.0.0.0/tcp/4001/p2p/" + o,                // unspecified
		"/ip4/10.1.2.3/tcp/4001/p2p/" + n.ID().String(), // ourselves
		"not a multiaddr",
		"/ip4/10.1.2.3/tcp/4001/p2p/" + o, // the one worth keeping
	})
	if got := n.KnownPeers(); len(got) != 1 || got[0] != other {
		t.Fatalf("known peers = %v; want just %s", got, o)
	}
	n.Close()

	again, err := NewNode(ctx, cfg, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if got := again.KnownPeers(); len(got) != 1 || got[0] != other {
		t.Fatalf("after restart, known peers = %v; want %s", got, o)
	}
}

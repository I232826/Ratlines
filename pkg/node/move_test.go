package node

import (
	"log/slog"
	"net"
	"testing"

	"github.com/I232826/Ratlines/pkg/mesh"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type fixedPeers struct {
	mesh.Configurator
	l []wgtypes.Peer
}

func (f *fixedPeers) Peers(string) ([]wgtypes.Peer, error) { return f.l, nil }

// It's tried once; a peer that came back isn't pulled over again and again.
func TestKeepMoves(t *testing.T) {
	k, _ := wgtypes.GeneratePrivateKey()
	pub := &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 4001}
	lan := &net.UDPAddr{IP: net.ParseIP("192.168.1.20"), Port: 4001}
	wg := &fixedPeers{l: []wgtypes.Peer{{PublicKey: k, Endpoint: pub}}}
	n := &Node{wg: wg, logger: slog.Default()}
	try := func() bool {
		ps := []mesh.Peer{{PublicKey: k, Endpoint: lan, Move: true}}
		n.keepMoves(ps)
		return ps[0].Move
	}
	if !try() {
		t.Fatal("not moved")
	}
	if try() {
		t.Fatal("pulled again at once")
	}
	wg.l[0].Endpoint = lan
	if try() {
		t.Fatal("it's there already")
	}
	n.moved = nil
	wg.l[0].Endpoint = pub
	if !try() {
		t.Fatal("not moved later")
	}
}

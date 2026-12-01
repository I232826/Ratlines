package node

import (
	"net"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/I232826/Ratlines/pkg/mesh"
)

type fakeRelay struct{ ports map[wgtypes.Key]int }

func (f *fakeRelay) Endpoint(k wgtypes.Key) (*net.UDPAddr, error) {
	if f.ports == nil {
		f.ports = map[wgtypes.Key]int{}
	}
	if _, ok := f.ports[k]; !ok {
		f.ports[k] = 40000 + len(f.ports)
	}
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: f.ports[k]}, nil
}

func (f *fakeRelay) IsRelayEndpoint(a *net.UDPAddr) bool {
	for _, p := range f.ports {
		if a != nil && a.IP.IsLoopback() && a.Port == p {
			return true
		}
	}
	return false
}

func TestRelayPlan(t *testing.T) {
	k, _ := wgtypes.GeneratePrivateKey()
	peer := k.PublicKey()
	direct := &net.UDPAddr{IP: net.ParseIP("198.18.0.3"), Port: 51820}
	fresh := func() []mesh.Peer { return []mesh.Peer{{PublicKey: peer, Endpoint: direct}} }
	r := &fakeRelay{}
	st := newRelayState()
	t0 := time.Now()
	none := []wgtypes.Peer{{PublicKey: peer, Endpoint: direct}} // no handshake yet

	if got := st.plan(fresh(), none, t0, r); got[0].Endpoint != direct {
		t.Fatal("first sync: should try the direct endpoint")
	}
	if got := st.plan(fresh(), none, t0.Add(RelayAfter/2), r); got[0].Endpoint != direct {
		t.Fatal("before RelayAfter: should keep trying direct")
	}
	got := st.plan(fresh(), none, t0.Add(RelayAfter+time.Second), r)
	if !r.IsRelayEndpoint(got[0].Endpoint) {
		t.Fatalf("after RelayAfter with no handshake: endpoint %v, want the relay", got[0].Endpoint)
	}
	relayEP := got[0].Endpoint

	// Live over the relay: stays on the relay.
	t1 := t0.Add(time.Minute)
	live := []wgtypes.Peer{{PublicKey: peer, Endpoint: relayEP, LastHandshakeTime: t1}}
	if got := st.plan(fresh(), live, t1, r); !r.IsRelayEndpoint(got[0].Endpoint) {
		t.Fatal("live session over the relay should stay on the relay")
	}

	// The peer reached us directly and WireGuard roamed: go direct.
	roamed := []wgtypes.Peer{{PublicKey: peer, Endpoint: direct, LastHandshakeTime: t1}}
	if got := st.plan(fresh(), roamed, t1, r); got[0].Endpoint != direct {
		t.Fatalf("after roaming to a direct path: endpoint %v, want direct", got[0].Endpoint)
	}
	if st.count() != 0 {
		t.Error("state still counts the peer as relayed")
	}

	// A peer with a live direct session is never relayed.
	st2 := newRelayState()
	liveDirect := []wgtypes.Peer{{PublicKey: peer, Endpoint: direct, LastHandshakeTime: t0}}
	for _, at := range []time.Duration{0, time.Minute, 2 * time.Minute} {
		if got := st2.plan(fresh(), liveDirect, t0.Add(at), r); got[0].Endpoint != direct {
			t.Fatal("a peer with a live direct session was moved to the relay")
		}
	}

	// Peers that disappear are forgotten.
	st.plan(fresh(), none, t0.Add(5*time.Minute), r)
	st.plan(nil, nil, t0.Add(6*time.Minute), r)
	if len(st.waiting) != 0 || len(st.relayed) != 0 {
		t.Error("state kept a peer that is no longer configured")
	}
}

// A handed-out config only dials in: never relayed, however long it's
// silent.
func TestRelayLeavesDialInAlone(t *testing.T) {
	k, _ := wgtypes.GeneratePrivateKey()
	r := &fakeRelay{}
	st := newRelayState()
	now := time.Now()
	for i := 0; i < 5; i++ {
		peers := st.plan([]mesh.Peer{{PublicKey: k.PublicKey(), DialIn: true}}, nil, now, r)
		if peers[0].Endpoint != nil || st.count() != 0 {
			t.Fatalf("a dial-in peer got relayed: %+v", peers[0])
		}
		now = now.Add(RelayAfter)
	}
}

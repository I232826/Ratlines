package agent

import (
	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/node"
	"github.com/I232826/Ratlines/pkg/roles"
)

// ShareView is one share as a device's apps show it.
type ShareView struct {
	Name  string   `json:"name"`
	Kind  string   `json:"kind"`
	Via   string   `json:"via"`
	Reach string   `json:"reach"` // where to reach it: an address, a subnet, or "internet"
	Ports []string `json:"ports,omitempty"`
	// ViaOwner is who runs the gateway ("username #1234-5678"): for an
	// exit, whose connection your traffic would leave from.
	ViaOwner string `json:"via_owner,omitempty"`
}

// NetsharesView is GET /netshares: what this device may use, which exits
// it could choose, the one chosen, and what it is the gateway for.
type NetsharesView struct {
	Using      []ShareView `json:"using"`
	Exits      []ShareView `json:"exits"`
	Exit       string      `json:"exit,omitempty"`
	GatewayFor []ShareView `json:"gateway_for"`
}

func view(s roles.Netshare) ShareView {
	v := ShareView{Name: s.Name, Kind: s.Kind, Via: s.Via, Ports: s.Ports}
	switch s.Kind {
	case roles.ShareExit:
		v.Reach = "internet"
	case roles.ShareSubnet:
		v.Reach = s.Target
	default:
		v.Reach = s.ShareAddress().String()
	}
	return v
}

// Netshares builds the view for node n with exit chosen.
func Netshares(n *node.Node, exit string) NetsharesView {
	st, net := n.Status(), n.Network()
	me, _ := net.Device(st.Name)
	out := NetsharesView{Using: []ShareView{}, Exits: []ShareView{}, GatewayFor: []ShareView{}, Exit: exit}
	for _, s := range net.Policy.SharesFor(me.Member(), net.OwnerOf) {
		if gw, ok := net.Device(s.Via); !ok || net.IsCutOff(gw.PublicKey) {
			continue
		}
		v := view(s)
		if gw, ok := net.Device(s.Via); ok {
			v.ViaOwner = cert.Owner{ID: gw.Owner, Name: gw.OwnerName}.String()
		}
		if s.Kind == roles.ShareExit {
			out.Exits = append(out.Exits, v)
		} else {
			out.Using = append(out.Using, v)
		}
	}
	for _, s := range net.Policy.SharesVia(st.Name) {
		out.GatewayFor = append(out.GatewayFor, view(s))
	}
	return out
}

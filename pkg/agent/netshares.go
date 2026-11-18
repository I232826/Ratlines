package agent

import (
	"ratlines/pkg/node"
	"ratlines/pkg/roles"
)

// ShareView is one share as a device's apps show it.
type ShareView struct {
	Name  string   `json:"name"`
	Kind  string   `json:"kind"`
	Via   string   `json:"via"`
	Reach string   `json:"reach"` // where to reach it: an address, a subnet, or "internet"
	Ports []string `json:"ports,omitempty"`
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
	out := NetsharesView{Using: []ShareView{}, Exits: []ShareView{}, GatewayFor: []ShareView{}, Exit: exit}
	for _, s := range net.Policy.SharesFor(st.Name, st.Roles) {
		if gw, ok := net.Device(s.Via); !ok || net.IsCutOff(gw.PublicKey) {
			continue
		}
		if s.Kind == roles.ShareExit {
			out.Exits = append(out.Exits, view(s))
		} else {
			out.Using = append(out.Using, view(s))
		}
	}
	for _, s := range net.Policy.SharesVia(st.Name) {
		out.GatewayFor = append(out.GatewayFor, view(s))
	}
	return out
}

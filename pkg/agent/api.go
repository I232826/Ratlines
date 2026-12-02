package agent

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/I232826/Ratlines/pkg/agentapi"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/node"
)

// NewAPI builds the agent API for a node and its source: what chat,
// safety and admin mean in coordinator and decentralized mode. rt is
// nil outside decentralized mode. AfterPanic is left for the caller.
func NewAPI(n *node.Node, src coord.Source, rt *P2PRuntime) *agentapi.Server {
	api := &agentapi.Server{Node: n, Mode: "static"}
	switch s := src.(type) {
	case *coord.HTTPSource:
		api.Mode, api.Chat, api.Safety, api.Admin = "coordinator", coordChat{src: s, n: n}, coordSafety{s}, coordAdmin{s}
		api.UpkeepMine = func(ctx context.Context) (any, error) {
			var out json.RawMessage
			return out, coordChat{src: s}.do(ctx, http.MethodGet, "/v1/upkeep", nil, &out)
		}
	default:
		if rt != nil {
			api.Mode, api.Chat, api.Safety = "p2p", rt.chat, p2pSafety{rt.gossip}
			api.Inventory = rt.inventory
			g := rt.gossip
			api.Private = rt.Config.Private != ""
			// Leaving the network: this device revokes itself there (the rest
			// is the caller's: stopping, deleting what it kept).
			api.Leave = func() error {
				if err := g.RevokeSelf("left the network"); err != nil {
					return err
				}
				time.Sleep(PanicSpreadTime) // let it spread
				return nil
			}
			// What this owner owes, from the statements hosts gossip.
			api.UpkeepMine = func(ctx context.Context) (any, error) {
				nw := n.Network()
				me, _ := nw.Device(n.Status().Name)
				out := coord.MyUpkeep{Owner: me.Owner, Owes: []coord.OwedPart{}, Hosts: []coord.HostUpkeep{}}
				for host, st := range g.Upkeep() {
					hd, _ := nw.Device(host)
					if me.Owner != "" && hd.Owner == me.Owner {
						out.Hosts = append(out.Hosts, coord.HostUpkeep{Host: host, HostOwner: hd.Owner, Statement: st})
						continue
					}
					for _, p := range st.Parts {
						if me.Owner != "" && p.Owner == me.Owner && !p.Host {
							out.Owes = append(out.Owes, coord.OwedPart{Host: host, HostOwner: hd.OwnerName, Amount: p.Amount, Currency: st.Currency, Month: st.Month})
						}
					}
				}
				return out, nil
			}
			if bt := rt.bt; bt != nil {
				api.Bluetooth = func() *agentapi.Bluetooth {
					out := &agentapi.Bluetooth{Addr: bt.Addr(), Peers: []agentapi.BluetoothPeer{}}
					for _, p := range bt.Peers() {
						out.Peers = append(out.Peers, agentapi.BluetoothPeer{Name: p.Name, Addr: p.Addr, LastSync: p.LastSync})
					}
					return out
				}
			}
		}
	}
	return api
}

// SecretFiles are what a panic destroys: everything that lets this
// device act as itself, plus its chat history.
var SecretFiles = []string{"private.key", "signing.key", "device.cert", "p2p_host.key", "chat.json", "inventory.json", "known-peers.json", "devices.json",
	"owner.key", "cloud.key", "seal.key", "onion.key", "zk.key", "zk.root", "guardians.json", "tpm.key"}

// SecretDirs are removed whole (guardian shares from older versions).
var SecretDirs = []string{"guardian"}

// PanicSpreadTime is how long a panicking p2p node keeps running after
// publishing its self-revocation, so it reaches peers before it goes.
const PanicSpreadTime = 4 * time.Second

// Wipe destroys this device's secrets: overwritten, then removed.
func Wipe(stateDir string, logger *slog.Logger) {
	// The device's other networks carry the same identity.
	if more, _ := filepath.Glob(filepath.Join(stateDir, "networks", "*")); len(more) > 0 {
		for _, d := range more {
			Wipe(d, logger)
		}
	}
	for _, name := range SecretFiles {
		path := filepath.Join(stateDir, name)
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if f, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
			_, _ = f.Write(make([]byte, info.Size()))
			_ = f.Sync()
			_ = f.Close()
		}
		if err := os.Remove(path); err != nil {
			logger.Warn("could not remove", "file", path, "err", err)
		}
	}
	for _, d := range SecretDirs {
		if err := os.RemoveAll(filepath.Join(stateDir, d)); err != nil {
			logger.Warn("could not remove", "dir", d, "err", err)
		}
	}
}

// Package agentapi is the running agent's local control API: what the
// desktop app (and the -chat / -panic commands) talk to, the same in
// coordinator and decentralized mode. It's served on a Unix socket that
// only its owner can open (mode 0600; -control-owner hands it to the
// desktop user, since the agent itself runs as root).
//
//	GET    /status                       this device, sync health, peers
//	GET    /devices                      the network as this device sees it
//	GET    /rooms                        chat rooms this device can read
//	GET    /rooms/{room}/messages
//	POST   /rooms/{room}/messages        {"body": "..."}
//	DELETE /rooms/{room}/messages/{id}
//	PUT    /rooms/{room}                 {"description": "..."}  create/update
//	POST   /panic                        revoke this device and wipe its keys
//	POST   /devices/{name}/quarantine | restore | revoke
//	*      /admin/...                    coordinator admin API (coordinator mode)
package agentapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/I232826/Ratlines/pkg/verify"
	"io"
	"net"
	"net/http"
	"os"
	"os/user"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/node"
	"github.com/I232826/Ratlines/pkg/roles"
)

// Room is a chat room, the same shape in both modes.
type Room struct {
	Name         string `json:"name"`
	Description  string `json:"description,omitempty"`
	MessageCount int    `json:"message_count"`
	Encrypted    bool   `json:"encrypted"`
}

// Message is a chat message, the same shape in both modes.
type Message struct {
	ID     string `json:"id"`
	Author string `json:"author"` // the device it was written on
	// By is who wrote it, as shown: the person (with their number if two
	// in the room go by one name), or the device if it's nobody's. Mine:
	// this device's owner did.
	By         string    `json:"by"`
	Mine       bool      `json:"mine,omitempty"`
	Body       string    `json:"body"`
	SentAt     time.Time `json:"sent_at"`
	Encrypted  bool      `json:"encrypted,omitempty"`
	Unreadable bool      `json:"unreadable,omitempty"`
}

// Device is one device in the network as this device sees it.
type Device struct {
	Name        string   `json:"name"`
	MeshIP      string   `json:"mesh_ip"`
	Roles       []string `json:"roles"`
	PublicKey   string   `json:"public_key"`
	Endpoint    string   `json:"endpoint,omitempty"`
	Self        bool     `json:"self,omitempty"`
	Revoked     bool     `json:"revoked,omitempty"`
	Quarantined bool     `json:"quarantined,omitempty"`
	// Owner is "username #1234-5678" (empty if the certificate names none).
	Owner string `json:"owner,omitempty"`
	// Mine: the same owner as this device.
	Mine bool `json:"mine,omitempty"`
	// Gives is what this device may use on it: "play", "compute",
	// "storage", "containers", "services".
	Gives []string `json:"gives,omitempty"`
	// MeetingPoint: others find the network through it.
	MeetingPoint bool `json:"meeting_point,omitempty"`
	// Mobile: a phone, tablet or laptop (its certificate says so). It's
	// set up on itself, never from another machine.
	Mobile bool `json:"mobile,omitempty"`
	// LastSeen is when this device last heard from it (its last
	// handshake); Offline: the network has forgotten it for now (it's
	// switched off), and only this device remembers it.
	LastSeen time.Time `json:"last_seen,omitzero"`
	Offline  bool      `json:"offline,omitempty"`
	// Quiet: its owner doesn't show others whether it's on.
	Quiet bool `json:"quiet,omitempty"`
}

// SeenDevice is a device as this one last saw it (pkg/agent: SeenBook).
type SeenDevice struct {
	Name      string    `json:"name"`
	PublicKey string    `json:"public_key"`
	MeshIP    string    `json:"mesh_ip"`
	Roles     []string  `json:"roles,omitempty"`
	Owner     string    `json:"owner,omitempty"`
	OwnerName string    `json:"owner_name,omitempty"`
	Mobile    bool      `json:"mobile,omitempty"`
	Quiet     bool      `json:"quiet,omitempty"`
	LastSeen  time.Time `json:"last_seen,omitzero"`
}

// gives is what me may use on device d.
func gives(n coord.Network, d coord.Device, me coord.Device) []string {
	if d.Name == me.Name {
		return nil
	}
	now := time.Now()
	m := me.Member()
	var out []string
	for _, r := range n.Policy.Resources {
		if r.Device == d.Name && r.Play != nil && (r.ClassOf(m, d.Owner) >= 0 || (me.Owner != "" && me.Owner == d.Owner)) {
			out = append(out, "play")
			break
		}
	}
	for _, kind := range []struct{ share, name string }{{roles.ComputeShare, "compute"}, {roles.StorageShare, "storage"}, {roles.ContainersShare, "containers"}} {
		for _, g := range n.Policy.Grants {
			if g.Share == kind.share && g.IssuedBy == d.Name && g.Valid(m, now) {
				out = append(out, kind.name)
				break
			}
		}
	}
	for _, sh := range n.Policy.Netshares {
		if sh.Via == d.Name && n.Policy.ShareUsable(sh, m, d.Owner) {
			out = append(out, "services")
			break
		}
	}
	return out
}

// Chat is the chat backend: the local replica (decentralized) or the
// coordinator (coordinator mode).
type Chat interface {
	Rooms(ctx context.Context) ([]Room, error)
	Messages(ctx context.Context, room string) ([]Message, error)
	Post(ctx context.Context, room, body string) error
	Delete(ctx context.Context, room, id string) error
	SetRoom(ctx context.Context, room, description string) error
}

// Safety is panic / quarantine / restore / revoke.
type Safety interface {
	// Panic revokes this device; the caller then wipes and exits.
	Panic(ctx context.Context) error
	// QuarantineSelf quarantines this device (autopanic); an admin can
	// restore it.
	QuarantineSelf(ctx context.Context, reason string) error
	Quarantine(ctx context.Context, name string) error
	Restore(ctx context.Context, name string) error
	Revoke(ctx context.Context, name string) error
}

// ErrNotFound and ErrForbidden map to 404 and 403.
var (
	ErrNotFound  = errors.New("not found")
	ErrForbidden = errors.New("not allowed")
)

// Server holds the agent's pieces.
type Server struct {
	Mode    string // "coordinator", "p2p" or "static"
	Private bool   // it's the owner's private network
	// NetOffer is what another of the owner's devices needs to be in this
	// network (this machine's root only: its first network's agent hands
	// it on).
	NetOffer   func() (any, error)
	Node       *node.Node
	Chat       Chat         // nil: no chat in this mode
	Safety     Safety       // nil: not available
	Admin      http.Handler // nil: no admin API (decentralized mode)
	AfterPanic func()       // wipe keys, remove the interface, exit
	// Bluetooth reports Bluetooth gossip (nil: off).
	Bluetooth func() *Bluetooth
	// Autopanic reports and cancels this device's autopanic (nil: none).
	Autopanic AutopanicControl
	// Netshares reports the shares this device uses and offers (nil: none).
	Netshares func() any
	// Upkeep reports this machine's power and statements (nil: not metered).
	Upkeep func() any
	// UpkeepMine asks the network what this device's owner owes (nil: unknown).
	UpkeepMine func(ctx context.Context) (any, error)
	// Resources books exclusive resources and runs this machine's
	// volunteer offer (nil: none).
	Resources ResourcesControl
	// Offers is what this machine offers and grants (nil: not a gateway).
	Offers OffersControl
	// AI reports the shared AI endpoint's queue (nil: none).
	AI func() any
	// Jobs runs this owner's jobs on hosts (nil: needs a coordinator).
	Jobs JobsControl
	// Pair adds devices to this owner's identity by QR code (nil: needs a
	// coordinator).
	Pair PairControl
	// Nearby: machines nearby that want to be added.
	Nearby NearbyControl
	// Lost is lost mode, the owner's side (nil: needs a coordinator).
	Lost LostControl
	// Verify is verification and co-ownership (nil: needs a coordinator).
	Verify VerifyControl
	// Credits is prepaid credits (nil: needs a coordinator).
	Credits CreditsControl
	// Onion is onion routing on this device (nil: needs a coordinator).
	Onion func() any
	// OnionConnect opens a local port to a hidden service
	// ("ADDRESS=127.0.0.1:9000[@hops][,tokens]").
	OnionConnect func(spec string) error
	// ZK is the zero-knowledge cloud (nil: started without -zk-nodes).
	ZK ZKControl
	// Advice suggests what a machine costs to run while someone plays on
	// it (GET /energy/advice): the owner's local electricity price and the
	// machine's draw. Only the owner's own socket sees it.
	Advice func(ctx context.Context) any
	// Identity is the owner's identity this device carries (pkg/vault):
	// whether it has one, and its backup.
	Identity IdentityControl
	// DeviceGone is told when a device was reported lost or revoked from
	// here (a new cloud key, when it was one of the owner's).
	DeviceGone func(device, owner string)
	// Leave: this device leaves the network (revokes itself there).
	Leave func() error
	// Meeting is whether others find the network through this machine
	// (GET/PUT /meeting-point; decentralized mode).
	Meeting interface {
		View() any
		Set(on bool, port int) error
	}
	// PlaySetup makes this machine ready for gaming (GET/POST /play/setup).
	PlaySetup interface {
		State() any
		Start() error
	}
	// Remote forwards a request to another of the owner's machines' agent
	// API (their offers: set up from here, not on the machine itself).
	Remote func(ctx context.Context, device, method, path string, body []byte) (*http.Response, error)
	// Invites: friends invited from this device (nil: needs a coordinator
	// and the identity).
	Invites InvitesControl
	// Containers: this owner's containers on others' machines (nil: this
	// device can't sign requests to them).
	Containers ContainersControl
	// Settings are the owner's, for all their devices (their ways out);
	// ExitCandidates the devices that could be one.
	Settings       OwnerSettingsControl
	ExitCandidates func() any
	// Inventory is the network's list of things (nil: not here).
	Inventory InventoryControl
	// CoOwn is co-ownership (nil: not here); Guard refuses changes on a
	// co-owned machine that nobody decided.
	CoOwn CoOwnControl
	Guard func(r *http.Request) error
	// Machine is this machine's housekeeping: autopanic rules, name and
	// roles, restart, update, further networks (GET/PUT/POST /machine...).
	Machine MachineControl
	// Seen is every device this one remembers, with when it last saw it
	// (nil: none kept).
	Seen func() map[string]SeenDevice
	// Forget takes a device that's off out of that list.
	Forget func(name string) error
	// KeyLock: the owner key on a mobile device signs only after its
	// owner unlocked it (GET /identity/lock, POST /identity/unlock and
	// /identity/lock). Nil: no lock here.
	KeyLock KeyLockControl
}

// KeyLockControl is the owner key's lock on a mobile device.
type KeyLockControl interface {
	State() any
	// UnlockFor asks the user running process pid (polkit on Linux).
	UnlockFor(ctx context.Context, pid int) (any, error)
	Close()
}

// MachineControl is this machine's own housekeeping (pkg/agent/machine.go).
type MachineControl interface {
	View() any
	SetAutopanic(a *roles.Autopanic) error
	InstallCert(c cert.Certificate) error
	Recertify(ctx context.Context, device, name string, roles []string, mobile *bool) (any, error)
	Restart() error
	UpdateFrom(ctx context.Context, from string, force bool) (any, error)
	// CheckUpdate asks GitHub for a newer release, Update installs it,
	// UpdateArchive writes what was installed (for the desktop app).
	CheckUpdate(ctx context.Context) (any, error)
	Update(ctx context.Context) (any, error)
	UpdateArchive(w http.ResponseWriter) error
	JoinNetwork(ctx context.Context, invite, meeting string) (any, error)
	LeaveNetwork(ctx context.Context, letter string) error
	// Take with it (pkg/agent/take.go): the owner's other devices for a
	// network of this machine's, taking some into it; and on those, making
	// keys for it and joining it.
	Companions(ctx context.Context, letter string) (any, error)
	Take(ctx context.Context, letter string, devices []string) (any, error)
	NetworkKeys() (any, error)
	JoinOffered(ctx context.Context, offer json.RawMessage) (any, error)
	// Specs are the machine's parts (pkg/agent/specs.go).
	Specs() any
}

// CoOwnControl is co-ownership (pkg/agent/coown.go): the machines the
// device's owner co-owns, a step about one, and letting this machine be
// founded as co-owned.
type CoOwnControl interface {
	View() any
	Step(ctx context.Context, device, kind string, body json.RawMessage) (any, error)
	Allow(on, own bool) error
	// BecomeOwnBase: the machine's first network takes the machine's new
	// identity (from its own agent in another network only).
	BecomeOwnBase(seed string) error
}

// InventoryControl is the network's list of things (pkg/agent/inventory.go).
type InventoryControl interface {
	List() (any, error)
	Put(item json.RawMessage) (any, error)
	Remove(id string) error
}

// LostControl is lost mode, the owner's side: report a device lost,
// settle who's lost with the owner key, read a lost device's reports.
type LostControl interface {
	List(ctx context.Context) (any, error)
	Report(ctx context.Context, device, reason string, reportTo, reportDNS []string) (any, error)
	Resolve(ctx context.Context, keep, lost []string) (any, error)
	Reports(ctx context.Context, device string) (any, error)

	Alerts(ctx context.Context) (any, error)
	Raise(ctx context.Context, device, message, audience string) (any, error)
	Update(ctx context.Context, id, message string) error
	Reply(ctx context.Context, id, message string) error
	Replies(ctx context.Context, id string) (any, error)
}

// VerifyControl is verification and co-ownership (SHARING.md 9a).
type VerifyControl interface {
	View(ctx context.Context) (any, error)
	Vouch(ctx context.Context, subject, realName, address, how string) error
	Propose(ctx context.Context, title, hardware, value string, members []verify.Member) (any, error)
	Sign(ctx context.Context, id, realName, address string) error
	Members(ctx context.Context, id string) (any, error)
	RequestOpening(ctx context.Context, id, member, reason string) (any, error)
	Approve(ctx context.Context, id string) error
	Result(ctx context.Context, id string) (any, error)
}

// ZKControl is the zero-knowledge cloud (pkg/zk) on this device.
type ZKControl interface {
	List() (any, error)
	Put(ctx context.Context, name string, r io.Reader) error
	Get(ctx context.Context, name string, w io.Writer) error
	Delete(ctx context.Context, name string) error
	MakeDir(ctx context.Context, path string) error
	Move(ctx context.Context, from, to string) error
	// Storage is how many machines offer this device storage, and how
	// many of them answer right now.
	Storage(ctx context.Context) any
	// Nodes are the storage machines this device may use here.
	Nodes() []string
}

// CreditsControl is prepaid credits.
type CreditsControl interface {
	View(ctx context.Context) (any, error)
	TopUp(ctx context.Context, guest string, amount float64, note string) error
	Decide(ctx context.Context, id string, accept bool) error
}

// PairControl is "add a device" on the owner's main device.
// NearbyControl is adding machines nearby (pkg/agent nearby.go).
type NearbyControl interface {
	List() any
	Hello(id string) (any, error)
	Add(ctx context.Context, id string) (any, error)
	Dismiss(id string)
}

type PairControl interface {
	Start(ctx context.Context) (any, error)
	Status(ctx context.Context) any
	// Approve adds the device that scanned the code; mobile makes it a
	// mobile device whatever it said it is.
	Approve(ctx context.Context, roles []string, mobile bool) (any, error)
	Cancel()
}

// OffersControl is this machine's offers and grants, as the API sees it.
type OffersControl interface {
	View() any
	AddShare(raw json.RawMessage) error
	RemoveShare(name string) error
	AddGrant(raw json.RawMessage) (any, error)
	RevokeGrant(id string) error
	AddJobExit(name string) (any, error)
	RemoveJobExit(name string) error
	SetCompute(raw json.RawMessage) error
	SetPlay(raw json.RawMessage) error
	SetStorage(raw json.RawMessage) error
	SetContainers(raw json.RawMessage) error
}

// OwnerSettingsControl is the owner's settings for all their devices.
type OwnerSettingsControl interface {
	View() any
	Update(raw json.RawMessage) error
}

// ContainersControl is this owner's containers on others' machines.
type ContainersControl interface {
	List(ctx context.Context) any
	New(ctx context.Context, host, name, image string, internet bool) (any, error)
	Act(ctx context.Context, host, id, action string) error
	// Shell is a connection carrying rshell frames to a shell in it.
	Shell(ctx context.Context, host, id string) (net.Conn, error)
}

// InvitesControl is inviting friends.
type InvitesControl interface {
	List() any
	Create(ctx context.Context, name string, roles []string, days int) (any, error)
	Cancel(id string) error
}

// IdentityControl is the identity on this device.
type IdentityControl interface {
	View() any
	// Backup is the identity as a file, locked with passphrase if one
	// is given.
	Backup(passphrase string) ([]byte, error)
	// NewCloudKey gives the private cloud a new key (the owner's other
	// devices fetch it).
	NewCloudKey(ctx context.Context) error
	// NewOwnerKey replaces the owner's key (the old one, and anything
	// only it signed, stops counting; the owner's other devices fetch the
	// new one).
	NewOwnerKey(ctx context.Context) error
	// NewOwnerKeyTo replaces it with the key given (hex seed): another
	// network of this device made it (only over the control socket).
	NewOwnerKeyTo(ctx context.Context, seed, gone string) error
}

// JobsControl runs this owner's jobs on other hosts.
type JobsControl interface {
	Run(ctx context.Context, raw json.RawMessage) (any, error)
	List(ctx context.Context) any
	Logs(ctx context.Context, host, id string) (string, error)
	Stop(ctx context.Context, host, id string) error
	// Play opens a play session's stream (see cmd/ratlines-play).
	Play(ctx context.Context, host, resource string, codecs []string, egress bool) (net.Conn, error)
	// Space asks a gaming machine about the caller's space there
	// (pathQuery: "/{resource}[/file|/dir]?..."; body at most 1 MB).
	Space(ctx context.Context, method, host, pathQuery string, body []byte) (*http.Response, error)
}

// ResourcesControl is the agent's side of exclusive resources.
type ResourcesControl interface {
	List(ctx context.Context) (any, error)
	Book(ctx context.Context, req json.RawMessage) (any, error)
	Release(ctx context.Context, id string) error
	Offer() any
	SetOffer(on bool) error
}

// AutopanicControl is the agent's autopanic guard, as the API sees it.
type AutopanicControl interface {
	// Status is the settings in force and any countdowns.
	Status() any
	// Cancel is the owner saying all is well.
	Cancel()
}

// Bluetooth is this device's Bluetooth gossip: its address and the
// devices known to have Bluetooth, with when each was last synced with.
type Bluetooth struct {
	Addr  string          `json:"addr"`
	Peers []BluetoothPeer `json:"peers"`
}

// BluetoothPeer is one device reachable, perhaps, over Bluetooth.
type BluetoothPeer struct {
	Name     string    `json:"name"`
	Addr     string    `json:"addr"`
	LastSync time.Time `json:"last_sync,omitempty"`
}

// Handler routes the API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		st := s.Node.Status()
		// Whether a quiet device is on isn't shown, but to its owner.
		nw := s.Node.Network()
		me, _ := nw.Device(st.Name)
		for i := range st.Peers {
			p := &st.Peers[i]
			if d, ok := nw.Device(p.Name); !ok || !d.Quiet || d.Owner != "" && d.Owner == me.Owner {
				p.Quiet = false
				continue
			}
			p.Online, p.LastHandshake, p.RxBytes, p.TxBytes = false, time.Time{}, 0, 0
		}
		var bt *Bluetooth
		if s.Bluetooth != nil {
			bt = s.Bluetooth()
		}
		writeJSON(w, http.StatusOK, struct {
			node.Status
			Mode      string     `json:"mode"`
			HasChat   bool       `json:"has_chat"`
			HasAdmin  bool       `json:"has_admin"`
			Bluetooth *Bluetooth `json:"bluetooth,omitempty"`
			Private   bool       `json:"private,omitempty"`
		}{st, s.Mode, s.Chat != nil, s.Admin != nil, bt, s.Private})
	})
	mux.HandleFunc("GET /network-offer", func(w http.ResponseWriter, r *http.Request) {
		if s.NetOffer == nil || PeerUID(r.Context()) != 0 {
			http.Error(w, "for this machine's own agent only", http.StatusForbidden)
			return
		}
		v, err := s.NetOffer()
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		writeJSON(w, http.StatusOK, v)
	})
	mux.HandleFunc("GET /netshares", func(w http.ResponseWriter, r *http.Request) {
		if s.Netshares == nil {
			writeJSON(w, http.StatusOK, struct{}{})
			return
		}
		writeJSON(w, http.StatusOK, s.Netshares())
	})
	mux.HandleFunc("GET /upkeep", func(w http.ResponseWriter, r *http.Request) {
		if s.Upkeep == nil {
			http.Error(w, "this machine doesn't measure its upkeep (start the agent with -energy FILE)", http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, s.Upkeep())
	})
	mux.HandleFunc("GET /upkeep/mine", func(w http.ResponseWriter, r *http.Request) {
		if s.UpkeepMine == nil {
			http.Error(w, "upkeep statements need a coordinator", http.StatusNotFound)
			return
		}
		v, err := s.UpkeepMine(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		writeJSON(w, http.StatusOK, v)
	})
	mux.HandleFunc("GET /resources", func(w http.ResponseWriter, r *http.Request) {
		if s.Resources == nil {
			writeJSON(w, http.StatusOK, []any{})
			return
		}
		v, err := s.Resources.List(r.Context())
		if errors.Is(err, ErrNotFound) {
			writeJSON(w, http.StatusOK, []any{}) // no coordinator: nothing to book
			return
		}
		reply(w, v, err)
	})
	mux.HandleFunc("POST /bookings", func(w http.ResponseWriter, r *http.Request) {
		if s.Resources == nil {
			http.Error(w, "bookings need a coordinator", http.StatusNotFound)
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 4096))
		if err != nil || !json.Valid(raw) {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		v, err := s.Resources.Book(r.Context(), raw)
		if err != nil && !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrForbidden) {
			http.Error(w, err.Error(), http.StatusConflict) // the coordinator said why
			return
		}
		reply(w, v, err)
	})
	mux.HandleFunc("DELETE /bookings/{id}", func(w http.ResponseWriter, r *http.Request) {
		if s.Resources == nil {
			http.Error(w, "bookings need a coordinator", http.StatusNotFound)
			return
		}
		reply(w, nil, s.Resources.Release(r.Context(), r.PathValue("id")))
	})
	mux.HandleFunc("GET /offer", func(w http.ResponseWriter, r *http.Request) {
		if s.Resources == nil {
			writeJSON(w, http.StatusOK, struct{}{})
			return
		}
		writeJSON(w, http.StatusOK, s.Resources.Offer())
	})
	mux.HandleFunc("PUT /offer", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Offer bool `json:"offer"`
		}
		if s.Resources == nil || json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&req) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if err := s.Resources.SetOffer(req.Offer); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, s.Resources.Offer())
	})
	offersOr := func(w http.ResponseWriter) bool {
		if s.Offers == nil {
			http.Error(w, "this device doesn't forward shares (started with -share=false, or not Linux)", http.StatusNotFound)
			return false
		}
		return true
	}
	badReq := func(w http.ResponseWriter, err error) {
		http.Error(w, err.Error(), http.StatusBadRequest)
	}
	mux.HandleFunc("GET /ai", func(w http.ResponseWriter, r *http.Request) {
		if s.AI == nil {
			http.Error(w, "no shared AI endpoint (start the agent with -ai FILE)", http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, s.AI())
	})
	mux.HandleFunc("GET /offers", func(w http.ResponseWriter, r *http.Request) {
		if s.Offers == nil {
			writeJSON(w, http.StatusOK, struct{}{})
			return
		}
		writeJSON(w, http.StatusOK, s.Offers.View())
	})
	mux.HandleFunc("POST /offers", func(w http.ResponseWriter, r *http.Request) {
		if !offersOr(w) {
			return
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 8192))
		if err := s.Offers.AddShare(raw); err != nil {
			badReq(w, err)
			return
		}
		writeJSON(w, http.StatusOK, s.Offers.View())
	})
	mux.HandleFunc("DELETE /offers/{name}", func(w http.ResponseWriter, r *http.Request) {
		if !offersOr(w) {
			return
		}
		if err := s.Offers.RemoveShare(r.PathValue("name")); err != nil {
			badReq(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /grants", func(w http.ResponseWriter, r *http.Request) {
		if !offersOr(w) {
			return
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 8192))
		g, err := s.Offers.AddGrant(raw)
		if err != nil {
			badReq(w, err)
			return
		}
		writeJSON(w, http.StatusOK, g)
	})
	mux.HandleFunc("PUT /offers/play", func(w http.ResponseWriter, r *http.Request) {
		if !offersOr(w) {
			return
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 8192))
		if err := s.Offers.SetPlay(raw); err != nil {
			badReq(w, err)
			return
		}
		writeJSON(w, http.StatusOK, s.Offers.View())
	})
	mux.HandleFunc("PUT /offers/compute", func(w http.ResponseWriter, r *http.Request) {
		if !offersOr(w) {
			return
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 8192))
		if err := s.Offers.SetCompute(raw); err != nil {
			badReq(w, err)
			return
		}
		writeJSON(w, http.StatusOK, s.Offers.View())
	})
	mux.HandleFunc("PUT /offers/storage", func(w http.ResponseWriter, r *http.Request) {
		if !offersOr(w) {
			return
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 8192))
		if err := s.Offers.SetStorage(raw); err != nil {
			badReq(w, err)
			return
		}
		writeJSON(w, http.StatusOK, s.Offers.View())
	})
	jobsOr := func(w http.ResponseWriter) bool {
		if s.Jobs == nil {
			http.Error(w, "jobs need a coordinator", http.StatusNotFound)
			return false
		}
		return true
	}
	mux.HandleFunc("POST /jobs", func(w http.ResponseWriter, r *http.Request) {
		if !jobsOr(w) {
			return
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		v, err := s.Jobs.Run(r.Context(), raw)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		writeJSON(w, http.StatusOK, v)
	})
	// POST /play {"host","resource","codecs","egress"}: on success the
	// connection becomes the session's stream (after a 200 header).
	mux.HandleFunc("POST /play", func(w http.ResponseWriter, r *http.Request) {
		if !jobsOr(w) {
			return
		}
		var req struct {
			Host     string   `json:"host"`
			Resource string   `json:"resource"`
			Codecs   []string `json:"codecs"`
			Egress   bool     `json:"egress"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req) != nil || req.Host == "" || req.Resource == "" {
			http.Error(w, "host and resource are required", http.StatusBadRequest)
			return
		}
		if len(req.Codecs) == 0 {
			req.Codecs = []string{"av1", "h264"}
		}
		remote, err := s.Jobs.Play(context.Background(), req.Host, req.Resource, req.Codecs, req.Egress)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer remote.Close()
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no streaming here", http.StatusInternalServerError)
			return
		}
		c, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: application/x-ratlines-play\r\n\r\n")
		done := make(chan struct{}, 2)
		go func() { io.Copy(remote, buf.Reader); done <- struct{}{} }()
		go func() { io.Copy(c, remote); done <- struct{}{} }()
		<-done
	})
	pairOr := func(w http.ResponseWriter) bool {
		if s.Pair == nil {
			http.Error(w, "adding devices needs a coordinator", http.StatusNotFound)
			return false
		}
		return true
	}
	mux.HandleFunc("POST /pair", func(w http.ResponseWriter, r *http.Request) {
		if !pairOr(w) {
			return
		}
		v, err := s.Pair.Start(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		writeJSON(w, http.StatusOK, v)
	})
	mux.HandleFunc("GET /pair", func(w http.ResponseWriter, r *http.Request) {
		if s.Pair == nil {
			writeJSON(w, http.StatusOK, struct{}{})
			return
		}
		writeJSON(w, http.StatusOK, s.Pair.Status(r.Context()))
	})
	mux.HandleFunc("POST /pair/approve", func(w http.ResponseWriter, r *http.Request) {
		if !pairOr(w) {
			return
		}
		var req struct {
			Roles  []string `json:"roles"`
			Mobile bool     `json:"mobile"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
		v, err := s.Pair.Approve(r.Context(), req.Roles, req.Mobile)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		writeJSON(w, http.StatusOK, v)
	})
	mux.HandleFunc("DELETE /pair", func(w http.ResponseWriter, r *http.Request) {
		if pairOr(w) {
			s.Pair.Cancel()
			w.WriteHeader(http.StatusNoContent)
		}
	})
	// Machines nearby that want to be added (no code to carry over).
	mux.HandleFunc("GET /nearby", func(w http.ResponseWriter, r *http.Request) {
		if s.Nearby == nil {
			writeJSON(w, http.StatusOK, []any{})
			return
		}
		writeJSON(w, http.StatusOK, s.Nearby.List())
	})
	nearby := func(fn func(id string, r *http.Request) (any, error)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if s.Nearby == nil {
				http.Error(w, "not here: add devices from the one that holds your identity", http.StatusNotFound)
				return
			}
			v, err := fn(r.PathValue("id"), r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
			writeJSON(w, http.StatusOK, v)
		}
	}
	mux.HandleFunc("POST /nearby/{id}/hello", nearby(func(id string, _ *http.Request) (any, error) { return s.Nearby.Hello(id) }))
	mux.HandleFunc("POST /nearby/{id}/add", nearby(func(id string, r *http.Request) (any, error) { return s.Nearby.Add(r.Context(), id) }))
	mux.HandleFunc("DELETE /nearby/{id}", nearby(func(id string, _ *http.Request) (any, error) {
		s.Nearby.Dismiss(id)
		return map[string]bool{"ok": true}, nil
	}))
	lostOr := func(w http.ResponseWriter) bool {
		if s.Lost == nil {
			http.Error(w, "lost mode needs a coordinator", http.StatusNotFound)
			return false
		}
		return true
	}
	mux.HandleFunc("GET /lost", func(w http.ResponseWriter, r *http.Request) {
		if s.Lost == nil {
			writeJSON(w, http.StatusOK, []any{})
			return
		}
		v, err := s.Lost.List(r.Context())
		reply(w, v, err)
	})
	mux.HandleFunc("POST /lost", func(w http.ResponseWriter, r *http.Request) {
		if !lostOr(w) {
			return
		}
		var req struct {
			Device    string   `json:"device"`
			Reason    string   `json:"reason"`
			ReportTo  []string `json:"report_to"`
			ReportDNS []string `json:"report_dns"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req) != nil || req.Device == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		owner := s.ownerOf(req.Device)
		v, err := s.Lost.Report(r.Context(), req.Device, req.Reason, req.ReportTo, req.ReportDNS)
		if err == nil && s.DeviceGone != nil {
			go s.DeviceGone(req.Device, owner)
		}
		reply(w, v, err)
	})
	mux.HandleFunc("POST /lost/resolve", func(w http.ResponseWriter, r *http.Request) {
		if !lostOr(w) {
			return
		}
		var req struct {
			Keep []string `json:"keep"`
			Lost []string `json:"lost"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		v, err := s.Lost.Resolve(r.Context(), req.Keep, req.Lost)
		reply(w, v, err)
	})
	verOr := func(w http.ResponseWriter) bool {
		if s.Verify == nil {
			http.Error(w, "verification needs a coordinator", http.StatusNotFound)
			return false
		}
		return true
	}
	zkOr := func(w http.ResponseWriter) bool {
		if s.ZK == nil {
			http.Error(w, "no zero-knowledge cloud: start the agent with -zk-nodes", http.StatusNotFound)
			return false
		}
		return true
	}
	mux.HandleFunc("/machines/{name}/manage/{path...}", func(w http.ResponseWriter, r *http.Request) {
		if s.Remote == nil {
			http.Error(w, "not available here", http.StatusNotFound)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		path := "/" + r.PathValue("path")
		if r.URL.RawQuery != "" {
			path += "?" + r.URL.RawQuery
		}
		resp, err := s.Remote(r.Context(), r.PathValue("name"), r.Method, path, body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		if ct := resp.Header.Get("Content-Type"); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, io.LimitReader(resp.Body, 4<<20))
	})
	mux.HandleFunc("GET /meeting-point", func(w http.ResponseWriter, r *http.Request) {
		if s.Meeting == nil {
			http.Error(w, "only without a coordinator", http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, s.Meeting.View())
	})
	mux.HandleFunc("PUT /meeting-point", func(w http.ResponseWriter, r *http.Request) {
		if s.Meeting == nil {
			http.Error(w, "only without a coordinator", http.StatusNotFound)
			return
		}
		var req struct {
			On   bool `json:"on"`
			Port int  `json:"port"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&req) != nil || req.Port < 0 || req.Port > 65535 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if err := s.Meeting.Set(req.On, req.Port); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /play/setup", func(w http.ResponseWriter, r *http.Request) {
		if s.PlaySetup == nil {
			http.Error(w, "not available here", http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, s.PlaySetup.State())
	})
	mux.HandleFunc("POST /play/setup", func(w http.ResponseWriter, r *http.Request) {
		if s.PlaySetup == nil {
			http.Error(w, "not available here", http.StatusNotFound)
			return
		}
		if err := s.PlaySetup.Start(); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		writeJSON(w, http.StatusAccepted, s.PlaySetup.State())
	})
	mux.HandleFunc("GET /zk/nodes", func(w http.ResponseWriter, r *http.Request) {
		if s.ZK == nil {
			writeJSON(w, http.StatusOK, []string{})
			return
		}
		writeJSON(w, http.StatusOK, s.ZK.Nodes())
	})
	mux.HandleFunc("GET /zk/storage", func(w http.ResponseWriter, r *http.Request) {
		if s.ZK == nil {
			writeJSON(w, http.StatusOK, map[string]int{"nodes": 0, "usable": 0})
			return
		}
		writeJSON(w, http.StatusOK, s.ZK.Storage(r.Context()))
	})
	mux.HandleFunc("GET /zk/files", func(w http.ResponseWriter, r *http.Request) {
		if zkOr(w) {
			v, err := s.ZK.List()
			reply(w, v, err)
		}
	})
	mux.HandleFunc("POST /zk/files", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		if !zkOr(w) || name == "" || strings.ContainsRune(name, 0) {
			http.Error(w, "bad name", http.StatusBadRequest)
			return
		}
		body := io.Reader(r.Body)
		if r.ContentLength >= 0 {
			body = &exactly{r: r.Body, left: r.ContentLength}
		}
		reply(w, nil, s.ZK.Put(r.Context(), name, body))
	})
	mux.HandleFunc("GET /zk/files/{name...}", func(w http.ResponseWriter, r *http.Request) {
		if zkOr(w) {
			w.Header().Set("Content-Type", "application/octet-stream")
			if err := s.ZK.Get(r.Context(), r.PathValue("name"), w); err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
			}
		}
	})
	mux.HandleFunc("DELETE /zk/files/{name...}", func(w http.ResponseWriter, r *http.Request) {
		if zkOr(w) {
			reply(w, nil, s.ZK.Delete(r.Context(), r.PathValue("name")))
		}
	})
	mux.HandleFunc("POST /zk/dirs", func(w http.ResponseWriter, r *http.Request) {
		if zkOr(w) {
			reply(w, nil, s.ZK.MakeDir(r.Context(), r.URL.Query().Get("name")))
		}
	})
	mux.HandleFunc("POST /zk/move", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			From string `json:"from"`
			To   string `json:"to"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if zkOr(w) {
			reply(w, nil, s.ZK.Move(r.Context(), req.From, req.To))
		}
	})
	mux.HandleFunc("POST /onion/connect", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Spec string `json:"spec"`
		}
		if s.OnionConnect == nil || json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req) != nil {
			http.Error(w, "onion routing needs a coordinator", http.StatusNotFound)
			return
		}
		reply(w, nil, s.OnionConnect(req.Spec))
	})
	mux.HandleFunc("GET /onion", func(w http.ResponseWriter, r *http.Request) {
		if s.Onion == nil {
			writeJSON(w, http.StatusOK, map[string]any{"on": false})
			return
		}
		writeJSON(w, http.StatusOK, s.Onion())
	})
	credOr := func(w http.ResponseWriter) bool {
		if s.Credits == nil {
			http.Error(w, "credits need a coordinator", http.StatusNotFound)
			return false
		}
		return true
	}
	mux.HandleFunc("GET /credits", func(w http.ResponseWriter, r *http.Request) {
		if credOr(w) {
			v, err := s.Credits.View(r.Context())
			reply(w, v, err)
		}
	})
	mux.HandleFunc("POST /credits/topup", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Guest  string  `json:"guest"`
			Amount float64 `json:"amount"`
			Note   string  `json:"note"`
		}
		if !credOr(w) || json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req) != nil {
			return
		}
		reply(w, nil, s.Credits.TopUp(r.Context(), req.Guest, req.Amount, req.Note))
	})
	mux.HandleFunc("POST /credits/{id}/{action}", func(w http.ResponseWriter, r *http.Request) {
		if credOr(w) {
			reply(w, nil, s.Credits.Decide(r.Context(), r.PathValue("id"), r.PathValue("action") == "accept"))
		}
	})
	mux.HandleFunc("GET /verify", func(w http.ResponseWriter, r *http.Request) {
		if verOr(w) {
			v, err := s.Verify.View(r.Context())
			reply(w, v, err)
		}
	})
	mux.HandleFunc("POST /verify/vouch", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Subject  string `json:"subject"`
			RealName string `json:"real_name"`
			Address  string `json:"address"`
			How      string `json:"how"`
		}
		if !verOr(w) || json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req) != nil {
			return
		}
		reply(w, nil, s.Verify.Vouch(r.Context(), req.Subject, req.RealName, req.Address, req.How))
	})
	mux.HandleFunc("POST /agreements", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Title, Hardware, Value string
			Members                []verify.Member
		}
		if !verOr(w) || json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req) != nil {
			return
		}
		v, err := s.Verify.Propose(r.Context(), req.Title, req.Hardware, req.Value, req.Members)
		reply(w, v, err)
	})
	mux.HandleFunc("POST /agreements/{id}/sign", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			RealName string `json:"real_name"`
			Address  string `json:"address"`
		}
		if !verOr(w) || json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req) != nil {
			return
		}
		reply(w, nil, s.Verify.Sign(r.Context(), r.PathValue("id"), req.RealName, req.Address))
	})
	mux.HandleFunc("GET /agreements/{id}/members", func(w http.ResponseWriter, r *http.Request) {
		if verOr(w) {
			v, err := s.Verify.Members(r.Context(), r.PathValue("id"))
			reply(w, v, err)
		}
	})
	mux.HandleFunc("POST /agreements/{id}/open", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Member, Reason string }
		if !verOr(w) || json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req) != nil {
			return
		}
		v, err := s.Verify.RequestOpening(r.Context(), r.PathValue("id"), req.Member, req.Reason)
		reply(w, v, err)
	})
	mux.HandleFunc("POST /openings/{id}/approve", func(w http.ResponseWriter, r *http.Request) {
		if verOr(w) {
			reply(w, nil, s.Verify.Approve(r.Context(), r.PathValue("id")))
		}
	})
	mux.HandleFunc("GET /openings/{id}/result", func(w http.ResponseWriter, r *http.Request) {
		if verOr(w) {
			v, err := s.Verify.Result(r.Context(), r.PathValue("id"))
			reply(w, v, err)
		}
	})
	mux.HandleFunc("GET /alerts", func(w http.ResponseWriter, r *http.Request) {
		if s.Lost == nil {
			writeJSON(w, http.StatusOK, []any{})
			return
		}
		v, err := s.Lost.Alerts(r.Context())
		reply(w, v, err)
	})
	mux.HandleFunc("POST /alerts", func(w http.ResponseWriter, r *http.Request) {
		if !lostOr(w) {
			return
		}
		var req struct{ Device, Message, Audience string }
		if json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		v, err := s.Lost.Raise(r.Context(), req.Device, req.Message, req.Audience)
		reply(w, v, err)
	})
	mux.HandleFunc("PUT /alerts/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !lostOr(w) {
			return
		}
		var req struct{ Message string }
		json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req)
		reply(w, nil, s.Lost.Update(r.Context(), r.PathValue("id"), req.Message))
	})
	mux.HandleFunc("DELETE /alerts/{id}", func(w http.ResponseWriter, r *http.Request) {
		if lostOr(w) {
			reply(w, nil, s.Lost.Update(r.Context(), r.PathValue("id"), ""))
		}
	})
	mux.HandleFunc("POST /alerts/{id}/replies", func(w http.ResponseWriter, r *http.Request) {
		if !lostOr(w) {
			return
		}
		var req struct{ Message string }
		if json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req) != nil || req.Message == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		reply(w, nil, s.Lost.Reply(r.Context(), r.PathValue("id"), req.Message))
	})
	mux.HandleFunc("GET /alerts/{id}/replies", func(w http.ResponseWriter, r *http.Request) {
		if !lostOr(w) {
			return
		}
		v, err := s.Lost.Replies(r.Context(), r.PathValue("id"))
		reply(w, v, err)
	})
	mux.HandleFunc("GET /lost/{name}/reports", func(w http.ResponseWriter, r *http.Request) {
		if !lostOr(w) {
			return
		}
		v, err := s.Lost.Reports(r.Context(), r.PathValue("name"))
		reply(w, v, err)
	})
	mux.HandleFunc("GET /jobs", func(w http.ResponseWriter, r *http.Request) {
		if s.Jobs == nil {
			writeJSON(w, http.StatusOK, []any{})
			return
		}
		writeJSON(w, http.StatusOK, s.Jobs.List(r.Context()))
	})
	mux.HandleFunc("GET /jobs/{host}/{id}/logs", func(w http.ResponseWriter, r *http.Request) {
		if !jobsOr(w) {
			return
		}
		logs, err := s.Jobs.Logs(r.Context(), r.PathValue("host"), r.PathValue("id"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, logs)
	})
	mux.HandleFunc("DELETE /jobs/{host}/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !jobsOr(w) {
			return
		}
		if err := s.Jobs.Stop(r.Context(), r.PathValue("host"), r.PathValue("id")); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /job-exits", func(w http.ResponseWriter, r *http.Request) {
		if !offersOr(w) {
			return
		}
		var req struct {
			Name string `json:"name"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&req)
		v, err := s.Offers.AddJobExit(req.Name)
		if err != nil {
			badReq(w, err)
			return
		}
		writeJSON(w, http.StatusOK, v)
	})
	mux.HandleFunc("DELETE /job-exits/{name}", func(w http.ResponseWriter, r *http.Request) {
		if !offersOr(w) {
			return
		}
		if err := s.Offers.RemoveJobExit(r.PathValue("name")); err != nil {
			badReq(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("DELETE /grants/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !offersOr(w) {
			return
		}
		if err := s.Offers.RevokeGrant(r.PathValue("id")); err != nil {
			badReq(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /autopanic", func(w http.ResponseWriter, r *http.Request) {
		if s.Autopanic == nil {
			writeJSON(w, http.StatusOK, struct{}{})
			return
		}
		writeJSON(w, http.StatusOK, s.Autopanic.Status())
	})
	mux.HandleFunc("POST /autopanic/cancel", func(w http.ResponseWriter, r *http.Request) {
		if s.Autopanic == nil {
			http.Error(w, "no autopanic", http.StatusNotFound)
			return
		}
		s.Autopanic.Cancel()
		writeJSON(w, http.StatusOK, struct{}{})
	})
	invOr := func(w http.ResponseWriter) bool {
		if s.Invites == nil {
			http.Error(w, "inviting needs a coordinator, and your identity on this device", http.StatusNotFound)
			return false
		}
		return true
	}
	mux.HandleFunc("GET /invites", func(w http.ResponseWriter, r *http.Request) {
		if invOr(w) {
			writeJSON(w, http.StatusOK, s.Invites.List())
		}
	})
	mux.HandleFunc("POST /invites", func(w http.ResponseWriter, r *http.Request) {
		if !invOr(w) {
			return
		}
		var req struct {
			Name  string   `json:"name"`
			Roles []string `json:"roles"`
			Days  int      `json:"days"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		v, err := s.Invites.Create(r.Context(), req.Name, req.Roles, req.Days)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, v)
	})
	mux.HandleFunc("DELETE /invites/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !invOr(w) {
			return
		}
		if err := s.Invites.Cancel(r.PathValue("id")); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	// The agent itself, for an installer that brings a friend in.
	mux.HandleFunc("GET /installer/agent", func(w http.ResponseWriter, r *http.Request) {
		exe, err := os.Executable()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Arch", runtime.GOOS+"/"+runtime.GOARCH)
		http.ServeFile(w, r, exe)
	})
	ctrOr := func(w http.ResponseWriter) bool {
		if s.Containers == nil {
			http.Error(w, "containers need this device to be in a network with a certificate", http.StatusNotFound)
			return false
		}
		return true
	}
	mux.HandleFunc("GET /containers", func(w http.ResponseWriter, r *http.Request) {
		if ctrOr(w) {
			writeJSON(w, http.StatusOK, s.Containers.List(r.Context()))
		}
	})
	mux.HandleFunc("POST /containers", func(w http.ResponseWriter, r *http.Request) {
		if !ctrOr(w) {
			return
		}
		var req struct {
			Host     string `json:"host"`
			Name     string `json:"name"`
			Image    string `json:"image"`
			Internet bool   `json:"internet"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req) != nil || req.Host == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		v, err := s.Containers.New(r.Context(), req.Host, req.Name, req.Image, req.Internet)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		writeJSON(w, http.StatusOK, v)
	})
	mux.HandleFunc("POST /containers/{host}/{id}/{action}", func(w http.ResponseWriter, r *http.Request) {
		if !ctrOr(w) {
			return
		}
		if err := s.Containers.Act(r.Context(), r.PathValue("host"), r.PathValue("id"), r.PathValue("action")); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("DELETE /containers/{host}/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !ctrOr(w) {
			return
		}
		if err := s.Containers.Act(r.Context(), r.PathValue("host"), r.PathValue("id"), "remove"); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	// The shell: this socket's connection is taken over and joined to the
	// host's (rshell frames both ways).
	mux.HandleFunc("GET /containers/{host}/{id}/shell", func(w http.ResponseWriter, r *http.Request) {
		if !ctrOr(w) {
			return
		}
		remote, err := s.Containers.Shell(context.Background(), r.PathValue("host"), r.PathValue("id"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer remote.Close()
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "can't take over the connection", http.StatusInternalServerError)
			return
		}
		local, brw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer local.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: rshell\r\nConnection: Upgrade\r\n\r\n")
		brw.Flush()
		done := make(chan struct{}, 2)
		go func() { io.Copy(remote, brw.Reader); done <- struct{}{} }()
		go func() { io.Copy(local, remote); done <- struct{}{} }()
		<-done
	})
	mux.HandleFunc("PUT /offers/containers", func(w http.ResponseWriter, r *http.Request) {
		if s.Offers == nil {
			http.Error(w, "this device doesn't offer anything (it doesn't forward)", http.StatusNotFound)
			return
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 8192))
		if err := s.Offers.SetContainers(raw); err != nil {
			badReq(w, err)
			return
		}
		writeJSON(w, http.StatusOK, s.Offers.View())
	})
	mux.HandleFunc("GET /owner/settings", func(w http.ResponseWriter, r *http.Request) {
		if s.Settings == nil {
			http.Error(w, "not available here", http.StatusNotFound)
			return
		}
		v := map[string]any{"settings": s.Settings.View()}
		if s.ExitCandidates != nil {
			v["exit_candidates"] = s.ExitCandidates()
		}
		writeJSON(w, http.StatusOK, v)
	})
	mux.HandleFunc("PUT /owner/settings", func(w http.ResponseWriter, r *http.Request) {
		if s.Settings == nil {
			http.Error(w, "not available here", http.StatusNotFound)
			return
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 8192))
		if err := s.Settings.Update(raw); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, s.Settings.View())
	})
	mux.HandleFunc("GET /identity", func(w http.ResponseWriter, r *http.Request) {
		if s.Identity == nil {
			http.Error(w, "not available here", http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, s.Identity.View())
	})
	mux.HandleFunc("POST /identity/new-cloud-key", func(w http.ResponseWriter, r *http.Request) {
		if s.Identity == nil {
			http.Error(w, "not available here", http.StatusNotFound)
			return
		}
		if err := s.Identity.NewCloudKey(r.Context()); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /identity/new-owner-key", func(w http.ResponseWriter, r *http.Request) {
		if s.Identity == nil {
			http.Error(w, "not available here", http.StatusNotFound)
			return
		}
		var req struct {
			Key  string `json:"key"`
			Gone string `json:"gone"` // the device it's because of
		}
		json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
		do := s.Identity.NewOwnerKey
		if req.Key != "" && PeerUID(r.Context()) != 0 {
			// Only the device's first network's agent (root) hands a key over.
			http.Error(w, "a new owner key comes from this device's own agent only", http.StatusForbidden)
			return
		}
		if req.Key != "" {
			do = func(ctx context.Context) error { return s.Identity.NewOwnerKeyTo(ctx, req.Key, req.Gone) }
		}
		if err := do(r.Context()); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /identity/backup", func(w http.ResponseWriter, r *http.Request) {
		if s.Identity == nil {
			http.Error(w, "not available here", http.StatusNotFound)
			return
		}
		var req struct {
			Passphrase string `json:"passphrase"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
		raw, err := s.Identity.Backup(req.Passphrase)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(raw)
	})
	mux.HandleFunc("GET /energy/advice", func(w http.ResponseWriter, r *http.Request) {
		if s.Advice == nil {
			http.Error(w, "not available here", http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, s.Advice(r.Context()))
	})

	mux.HandleFunc("GET /devices", func(w http.ResponseWriter, r *http.Request) {
		n := s.Node.Network()
		self := s.Node.Status().Name
		me, _ := n.Device(self)
		out := []Device{}
		for _, d := range n.Devices {
			out = append(out, Device{Name: d.Name, MeshIP: d.MeshIP, Roles: d.Roles, PublicKey: d.PublicKey, Endpoint: d.Endpoint,
				Self: d.Name == self, Revoked: n.IsRevoked(d.PublicKey), Quarantined: n.IsQuarantined(d.PublicKey),
				Owner: cert.Owner{ID: d.Owner, Name: d.OwnerName}.String(), Mine: d.Name == self || (d.Owner != "" && d.Owner == me.Owner),
				Gives: gives(n, d, me), MeetingPoint: d.MeetingPoint, Mobile: d.Mobile, Quiet: d.Quiet && (d.Owner == "" || d.Owner != me.Owner)})
		}
		// A quarantined device that has gone quiet drops out of the
		// device list; it's still quarantined, so still show it.
		for _, q := range n.Quarantined {
			listed := false
			for _, d := range out {
				listed = listed || d.PublicKey == q.PublicKey
			}
			if !listed && q.Name != "" {
				out = append(out, Device{Name: q.Name, PublicKey: q.PublicKey, Quarantined: true})
			}
		}
		// Devices that are switched off: the network forgets them for a
		// while; this device remembers when it last saw them.
		if s.Seen != nil {
			seen := s.Seen()
			listed := map[string]bool{}
			for i := range out {
				listed[out[i].Name] = true
				if sd, ok := seen[out[i].Name]; ok && sd.PublicKey == out[i].PublicKey && !out[i].Quiet {
					out[i].LastSeen = sd.LastSeen
				}
			}
			for _, sd := range seen {
				if listed[sd.Name] || sd.Name == self || n.IsRevoked(sd.PublicKey) {
					continue
				}
				d := Device{Name: sd.Name, MeshIP: sd.MeshIP, Roles: sd.Roles, PublicKey: sd.PublicKey,
					Owner: cert.Owner{ID: sd.Owner, Name: sd.OwnerName}.String(), Mine: sd.Owner != "" && sd.Owner == me.Owner,
					Mobile: sd.Mobile, LastSeen: sd.LastSeen, Offline: true}
				if sd.Quiet && !d.Mine {
					d.Quiet, d.LastSeen = true, time.Time{}
				}
				out = append(out, d)
			}
		}
		writeJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("DELETE /seen/{name}", func(w http.ResponseWriter, r *http.Request) {
		if s.Forget == nil {
			http.Error(w, "not available here", http.StatusNotFound)
			return
		}
		if err := s.Forget(r.PathValue("name")); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	chat := func(h func(http.ResponseWriter, *http.Request)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if s.Chat == nil {
				http.Error(w, "chat isn't available in this mode", http.StatusNotImplemented)
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("GET /rooms", chat(func(w http.ResponseWriter, r *http.Request) {
		rooms, err := s.Chat.Rooms(r.Context())
		reply(w, rooms, err)
	}))
	mux.HandleFunc("GET /rooms/{room}/messages", chat(func(w http.ResponseWriter, r *http.Request) {
		msgs, err := s.Chat.Messages(r.Context(), r.PathValue("room"))
		reply(w, msgs, err)
	}))
	mux.HandleFunc("POST /rooms/{room}/messages", chat(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Body string `json:"body"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil || req.Body == "" {
			http.Error(w, "body required", http.StatusBadRequest)
			return
		}
		reply(w, nil, s.Chat.Post(r.Context(), r.PathValue("room"), req.Body))
	}))
	mux.HandleFunc("DELETE /rooms/{room}/messages/{id...}", chat(func(w http.ResponseWriter, r *http.Request) {
		reply(w, nil, s.Chat.Delete(r.Context(), r.PathValue("room"), r.PathValue("id")))
	}))
	mux.HandleFunc("PUT /rooms/{room}", chat(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Description string `json:"description"`
		}
		json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)
		reply(w, nil, s.Chat.SetRoom(r.Context(), r.PathValue("room"), req.Description))
	}))

	safety := func(do func(ctx context.Context, name string) error) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if s.Safety == nil {
				http.Error(w, "not available in this mode", http.StatusNotImplemented)
				return
			}
			reply(w, nil, do(r.Context(), r.PathValue("name")))
		}
	}
	mux.HandleFunc("POST /devices/{name}/quarantine", safety(func(ctx context.Context, n string) error { return s.Safety.Quarantine(ctx, n) }))
	mux.HandleFunc("POST /devices/{name}/restore", safety(func(ctx context.Context, n string) error { return s.Safety.Restore(ctx, n) }))
	mux.HandleFunc("POST /devices/{name}/revoke", safety(func(ctx context.Context, n string) error {
		owner := s.ownerOf(n)
		err := s.Safety.Revoke(ctx, n)
		if err == nil && s.DeviceGone != nil {
			go s.DeviceGone(n, owner)
		}
		return err
	}))
	// Your space on a gaming machine: list, files in 1 MB pieces, folders.
	mux.HandleFunc("/play-space/{host}/{rest...}", func(w http.ResponseWriter, r *http.Request) {
		if s.Jobs == nil {
			http.Error(w, "not available here", http.StatusNotFound)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20+1))
		if err != nil || len(body) > 1<<20 {
			http.Error(w, "at most 1 MB at a time", http.StatusRequestEntityTooLarge)
			return
		}
		pq := "/" + r.PathValue("rest")
		if r.URL.RawQuery != "" {
			pq += "?" + r.URL.RawQuery
		}
		resp, err := s.Jobs.Space(r.Context(), r.Method, r.PathValue("host"), pq, body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for _, h := range []string{"Content-Type", "X-Size"} {
			if v := resp.Header.Get(h); v != "" {
				w.Header().Set(h, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
	})
	mux.HandleFunc("GET /identity/lock", func(w http.ResponseWriter, r *http.Request) {
		if s.KeyLock == nil {
			writeJSON(w, http.StatusOK, map[string]bool{"lockable": false})
			return
		}
		writeJSON(w, http.StatusOK, s.KeyLock.State())
	})
	mux.HandleFunc("POST /identity/unlock", func(w http.ResponseWriter, r *http.Request) {
		if s.KeyLock == nil {
			writeJSON(w, http.StatusOK, map[string]bool{"locked": false})
			return
		}
		v, err := s.KeyLock.UnlockFor(r.Context(), PeerPID(r.Context()))
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		writeJSON(w, http.StatusOK, v)
	})
	mux.HandleFunc("POST /identity/lock", func(w http.ResponseWriter, r *http.Request) {
		if s.KeyLock != nil {
			s.KeyLock.Close()
		}
		w.WriteHeader(http.StatusNoContent)
	})
	machine := func(fn func(w http.ResponseWriter, r *http.Request)) func(w http.ResponseWriter, r *http.Request) {
		return func(w http.ResponseWriter, r *http.Request) {
			if s.Machine == nil {
				http.Error(w, "not available on this machine", http.StatusNotImplemented)
				return
			}
			fn(w, r)
		}
	}
	inventory := func(fn func(w http.ResponseWriter, r *http.Request)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if s.Inventory == nil {
				http.Error(w, "no inventory here: only without a coordinator", http.StatusNotFound)
				return
			}
			fn(w, r)
		}
	}
	mux.HandleFunc("GET /inventory", inventory(func(w http.ResponseWriter, r *http.Request) {
		v, err := s.Inventory.List()
		reply(w, v, err)
	}))
	mux.HandleFunc("POST /inventory", inventory(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 32<<10))
		v, err := s.Inventory.Put(raw)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		writeJSON(w, http.StatusOK, v)
	}))
	mux.HandleFunc("DELETE /inventory/{id}", inventory(func(w http.ResponseWriter, r *http.Request) {
		if err := s.Inventory.Remove(r.PathValue("id")); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.HandleFunc("GET /coown", func(w http.ResponseWriter, r *http.Request) {
		if s.CoOwn == nil {
			writeJSON(w, http.StatusOK, []any{})
			return
		}
		writeJSON(w, http.StatusOK, s.CoOwn.View())
	})
	mux.HandleFunc("POST /coown/become-own", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Key string `json:"key"`
		}
		if s.CoOwn == nil || PeerUID(r.Context()) != 0 || json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req) != nil {
			http.Error(w, "for this machine's own agent only", http.StatusForbidden)
			return
		}
		if err := s.CoOwn.BecomeOwnBase(req.Key); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("PUT /coown/open", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Open bool `json:"open"`
			// Own: the machine is its owner's own device.
			Own bool `json:"own"`
		}
		if s.CoOwn == nil || json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req) != nil {
			http.Error(w, "not available here", http.StatusBadRequest)
			return
		}
		if err := s.CoOwn.Allow(req.Open, req.Own); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /coown/{device}", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Kind string          `json:"kind"`
			Body json.RawMessage `json:"body"`
		}
		if s.CoOwn == nil || json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&req) != nil || req.Kind == "" {
			http.Error(w, "which step?", http.StatusBadRequest)
			return
		}
		v, err := s.CoOwn.Step(r.Context(), r.PathValue("device"), req.Kind, req.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		writeJSON(w, http.StatusOK, v)
	})
	mux.HandleFunc("GET /machine", machine(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.Machine.View())
	}))
	mux.HandleFunc("GET /machine/specs", machine(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.Machine.Specs())
	}))
	mux.HandleFunc("PUT /machine/autopanic", machine(func(w http.ResponseWriter, r *http.Request) {
		var a *roles.Autopanic
		if json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&a) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		reply(w, nil, badIf(s.Machine.SetAutopanic(a)))
	}))
	mux.HandleFunc("PUT /machine/cert", machine(func(w http.ResponseWriter, r *http.Request) {
		var c cert.Certificate
		if json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&c) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		reply(w, nil, badIf(s.Machine.InstallCert(c)))
	}))
	// Another name or other roles for one of the owner's machines (or this
	// one): this machine certifies it with the owner key.
	mux.HandleFunc("POST /machine/recertify", machine(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Device string   `json:"device"`
			Name   string   `json:"name"`
			Roles  []string `json:"roles"`
			Mobile *bool    `json:"mobile"` // unset: as it is
		}
		if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		v, err := s.Machine.Recertify(r.Context(), req.Device, req.Name, req.Roles, req.Mobile)
		reply(w, v, badIf(err))
	}))
	mux.HandleFunc("POST /machine/restart", machine(func(w http.ResponseWriter, r *http.Request) {
		reply(w, nil, s.Machine.Restart())
	}))
	mux.HandleFunc("POST /machine/update", machine(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			From  string `json:"from"`
			Force bool   `json:"force"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req) != nil || req.From == "" {
			http.Error(w, "update from which of your machines?", http.StatusBadRequest)
			return
		}
		v, err := s.Machine.UpdateFrom(r.Context(), req.From, req.Force)
		reply(w, v, badIf(err))
	}))
	mux.HandleFunc("GET /update", machine(func(w http.ResponseWriter, r *http.Request) {
		v, err := s.Machine.CheckUpdate(r.Context())
		reply(w, v, err)
	}))
	mux.HandleFunc("POST /update", machine(func(w http.ResponseWriter, r *http.Request) {
		v, err := s.Machine.Update(r.Context())
		reply(w, v, err)
	}))
	mux.HandleFunc("GET /update/archive", machine(func(w http.ResponseWriter, r *http.Request) {
		if err := s.Machine.UpdateArchive(w); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
		}
	}))
	mux.HandleFunc("POST /machine/networks", machine(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Invite       string          `json:"invite"`
			MeetingPoint string          `json:"meeting_point"`
			Offer        json.RawMessage `json:"offer"` // from another of the owner's machines
		}
		if json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&req) != nil || (req.Invite == "" && len(req.Offer) == 0) {
			http.Error(w, "join with which invite?", http.StatusBadRequest)
			return
		}
		if len(req.Offer) > 0 {
			v, err := s.Machine.JoinOffered(r.Context(), req.Offer)
			reply(w, v, badIf(err))
			return
		}
		v, err := s.Machine.JoinNetwork(r.Context(), req.Invite, req.MeetingPoint)
		reply(w, v, badIf(err))
	}))
	mux.HandleFunc("POST /machine/networks/keys", machine(func(w http.ResponseWriter, r *http.Request) {
		v, err := s.Machine.NetworkKeys()
		reply(w, v, badIf(err))
	}))
	mux.HandleFunc("GET /machine/networks/{letter}/companions", machine(func(w http.ResponseWriter, r *http.Request) {
		v, err := s.Machine.Companions(r.Context(), r.PathValue("letter"))
		reply(w, v, badIf(err))
	}))
	mux.HandleFunc("POST /machine/networks/{letter}/take", machine(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Devices []string `json:"devices"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req) != nil || len(req.Devices) == 0 {
			http.Error(w, "take which devices?", http.StatusBadRequest)
			return
		}
		v, err := s.Machine.Take(r.Context(), r.PathValue("letter"), req.Devices)
		reply(w, v, badIf(err))
	}))
	mux.HandleFunc("DELETE /machine/networks/{letter}", machine(func(w http.ResponseWriter, r *http.Request) {
		reply(w, nil, badIf(s.Machine.LeaveNetwork(r.Context(), r.PathValue("letter"))))
	}))

	mux.HandleFunc("POST /leave", func(w http.ResponseWriter, r *http.Request) {
		if s.Leave == nil {
			http.Error(w, "only without a coordinator", http.StatusNotImplemented)
			return
		}
		if err := s.Leave(); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /panic", func(w http.ResponseWriter, r *http.Request) {
		if s.Safety == nil {
			http.Error(w, "not available in this mode", http.StatusNotImplemented)
			return
		}
		if err := s.Safety.Panic(r.Context()); err != nil {
			http.Error(w, "panic failed: "+err.Error()+" (keys NOT wiped)", http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
		fmt.Fprintln(w, "revoked; wiping keys and shutting down")
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		if s.AfterPanic != nil {
			go s.AfterPanic()
		}
	})

	mux.HandleFunc("/admin/", func(w http.ResponseWriter, r *http.Request) {
		if s.Admin == nil {
			http.Error(w, "admin needs a coordinator", http.StatusNotImplemented)
			return
		}
		s.Admin.ServeHTTP(w, r)
	})
	if s.Guard == nil {
		return mux
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := s.Guard(r); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// ErrBadRequest marks what the caller asked wrong (400, not 502).
var ErrBadRequest = errors.New("bad request")

type badReqErr struct{ error }

func (e badReqErr) Unwrap() []error { return []error{e.error, ErrBadRequest} }

// badIf marks err as the caller's (it answers 400).
func badIf(err error) error {
	if err == nil {
		return nil
	}
	return badReqErr{err}
}

func reply(w http.ResponseWriter, v any, err error) {
	switch {
	case errors.Is(err, ErrBadRequest):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, ErrNotFound):
		http.Error(w, err.Error(), http.StatusNotFound)
	case errors.Is(err, ErrForbidden):
		http.Error(w, err.Error(), http.StatusForbidden)
	case err != nil:
		http.Error(w, err.Error(), http.StatusBadGateway)
	case v == nil:
		w.WriteHeader(http.StatusNoContent)
	default:
		writeJSON(w, http.StatusOK, v)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// Serve listens on the Unix socket at path (mode 0600) until ctx ends.
// owner, if set (a user name or numeric uid), is given the socket: the
// agent runs as root, the desktop app as that user.
func Serve(ctx context.Context, h http.Handler, path, owner string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("agentapi: remove stale socket: %w", err)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return fmt.Errorf("agentapi: listen on %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return err
	}
	if owner != "" {
		uid, gid, err := lookupOwner(owner)
		if err != nil {
			ln.Close()
			return err
		}
		if err := os.Lchown(path, uid, gid); err != nil {
			ln.Close()
			return fmt.Errorf("agentapi: hand the socket to %s: %w", owner, err)
		}
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, ConnContext: withPeerUID}
	go func() {
		<-ctx.Done()
		srv.Close()
		os.Remove(path)
	}()
	go srv.Serve(ln)
	return nil
}

func lookupOwner(owner string) (int, int, error) {
	if uid, err := strconv.Atoi(owner); err == nil {
		gid := uid
		if u, err := user.LookupId(owner); err == nil {
			gid, _ = strconv.Atoi(u.Gid)
		}
		return uid, gid, nil
	}
	u, err := user.Lookup(owner)
	if err != nil {
		return 0, 0, fmt.Errorf("agentapi: no user %q", owner)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	return uid, gid, nil
}

// Client returns an HTTP client for the socket; use URLs like
// "http://agent/status".
func Client(path string) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		},
	}, Timeout: 30 * time.Second}
}

// ReadError turns a non-2xx response into an error with its message.
func ReadError(resp *http.Response) error {
	if resp.StatusCode < 300 {
		return nil
	}
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	return fmt.Errorf("%s", trimSpace(string(msg)))
}

func trimSpace(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == ' ') {
		s = s[:len(s)-1]
	}
	return s
}

// ownerOf is a device's owner in this device's view ("" if unknown).
func (s *Server) ownerOf(device string) string {
	if s.Node == nil {
		return ""
	}
	d, _ := s.Node.Network().Device(device)
	return d.Owner
}

// exactly reads a body that must be left bytes long: one that ends sooner
// (the upload cancelled, the connection gone) is an error, not a shorter
// file.
type exactly struct {
	r    io.Reader
	left int64
}

// ErrCutOff: the body ended before its length.
var ErrCutOff = errors.New("the upload stopped before its end")

func (e *exactly) Read(p []byte) (int, error) {
	if e.left <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > e.left {
		p = p[:e.left]
	}
	n, err := e.r.Read(p)
	e.left -= int64(n)
	if err != nil && e.left > 0 {
		return n, ErrCutOff
	}
	if e.left == 0 {
		return n, io.EOF
	}
	return n, nil
}

package agent

import (
	"context"
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/I232826/Ratlines/pkg/vault"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"rsc.io/qr"

	"github.com/I232826/Ratlines/pkg/agentapi"
	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/node"
	"github.com/I232826/Ratlines/pkg/p2p"
	"github.com/I232826/Ratlines/pkg/pair"
)

// Pairing runs "add a device" on the owner's main device (pkg/pair): one
// pairing at a time, its code shown as a QR code.
type Pairing struct {
	Src      *coord.HTTPSource
	StateDir string
	// Invites, without a coordinator: the new device asks this one over
	// libp2p (the invite protocol), and gets the identity once confirmed.
	Invites *Invites
	// Elsewhere: devices are added in the owner's first network, not here
	// (a private network next to it: they come into it by themselves).
	Elsewhere bool
	// N, if set, is the network as this device sees it (names taken).
	N *node.Node
	// Short, if set, offers each pairing's short code (five words, three
	// numbers) nearby and on the public DHT.
	Short *p2p.ShortServer

	mu       sync.Mutex
	code     *pair.Code
	expires  time.Time
	joined   *coord.PairJoin
	approved []string // roles, once the owner confirmed (without a coordinator)
	mobile   bool     // the owner marked the joining device mobile
	done     string   // the paired device, once approved
	short    *pair.Short
}

// current is the running pairing's code and when it ends ("": none).
func (p *Pairing) current() (string, time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.code == nil {
		return "", time.Time{}
	}
	return p.code.String(), p.expires
}

// endShort stops offering the short code (with p.mu held).
func (p *Pairing) endShort() {
	if p.short != nil && p.Short != nil {
		p.Short.Withdraw(p.short.ID())
	}
	p.short = nil
}

// Wire lets the pairing answer over libp2p (no coordinator).
func (p *Pairing) Wire() {
	if p.Invites != nil {
		p.Invites.Own = p.answerOwn
	}
}

// answerOwn is the new device asking (again) over libp2p.
func (p *Pairing) answerOwn(req p2p.InviteRequest) (p2p.InviteAnswer, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.code == nil || p.code.ID() != req.ID {
		return p2p.InviteAnswer{}, false
	}
	code := *p.code
	switch {
	case time.Now().After(p.expires):
		return p2p.InviteAnswer{Error: "that code has expired"}, true
	case !hmac.Equal([]byte(req.Join.MAC), []byte(code.JoinMAC(req.Join))) || req.Join.SealKey == "":
		return p2p.InviteAnswer{Error: "that's not the code's secret"}, true
	case p.joined != nil && p.joined.WireGuardKey != req.Join.WireGuardKey:
		return p2p.InviteAnswer{Error: "another device took that code"}, true
	}
	j := req.Join
	if p.mobile {
		j.Mobile = true // the owner said so: it may claim otherwise
	}
	p.joined = &j
	if p.approved == nil {
		return p2p.InviteAnswer{Error: p2p.ErrInviteWaiting}, true
	}
	b, err := vault.Load(p.StateDir)
	if err != nil {
		return p2p.InviteAnswer{Error: "this device doesn't carry your identity"}, true
	}
	roles := p.approved
	var dc *cert.Certificate
	if j.Mobile {
		// A mobile device gets no owner key: this machine certifies it.
		o, err := p.owner()
		if err != nil {
			return p2p.InviteAnswer{Error: err.Error()}, true
		}
		if slices.Contains(roles, "mobile") {
			roles = []string{"mobile"}
		}
		c, err := cert.SignMobileCert(j.Name, j.WireGuardKey, j.SigningKey, roles, time.Time{}, o.Cert, o.Key)
		if err != nil {
			return p2p.InviteAnswer{Error: err.Error()}, true
		}
		dc, b = &c, b.Mobile()
	}
	sealed, err := b.Seal(j.SealKey)
	if err != nil {
		return p2p.InviteAnswer{Error: err.Error()}, true
	}
	oc := b.OwnerCert
	p.code, p.joined, p.approved, p.done = nil, nil, nil, j.Name
	p.endShort()
	return p2p.InviteAnswer{OwnerCert: &oc, Identity: sealed, Roles: roles, Cert: dc, MAC: code.OwnMAC(oc, sealed, roles, dc), MeshIP: p.Invites.FreeIP()}, true
}

// PairView is GET /pair: the code (and its QR code) while a pairing runs,
// the device that scanned it, and the outcome.
type PairView struct {
	Active  bool      `json:"active"`
	Code    string    `json:"code,omitempty"`
	Short   string    `json:"short,omitempty"`  // five words, three numbers
	QRPNG   string    `json:"qr_png,omitempty"` // base64 PNG
	QRText  string    `json:"qr_text,omitempty"`
	Expires time.Time `json:"expires,omitempty"`
	Joined  *struct {
		Name   string   `json:"name"`
		Roles  []string `json:"roles"`
		Mobile bool     `json:"mobile,omitempty"`
	} `json:"joined,omitempty"`
	Paired string   `json:"paired,omitempty"`
	Roles  []string `json:"owner_roles,omitempty"` // what the owner may give
}

func (p *Pairing) owner() (*cert.OwnerIdentity, error) {
	o, err := cert.LoadOwnerIdentity(p.StateDir)
	if errors.Is(err, cert.ErrNotOwner) {
		return nil, errors.New("this isn't your main device: add devices from the one that holds your identity")
	}
	return o, err
}

// Start opens a pairing (replacing one that's running).
func (p *Pairing) Start(ctx context.Context) (any, error) {
	if p.Elsewhere {
		return nil, errors.New("add devices in your first network: they come into your private network by themselves")
	}
	o, err := p.owner()
	if err != nil {
		return nil, err
	}
	var code pair.Code
	if p.Src == nil && p.Invites != nil && p.Invites.P2P != nil {
		code = pair.NewCode("")
		code.Own, code.P2P = true, p.Invites.P2PNetwork(o.Cert.Owner)
	} else if code, err = (pair.Main{Src: p.Src, Owner: o}).Open(ctx); err != nil {
		return nil, err
	}
	var short *pair.Short
	if p.Short != nil {
		s := pair.NewShort()
		short = &s
	}
	p.mu.Lock()
	p.endShort()
	p.code, p.expires, p.joined, p.approved, p.done, p.mobile = &code, time.Now().Add(10*time.Minute), nil, nil, "", false
	p.short = short
	expires := p.expires
	p.mu.Unlock()
	if short != nil {
		p.Short.Offer(short.ID(), short.Seal(code.String()), expires)
	}
	return p.Status(ctx), nil
}

// Status is GET /pair; it also looks for a device that scanned the code.
func (p *Pairing) Status(ctx context.Context) any {
	p.mu.Lock()
	code, joined, done, expires, short := p.code, p.joined, p.done, p.expires, p.short
	p.mu.Unlock()
	v := PairView{Paired: done}
	if o, err := p.owner(); err == nil {
		v.Roles = o.Cert.Roles
	}
	if code == nil || time.Now().After(expires) {
		return v
	}
	if joined == nil && p.Src != nil {
		if j, err := (pair.Main{Src: p.Src}).Pending(ctx, *code); err == nil && j != nil {
			p.mu.Lock()
			p.joined, joined = j, j
			p.mu.Unlock()
		}
	}
	v.Active, v.Code, v.Expires = true, code.String(), expires
	if short != nil {
		v.Short = short.String()
	}
	if q, err := qr.Encode(code.String(), qr.M); err == nil {
		q.Scale = 8
		v.QRPNG = base64.StdEncoding.EncodeToString(q.PNG())
		v.QRText = QRText(q)
	}
	if joined != nil {
		v.Joined = &struct {
			Name   string   `json:"name"`
			Roles  []string `json:"roles"`
			Mobile bool     `json:"mobile,omitempty"`
		}{joined.Name, joined.Roles, joined.Mobile}
	}
	return v
}

// Approve adds the device that scanned the code, with roles (default: what
// it asked for).
func (p *Pairing) Approve(ctx context.Context, roles []string, mobile bool) (any, error) {
	o, err := p.owner()
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	code, joined := p.code, p.joined
	if joined != nil && mobile {
		// The owner can make it mobile (only ever fewer rights), whatever
		// the device said it is.
		p.mobile, joined.Mobile = true, true
	}
	p.mu.Unlock()
	if code == nil || joined == nil {
		return nil, errors.New("no device has scanned the code yet")
	}
	if p.N != nil {
		if d, ok := p.N.Network().Device(joined.Name); ok && d.PublicKey != joined.WireGuardKey {
			return nil, fmt.Errorf("%s is taken in this network: give the new device another name and scan again", joined.Name)
		}
	}
	if len(roles) == 0 && len(joined.Roles) == 0 {
		roles = p.defaultRoles(o)
	}
	if p.Src == nil {
		return p.approveOwn(ctx, *joined, roles)
	}
	var id *vault.Bundle
	if b, err := vault.Load(p.StateDir); err == nil {
		id = &b // the new device carries the identity too
	}
	ip, err := pair.Main{Src: p.Src, Owner: o, Identity: id}.Approve(ctx, *code, *joined, roles)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.code, p.joined, p.done = nil, nil, joined.Name
	p.endShort()
	p.mu.Unlock()
	return map[string]string{"name": joined.Name, "mesh_ip": ip}, nil
}

// approveOwn: without a coordinator, the new device gets its answer when
// it asks next (every few seconds); wait for that.
func (p *Pairing) approveOwn(ctx context.Context, joined coord.PairJoin, roles []string) (any, error) {
	if len(roles) == 0 {
		roles = joined.Roles
	}
	if len(roles) == 0 {
		return nil, errors.New("which roles?")
	}
	p.mu.Lock()
	p.approved = roles
	p.mu.Unlock()
	for i := 0; i < 40; i++ {
		p.mu.Lock()
		done := p.done
		p.mu.Unlock()
		if done == joined.Name {
			return map[string]string{"name": done}, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	return map[string]string{"name": joined.Name}, nil // it takes it when it asks next
}

// defaultRoles is what a device gets when nobody named roles: those of the
// main device itself, as far as the owner may give them.
func (p *Pairing) defaultRoles(o *cert.OwnerIdentity) []string {
	raw, err := os.ReadFile(filepath.Join(p.StateDir, "device.cert"))
	if err != nil {
		return nil
	}
	var c cert.Certificate
	if json.Unmarshal(raw, &c) != nil {
		return nil
	}
	var out []string
	for _, r := range c.Roles {
		if slices.Contains(o.Cert.Roles, r) {
			out = append(out, r)
		}
	}
	return out
}

// Cancel ends a running pairing (the code stops working at the
// coordinator when it expires; here it's forgotten now).
func (p *Pairing) Cancel() {
	p.mu.Lock()
	p.code, p.joined = nil, nil
	p.endShort()
	p.mu.Unlock()
}

// QRText draws a QR code with block characters (two rows per line), for
// terminals.
func QRText(q *qr.Code) string {
	var b strings.Builder
	n := q.Size
	at := func(x, y int) bool { return x >= 0 && y >= 0 && x < n && y < n && q.Black(x, y) }
	for y := -2; y < n+2; y += 2 {
		for x := -2; x < n+2; x++ {
			top, bottom := at(x, y), at(x, y+1)
			switch {
			case top && bottom:
				b.WriteRune(' ')
			case top:
				b.WriteRune('▄')
			case bottom:
				b.WriteRune('▀')
			default:
				b.WriteRune('█')
			}
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// API adapts the pairing to the agent API.
func (p *Pairing) API() agentapi.PairControl { return p }

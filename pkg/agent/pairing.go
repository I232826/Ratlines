package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"ratlines/pkg/vault"
	"slices"
	"strings"
	"sync"
	"time"

	"rsc.io/qr"

	"ratlines/pkg/agentapi"
	"ratlines/pkg/cert"
	"ratlines/pkg/coord"
	"ratlines/pkg/pair"
)

// Pairing runs "add a device" on the owner's main device (pkg/pair): one
// pairing at a time, its code shown as a QR code.
type Pairing struct {
	Src      *coord.HTTPSource
	StateDir string

	mu      sync.Mutex
	code    *pair.Code
	expires time.Time
	joined  *coord.PairJoin
	done    string // the paired device, once approved
}

// PairView is GET /pair: the code (and its QR code) while a pairing runs,
// the device that scanned it, and the outcome.
type PairView struct {
	Active  bool      `json:"active"`
	Code    string    `json:"code,omitempty"`
	QRPNG   string    `json:"qr_png,omitempty"` // base64 PNG
	QRText  string    `json:"qr_text,omitempty"`
	Expires time.Time `json:"expires,omitempty"`
	Joined  *struct {
		Name  string   `json:"name"`
		Roles []string `json:"roles"`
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
	o, err := p.owner()
	if err != nil {
		return nil, err
	}
	code, err := pair.Main{Src: p.Src, Owner: o}.Open(ctx)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.code, p.expires, p.joined, p.done = &code, time.Now().Add(10*time.Minute), nil, ""
	p.mu.Unlock()
	return p.Status(ctx), nil
}

// Status is GET /pair; it also looks for a device that scanned the code.
func (p *Pairing) Status(ctx context.Context) any {
	p.mu.Lock()
	code, joined, done, expires := p.code, p.joined, p.done, p.expires
	p.mu.Unlock()
	v := PairView{Paired: done}
	if o, err := p.owner(); err == nil {
		v.Roles = o.Cert.Roles
	}
	if code == nil || time.Now().After(expires) {
		return v
	}
	if joined == nil {
		if j, err := (pair.Main{Src: p.Src}).Pending(ctx, *code); err == nil && j != nil {
			p.mu.Lock()
			p.joined, joined = j, j
			p.mu.Unlock()
		}
	}
	v.Active, v.Code, v.Expires = true, code.String(), expires
	if q, err := qr.Encode(code.String(), qr.M); err == nil {
		q.Scale = 8
		v.QRPNG = base64.StdEncoding.EncodeToString(q.PNG())
		v.QRText = QRText(q)
	}
	if joined != nil {
		v.Joined = &struct {
			Name  string   `json:"name"`
			Roles []string `json:"roles"`
		}{joined.Name, joined.Roles}
	}
	return v
}

// Approve adds the device that scanned the code, with roles (default: what
// it asked for).
func (p *Pairing) Approve(ctx context.Context, roles []string) (any, error) {
	o, err := p.owner()
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	code, joined := p.code, p.joined
	p.mu.Unlock()
	if code == nil || joined == nil {
		return nil, errors.New("no device has scanned the code yet")
	}
	if len(roles) == 0 && len(joined.Roles) == 0 {
		roles = p.defaultRoles(o)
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
	p.mu.Unlock()
	return map[string]string{"name": joined.Name, "mesh_ip": ip}, nil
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

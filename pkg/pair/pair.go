// Package pair adds a device to its owner's identity by QR code
// (certificates only, SHARING.md 8a). The main device shows a code with the
// coordinator's address and a one-time secret; the new device, having
// scanned it, sends its public keys; the owner confirms on the main device,
// whose owner key signs the new device's certificate. No key and no
// password ever travels. The coordinator (coord/pair.go) is only the
// meeting point: it sees the secret's hash, never the secret.
package pair

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/vault"
)

const (
	prefix         = "ratlines-pair:v1:"
	invitePrefix   = "ratlines-invite:v1:"
	invitePrefixV2 = "ratlines-invite:v2:" // compressed JSON: with a coordinator or without
)

// P2PNetwork is how an invited device reaches a network that has no
// coordinator: its key, where the inviter's devices are, and what any
// device of the network checks against.
type P2PNetwork struct {
	NetworkKey string          `json:"k"`
	Bootstrap  []string        `json:"b"` // libp2p addresses: the inviter's devices first
	Anchors    []string        `json:"a"`
	Policy     json.RawMessage `json:"p"`
	// Private: it's this owner's private network (codes for adding a
	// device of theirs).
	Private string `json:"o,omitempty"`
}

// Code is what the QR code holds. An invite's code (a friend's first
// device, with an identity of their own) looks different, so neither is
// mistaken for the other.
type Code struct {
	Coordinator string
	Secret      []byte
	Invite      bool
	// P2P: an invite into a network without a coordinator.
	P2P *P2PNetwork
	// Own: (with P2P) adding one of the owner's own devices, not a
	// friend's.
	Own bool
}

type codeV2 struct {
	Coordinator string      `json:"c,omitempty"`
	Secret      []byte      `json:"s"`
	P2P         *P2PNetwork `json:"n,omitempty"`
	Own         bool        `json:"o,omitempty"`
}

// NewCode makes a fresh code for coordinator.
func NewCode(coordinator string) Code {
	s := make([]byte, 32)
	rand.Read(s)
	return Code{Coordinator: strings.TrimRight(coordinator, "/"), Secret: s}
}

func (c Code) String() string {
	b := base64.RawURLEncoding
	if (c.Invite || c.Own) && c.P2P != nil {
		raw, _ := json.Marshal(codeV2{Coordinator: c.Coordinator, Secret: c.Secret, P2P: c.P2P, Own: c.Own})
		var z bytes.Buffer
		w := gzip.NewWriter(&z)
		w.Write(raw)
		w.Close()
		return invitePrefixV2 + b.EncodeToString(z.Bytes())
	}
	p := prefix
	if c.Invite {
		p = invitePrefix
	}
	return p + b.EncodeToString([]byte(c.Coordinator)) + ":" + b.EncodeToString(c.Secret)
}

// Parse reads a code.
func Parse(s string) (Code, error) {
	if v2, ok := strings.CutPrefix(strings.TrimSpace(s), invitePrefixV2); ok {
		z, err := base64.RawURLEncoding.DecodeString(v2)
		if err != nil {
			return Code{}, errors.New("pair: malformed invite")
		}
		r, err := gzip.NewReader(bytes.NewReader(z))
		if err != nil {
			return Code{}, errors.New("pair: malformed invite")
		}
		raw, err := io.ReadAll(io.LimitReader(r, 1<<16))
		if err != nil {
			return Code{}, errors.New("pair: malformed invite")
		}
		var c codeV2
		if json.Unmarshal(raw, &c) != nil || len(c.Secret) != 32 || (c.P2P == nil && !strings.HasPrefix(c.Coordinator, "http")) {
			return Code{}, errors.New("pair: malformed invite")
		}
		return Code{Coordinator: c.Coordinator, Secret: c.Secret, Invite: !c.Own, P2P: c.P2P, Own: c.Own && c.P2P != nil}, nil
	}
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), prefix)
	invite := false
	if !ok {
		if rest, ok = strings.CutPrefix(strings.TrimSpace(s), invitePrefix); !ok {
			return Code{}, errors.New("pair: that's not a Ratlines pairing code")
		}
		invite = true
	}
	a, b, ok := strings.Cut(rest, ":")
	if !ok {
		return Code{}, errors.New("pair: malformed code")
	}
	u, err1 := base64.RawURLEncoding.DecodeString(a)
	sec, err2 := base64.RawURLEncoding.DecodeString(b)
	if err1 != nil || err2 != nil || len(sec) != 32 || !strings.HasPrefix(string(u), "http") {
		return Code{}, errors.New("pair: malformed code")
	}
	return Code{Coordinator: string(u), Secret: sec, Invite: invite}, nil
}

// ID is the slot at the coordinator: the secret's hash.
func (c Code) ID() string { s := sha256.Sum256(c.Secret); return hex.EncodeToString(s[:]) }

func (c Code) mac(parts ...string) string {
	m := hmac.New(sha256.New, c.Secret)
	m.Write([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(m.Sum(nil))
}

// JoinMAC authenticates a join request.
func (c Code) JoinMAC(j coord.PairJoin) string {
	parts := []string{"join", j.Name, j.WireGuardKey, j.SigningKey, strings.Join(j.Roles, ","), j.SealKey, j.OwnerKey}
	if j.Mobile {
		parts = append(parts, "mobile")
	}
	return c.mac(parts...)
}

// ResultMAC authenticates the certificate the main device approved, and
// the identity sealed to the new device.
func (c Code) ResultMAC(certificate cert.Certificate, identity []byte) string {
	raw, _ := json.Marshal(certificate)
	return c.mac("result", string(raw), hex.EncodeToString(identity))
}

// InviteMAC authenticates the owner certificate the inviter's device made.
func (c Code) InviteMAC(oc cert.OwnerCert) string {
	raw, _ := json.Marshal(oc)
	return c.mac("invite", string(raw))
}

// --- the new device

// Join asks to be added (with this device's public keys) and waits until
// the owner approves on the main device. It returns the certificate and
// mesh address.
// sealKey (pkg/vault) receives the owner's identity; "" asks for none.
func Join(ctx context.Context, code Code, name, wgKey, signingKey, sealKey string, roles []string) (coord.PairResult, error) {
	return JoinAs(ctx, code, coord.PairJoin{Name: name, WireGuardKey: wgKey, SigningKey: signingKey, Roles: roles, SealKey: sealKey})
}

// JoinAs is Join with the request filled in (Mobile for a phone).
func JoinAs(ctx context.Context, code Code, j coord.PairJoin) (coord.PairResult, error) {
	j.MAC = code.JoinMAC(j)
	body, _ := json.Marshal(j)
	base := code.Coordinator + "/v1/pair/" + code.ID()
	resp, err := httpDo(ctx, http.MethodPost, base+"/join", body)
	if err != nil {
		return coord.PairResult{}, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		return coord.PairResult{}, fmt.Errorf("pair: %s", resp.Status)
	}
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return coord.PairResult{}, ctx.Err()
		case <-t.C:
		}
		resp, err := httpDo(ctx, http.MethodGet, base+"/result", nil)
		if err != nil {
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusAccepted:
			continue
		case http.StatusOK:
		default:
			return coord.PairResult{}, fmt.Errorf("pair: %s: %s", resp.Status, strings.TrimSpace(string(raw)))
		}
		var res coord.PairResult
		if err := json.Unmarshal(raw, &res); err != nil {
			return res, err
		}
		// Only the main device knows the secret: anything else is a forgery.
		if !hmac.Equal([]byte(res.MAC), []byte(code.ResultMAC(res.Cert, res.Identity))) {
			return res, errors.New("pair: the answer isn't from the device that showed the code")
		}
		if res.Cert.PublicKey != j.WireGuardKey || res.Cert.SigningKey != j.SigningKey || res.Cert.Name != j.Name {
			return res, errors.New("pair: the certificate is for another device")
		}
		return res, nil
	}
}

// JoinInvite takes an invite with this device's public keys and the
// friend's own new owner key, and waits for the inviter's device to
// certify that key. It returns the owner certificate.
func JoinInvite(ctx context.Context, code Code, name, wgKey, signingKey, ownerKey string) (cert.OwnerCert, error) {
	if !code.Invite {
		return cert.OwnerCert{}, errors.New("pair: that's a code for adding your own device, not an invite")
	}
	j := coord.PairJoin{Name: name, WireGuardKey: wgKey, SigningKey: signingKey, OwnerKey: ownerKey}
	j.MAC = code.JoinMAC(j)
	body, _ := json.Marshal(j)
	base := code.Coordinator + "/v1/pair/" + code.ID()
	resp, err := httpDo(ctx, http.MethodPost, base+"/join", body)
	if err != nil {
		return cert.OwnerCert{}, err
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return cert.OwnerCert{}, errors.New("pair: that invite has expired or was used")
	}
	if resp.StatusCode != http.StatusAccepted {
		return cert.OwnerCert{}, fmt.Errorf("pair: %s", resp.Status)
	}
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return cert.OwnerCert{}, ctx.Err()
		case <-t.C:
		}
		resp, err := httpDo(ctx, http.MethodGet, base+"/result", nil)
		if err != nil {
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusAccepted:
			continue
		case http.StatusOK:
		default:
			return cert.OwnerCert{}, fmt.Errorf("pair: %s: %s", resp.Status, strings.TrimSpace(string(raw)))
		}
		var res coord.PairResult
		if err := json.Unmarshal(raw, &res); err != nil {
			return cert.OwnerCert{}, err
		}
		if res.OwnerCert == nil || !hmac.Equal([]byte(res.MAC), []byte(code.InviteMAC(*res.OwnerCert))) {
			return cert.OwnerCert{}, errors.New("pair: the answer isn't from the device that made the invite")
		}
		if res.OwnerCert.Key != ownerKey {
			return cert.OwnerCert{}, errors.New("pair: the certificate is for another key")
		}
		return *res.OwnerCert, nil
	}
}

var client = &http.Client{Timeout: 15 * time.Second}

func httpDo(ctx context.Context, method, url string, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return client.Do(req)
}

// --- the main device

// Main runs pairings on the owner's main device, through its coordinator
// connection (requests signed as this device).
type Main struct {
	Src   *coord.HTTPSource
	Owner *cert.OwnerIdentity
	// Identity goes along, sealed to the new device (nil: only a
	// certificate).
	Identity *vault.Bundle
}

// Open starts a pairing and returns its code.
func (m Main) Open(ctx context.Context) (Code, error) {
	code := NewCode(m.Src.BaseURL())
	body, _ := json.Marshal(map[string]string{"id": code.ID()})
	resp, err := m.Src.Request(ctx, http.MethodPost, "/v1/pair", body)
	if err != nil {
		return Code{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return Code{}, fmt.Errorf("pair: %s", strings.TrimSpace(string(msg)))
	}
	return code, nil
}

// OpenInvite opens (or opens again) an invite's slot for days.
func (m Main) OpenInvite(ctx context.Context, code Code, days int) error {
	body, _ := json.Marshal(map[string]any{"id": code.ID(), "days": days})
	resp, err := m.Src.Request(ctx, http.MethodPost, "/v1/pair", body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("invite: %s", strings.TrimSpace(string(msg)))
	}
	return nil
}

// ApproveInvite certifies the friend's own owner key with this owner's,
// as name, with roles, and hands the certificate over.
func (m Main) ApproveInvite(ctx context.Context, code Code, j coord.PairJoin, name string, roles []string) (cert.OwnerCert, error) {
	if j.OwnerKey == "" {
		return cert.OwnerCert{}, errors.New("invite: the friend's device sent no key of its own")
	}
	oc, err := cert.InviteOwnerCert(name, j.OwnerKey, roles, time.Time{}, m.Owner.Cert, m.Owner.Key)
	if err != nil {
		return oc, err
	}
	body, _ := json.Marshal(map[string]any{"owner_cert": oc, "mac": code.InviteMAC(oc)})
	resp, err := m.Src.Request(ctx, http.MethodPost, "/v1/pair/"+code.ID()+"/approve", body)
	if err != nil {
		return oc, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return oc, fmt.Errorf("invite: %s", strings.TrimSpace(string(raw)))
	}
	return oc, nil
}

// Pending is the join request on code, if a device has scanned it and its
// request carries the secret; nil while nobody has.
func (m Main) Pending(ctx context.Context, code Code) (*coord.PairJoin, error) {
	resp, err := m.Src.Request(ctx, http.MethodGet, "/v1/pair/"+code.ID(), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("pair: %s", strings.TrimSpace(string(msg)))
	}
	var j coord.PairJoin
	if err := json.NewDecoder(resp.Body).Decode(&j); err != nil {
		return nil, err
	}
	if !hmac.Equal([]byte(j.MAC), []byte(code.JoinMAC(j))) {
		return nil, errors.New("pair: a device joined without the code's secret: ignored")
	}
	return &j, nil
}

// Approve signs the joined device's certificate with the owner key (roles
// as asked, within the owner's) and hands it over; it returns the new
// device's mesh address.
func (m Main) Approve(ctx context.Context, code Code, j coord.PairJoin, roles []string) (string, error) {
	if len(roles) == 0 {
		roles = j.Roles
	}
	if len(roles) == 0 {
		return "", errors.New("pair: which roles should the device have?")
	}
	sign := cert.SignDeviceCert
	if j.Mobile {
		sign = cert.SignMobileCert
	}
	c, err := sign(j.Name, j.WireGuardKey, j.SigningKey, roles, time.Time{}, m.Owner.Cert, m.Owner.Key)
	if err != nil {
		return "", err
	}
	var sealed []byte
	if m.Identity != nil && j.SealKey != "" {
		b := *m.Identity
		if j.Mobile {
			b = b.Mobile() // mobile devices never get the owner key
		}
		if sealed, err = b.Seal(j.SealKey); err != nil {
			return "", err
		}
	}
	body, _ := json.Marshal(map[string]any{"cert": c, "identity": sealed, "mac": code.ResultMAC(c, sealed)})
	resp, err := m.Src.Request(ctx, http.MethodPost, "/v1/pair/"+code.ID()+"/approve", body)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("pair: %s", strings.TrimSpace(string(raw)))
	}
	var out struct {
		MeshIP string `json:"mesh_ip"`
	}
	json.Unmarshal(raw, &out)
	return out.MeshIP, nil
}

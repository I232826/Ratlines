package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/I232826/Ratlines/pkg/agentapi"
	"github.com/I232826/Ratlines/pkg/beacon"
	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/node"
	"github.com/I232826/Ratlines/pkg/secretfile"
	"github.com/I232826/Ratlines/pkg/verify"
)

// Verification and co-ownership, this device's side (SHARING.md 9a). What
// needs the owner key — signing, opening sealed halves — happens on the
// device holding it.
type Verify struct {
	N        *node.Node
	L        *LostControl // for its coordinator calls
	StateDir string
}

func (v *Verify) owner() (*cert.OwnerIdentity, error) {
	o, err := cert.LoadOwnerIdentity(v.StateDir)
	if errors.Is(err, cert.ErrNotOwner) {
		return nil, errors.New("this needs the device that holds your identity")
	}
	return o, err
}

func (v *Verify) ownerKey(ctx context.Context, owner string) (ed25519.PublicKey, error) {
	var oc cert.OwnerCert
	if err := v.L.do(ctx, http.MethodGet, "/v1/owner-certs/"+owner, nil, &oc); err != nil {
		return nil, err
	}
	return cert.ParsePublicKey(oc.Key)
}

var ownerFileRE = regexp.MustCompile(`[^A-Za-z0-9_-]`)

func (v *Verify) kvPath(subject string) string {
	return filepath.Join(v.StateDir, "verifier", ownerFileRE.ReplaceAllString(subject, "_"))
}

// VerifyView is GET /verify.
type VerifyView struct {
	Me         string                 `json:"me"`
	Verifier   bool                   `json:"verifier"` // this owner is one of the network's verifiers
	Verified   []verify.Statement     `json:"verified"` // who verified whom
	Agreements []coord.AgreementEntry `json:"agreements"`
	Openings   []coord.Opening        `json:"openings"`
	OwnerHere  bool                   `json:"owner_here"`
	// Names are owners' display names ("name #1234-5678") by owner ID.
	Names map[string]string `json:"names"`
}

// View is everything about verification this device may see.
func (v *Verify) View(ctx context.Context) (any, error) {
	out := VerifyView{Verified: []verify.Statement{}, Agreements: []coord.AgreementEntry{}, Openings: []coord.Opening{}, Names: map[string]string{}}
	for _, d := range v.N.Network().Devices {
		if d.Owner != "" {
			out.Names[d.Owner] = cert.Owner{ID: d.Owner, Name: d.OwnerName}.String()
		}
	}
	for _, x := range v.N.Network().Policy.Verifiers {
		if _, ok := out.Names[x.Owner]; !ok && x.Name != "" {
			out.Names[x.Owner] = x.Name
		}
	}
	if c := v.L.Src.DeviceCert(); c != nil {
		out.Me = c.Owner
	}
	_, err := cert.LoadOwnerIdentity(v.StateDir)
	out.OwnerHere = err == nil
	for _, x := range v.N.Network().Policy.Verifiers {
		out.Verifier = out.Verifier || x.Owner == out.Me
	}
	if err := v.L.do(ctx, http.MethodGet, "/v1/verifications", nil, &out.Verified); err != nil {
		return nil, err
	}
	v.L.do(ctx, http.MethodGet, "/v1/agreements", nil, &out.Agreements)
	v.L.do(ctx, http.MethodGet, "/v1/openings", nil, &out.Openings)
	for i := range out.Agreements { // what's sealed to others is of no use here
		a := &out.Agreements[i]
		a.KC, a.Identity = nil, nil
	}
	return out, nil
}

// Vouch verifies a person (the verifier, on their main device, with the
// person in front of them).
func (v *Verify) Vouch(ctx context.Context, subject, realName, address, how string) error {
	o, err := v.owner()
	if err != nil {
		return err
	}
	skey, err := v.ownerKey(ctx, subject)
	if err != nil {
		return err
	}
	e, err := verify.SealRecord(verify.Record{RealName: realName, Address: address, Checked: how, At: time.Now().UTC()})
	if err != nil {
		return err
	}
	kc, err := beacon.SealBytes(e.KC, skey)
	if err != nil {
		return err
	}
	st := verify.Statement{Subject: subject, SubjectKey: hex.EncodeToString(skey), Verifier: o.Cert.Owner, At: time.Now().Unix(), How: how}
	st.Sign(o.Key)
	if err := os.MkdirAll(filepath.Dir(v.kvPath(subject)), 0o700); err != nil {
		return err
	}
	if err := secretfile.Write(v.kvPath(subject), e.KV, 0o600); err != nil {
		return err
	}
	return v.L.do(ctx, http.MethodPost, "/v1/verifications", coord.Verification{Statement: st, SealedRecord: e.Sealed, KCSealed: kc}, nil)
}

// Propose drafts an agreement.
func (v *Verify) Propose(ctx context.Context, title, hardware, value string, members []verify.Member) (any, error) {
	var a verify.Agreement
	err := v.L.do(ctx, http.MethodPost, "/v1/agreements", map[string]any{"title": title, "hardware": hardware, "value": value, "members": members}, &a)
	return a, err
}

func (v *Verify) agreement(ctx context.Context, id string) (coord.AgreementEntry, error) {
	var all []coord.AgreementEntry
	if err := v.L.do(ctx, http.MethodGet, "/v1/agreements", nil, &all); err != nil {
		return coord.AgreementEntry{}, err
	}
	for _, a := range all {
		if a.ID == id {
			return a, nil
		}
	}
	return coord.AgreementEntry{}, errors.New("no such agreement")
}

// Sign signs an agreement: the owner key signs its text, and this member's
// key half and stated identity go to every other member, sealed.
func (v *Verify) Sign(ctx context.Context, id, realName, address string) error {
	o, err := v.owner()
	if err != nil {
		return err
	}
	a, err := v.agreement(ctx, id)
	if err != nil {
		return err
	}
	var mine coord.Verification
	if err := v.L.do(ctx, http.MethodGet, "/v1/verifications/mine", nil, &mine); err != nil {
		return errors.New("you need to be verified first (by one of the network's verifiers, in person)")
	}
	kc, err := beacon.OpenBytes(mine.KCSealed, o.Key.Private)
	if err != nil {
		return err
	}
	ident, _ := json.Marshal(map[string]string{"real_name": realName, "address": address})
	req := map[string]any{"sig": hex.EncodeToString(ed25519.Sign(o.Key.Private, a.Message())), "kc": map[string][]byte{}, "identity": map[string][]byte{}}
	for _, m := range a.Members {
		if m.Owner == o.Cert.Owner {
			continue
		}
		k, err := v.ownerKey(ctx, m.Owner)
		if err != nil {
			return err
		}
		sk, _ := beacon.SealBytes(kc, k)
		si, _ := beacon.SealBytes(ident, k)
		req["kc"].(map[string][]byte)[m.Owner] = sk
		req["identity"].(map[string][]byte)[m.Owner] = si
	}
	return v.L.do(ctx, http.MethodPost, "/v1/agreements/"+id+"/sign", req, nil)
}

// Members are the other members' stated identities, opened with the owner
// key (co-owners see each other openly).
func (v *Verify) Members(ctx context.Context, id string) (any, error) {
	o, err := v.owner()
	if err != nil {
		return nil, err
	}
	a, err := v.agreement(ctx, id)
	if err != nil {
		return nil, err
	}
	out := map[string]map[string]string{}
	for from, to := range a.Identity {
		if raw, err := beacon.OpenBytes(to[o.Cert.Owner], o.Key.Private); err == nil {
			var x map[string]string
			json.Unmarshal(raw, &x)
			out[from] = x
		}
	}
	return out, nil
}

// RequestOpening asks a member's verifier to open their identity: this
// member's copy of their key half goes to the verifier, sealed.
func (v *Verify) RequestOpening(ctx context.Context, id, member, reason string) (any, error) {
	o, err := v.owner()
	if err != nil {
		return nil, err
	}
	a, err := v.agreement(ctx, id)
	if err != nil {
		return nil, err
	}
	kc, err := beacon.OpenBytes(a.KC[member][o.Cert.Owner], o.Key.Private)
	if err != nil {
		return nil, errors.New("you hold no key half for that member")
	}
	var stmts []verify.Statement
	if err := v.L.do(ctx, http.MethodGet, "/v1/verifications", nil, &stmts); err != nil {
		return nil, err
	}
	verifier := ""
	for _, s := range stmts {
		if s.Subject == member {
			verifier = s.Verifier
		}
	}
	vk, err := v.ownerKey(ctx, verifier)
	if err != nil {
		return nil, err
	}
	sealed, _ := beacon.SealBytes(kc, vk)
	var out coord.Opening
	err = v.L.do(ctx, http.MethodPost, "/v1/agreements/"+id+"/open", map[string]any{"member": member, "reason": reason, "kc_sealed": sealed}, &out)
	return out, err
}

func (v *Verify) opening(ctx context.Context, id string) (coord.Opening, error) {
	var all []coord.Opening
	if err := v.L.do(ctx, http.MethodGet, "/v1/openings", nil, &all); err != nil {
		return coord.Opening{}, err
	}
	for _, o := range all {
		if o.ID == id {
			return o, nil
		}
	}
	return coord.Opening{}, errors.New("no such opening")
}

// Approve is the verifier opening an identity they verified, for the
// member who asked.
func (v *Verify) Approve(ctx context.Context, id string) error {
	o, err := v.owner()
	if err != nil {
		return err
	}
	op, err := v.opening(ctx, id)
	if err != nil {
		return err
	}
	kc, err := beacon.OpenBytes(op.KCSealed, o.Key.Private)
	if err != nil {
		return errors.New("this request isn't for you")
	}
	kv, err := secretfile.Read(v.kvPath(op.Member))
	if err != nil {
		return errors.New("this device doesn't hold your half for that person (did you verify them here?)")
	}
	rec, err := verify.OpenRecord(op.SealedRecd, kv, kc)
	if err != nil {
		return err
	}
	rk, err := v.ownerKey(ctx, op.Requester)
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(rec)
	sealed, _ := beacon.SealBytes(raw, rk)
	return v.L.do(ctx, http.MethodPost, "/v1/openings/"+id+"/result", map[string][]byte{"sealed": sealed}, nil)
}

// Result is what an opening showed the member who asked.
func (v *Verify) Result(ctx context.Context, id string) (any, error) {
	o, err := v.owner()
	if err != nil {
		return nil, err
	}
	op, err := v.opening(ctx, id)
	if err != nil {
		return nil, err
	}
	if !op.Done {
		return nil, errors.New("the verifier hasn't answered yet")
	}
	raw, err := beacon.OpenBytes(op.Result, o.Key.Private)
	if err != nil {
		return nil, err
	}
	var r verify.Record
	return r, json.Unmarshal(raw, &r)
}

// API adapts it to the agent API.
func (v *Verify) API() agentapi.VerifyControl { return v }

package cert

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Owner certificates (certificates only: SHARING.md 8a). The network's
// trust anchor certifies an owner's key once, with the roles the owner may
// give; the owner's key then certifies the owner's own devices. A device
// proves its place through the chain anchor → owner → device, carried in
// its certificate. Each device has its own keys, which never leave it;
// only certificates travel.

// OwnerCert binds an owner (ID and name) to the owner key, signed by a
// trust anchor.
type OwnerCert struct {
	Owner     string   `json:"owner"`
	OwnerName string   `json:"owner_name,omitempty"`
	Key       string   `json:"key"`   // the owner's Ed25519 public key (hex)
	Roles     []string `json:"roles"` // roles the owner may give its devices
	IssuedAt  int64    `json:"issued_at"`
	ExpiresAt int64    `json:"expires_at"` // 0: no expiry
	Issuer    string   `json:"issuer"`     // the trust anchor, or the inviter's owner key (hex)
	// Via is the inviting owner's own certificate, when an owner invited
	// this one (InviteOwnerCert): the chain leads back to an anchor
	// through them, and gives no role they don't have.
	Via *OwnerCert `json:"via,omitempty"`
	// Succeeds is the owner's previous certificate, when this one is for
	// their new key (after a lost device): same owner, same issuer.
	Succeeds *OwnerCert `json:"succeeds,omitempty"`
	// Handover: the previous key's signature handing over to this one
	// (only its holder can; HandOver).
	Handover  string `json:"handover,omitempty"`
	Signature string `json:"signature"`
}

// maxInviteChain is how many invites deep an owner may be.
const maxInviteChain = 8

// maxSuccessions is how often a private network's owner key may be
// replaced (each certificate carries those before it).
const maxSuccessions = 32

// InviteOwnerCert certifies a friend's owner key with the inviter's: the
// friend made the key on their own device; only its public half comes
// here. The friend's owner ID is derived from their key, so it is theirs
// alone; roles are at most the inviter's.
func InviteOwnerCert(name, friendKey string, roles []string, expiresAt time.Time, inviter OwnerCert, inviterKey *SigningIdentity) (OwnerCert, error) {
	if inviterKey.PublicKeyHex() != inviter.Key {
		return OwnerCert{}, fmt.Errorf("cert: that's not the key the inviter's certificate names")
	}
	pub, err := ParsePublicKey(friendKey)
	if err != nil {
		return OwnerCert{}, fmt.Errorf("cert: friend's key: %w", err)
	}
	if len(roles) == 0 {
		return OwnerCert{}, fmt.Errorf("cert: which roles?")
	}
	for _, r := range roles {
		if !slices.Contains(inviter.Roles, r) {
			return OwnerCert{}, fmt.Errorf("cert: you can't give role %q: you don't have it", r)
		}
	}
	if err := ValidOwnerName(name); err != nil {
		return OwnerCert{}, err
	}
	via := inviter
	oc := OwnerCert{Owner: UserOwnerID(&SigningIdentity{Public: pub}), OwnerName: name, Key: friendKey, Roles: roles,
		IssuedAt: time.Now().UTC().Unix(), Issuer: inviter.Key, Via: &via}
	if !expiresAt.IsZero() {
		oc.ExpiresAt = expiresAt.Unix()
	}
	if inviter.ExpiresAt != 0 && (oc.ExpiresAt == 0 || oc.ExpiresAt > inviter.ExpiresAt) {
		oc.ExpiresAt = inviter.ExpiresAt // no longer than the inviter's own
	}
	p, err := oc.payload()
	if err != nil {
		return OwnerCert{}, err
	}
	oc.Signature = hex.EncodeToString(ed25519.Sign(inviterKey.Private, p))
	return oc, nil
}

// Root is the trust anchor the owner certificate leads back to.
func (oc OwnerCert) Root() string {
	for c := &oc; ; {
		switch {
		case c.Via != nil:
			c = c.Via
		case c.Succeeds != nil && c.Issuer == c.Succeeds.Key:
			c = c.Succeeds // a private network's: certified by the key before
		default:
			return c.Issuer
		}
	}
}

func (oc OwnerCert) payload() ([]byte, error) {
	c := oc
	c.Signature = ""
	return json.Marshal(c)
}

// SignOwnerCert certifies an owner key (the network's anchor signs).
func SignOwnerCert(owner Owner, ownerKey string, roles []string, expiresAt time.Time, anchor *SigningIdentity) (OwnerCert, error) {
	if owner.ID == "" || ownerKey == "" || len(roles) == 0 {
		return OwnerCert{}, fmt.Errorf("cert: an owner certificate needs an owner, its key and roles")
	}
	if _, err := ParsePublicKey(ownerKey); err != nil {
		return OwnerCert{}, fmt.Errorf("cert: owner key: %w", err)
	}
	oc := OwnerCert{Owner: owner.ID, OwnerName: owner.Name, Key: ownerKey, Roles: roles,
		IssuedAt: time.Now().UTC().Unix(), Issuer: anchor.PublicKeyHex()}
	if !expiresAt.IsZero() {
		oc.ExpiresAt = expiresAt.Unix()
	}
	p, err := oc.payload()
	if err != nil {
		return OwnerCert{}, err
	}
	oc.Signature = hex.EncodeToString(ed25519.Sign(anchor.Private, p))
	return oc, nil
}

// Verify checks the owner certificate against the trust anchors: signed
// by one, or by an inviting owner whose own certificate checks out.
func (oc OwnerCert) Verify(ta TrustAnchors) error {
	return oc.verify(ta, 0)
}

func (oc OwnerCert) verify(ta TrustAnchors, depth int) error {
	if ta.only != "" {
		return oc.verifyPrivate(ta, depth)
	}
	if oc.Succeeds != nil {
		p := oc.Succeeds
		if depth >= maxInviteChain || p.Owner != oc.Owner || p.Key == oc.Key {
			return fmt.Errorf("cert: not a successor of that certificate")
		}
		if (oc.Via == nil) != (p.Via == nil) || (oc.Via != nil && oc.Via.Owner != p.Via.Owner) || (oc.Via == nil && oc.Issuer != p.Issuer) {
			return fmt.Errorf("cert: a successor comes from the same issuer")
		}
		if err := p.verifySucceeded(ta, depth+1); err != nil {
			return fmt.Errorf("cert: the previous certificate: %w", err)
		}
		// Only the old key hands over (whoever issued it).
		if !handedOver(p.Key, oc.Owner, oc.Key, oc.Handover) {
			return fmt.Errorf("cert: the previous key didn't hand over to this one")
		}
	}
	var key ed25519.PublicKey
	if oc.Via != nil {
		if depth >= maxInviteChain {
			return fmt.Errorf("cert: invited too many times over")
		}
		if err := oc.Via.verify(ta, depth+1); err != nil {
			return fmt.Errorf("cert: the inviter's certificate: %w", err)
		}
		if oc.Issuer != oc.Via.Key {
			return fmt.Errorf("cert: owner certificate not signed by its inviter")
		}
		for _, r := range oc.Roles {
			if !slices.Contains(oc.Via.Roles, r) {
				return fmt.Errorf("cert: role %q is beyond what the inviter has", r)
			}
		}
		pub, err := ParsePublicKey(oc.Key)
		if err != nil || (oc.Owner != UserOwnerID(&SigningIdentity{Public: pub}) && (oc.Succeeds == nil || oc.Succeeds.Owner != oc.Owner)) {
			return fmt.Errorf("cert: an invited owner's ID must come from their own key")
		}
		if err := stillCounts(oc.Via.Key, "owner:"+oc.Owner); err != nil && !ta.ever {
			return err
		}
		if oc.Via.ExpiresAt != 0 && (oc.ExpiresAt == 0 || oc.ExpiresAt > oc.Via.ExpiresAt) {
			return fmt.Errorf("cert: outlives the inviter's certificate")
		}
		if key, err = ParsePublicKey(oc.Via.Key); err != nil {
			return err
		}
	} else {
		k, ok := ta.keys[oc.Issuer]
		if !ok {
			return fmt.Errorf("cert: owner certificate's issuer %s is not a trust anchor", oc.Issuer)
		}
		key = k
	}
	sig, err := hex.DecodeString(oc.Signature)
	if err != nil {
		return fmt.Errorf("cert: owner certificate signature: %w", err)
	}
	p, err := oc.payload()
	if err != nil {
		return err
	}
	if !ed25519.Verify(key, p, sig) {
		return fmt.Errorf("cert: owner certificate signature invalid")
	}
	if !ta.ever && oc.ExpiresAt != 0 && time.Unix(oc.ExpiresAt, 0).Before(time.Now()) {
		return fmt.Errorf("cert: owner certificate expired")
	}
	return nil
}

// verifyPrivate checks an owner certificate in a private network: the
// root key's, certified by itself, or its successor's, certified and
// handed over to by the key before. Nobody is invited there.
func (oc OwnerCert) verifyPrivate(ta TrustAnchors, depth int) error {
	switch {
	case oc.Owner != ta.only || oc.Via != nil:
		return fmt.Errorf("cert: this is a private network: only its owner's devices count")
	case depth > maxSuccessions:
		return fmt.Errorf("cert: succeeded too many times over")
	case !ta.ever && oc.ExpiresAt != 0 && depth == 0 && time.Unix(oc.ExpiresAt, 0).Before(time.Now()):
		return fmt.Errorf("cert: owner certificate expired")
	}
	if p := oc.Succeeds; p != nil {
		if p.Owner != oc.Owner || p.Key == oc.Key || oc.Issuer != p.Key {
			return fmt.Errorf("cert: not a successor of that certificate")
		}
		if !handedOver(p.Key, oc.Owner, oc.Key, oc.Handover) {
			return fmt.Errorf("cert: the previous key didn't hand over to this one")
		}
		// The first succession of a key wins: whoever holds the old key
		// can't make another successor.
		if next := successorOf(p.Key); next != "" && next != oc.Key && !ta.ever {
			return fmt.Errorf("cert: that key was replaced by another one")
		}
		if err := p.verifyPrivate(ta, depth+1); err != nil {
			return fmt.Errorf("cert: the previous certificate: %w", err)
		}
	} else if !ta.Contains(oc.Key) || oc.Issuer != oc.Key {
		return fmt.Errorf("cert: not this private network's root")
	}
	key, err := ParsePublicKey(oc.Issuer)
	if err != nil {
		return err
	}
	sig, err := hex.DecodeString(oc.Signature)
	if err != nil {
		return fmt.Errorf("cert: owner certificate signature: %w", err)
	}
	p, err := oc.payload()
	if err != nil {
		return err
	}
	if !ed25519.Verify(key, p, sig) {
		return fmt.Errorf("cert: owner certificate signature invalid")
	}
	return nil
}

// Chain is everyone c's right to be here comes from: its owner, who invited
// them, and so on.
func (c Certificate) Chain() []string {
	out := []string{c.Owner}
	for oc := c.Delegation; oc != nil; oc = oc.Via {
		if oc.Owner != out[len(out)-1] {
			out = append(out, oc.Owner)
		}
	}
	return out
}

// SignDeviceCert certifies one of the owner's devices with the owner key.
// Roles must be among those the owner certificate allows.
func SignDeviceCert(name, wgPubKey, deviceSigningKey string, roles []string, expiresAt time.Time, oc OwnerCert, ownerKey *SigningIdentity) (Certificate, error) {
	return signDevice(name, wgPubKey, deviceSigningKey, roles, expiresAt, oc, ownerKey, false)
}

// SignMobileCert is SignDeviceCert for a phone or tablet (marked Mobile).
func SignMobileCert(name, wgPubKey, deviceSigningKey string, roles []string, expiresAt time.Time, oc OwnerCert, ownerKey *SigningIdentity) (Certificate, error) {
	return signDevice(name, wgPubKey, deviceSigningKey, roles, expiresAt, oc, ownerKey, true)
}

func signDevice(name, wgPubKey, deviceSigningKey string, roles []string, expiresAt time.Time, oc OwnerCert, ownerKey *SigningIdentity, mobile bool) (Certificate, error) {
	if ownerKey.PublicKeyHex() != oc.Key {
		return Certificate{}, fmt.Errorf("cert: that's not the key the owner certificate names")
	}
	for _, r := range roles {
		if !slices.Contains(oc.Roles, r) {
			return Certificate{}, fmt.Errorf("cert: the owner may not give role %q", r)
		}
	}
	c, err := SignOwnedCertificate(name, wgPubKey, deviceSigningKey, roles, expiresAt, Owner{ID: oc.Owner, Name: oc.OwnerName}, ownerKey)
	if err != nil {
		return Certificate{}, err
	}
	// The delegation is part of what the owner signs.
	d := oc
	c.Delegation, c.Mobile = &d, mobile
	payload, err := json.Marshal(c.payload())
	if err != nil {
		return Certificate{}, err
	}
	c.Signature = hex.EncodeToString(ed25519.Sign(ownerKey.Private, payload))
	return c, nil
}

// verifyDelegated checks a device certificate issued by an owner key.
func (c Certificate) verifyDelegated(ta TrustAnchors) error {
	d := c.Delegation
	if err := d.Verify(ta); err != nil {
		return err
	}
	if c.Issuer != d.Key {
		return fmt.Errorf("cert: issued by %s, but the owner certificate is for %s", c.Issuer, d.Key)
	}
	if c.Owner != d.Owner || c.OwnerName != d.OwnerName {
		return fmt.Errorf("cert: the device's owner doesn't match its owner certificate")
	}
	for _, r := range c.Roles {
		if !slices.Contains(d.Roles, r) {
			return fmt.Errorf("cert: role %q is beyond what the owner may give", r)
		}
	}
	key, err := ParsePublicKey(d.Key)
	if err != nil {
		return err
	}
	sig, err := hex.DecodeString(c.Signature)
	if err != nil {
		return fmt.Errorf("cert: bad signature encoding: %w", err)
	}
	payload, err := json.Marshal(c.payload())
	if err != nil {
		return err
	}
	if !ed25519.Verify(key, payload, sig) {
		return fmt.Errorf("cert: signature verification failed")
	}
	if ta.ever {
		return nil
	}
	return stillCounts(d.Key, "device:"+c.PublicKey)
}

// verifySucceeded checks a previous certificate: as ever, though its key
// is retired (it's being succeeded) and it may have expired since.
func (oc OwnerCert) verifySucceeded(ta TrustAnchors, depth int) error {
	c := oc
	c.ExpiresAt = 0
	if c.Signature == "" {
		return errors.New("cert: unsigned")
	}
	sig, err := hex.DecodeString(oc.Signature)
	if err != nil {
		return err
	}
	p, err := oc.payload()
	if err != nil {
		return err
	}
	var key ed25519.PublicKey
	if oc.Via != nil {
		if err := oc.Via.verify(ta, depth+1); err != nil {
			return err
		}
		if key, err = ParsePublicKey(oc.Via.Key); err != nil {
			return err
		}
	} else if k, ok := ta.keys[oc.Issuer]; ok {
		key = k
	} else {
		return fmt.Errorf("cert: issuer not trusted")
	}
	if !ed25519.Verify(key, p, sig) {
		return errors.New("cert: signature invalid")
	}
	return nil
}

// SucceedOwnerCert certifies an owner's new key, by the issuer of their
// previous certificate: the network's anchor (inviter nil), or the owner
// who invited them (with their certificate and key).
func SucceedOwnerCert(prev OwnerCert, newKey, handover string, issuer *SigningIdentity, inviter *OwnerCert) (OwnerCert, error) {
	if _, err := ParsePublicKey(newKey); err != nil {
		return OwnerCert{}, err
	}
	if !handedOver(prev.Key, prev.Owner, newKey, handover) {
		return OwnerCert{}, errors.New("cert: the previous key didn't hand over to that one")
	}
	p := prev
	oc := OwnerCert{Owner: prev.Owner, OwnerName: prev.OwnerName, Key: newKey, Roles: prev.Roles, IssuedAt: time.Now().UTC().Unix(),
		ExpiresAt: prev.ExpiresAt, Issuer: issuer.PublicKeyHex(), Succeeds: &p, Handover: handover}
	if inviter != nil {
		if inviter.Key != issuer.PublicKeyHex() || prev.Via == nil || inviter.Owner != prev.Via.Owner {
			return OwnerCert{}, errors.New("cert: only the owner who invited them certifies their new key")
		}
		via := *inviter
		oc.Via = &via
	} else if prev.Via != nil || (prev.Issuer != issuer.PublicKeyHex() && (!prev.SelfRooted() || prev.Key != issuer.PublicKeyHex())) {
		return OwnerCert{}, errors.New("cert: only the anchor that certified them certifies their new key")
	}
	pl, err := oc.payload()
	if err != nil {
		return OwnerCert{}, err
	}
	oc.Signature = hex.EncodeToString(ed25519.Sign(issuer.Private, pl))
	return oc, nil
}

// SelfRooted: a private network's owner certificate, which the owner's
// own keys certify.
func (oc OwnerCert) SelfRooted() bool {
	c := &oc
	for c.Via == nil && c.Succeeds != nil && c.Issuer == c.Succeeds.Key {
		c = c.Succeeds
	}
	return c.Via == nil && c.Succeeds == nil && c.Issuer == c.Key
}

func handoverPayload(owner, newKey string) []byte {
	return []byte("ratlines-owner-handover\x00" + owner + "\x00" + newKey)
}

// HandOver is old's signature handing owner's identity over to newKey.
func HandOver(old *SigningIdentity, owner, newKey string) string {
	return hex.EncodeToString(ed25519.Sign(old.Private, handoverPayload(owner, newKey)))
}

func handedOver(old, owner, newKey, sig string) bool {
	k, err := ParsePublicKey(old)
	b, err2 := hex.DecodeString(sig)
	return err == nil && err2 == nil && ed25519.Verify(k, handoverPayload(owner, newKey), b)
}

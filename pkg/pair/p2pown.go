package pair

import (
	"context"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"ratlines/pkg/cert"
	"ratlines/pkg/coord"
	"ratlines/pkg/p2p"
	"ratlines/pkg/vault"
)

// Adding one of the owner's own devices without a coordinator: the new
// device takes the code the owner's device shows, asks it over libp2p,
// and asks again until the owner confirms there. The answer is the
// owner's identity, sealed to the new device, and the roles it gets; the
// new device then certifies itself with the owner key it now carries.

// OwnMAC authenticates the identity an owner's device hands over.
func (c Code) OwnMAC(oc cert.OwnerCert, identity []byte, roles []string) string {
	raw, _ := json.Marshal(oc)
	return c.mac("own", string(raw), hex.EncodeToString(identity), strings.Join(roles, ","))
}

// OwnResult is what the owner's device handed over.
type OwnResult struct {
	Identity []byte // sealed to this device's seal key
	Roles    []string
	MeshIP   string
}

// JoinOwnP2P asks to be added as one of the owner's devices and waits
// until they confirm.
func JoinOwnP2P(ctx context.Context, node *p2p.Node, code Code, name, wgKey, signingKey, sealKey string, mobile bool) (OwnResult, error) {
	if !code.Own || code.P2P == nil {
		return OwnResult{}, errors.New("pair: that's not a code for adding your own device")
	}
	j := coord.PairJoin{Name: name, WireGuardKey: wgKey, SigningKey: signingKey, SealKey: sealKey, Mobile: mobile}
	j.MAC = code.JoinMAC(j)
	for {
		ans, err := p2p.TakeInvite(ctx, node, code.P2P.Bootstrap, p2p.InviteRequest{ID: code.ID(), Join: j})
		switch {
		case err == nil:
			if ans.OwnerCert == nil || len(ans.Identity) == 0 || !hmac.Equal([]byte(ans.MAC), []byte(code.OwnMAC(*ans.OwnerCert, ans.Identity, ans.Roles))) {
				return OwnResult{}, errors.New("pair: the answer isn't from your device")
			}
			return OwnResult{Identity: ans.Identity, Roles: ans.Roles, MeshIP: ans.MeshIP}, nil
		case err.Error() != p2p.ErrInviteWaiting && err.Error() != p2p.ErrInviteUnknown && !strings.Contains(err.Error(), "connect") && !strings.Contains(err.Error(), "reached"):
			return OwnResult{}, err
		}
		select {
		case <-ctx.Done():
			return OwnResult{}, ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
}

// FinishOwn installs the identity that came and certifies this device
// with it (roles: what the owner gave, as narrowed by keep).
func FinishOwn(stateDir string, seal *vault.SealKey, res OwnResult, name, wgKey, signingKey string, keep func([]string) []string, mobile bool) (cert.Certificate, error) {
	b, err := seal.Open(res.Identity)
	if err != nil {
		return cert.Certificate{}, errors.New("your identity didn't arrive intact")
	}
	if err := b.Install(stateDir); err != nil {
		return cert.Certificate{}, err
	}
	oi, err := cert.LoadOwnerIdentity(stateDir)
	if err != nil {
		return cert.Certificate{}, err
	}
	roles := res.Roles
	if keep != nil {
		roles = keep(roles)
	}
	if mobile {
		return cert.SignMobileCert(name, wgKey, signingKey, roles, time.Time{}, oi.Cert, oi.Key)
	}
	return cert.SignDeviceCert(name, wgKey, signingKey, roles, time.Time{}, oi.Cert, oi.Key)
}

package pair

import (
	"context"
	"crypto/hmac"
	"errors"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/p2p"
)

// JoinInviteP2P takes an invite into a network without a coordinator:
// over node (joined with the invite's network key), it asks the inviter's
// devices to certify ownerKey, the key this device just made.
// It returns the owner certificate and a free mesh address.
func JoinInviteP2P(ctx context.Context, node *p2p.Node, code Code, name, wgKey, signingKey, ownerKey string) (cert.OwnerCert, string, error) {
	if code.P2P == nil {
		return cert.OwnerCert{}, "", errors.New("pair: that invite is for a network with a coordinator")
	}
	j := coord.PairJoin{Name: name, WireGuardKey: wgKey, SigningKey: signingKey, OwnerKey: ownerKey}
	j.MAC = code.JoinMAC(j)
	ans, err := p2p.TakeInvite(ctx, node, code.P2P.Bootstrap, p2p.InviteRequest{ID: code.ID(), Join: j})
	if err != nil {
		return cert.OwnerCert{}, "", err
	}
	if ans.OwnerCert == nil || !hmac.Equal([]byte(ans.MAC), []byte(code.InviteMAC(*ans.OwnerCert))) {
		return cert.OwnerCert{}, "", errors.New("pair: the answer isn't from the inviter")
	}
	if ans.OwnerCert.Key != ownerKey {
		return cert.OwnerCert{}, "", errors.New("pair: the certificate is for another key")
	}
	return *ans.OwnerCert, ans.MeshIP, nil
}

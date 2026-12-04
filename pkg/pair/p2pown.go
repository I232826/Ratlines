package pair

import (
	"context"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/libp2p/go-libp2p/core/peer"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/p2p"
	"github.com/I232826/Ratlines/pkg/vault"
)

// Adding one of the owner's own devices without a coordinator: the new
// device takes the code the owner's device shows, asks it over libp2p,
// and asks again until the owner confirms there. The answer is the
// owner's identity, sealed to the new device, and the roles it gets; the
// new device then certifies itself with the owner key it now carries.

// OwnMAC authenticates the identity an owner's device hands over (and
// the certificate it made, for a mobile device).
func (c Code) OwnMAC(oc cert.OwnerCert, identity []byte, roles []string, dc *cert.Certificate) string {
	raw, _ := json.Marshal(oc)
	parts := []string{"own", string(raw), hex.EncodeToString(identity), strings.Join(roles, ",")}
	if dc != nil {
		rc, _ := json.Marshal(dc)
		parts = append(parts, string(rc))
	}
	return c.mac(parts...)
}

// OwnResult is what the owner's device handed over.
type OwnResult struct {
	Identity []byte // sealed to this device's seal key
	Roles    []string
	MeshIP   string
	Cert     *cert.Certificate // mobile devices: made by the owner's device
}

// JoinOwnP2P asks to be added as one of the owner's devices and waits
// until they confirm.
func JoinOwnP2P(ctx context.Context, node *p2p.Node, code Code, name, wgKey, signingKey, sealKey string, mobile bool) (OwnResult, error) {
	if !code.Own || code.P2P == nil {
		return OwnResult{}, errors.New("pair: that's not a code for adding your own device")
	}
	j := coord.PairJoin{Name: name, WireGuardKey: wgKey, SigningKey: signingKey, SealKey: sealKey, Mobile: mobile}
	j.MAC = code.JoinMAC(j)
	// The device that knows the code is asked again and again (every
	// second) while the owner confirms: the answer comes as they do.
	var known peer.ID
	for {
		ans, err := p2p.AskInviter(ctx, node, code.P2P.Bootstrap, p2p.InviteRequest{ID: code.ID(), Join: j}, &known)
		switch {
		case err == nil:
			if ans.OwnerCert == nil || len(ans.Identity) == 0 || !hmac.Equal([]byte(ans.MAC), []byte(code.OwnMAC(*ans.OwnerCert, ans.Identity, ans.Roles, ans.Cert))) {
				return OwnResult{}, errors.New("pair: the answer isn't from your device")
			}
			if mobile && ans.Cert == nil {
				return OwnResult{}, errors.New("pair: your device sent no certificate for this mobile device (update it)")
			}
			return OwnResult{Identity: ans.Identity, Roles: ans.Roles, MeshIP: ans.MeshIP, Cert: ans.Cert}, nil
		case err.Error() != p2p.ErrInviteWaiting && err.Error() != p2p.ErrInviteUnknown && !strings.Contains(err.Error(), "connect") && !strings.Contains(err.Error(), "reached"):
			return OwnResult{}, err
		}
		wait := 3 * time.Second
		if known != "" {
			wait = time.Second
		}
		select {
		case <-ctx.Done():
			return OwnResult{}, ctx.Err()
		case <-time.After(wait):
		}
	}
}

// FinishOwn installs the identity that came and certifies this device
// with it (roles: what the owner gave, as narrowed by keep). A mobile
// device gets no owner key: it takes the certificate the owner's device
// made for it.
func FinishOwn(stateDir string, seal *vault.SealKey, res OwnResult, name, wgKey, signingKey string, keep func([]string) []string, mobile bool) (cert.Certificate, error) {
	b, err := seal.Open(res.Identity)
	if err != nil {
		return cert.Certificate{}, errors.New("your identity didn't arrive intact")
	}
	if mobile || res.Cert != nil {
		// Mobile, as this device said or as the owner decided.
		c := res.Cert
		switch {
		case c == nil:
			return cert.Certificate{}, errors.New("no certificate came for this device")
		case !c.Mobile || c.Name != name || c.PublicKey != wgKey || c.SigningKey != signingKey || c.Owner != b.OwnerCert.Owner:
			return cert.Certificate{}, errors.New("the certificate that came isn't for this device")
		}
		if err := b.Mobile().Install(stateDir); err != nil {
			return cert.Certificate{}, err
		}
		return *c, nil
	}
	if b.OwnerKey == "" {
		return cert.Certificate{}, errors.New("your identity came without its key: add this machine from one of your stationary machines")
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
	return cert.SignDeviceCert(name, wgKey, signingKey, roles, time.Time{}, oi.Cert, oi.Key)
}

// AddMeetingPoint adds an address typed in by hand (host:port, the
// invite's addresses may be stale: a meeting point's public address
// changed): every device the invite names is tried there too.
func (c *Code) AddMeetingPoint(hostport string) error {
	if c.P2P == nil {
		return errors.New("pair: that invite is for a network with a coordinator")
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(hostport))
	if err != nil {
		return errors.New("pair: a meeting point is host:port, like 203.0.113.7:4001")
	}
	proto := "dns"
	if ip, err := netip.ParseAddr(host); err == nil {
		proto = "ip4"
		if ip.Is6() {
			proto = "ip6"
		}
	}
	seen := map[string]bool{}
	var add []string
	for _, b := range c.P2P.Bootstrap {
		i := strings.LastIndex(b, "/p2p/")
		if i < 0 || seen[b[i:]] {
			continue
		}
		seen[b[i:]] = true
		add = append(add, fmt.Sprintf("/%s/%s/tcp/%s%s", proto, host, port, b[i:]))
	}
	if len(add) == 0 {
		return errors.New("pair: the invite names no device to try there")
	}
	c.P2P.Bootstrap = append(add, c.P2P.Bootstrap...)
	return nil
}

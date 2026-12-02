package coord

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"io"
	"net/http"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
)

// Peer signs requests as this device for other devices' APIs (jobs, play,
// a machine's own calendar). HTTPSource is one; PeerSigner is one without
// a coordinator.
type Peer interface {
	PeerRequest(ctx context.Context, method, url string, body []byte) (*http.Response, error)
	SignPeer(req *http.Request, body []byte) error
	Sign(msg []byte) []byte
	DeviceCert() *cert.Certificate
}

// PeerSigner is a device's certificate and signing key, for decentralized
// mode.
type PeerSigner struct {
	Cert   cert.Certificate
	Signer *cert.SigningIdentity
	Client *http.Client
}

func (p *PeerSigner) PeerRequest(ctx context.Context, method, url string, body []byte) (*http.Response, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if err := p.SignPeer(req, body); err != nil {
		return nil, err
	}
	c := p.Client
	if c == nil {
		c = &http.Client{Timeout: 30 * time.Second}
		if _, ok := ctx.Deadline(); ok {
			c.Timeout = 0 // the caller says how long (a download takes longer)
		}
	}
	return c.Do(req)
}

func (p *PeerSigner) SignPeer(req *http.Request, body []byte) error {
	return SignRequest(req, body, p.Cert, p.Signer)
}

func (p *PeerSigner) Sign(msg []byte) []byte { return ed25519.Sign(p.Signer.Private, msg) }

func (p *PeerSigner) DeviceCert() *cert.Certificate { return &p.Cert }

var _ Peer = (*HTTPSource)(nil)
var _ Peer = (*PeerSigner)(nil)

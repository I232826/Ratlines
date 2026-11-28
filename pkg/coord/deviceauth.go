package coord

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/roles"
)

// Device request authentication.
//
// A certificate alone proves nothing about who sent a request: certs are
// not secret (they are gossiped to every node in decentralized mode).
// So a device signs each request with the Ed25519 signing key its
// certificate binds, over the method, path, a timestamp and the body
// hash. The coordinator checks the cert against its trust anchors, the
// signature against the cert's signing key, that the device is still
// enrolled under that WireGuard key and not revoked, and rejects stale
// timestamps and replays.
const (
	HeaderDeviceCert      = "X-Ratlines-Cert"      // base64 of the cert JSON
	HeaderDeviceTime      = "X-Ratlines-Time"      // unix seconds
	HeaderDeviceSignature = "X-Ratlines-Signature" // hex Ed25519 signature
	HeaderDeviceNonce     = "X-Ratlines-Nonce"     // random hex, unique per request

	// maxClockSkew bounds how far a request's timestamp may be from the
	// coordinator's clock, which also bounds the replay cache.
	maxClockSkew = 2 * time.Minute
	// maxSignedBody caps the body read for signature checking.
	maxSignedBody = 1 << 20
)

// requestSigningString is the exact byte string a device signs. The
// nonce matters because Ed25519 is deterministic: without it, two
// identical requests in the same second would carry identical signatures
// and the second would be rejected as a replay.
func requestSigningString(method, requestURI string, ts int64, nonce string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte(fmt.Sprintf("ratlines-request-v1\n%s\n%s\n%d\n%s\n%s",
		method, requestURI, ts, nonce, hex.EncodeToString(sum[:])))
}

// SignRequest adds device authentication headers to req. body must be
// exactly the bytes req will send (nil for none).
func SignRequest(req *http.Request, body []byte, deviceCert cert.Certificate, signer *cert.SigningIdentity) error {
	raw, err := json.Marshal(deviceCert)
	if err != nil {
		return fmt.Errorf("coord: encode device cert: %w", err)
	}
	var nb [16]byte
	if _, err := rand.Read(nb[:]); err != nil {
		return fmt.Errorf("coord: request nonce: %w", err)
	}
	nonce := hex.EncodeToString(nb[:])
	ts := time.Now().Unix()
	sig := ed25519.Sign(signer.Private, requestSigningString(req.Method, req.URL.RequestURI(), ts, nonce, body))
	req.Header.Set(HeaderDeviceCert, base64.StdEncoding.EncodeToString(raw))
	req.Header.Set(HeaderDeviceTime, strconv.FormatInt(ts, 10))
	req.Header.Set(HeaderDeviceNonce, nonce)
	req.Header.Set(HeaderDeviceSignature, hex.EncodeToString(sig))
	return nil
}

// principal is who a request acts as.
type principal struct {
	admin  bool   // shared admin token, dev mode, or a device with CapAdmin
	device string // device name; empty for the admin token
	roles  []string
	grants roles.Grants
}

var errUnauthenticated = errors.New("unauthenticated")

// principal authenticates r: the admin bearer token, or a signed device
// request. With neither auth method configured every request is admin
// (dev mode), matching the rest of the coordinator.
func (s *Server) principal(r *http.Request) (*principal, error) {
	if s.token == "" && s.anchors == nil {
		return &principal{admin: true}, nil
	}
	if s.token != "" && r.Header.Get("Authorization") == "Bearer "+s.token {
		return &principal{admin: true}, nil
	}
	if s.anchors != nil && r.Header.Get(HeaderDeviceSignature) != "" {
		c, err := s.verifyDeviceRequest(r)
		if err != nil {
			return nil, err
		}
		s.mu.RLock()
		g := s.net.Policy.Resolve(c.Roles)
		quarantined := s.net.IsQuarantined(c.PublicKey)
		s.mu.RUnlock()
		if quarantined {
			// It may still announce (so an admin sees it come back) and
			// fetch (to learn it is quarantined), but holds no rights.
			return &principal{device: c.Name}, nil
		}
		return &principal{admin: g.Has(roles.CapAdmin), device: c.Name, roles: c.Roles, grants: g}, nil
	}
	return nil, errUnauthenticated
}

// VerifySignedRequest checks a device-signed request (SignRequest): a
// certificate from anchors, a fresh timestamp, a valid signature over
// method, URI, time, nonce and body, and a signature not seen before. The
// caller still checks the device is enrolled and not revoked. It restores
// r.Body for the handler.
func VerifySignedRequest(r *http.Request, anchors cert.TrustAnchors, replays *ReplayCache) (*cert.Certificate, error) {
	rawCert, err := base64.StdEncoding.DecodeString(r.Header.Get(HeaderDeviceCert))
	if err != nil {
		return nil, fmt.Errorf("bad cert encoding")
	}
	var c cert.Certificate
	if err := json.Unmarshal(rawCert, &c); err != nil {
		return nil, fmt.Errorf("bad cert")
	}
	if err := c.Verify(anchors); err != nil {
		return nil, err
	}

	ts, err := strconv.ParseInt(r.Header.Get(HeaderDeviceTime), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("bad timestamp")
	}
	if skew := time.Since(time.Unix(ts, 0)); skew > maxClockSkew || skew < -maxClockSkew {
		return nil, fmt.Errorf("timestamp outside the allowed clock skew")
	}

	sig, err := hex.DecodeString(r.Header.Get(HeaderDeviceSignature))
	if err != nil {
		return nil, fmt.Errorf("bad signature encoding")
	}
	pub, err := cert.ParsePublicKey(c.SigningKey)
	if err != nil {
		return nil, fmt.Errorf("bad signing key in cert")
	}

	var body []byte
	if r.Body != nil {
		body, err = io.ReadAll(io.LimitReader(r.Body, maxSignedBody+1))
		if err != nil {
			return nil, fmt.Errorf("read body: %w", err)
		}
		if len(body) > maxSignedBody {
			return nil, fmt.Errorf("body too large")
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	nonce := r.Header.Get(HeaderDeviceNonce)
	if len(nonce) < 16 || len(nonce) > 64 {
		return nil, fmt.Errorf("bad nonce")
	}
	if !ed25519.Verify(pub, requestSigningString(r.Method, r.URL.RequestURI(), ts, nonce, body), sig) {
		return nil, fmt.Errorf("request signature invalid")
	}

	if !replays.firstSeen(hex.EncodeToString(sig), time.Unix(ts, 0).Add(maxClockSkew)) {
		return nil, fmt.Errorf("replayed request")
	}
	return &c, nil
}

func (s *Server) verifyDeviceRequest(r *http.Request) (*cert.Certificate, error) {
	c, err := VerifySignedRequest(r, *s.anchors, &s.replays)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	d, enrolled := s.net.Device(c.Name)
	revoked := s.net.IsRevoked(c.PublicKey)
	s.mu.RUnlock()
	if !enrolled || d.PublicKey != c.PublicKey {
		return nil, fmt.Errorf("device %q is not enrolled under this key", c.Name)
	}
	if revoked {
		return nil, fmt.Errorf("device %q is revoked", c.Name)
	}

	return c, nil
}

// ReplayCache remembers request signatures until their timestamp leaves
// the skew window, after which the timestamp check rejects them anyway.
type ReplayCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func (rc *ReplayCache) firstSeen(sig string, expires time.Time) bool {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	now := time.Now()
	if rc.seen == nil {
		rc.seen = make(map[string]time.Time)
	}
	if len(rc.seen) > 4096 {
		for k, exp := range rc.seen {
			if now.After(exp) {
				delete(rc.seen, k)
			}
		}
	}
	if exp, ok := rc.seen[sig]; ok && now.Before(exp) {
		return false
	}
	rc.seen[sig] = expires
	return true
}

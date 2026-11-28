// Package enroll is login-based enrollment (ARCHITECTURE.md §2): a new
// device signs in with GitHub, Google or Microsoft and receives a
// short-lived certificate for its own, locally generated keys.
//
// The flow works for devices without a browser (phones, servers):
//
//  1. The device POSTs /v1/enroll/start with its name and public keys and
//     gets a login link plus a short code, which it prints.
//  2. Its owner opens the link anywhere, signs in with a provider, and
//     confirms that the code on the page matches the one on the device.
//     That confirmation is what stops someone from tricking you into
//     approving *their* device with your identity.
//  3. The server matches the identity against its allow list, signs a
//     certificate with the roles allowed for it, and (with a coordinator)
//     registers the device with a free mesh IP.
//  4. The device, polling /v1/enroll/poll with a secret only it holds,
//     picks up the certificate.
//
// The server signs with its own owner key, separate from the network's
// other owners, so an exposed enrollment server can be cut off by
// removing that one trust anchor.
package enroll

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/I232826/ratlines/pkg/cert"
	"github.com/I232826/ratlines/pkg/roles"
)

// ProviderConfig is one sign-in provider. "github" uses GitHub's OAuth
// API; any other name is generic OpenID Connect and needs an issuer
// (Google: https://accounts.google.com, Microsoft:
// https://login.microsoftonline.com/common/v2.0).
type ProviderConfig struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	Issuer       string `json:"issuer,omitempty"`
	// WebBase/APIBase override GitHub's URLs (tests, GitHub Enterprise).
	WebBase string `json:"web_base,omitempty"`
	APIBase string `json:"api_base,omitempty"`
}

// AllowRule grants roles to an identity (see Identity for the forms).
type AllowRule struct {
	Identity string   `json:"identity"`
	Roles    []string `json:"roles"`
}

// Config is the enrollment server's configuration file.
type Config struct {
	// PublicURL is where browsers reach this server, e.g.
	// https://coord.example.org — the provider redirect goes to
	// PublicURL + /v1/enroll/callback.
	PublicURL string                    `json:"public_url"`
	Providers map[string]ProviderConfig `json:"providers"`
	// CertLifetime defaults to 720h (30 days).
	CertLifetime roles.Duration `json:"cert_lifetime,omitempty"`
	// SigningKeyDir holds the enrollment server's own owner key.
	SigningKeyDir string `json:"signing_key_dir"`
	// MeshCIDR is where new devices get addresses (coordinator mode).
	MeshCIDR string      `json:"mesh_cidr,omitempty"`
	Allow    []AllowRule `json:"allow"`
}

// LoadConfig reads a config file; client secrets may instead come from
// RATLINES_<PROVIDER>_CLIENT_SECRET so the file needn't hold them.
func LoadConfig(path string) (Config, error) {
	var c Config
	raw, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, fmt.Errorf("enroll config %s: %w", path, err)
	}
	for name, p := range c.Providers {
		if env := os.Getenv("RATLINES_" + strings.ToUpper(name) + "_CLIENT_SECRET"); env != "" {
			p.ClientSecret = env
			c.Providers[name] = p
		}
	}
	return c, nil
}

// Registrar adds an enrolled device to network state (the coordinator).
type Registrar interface {
	// Register adds or re-keys device name and returns its mesh IP.
	// enrolledBy identifies who enrolled it; only the same identity may
	// re-enroll an existing name.
	Register(name, wgKey string, roles []string, enrolledBy, meshCIDR string) (meshIP string, err error)
}

const (
	pendingTTL = 10 * time.Minute
	maxPending = 200
)

type pending struct {
	id, pollToken, code       string
	name, wgKey, signingKey   string
	ownerName, ownerKey       string
	roles                     []string
	created                   time.Time
	state, verifier, provider string
	identity                  *Identity
	confirmToken              string
	done                      bool
	result                    *Result
	failure                   string
}

// Result is what a successfully enrolled device receives.
type Result struct {
	Cert   cert.Certificate `json:"cert"`
	MeshIP string           `json:"mesh_ip,omitempty"`
	// OwnerCert certifies the device's owner key (when it brought one).
	OwnerCert *cert.OwnerCert `json:"owner_cert,omitempty"`
}

// Server runs enrollment.
type Server struct {
	cfg       Config
	signer    *cert.SigningIdentity
	providers map[string]provider
	reg       Registrar
	logger    *slog.Logger

	mu      sync.Mutex
	pending map[string]*pending
}

// New sets up providers (OIDC discovery runs now) and the signing key.
func New(ctx context.Context, cfg Config, reg Registrar, logger *slog.Logger) (*Server, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.PublicURL == "" || cfg.SigningKeyDir == "" {
		return nil, fmt.Errorf("enroll: public_url and signing_key_dir are required")
	}
	if len(cfg.Providers) == 0 || len(cfg.Allow) == 0 {
		return nil, fmt.Errorf("enroll: configure at least one provider and one allow rule")
	}
	if cfg.CertLifetime == 0 {
		cfg.CertLifetime = roles.Duration(30 * 24 * time.Hour)
	}
	if cfg.MeshCIDR == "" {
		cfg.MeshCIDR = "10.44.0.0/24"
	}
	signer, err := cert.LoadOrCreateSigningIdentity(cfg.SigningKeyDir)
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, signer: signer, providers: map[string]provider{}, reg: reg, logger: logger, pending: map[string]*pending{}}
	for name, pc := range cfg.Providers {
		if pc.ClientID == "" || pc.ClientSecret == "" {
			return nil, fmt.Errorf("enroll: provider %q needs client_id and client_secret", name)
		}
		if name == "github" {
			s.providers[name] = newGitHub(pc)
			continue
		}
		p, err := newOIDC(ctx, name, pc)
		if err != nil {
			return nil, err
		}
		s.providers[name] = p
	}
	for _, r := range cfg.Allow {
		for _, role := range r.Roles {
			if role == "owner" {
				logger.Warn("enrollment can grant the owner role", "identity", r.Identity)
			}
		}
	}
	return s, nil
}

// SigningKey is the enrollment server's owner key: add it to the
// network's trust anchors.
func (s *Server) SigningKey() string { return s.signer.PublicKeyHex() }

func (s *Server) redirectURL() string {
	return strings.TrimRight(s.cfg.PublicURL, "/") + "/v1/enroll/callback"
}

// Handler serves /v1/enroll/...
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/enroll/start", s.handleStart)
	mux.HandleFunc("GET /v1/enroll/poll", s.handlePoll)
	mux.HandleFunc("GET /v1/enroll/login/{id}", s.handleLogin)
	mux.HandleFunc("GET /v1/enroll/login/{id}/{provider}", s.handleProvider)
	mux.HandleFunc("GET /v1/enroll/callback", s.handleCallback)
	mux.HandleFunc("POST /v1/enroll/confirm", s.handleConfirm)
	return mux
}

// --- device side

// StartRequest is what a device sends to begin.
type StartRequest struct {
	Name         string   `json:"name"`
	WireGuardKey string   `json:"wireguard_key"`
	SigningKey   string   `json:"signing_key"`
	Roles        []string `json:"roles,omitempty"` // optional subset of what's allowed
	// OwnerName is the username the person wants shown (not a real name).
	// Their owner ID is derived from their login, pseudonymously.
	OwnerName string `json:"owner_name,omitempty"`
	// OwnerKey is the owner key the device just made (hex): the login
	// then becomes an owner identity, certified once, and further devices
	// join through this one (certificates only, SHARING.md 8a).
	OwnerKey string `json:"owner_key,omitempty"`
}

// StartResponse tells the device what to show and how to poll.
type StartResponse struct {
	ID        string `json:"id"`
	PollToken string `json:"poll_token"`
	Code      string `json:"code"`
	LoginURL  string `json:"login_url"`
	ExpiresIn int    `json:"expires_in"`
}

func (s *Server) handleStart(w http.ResponseWriter, r *http.Request) {
	var req StartRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if err := validDeviceName(req.Name); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := cert.ValidOwnerName(req.OwnerName); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, err := wgtypes.ParseKey(req.WireGuardKey); err != nil {
		http.Error(w, "bad wireguard_key", http.StatusBadRequest)
		return
	}
	if _, err := cert.ParsePublicKey(req.SigningKey); err != nil {
		http.Error(w, "bad signing_key", http.StatusBadRequest)
		return
	}
	// Certificates only: the device that signs in becomes the main device
	// and holds the owner identity, so it brings its owner key.
	if _, err := cert.ParsePublicKey(req.OwnerKey); err != nil {
		http.Error(w, "this device sends no owner key: update Ratlines (the device that signs in holds your identity)", http.StatusBadRequest)
		return
	}
	p := &pending{
		id: randHex(12), pollToken: randHex(24), code: userCode(),
		name: req.Name, wgKey: req.WireGuardKey, signingKey: req.SigningKey, ownerName: strings.TrimSpace(req.OwnerName), ownerKey: req.OwnerKey,
		roles: req.Roles, created: time.Now(),
	}
	s.mu.Lock()
	s.gcLocked()
	if len(s.pending) >= maxPending {
		s.mu.Unlock()
		http.Error(w, "too many enrollments in progress, try again later", http.StatusServiceUnavailable)
		return
	}
	s.pending[p.id] = p
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, StartResponse{
		ID: p.id, PollToken: p.pollToken, Code: p.code,
		LoginURL:  strings.TrimRight(s.cfg.PublicURL, "/") + "/v1/enroll/login/" + p.id,
		ExpiresIn: int(pendingTTL.Seconds()),
	})
}

func (s *Server) handlePoll(w http.ResponseWriter, r *http.Request) {
	p, ok := s.get(r.URL.Query().Get("id"))
	if !ok || subtle.ConstantTimeCompare([]byte(p.pollToken), []byte(r.URL.Query().Get("token"))) != 1 {
		http.Error(w, "no such enrollment (expired?)", http.StatusNotFound)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case p.result != nil:
		writeJSON(w, http.StatusOK, p.result)
		delete(s.pending, p.id) // handed over exactly once
	case p.failure != "":
		writeJSON(w, http.StatusForbidden, map[string]string{"error": p.failure})
		delete(s.pending, p.id)
	default:
		w.WriteHeader(http.StatusAccepted)
	}
}

// --- browser side

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	p, ok := s.get(r.PathValue("id"))
	if !ok || s.isDone(p) {
		s.page(w, http.StatusNotFound, "Link expired", "This enrollment link has expired or was already used. Start again on the device.", nil)
		return
	}
	var names []string
	for n := range s.providers {
		names = append(names, n)
	}
	slices.Sort(names)
	s.render(w, loginTmpl, map[string]any{"Name": p.name, "Code": p.code, "ID": p.id, "Providers": names})
}

func (s *Server) handleProvider(w http.ResponseWriter, r *http.Request) {
	p, ok := s.get(r.PathValue("id"))
	prov, known := s.providers[r.PathValue("provider")]
	if !ok || s.isDone(p) || !known {
		s.page(w, http.StatusNotFound, "Link expired", "Start again on the device.", nil)
		return
	}
	s.mu.Lock()
	p.state, p.verifier, p.provider = randHex(16), randHex(32), r.PathValue("provider")
	state, challenge := p.state, pkceChallenge(p.verifier)
	s.mu.Unlock()
	http.Redirect(w, r, prov.AuthURL(state, challenge, s.redirectURL()), http.StatusFound)
}

func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	s.mu.Lock()
	var p *pending
	for _, x := range s.pending {
		if x.state != "" && subtle.ConstantTimeCompare([]byte(x.state), []byte(state)) == 1 && !x.done {
			p = x
		}
	}
	if p != nil {
		p.state = "" // single use
	}
	s.mu.Unlock()
	if p == nil {
		s.page(w, http.StatusBadRequest, "Sign-in expired", "Start again on the device.", nil)
		return
	}
	if e := r.URL.Query().Get("error"); e != "" {
		s.page(w, http.StatusForbidden, "Sign-in cancelled", "The provider said: "+e, nil)
		return
	}
	id, err := s.providers[p.provider].Identify(r.Context(), r.URL.Query().Get("code"), p.verifier, s.redirectURL())
	if err != nil {
		s.logger.Warn("enroll: sign-in failed", "provider", p.provider, "err", err)
		s.page(w, http.StatusBadGateway, "Sign-in failed", "Couldn't confirm who you are with "+p.provider+". Try again.", nil)
		return
	}
	granted := s.rolesFor(id, p.roles)
	if len(granted) == 0 {
		s.logger.Warn("enroll: identity not allowed", "identity", id.Keys)
		s.page(w, http.StatusForbidden, "Not allowed", "You signed in as "+id.Display+", which this network doesn't allow to enroll devices. "+
			"An admin can allow it by adding one of these to the enrollment config:", id.Keys)
		return
	}
	if s.enrolled(s.ownerID(p.provider, id)) {
		s.mu.Lock()
		p.done, p.failure = true, ErrAlreadyEnrolled.Error()
		s.mu.Unlock()
		s.page(w, http.StatusConflict, "Already in the network", "You signed in as "+id.Display+". "+
			"This login already has its identity in the network: add "+p.name+" from the device that holds it (pair by QR code).", nil)
		return
	}
	s.mu.Lock()
	p.identity, p.confirmToken = &id, randHex(16)
	p.roles = granted
	token := p.confirmToken
	s.mu.Unlock()
	s.render(w, confirmTmpl, map[string]any{"Name": p.name, "Code": p.code, "Who": id.Display, "Roles": strings.Join(granted, ", "), "ID": p.id, "Token": token})
}

func (s *Server) handleConfirm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	p, ok := s.get(r.FormValue("id"))
	s.mu.Lock()
	valid := ok && !p.done && p.identity != nil && p.confirmToken != "" &&
		subtle.ConstantTimeCompare([]byte(p.confirmToken), []byte(r.FormValue("token"))) == 1
	if valid {
		p.done, p.confirmToken = true, ""
	}
	s.mu.Unlock()
	if !valid {
		s.page(w, http.StatusBadRequest, "Link expired", "Start again on the device.", nil)
		return
	}

	res, err := s.issue(p)
	s.mu.Lock()
	if err != nil {
		p.failure = err.Error()
	} else {
		p.result = res
	}
	s.mu.Unlock()
	if err != nil {
		s.logger.Warn("enroll: issuing failed", "device", p.name, "err", err)
		s.page(w, http.StatusConflict, "Couldn't enroll "+p.name, err.Error(), nil)
		return
	}
	s.logger.Info("enroll: device enrolled", "device", p.name, "by", p.identity.Keys[0], "roles", p.roles, "mesh_ip", res.MeshIP)
	s.page(w, http.StatusOK, p.name+" is enrolled", "You can close this page; the device picks up its certificate by itself.", nil)
}

// ownerID is the pseudonymous owner a login maps to (same person, same ID,
// on this server), keyed with a secret derived from the server's own key.
func (s *Server) ownerID(provider string, id Identity) string {
	secret := sha256.Sum256(append([]byte("ratlines-owner-id\x00"), s.signer.Private.Seed()...))
	return cert.LoginOwnerID(secret[:], provider, id.Keys[0])
}

func (s *Server) issue(p *pending) (*Result, error) {
	// The owner: pseudonymous, from the login (same person, same ID, on
	// this server), keyed with a secret derived from the server's own key.
	owner := cert.Owner{ID: s.ownerID(p.provider, *p.identity), Name: p.ownerName}
	// A login gets its identity in the network once; further devices join
	// through the device that holds it.
	if s.enrolled(owner.ID) {
		return nil, ErrAlreadyEnrolled
	}
	res := &Result{}
	if s.reg != nil {
		ip, err := s.reg.Register(p.name, p.wgKey, p.roles, p.identity.Keys[0], s.cfg.MeshCIDR)
		if err != nil {
			return nil, err
		}
		res.MeshIP = ip
	}
	c, err := cert.SignOwnedCertificate(p.name, p.wgKey, p.signingKey, p.roles, time.Now().Add(time.Duration(s.cfg.CertLifetime)), owner, s.signer)
	if err != nil {
		return nil, err
	}
	res.Cert = c
	oc, err := cert.SignOwnerCert(owner, p.ownerKey, s.rolesFor(*p.identity, nil), time.Time{}, s.signer)
	if err != nil {
		return nil, err
	}
	res.OwnerCert = &oc
	if err := s.markEnrolled(owner.ID); err != nil {
		return nil, err
	}
	return res, nil
}

// ErrAlreadyEnrolled: the login already has its identity in the network.
var ErrAlreadyEnrolled = errors.New("this login already has its identity in the network; add devices from the device that holds it (pair by QR code)")

func (s *Server) enrolledPath() string { return filepath.Join(s.cfg.SigningKeyDir, "enrolled.json") }

// enrolled reports whether owner already got its identity.
func (s *Server) enrolled(owner string) bool {
	raw, err := os.ReadFile(s.enrolledPath())
	if err != nil {
		return false
	}
	var m map[string]time.Time
	if json.Unmarshal(raw, &m) != nil {
		return false
	}
	_, ok := m[owner]
	return ok
}

func (s *Server) markEnrolled(owner string) error {
	m := map[string]time.Time{}
	if raw, err := os.ReadFile(s.enrolledPath()); err == nil {
		json.Unmarshal(raw, &m)
	}
	m[owner] = time.Now().UTC()
	raw, _ := json.MarshalIndent(m, "", "  ")
	tmp := s.enrolledPath() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.enrolledPath())
}

// rolesFor returns the roles an identity may get: the union of every
// matching allow rule, narrowed to the device's request if it made one.
func (s *Server) rolesFor(id Identity, requested []string) []string {
	var allowed []string
	for _, rule := range s.cfg.Allow {
		if slices.Contains(id.Keys, strings.ToLower(rule.Identity)) {
			for _, r := range rule.Roles {
				if !slices.Contains(allowed, r) {
					allowed = append(allowed, r)
				}
			}
		}
	}
	if len(requested) == 0 {
		return allowed
	}
	var out []string
	for _, r := range requested {
		if slices.Contains(allowed, r) {
			out = append(out, r)
		}
	}
	return out
}

// --- helpers

func (s *Server) get(id string) (*pending, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gcLocked()
	p, ok := s.pending[id]
	return p, ok
}

func (s *Server) isDone(p *pending) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return p.done
}

func (s *Server) gcLocked() {
	for id, p := range s.pending {
		if time.Since(p.created) > pendingTTL {
			delete(s.pending, id)
		}
	}
}

func validDeviceName(n string) error {
	if n == "" || len(n) > 63 {
		return fmt.Errorf("device name must be 1-63 characters")
	}
	for _, r := range n {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return fmt.Errorf("device name %q: use a-z, 0-9, - and _", n)
		}
	}
	return nil
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// userCode is a short code that's easy to compare by eye: no 0/O, 1/I/L.
func userCode() string {
	const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	out := make([]byte, 0, 7)
	for i, x := range b {
		if i == 3 {
			out = append(out, '-')
		}
		out = append(out, alphabet[int(x)%len(alphabet)])
	}
	return string(out)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) page(w http.ResponseWriter, status int, title, msg string, list []string) {
	w.WriteHeader(status)
	s.render(w, messageTmpl, map[string]any{"Title": title, "Msg": msg, "List": list})
}

func (s *Server) render(w http.ResponseWriter, t *template.Template, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// The pages are small and self-contained: no scripts, no framing.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	_ = t.Execute(w, data)
}

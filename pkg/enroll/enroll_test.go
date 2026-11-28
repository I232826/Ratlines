package enroll

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/I232826/Ratlines/pkg/cert"
)

// fakeProvider is a GitHub-like or OIDC-like provider. Its authorize
// endpoint "signs in" immediately as the configured user.
type fakeProvider struct {
	srv  *httptest.Server
	user map[string]any // userinfo / GitHub /user response
	mu   sync.Mutex
	// what we saw, to check PKCE
	challenge, verifier string
}

func newFakeProvider(t *testing.T, oidcStyle bool, user map[string]any, emails []map[string]any) *fakeProvider {
	fp := &fakeProvider{user: user}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{
			"authorization_endpoint": fp.srv.URL + "/authorize",
			"token_endpoint":         fp.srv.URL + "/token",
			"userinfo_endpoint":      fp.srv.URL + "/userinfo",
		})
	})
	authorize := func(w http.ResponseWriter, r *http.Request) {
		fp.mu.Lock()
		fp.challenge = r.URL.Query().Get("code_challenge")
		fp.mu.Unlock()
		u, _ := url.Parse(r.URL.Query().Get("redirect_uri"))
		q := u.Query()
		q.Set("code", "the-code")
		q.Set("state", r.URL.Query().Get("state"))
		u.RawQuery = q.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	}
	token := func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		fp.mu.Lock()
		fp.verifier = r.Form.Get("code_verifier")
		fp.mu.Unlock()
		if r.Form.Get("code") != "the-code" || r.Form.Get("client_secret") != "secret" {
			json.NewEncoder(w).Encode(map[string]string{"error": "bad_verification_code"})
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"access_token": "tok", "token_type": "bearer"})
	}
	authed := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer tok" {
				http.Error(w, "no", 401)
				return
			}
			h(w, r)
		}
	}
	if oidcStyle {
		mux.HandleFunc("/authorize", authorize)
		mux.HandleFunc("/token", token)
		mux.HandleFunc("/userinfo", authed(func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(fp.user) }))
	} else {
		mux.HandleFunc("/login/oauth/authorize", authorize)
		mux.HandleFunc("/login/oauth/access_token", token)
		mux.HandleFunc("/user", authed(func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(fp.user) }))
		mux.HandleFunc("/user/emails", authed(func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(emails) }))
	}
	fp.srv = httptest.NewServer(mux)
	t.Cleanup(fp.srv.Close)
	return fp
}

type fakeRegistrar struct {
	mu    sync.Mutex
	calls []string
	err   error
}

func (f *fakeRegistrar) Register(name, wgKey string, roles []string, by, cidr string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return "", f.err
	}
	f.calls = append(f.calls, fmt.Sprintf("%s %v %s", name, roles, by))
	return "10.44.0.7", nil
}

type rig struct {
	t      *testing.T
	srv    *Server
	ts     *httptest.Server
	reg    *fakeRegistrar
	github *fakeProvider
}

func newRig(t *testing.T, allow []AllowRule, providers map[string]*fakeProvider) *rig {
	t.Helper()
	r := &rig{t: t, reg: &fakeRegistrar{}}
	mux := http.NewServeMux()
	r.ts = httptest.NewServer(mux)
	t.Cleanup(r.ts.Close)

	cfg := Config{PublicURL: r.ts.URL, SigningKeyDir: t.TempDir(), Allow: allow, Providers: map[string]ProviderConfig{}}
	for name, fp := range providers {
		pc := ProviderConfig{ClientID: "client", ClientSecret: "secret"}
		if name == "github" {
			pc.WebBase, pc.APIBase = fp.srv.URL, fp.srv.URL
			r.github = fp
		} else {
			pc.Issuer = fp.srv.URL
		}
		cfg.Providers[name] = pc
	}
	srv, err := New(context.Background(), cfg, r.reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.srv = srv
	mux.Handle("/v1/enroll/", srv.Handler())
	return r
}

// start is what the device does; it returns the response and the keys.
func (r *rig) start(name string, roles ...string) (StartResponse, string, string) {
	r.t.Helper()
	wg, _ := wgtypes.GeneratePrivateKey()
	sig, _ := cert.NewSigningIdentity()
	owner, _ := cert.NewSigningIdentity()
	body, _ := json.Marshal(StartRequest{Name: name, WireGuardKey: wg.PublicKey().String(), SigningKey: sig.PublicKeyHex(), OwnerKey: owner.PublicKeyHex(), Roles: roles})
	resp, err := http.Post(r.ts.URL+"/v1/enroll/start", "application/json", bytes.NewReader(body))
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	var sr StartResponse
	json.NewDecoder(resp.Body).Decode(&sr)
	if resp.StatusCode != 200 || sr.ID == "" {
		r.t.Fatalf("start: %s", resp.Status)
	}
	return sr, wg.PublicKey().String(), sig.PublicKeyHex()
}

var hidden = regexp.MustCompile(`name="(id|token)" value="([^"]+)"`)

// browser signs in with provider and returns the final page, and the
// confirm form values if it got that far.
func (r *rig) browser(loginURL, provider string) (page string, status int, form url.Values) {
	r.t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	resp, err := c.Get(loginURL + "/" + provider)
	if err != nil {
		r.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	page = string(b)
	if m := hidden.FindAllStringSubmatch(page, -1); len(m) == 2 {
		form = url.Values{m[0][1]: {m[0][2]}, m[1][1]: {m[1][2]}}
	}
	return page, resp.StatusCode, form
}

func (r *rig) confirm(form url.Values) (string, int) {
	resp, err := http.PostForm(r.ts.URL+"/v1/enroll/confirm", form)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b), resp.StatusCode
}

func (r *rig) poll(sr StartResponse, token string) (int, Result) {
	resp, err := http.Get(r.ts.URL + "/v1/enroll/poll?id=" + sr.ID + "&token=" + token)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	var res Result
	json.NewDecoder(resp.Body).Decode(&res)
	return resp.StatusCode, res
}

func TestGitHubEnrollmentEndToEnd(t *testing.T) {
	gh := newFakeProvider(t, false, map[string]any{"login": "AnyRat", "id": 4242},
		[]map[string]any{{"email": "rat@example.org", "verified": true}})
	r := newRig(t, []AllowRule{{Identity: "github:anyrat", Roles: []string{"desktop", "mobile"}}}, map[string]*fakeProvider{"github": gh})

	sr, wgKey, sigKey := r.start("laptop")
	if !regexp.MustCompile(`^[A-Z2-9]{3}-[A-Z2-9]{3}$`).MatchString(sr.Code) {
		t.Errorf("code %q isn't in the easy-to-compare form", sr.Code)
	}
	if st, _ := r.poll(sr, sr.PollToken); st != http.StatusAccepted {
		t.Errorf("poll before sign-in: %d, want 202", st)
	}

	// The login page shows the device name and code.
	resp, _ := http.Get(sr.LoginURL)
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), "laptop") || !strings.Contains(string(b), sr.Code) {
		t.Error("login page doesn't show the device name and code")
	}

	page, st, form := r.browser(sr.LoginURL, "github")
	if st != 200 || form == nil || !strings.Contains(page, sr.Code) || !strings.Contains(page, "@AnyRat") {
		t.Fatalf("confirm page: status %d, form %v", st, form)
	}
	gh.mu.Lock()
	if gh.challenge == "" || pkceChallenge(gh.verifier) != gh.challenge {
		t.Error("PKCE verifier doesn't match the challenge")
	}
	gh.mu.Unlock()
	// Signing in alone issues nothing: the owner must confirm the code.
	if st, _ := r.poll(sr, sr.PollToken); st != http.StatusAccepted {
		t.Errorf("issued before confirmation: poll %d", st)
	}

	if _, st := r.confirm(form); st != 200 {
		t.Fatalf("confirm: %d", st)
	}
	if _, st := r.confirm(form); st == 200 {
		t.Error("the confirm form worked twice")
	}

	if st, _ := r.poll(sr, "wrong-token"); st != http.StatusNotFound {
		t.Errorf("poll with the wrong token: %d", st)
	}
	st, res := r.poll(sr, sr.PollToken)
	if st != 200 {
		t.Fatalf("poll after confirm: %d", st)
	}
	anchors, _ := cert.NewTrustAnchors([]string{r.srv.SigningKey()})
	if err := res.Cert.Verify(anchors); err != nil {
		t.Errorf("issued cert doesn't verify against the enrollment key: %v", err)
	}
	c := res.Cert
	if c.Name != "laptop" || c.PublicKey != wgKey || c.SigningKey != sigKey || !slices.Equal(c.Roles, []string{"desktop", "mobile"}) {
		t.Errorf("cert = %+v", c)
	}
	if c.ExpiresAt == 0 || time.Until(time.Unix(c.ExpiresAt, 0)) > 31*24*time.Hour {
		t.Error("cert should expire in ~30 days")
	}
	if res.MeshIP != "10.44.0.7" || len(r.reg.calls) != 1 || !strings.Contains(r.reg.calls[0], "github:anyrat") {
		t.Errorf("registrar: %v, mesh IP %q", r.reg.calls, res.MeshIP)
	}
	if st, _ := r.poll(sr, sr.PollToken); st != http.StatusNotFound {
		t.Error("the certificate could be fetched twice")
	}
}

func TestEnrollmentRefusesUnknownIdentities(t *testing.T) {
	gh := newFakeProvider(t, false, map[string]any{"login": "stranger", "id": 7}, nil)
	r := newRig(t, []AllowRule{{Identity: "github:anyrat", Roles: []string{"desktop"}}}, map[string]*fakeProvider{"github": gh})
	sr, _, _ := r.start("evil")
	page, st, form := r.browser(sr.LoginURL, "github")
	if st != http.StatusForbidden || form != nil {
		t.Fatalf("unknown identity: status %d, got a confirm form: %v", st, form != nil)
	}
	if !strings.Contains(page, "github:stranger") {
		t.Error("the refusal should show which identity strings an admin could allow")
	}
	if len(r.reg.calls) != 0 {
		t.Error("an unknown identity got registered")
	}
}

func TestOIDCEmailOnlyCountsWhenVerified(t *testing.T) {
	google := newFakeProvider(t, true, map[string]any{"sub": "g-123", "email": "Rat@Example.org", "email_verified": true, "name": "Rat"}, nil)
	// Microsoft-like: an email that isn't verified must not match an email rule.
	ms := newFakeProvider(t, true, map[string]any{"sub": "ms-abc", "email": "rat@example.org", "name": "Rat"}, nil)
	r := newRig(t, []AllowRule{
		{Identity: "google:email:rat@example.org", Roles: []string{"mobile"}},
		{Identity: "microsoft:email:rat@example.org", Roles: []string{"owner"}},
		{Identity: "microsoft:sub:ms-abc", Roles: []string{"guest"}},
	}, map[string]*fakeProvider{"google": google, "microsoft": ms})

	sr, _, _ := r.start("phone")
	_, st, form := r.browser(sr.LoginURL, "google")
	if st != 200 || form == nil {
		t.Fatalf("google with a verified email: %d", st)
	}

	sr2, _, _ := r.start("work-laptop")
	page, st, form := r.browser(sr2.LoginURL, "microsoft")
	if st != 200 || form == nil {
		t.Fatalf("microsoft by sub: %d", st)
	}
	if strings.Contains(page, "owner") || !strings.Contains(page, "guest") {
		t.Error("an unverified Microsoft email was trusted (owner granted via the email rule)")
	}
}

func TestRequestedRolesAreNarrowedToAllowed(t *testing.T) {
	gh := newFakeProvider(t, false, map[string]any{"login": "anyrat", "id": 1}, nil)
	r := newRig(t, []AllowRule{{Identity: "github:anyrat", Roles: []string{"desktop", "mobile"}}}, map[string]*fakeProvider{"github": gh})
	sr, _, _ := r.start("phone", "mobile", "owner")
	_, _, form := r.browser(sr.LoginURL, "github")
	r.confirm(form)
	_, res := r.poll(sr, sr.PollToken)
	if !slices.Equal(res.Cert.Roles, []string{"mobile"}) {
		t.Errorf("roles = %v; want just mobile (owner was requested but isn't allowed)", res.Cert.Roles)
	}
}

func TestStartValidatesInput(t *testing.T) {
	gh := newFakeProvider(t, false, map[string]any{"login": "x", "id": 1}, nil)
	r := newRig(t, []AllowRule{{Identity: "github:x", Roles: []string{"desktop"}}}, map[string]*fakeProvider{"github": gh})
	for _, body := range []string{
		`{"name":"Bad Name","wireguard_key":"x","signing_key":"y"}`,
		`{"name":"ok","wireguard_key":"not-a-key","signing_key":"y"}`,
	} {
		resp, _ := http.Post(r.ts.URL+"/v1/enroll/start", "application/json", strings.NewReader(body))
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d", body, resp.StatusCode)
		}
	}
}

// Certificates only: a login enrolls once, bringing an owner key, and gets
// an owner certificate; a second enrollment with the same login is refused.
func TestOwnerEnrollmentOnce(t *testing.T) {
	gh := newFakeProvider(t, false, map[string]any{"login": "AnyRat", "id": 4242},
		[]map[string]any{{"email": "rat@example.org", "verified": true}})
	r := newRig(t, []AllowRule{{Identity: "github:anyrat", Roles: []string{"desktop", "mobile"}}}, map[string]*fakeProvider{"github": gh})
	ownerKey, _ := cert.NewSigningIdentity()
	wg, _ := wgtypes.GeneratePrivateKey()
	sig, _ := cert.NewSigningIdentity()
	// Without an owner key there's no enrolling: the device that signs in
	// holds the identity.
	noOwner, _ := json.Marshal(StartRequest{Name: "old-app", WireGuardKey: wg.PublicKey().String(), SigningKey: sig.PublicKeyHex()})
	if resp, err := http.Post(r.ts.URL+"/v1/enroll/start", "application/json", bytes.NewReader(noOwner)); err != nil || resp.StatusCode != 400 {
		t.Fatalf("enrolling without an owner key: %v %v", err, resp.Status)
	}
	body, _ := json.Marshal(StartRequest{Name: "main-pc", WireGuardKey: wg.PublicKey().String(), SigningKey: sig.PublicKeyHex(), OwnerKey: ownerKey.PublicKeyHex(), Roles: []string{"desktop"}})
	resp, err := http.Post(r.ts.URL+"/v1/enroll/start", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var sr StartResponse
	json.NewDecoder(resp.Body).Decode(&sr)
	resp.Body.Close()
	_, _, form := r.browser(sr.LoginURL, "github")
	if _, st := r.confirm(form); st != 200 {
		t.Fatalf("confirm: %d", st)
	}
	st, res := r.poll(sr, sr.PollToken)
	if st != 200 || res.OwnerCert == nil {
		t.Fatalf("owner enrollment: %d %+v", st, res)
	}
	ta, _ := cert.NewTrustAnchors([]string{r.srv.SigningKey()})
	if err := res.OwnerCert.Verify(ta); err != nil || res.OwnerCert.Key != ownerKey.PublicKeyHex() || len(res.OwnerCert.Roles) != 2 {
		t.Fatalf("owner certificate: %v %+v", err, res.OwnerCert)
	}
	// The owner key now certifies its phone, without the login.
	phone, _ := cert.NewSigningIdentity()
	pc, err := cert.SignDeviceCert("phone", wg.PublicKey().String(), phone.PublicKeyHex(), []string{"mobile"}, time.Time{}, *res.OwnerCert, ownerKey)
	if err != nil || pc.Verify(ta) != nil {
		t.Fatalf("device via owner: %v", err)
	}
	// The same login can't enroll again.
	// Refused right after sign-in: no confirm form, and the device is told.
	sr2, _, _ := r.start("another")
	page, st2, form2 := r.browser(sr2.LoginURL, "github")
	if st2 != http.StatusConflict || form2 != nil || !strings.Contains(page, "already has its identity") {
		t.Fatalf("second enrollment: %d %s", st2, page)
	}
	if st, _ := r.poll(sr2, sr2.PollToken); st != http.StatusForbidden {
		t.Fatalf("second enrollment poll: %d", st)
	}
}

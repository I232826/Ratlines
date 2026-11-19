package cloud

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"ratlines/pkg/cert"
	"ratlines/pkg/coord"
)

// Signing in (certificates only, SHARING.md 8a): the browser asks for a
// sign-in and shows a code; the person approves it on one of their
// devices, which signs the approval with its certificate. The device sees
// the browser's address and software before approving, so nobody can
// talk someone into approving a sign-in on the attacker's own browser
// unnoticed. No passwords.
//
//	POST /api/login              browser: {id, code}
//	GET  /api/login/{id}         browser: 202 until approved, then the session cookie
//	GET  /api/device-login?code= device (signed): who asks
//	POST /api/device-login       device (signed): {code, server} approves

const loginTTL = 5 * time.Minute

type deviceLogin struct {
	id, code string
	ip, ua   string
	created  time.Time
	user     *User
}

type deviceLogins struct {
	mu      sync.Mutex
	m       map[string]*deviceLogin // by id
	replays coord.ReplayCache
}

func (dl *deviceLogins) gcLocked() {
	for k, l := range dl.m {
		if time.Since(l.created) > loginTTL {
			delete(dl.m, k)
		}
	}
}

func (dl *deviceLogins) byCode(code string) *deviceLogin {
	code = strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(code))
	dl.gcLocked()
	for _, l := range dl.m {
		if subtle.ConstantTimeCompare([]byte(strings.ReplaceAll(l.code, "-", "")), []byte(code)) == 1 {
			return l
		}
	}
	return nil
}

func (s *Server) loginStart(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Ratlines") != "1" {
		http.Error(w, "missing X-Ratlines header", http.StatusForbidden)
		return
	}
	b := make([]byte, 16)
	rand.Read(b)
	c := make([]byte, 5)
	rand.Read(c)
	code := base32.StdEncoding.EncodeToString(c)[:8]
	l := &deviceLogin{id: hex.EncodeToString(b), code: code[:4] + "-" + code[4:], ua: r.UserAgent(), created: time.Now()}
	l.ip, _, _ = net.SplitHostPort(r.RemoteAddr)
	if len(l.ua) > 200 {
		l.ua = l.ua[:200]
	}
	s.logins.mu.Lock()
	if s.logins.m == nil {
		s.logins.m = map[string]*deviceLogin{}
	}
	s.logins.gcLocked()
	if len(s.logins.m) >= 1000 {
		s.logins.mu.Unlock()
		http.Error(w, "too many sign-ins in progress", http.StatusServiceUnavailable)
		return
	}
	s.logins.m[l.id] = l
	s.logins.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"id": l.id, "code": l.code})
}

func (s *Server) loginPoll(w http.ResponseWriter, r *http.Request) {
	s.logins.mu.Lock()
	l := s.logins.m[r.PathValue("id")]
	var u *User
	if l != nil && time.Since(l.created) <= loginTTL && l.user != nil {
		u = l.user
		delete(s.logins.m, l.id) // once
	}
	s.logins.mu.Unlock()
	switch {
	case l == nil || time.Since(l.created) > loginTTL:
		http.Error(w, "sign-in expired; start again", http.StatusGone)
		return
	case u == nil:
		w.WriteHeader(http.StatusAccepted)
		return
	}
	tok := make([]byte, 32)
	rand.Read(tok)
	token := hex.EncodeToString(tok)
	if err := s.meta.CreateSession(r.Context(), token, u.ID, time.Now().Add(sessionTTL)); err != nil {
		http.Error(w, "sign-in failed", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: token, Path: "/", HttpOnly: true, Secure: s.secure,
		SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL.Seconds())})
	writeJSON(w, http.StatusOK, map[string]string{"name": u.Name})
}

// device authenticates a signed request from a device of the network.
func (s *Server) device(w http.ResponseWriter, r *http.Request) *cert.Certificate {
	c, err := coord.VerifySignedRequest(r, s.anchors, &s.logins.replays)
	if err != nil {
		http.Error(w, "sign in from a device of the network: "+err.Error(), http.StatusUnauthorized)
		return nil
	}
	if c.Owner == "" {
		http.Error(w, "this device's certificate names no owner", http.StatusForbidden)
		return nil
	}
	return c
}

// DeviceLoginInfo is what the approving device is shown.
type DeviceLoginInfo struct {
	Code    string    `json:"code"`
	IP      string    `json:"ip"`
	Browser string    `json:"browser"`
	Created time.Time `json:"created"`
}

func (s *Server) deviceLoginInfo(w http.ResponseWriter, r *http.Request) {
	if s.device(w, r) == nil {
		return
	}
	s.logins.mu.Lock()
	l := s.logins.byCode(r.URL.Query().Get("code"))
	var info DeviceLoginInfo
	if l != nil {
		info = DeviceLoginInfo{Code: l.code, IP: l.ip, Browser: l.ua, Created: l.created}
	}
	s.logins.mu.Unlock()
	if l == nil {
		http.Error(w, "no sign-in shows that code", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) deviceLoginApprove(w http.ResponseWriter, r *http.Request) {
	c := s.device(w, r)
	if c == nil {
		return
	}
	var req struct {
		Code   string `json:"code"`
		Server string `json:"server"` // the cloud the person meant (signed with the body)
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	// A look-alike site passing the approval on would name itself here.
	if u, err := url.Parse(req.Server); err != nil || !strings.EqualFold(u.Host, r.Host) {
		http.Error(w, "this approval was meant for another server ("+req.Server+")", http.StatusForbidden)
		return
	}
	name := c.OwnerName
	if name == "" {
		name = cert.Owner{ID: c.Owner}.String()
	}
	u, err := s.meta.UserForOwner(r.Context(), c.Owner, name)
	if err != nil {
		http.Error(w, "account: "+err.Error(), http.StatusInternalServerError)
		return
	}
	s.logins.mu.Lock()
	l := s.logins.byCode(req.Code)
	taken := l != nil && l.user != nil
	if l != nil && !taken {
		l.user = &u
	}
	s.logins.mu.Unlock()
	switch {
	case l == nil:
		http.Error(w, "no sign-in shows that code", http.StatusNotFound)
		return
	case taken:
		http.Error(w, "that sign-in was already approved", http.StatusConflict)
		return
	}
	s.logger.Info("cloud: signed in", "user", u.Name, "device", c.Name, "browser_ip", l.ip)
	writeJSON(w, http.StatusOK, map[string]string{"name": u.Name})
}

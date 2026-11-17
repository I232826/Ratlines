package cloud

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

//go:embed ui.html
var uiHTML []byte

const (
	sessionCookie = "ratlines_cloud"
	sessionTTL    = 7 * 24 * time.Hour
	// MaxUpload caps one file.
	MaxUpload = 10 << 30
)

// Server is the cloud's web interface and API.
type Server struct {
	meta    Meta
	store   *Storage
	logger  *slog.Logger
	secure  bool // set the cookie's Secure flag (serving over TLS)
	dummyPW []byte
}

// NewServer wires the web layer to metadata and storage.
func NewServer(meta Meta, store *Storage, secure bool, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	dummy, _ := bcrypt.GenerateFromPassword([]byte("timing-equaliser"), bcrypt.DefaultCost)
	return &Server{meta: meta, store: store, logger: logger, secure: secure, dummyPW: dummy}
}

// HashPassword is what account creation stores.
func HashPassword(pw string) ([]byte, error) {
	if len(pw) < 10 {
		return nil, errors.New("password must be at least 10 characters")
	}
	return bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
}

// Handler serves the UI and /api.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'")
		w.Write(uiHTML)
	})
	mux.HandleFunc("POST /api/login", s.login)
	mux.HandleFunc("POST /api/logout", s.authed(s.logout))
	mux.HandleFunc("GET /api/me", s.authed(func(w http.ResponseWriter, r *http.Request, u User) {
		writeJSON(w, http.StatusOK, map[string]string{"name": u.Name})
	}))
	mux.HandleFunc("GET /api/files", s.authed(s.list))
	mux.HandleFunc("POST /api/files", s.authed(s.upload))
	mux.HandleFunc("GET /api/files/{id}", s.authed(s.download))
	mux.HandleFunc("DELETE /api/files/{id}", s.authed(s.remove))
	mux.HandleFunc("GET /api/nodes", s.authed(func(w http.ResponseWriter, r *http.Request, u User) {
		writeJSON(w, http.StatusOK, map[string]any{"nodes": s.store.Status(), "replicas": s.store.replicas})
	}))
	return mux
}

// authed resolves the session and, for changes, demands the custom
// header a cross-site form can't send (CSRF protection on top of the
// SameSite=Strict cookie).
func (s *Server) authed(h func(http.ResponseWriter, *http.Request, User)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Header.Get("X-Ratlines") != "1" {
			http.Error(w, "missing X-Ratlines header", http.StatusForbidden)
			return
		}
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			http.Error(w, "not signed in", http.StatusUnauthorized)
			return
		}
		u, err := s.meta.SessionUser(r.Context(), c.Value)
		if err != nil {
			http.Error(w, "not signed in", http.StatusUnauthorized)
			return
		}
		h(w, r, u)
	}
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Ratlines") != "1" {
		http.Error(w, "missing X-Ratlines header", http.StatusForbidden)
		return
	}
	var req struct {
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	u, err := s.meta.UserByName(r.Context(), req.Name)
	hash := u.PWHash
	if err != nil {
		hash = s.dummyPW // same work for unknown users: don't reveal who exists
	}
	if bcrypt.CompareHashAndPassword(hash, []byte(req.Password)) != nil || err != nil {
		time.Sleep(500 * time.Millisecond)
		s.logger.Warn("cloud: failed sign-in", "user", req.Name, "remote", r.RemoteAddr)
		http.Error(w, "wrong name or password", http.StatusUnauthorized)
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

func (s *Server) logout(w http.ResponseWriter, r *http.Request, _ User) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.meta.DeleteSession(r.Context(), c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteStrictMode})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) list(w http.ResponseWriter, r *http.Request, u User) {
	files, err := s.meta.Files(r.Context(), u.ID)
	if err != nil {
		http.Error(w, "list failed", http.StatusInternalServerError)
		return
	}
	if files == nil {
		files = []File{}
	}
	writeJSON(w, http.StatusOK, files)
}

func cleanName(n string) (string, error) {
	n = path.Base(strings.ReplaceAll(strings.TrimSpace(n), "\\", "/"))
	if n == "" || n == "." || n == "/" || len(n) > 255 || !utf8.ValidString(n) || strings.ContainsAny(n, "\x00\r\n") {
		return "", errors.New("bad file name")
	}
	return n, nil
}

func (s *Server) upload(w http.ResponseWriter, r *http.Request, u User) {
	name, err := cleanName(r.URL.Query().Get("name"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	body := http.MaxBytesReader(w, r.Body, MaxUpload)
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Hour)
	defer cancel()
	f, err := s.store.Upload(ctx, u.ID, name, body)
	switch {
	case errors.Is(err, ErrExists):
		http.Error(w, "a file with that name already exists", http.StatusConflict)
	case errors.Is(err, ErrNoNodes):
		http.Error(w, "no storage node is reachable right now", http.StatusServiceUnavailable)
	case err != nil:
		s.logger.Warn("cloud: upload failed", "user", u.Name, "err", err)
		http.Error(w, "upload failed", http.StatusBadGateway)
	default:
		s.logger.Info("cloud: uploaded", "user", u.Name, "file", f.Name, "bytes", f.Size)
		writeJSON(w, http.StatusCreated, f)
	}
}

func (s *Server) download(w http.ResponseWriter, r *http.Request, u User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	f, chunks, err := s.meta.File(r.Context(), u.ID, id)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", fmt.Sprint(f.Size))
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": f.Name}))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if err := s.store.Download(r.Context(), f, chunks, w); err != nil {
		// Headers are gone already; the short body tells the client it failed.
		s.logger.Warn("cloud: download failed", "user", u.Name, "file", f.Name, "err", err)
	}
}

func (s *Server) remove(w http.ResponseWriter, r *http.Request, u User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if err := s.store.Delete(r.Context(), u.ID, id); err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

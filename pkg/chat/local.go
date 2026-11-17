package chat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"

	"ratlines/pkg/cert"
)

// Local is the device-local chat API, served on a Unix socket in the
// agent's state dir (mode 0600, so only the agent's own user can use it).
// Everything it does is signed as this device, and peers validate it
// against this device's certificate anyway, so it grants nothing the
// certificate doesn't.
//
//	GET    /rooms                        rooms this device can read
//	GET    /rooms/{room}/messages        visible messages, oldest first
//	POST   /rooms/{room}/messages        {"body": "..."}
//	DELETE /rooms/{room}/messages/{id}   needs chat_manage
//	PUT    /rooms/{room}                 RoomConfig JSON; needs admin
type Local struct {
	Store   *Store
	Self    Viewer
	Name    string // this device's name
	Publish func(Op) (cert.SignedRecord, error)
	Revoked Revoked
	// Extra, if set, adds the agent's other local endpoints (panic,
	// quarantine, restore) to the same socket.
	Extra func(mux *http.ServeMux)
}

// Handler routes the local API.
func (l *Local) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /rooms", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, nonNil(l.Store.Rooms(l.Self, l.Revoked)))
	})
	mux.HandleFunc("GET /rooms/{room}/messages", func(w http.ResponseWriter, r *http.Request) {
		ms, ok := l.Store.Messages(l.Self, r.PathValue("room"), l.Revoked)
		if !ok {
			http.Error(w, "no such room, or this device may not read it", http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, ms)
	})
	mux.HandleFunc("POST /rooms/{room}/messages", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Body string `json:"body"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*MaxBodyLen)).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		room := r.PathValue("room")
		if !l.Store.CanRead(l.Self, room) {
			http.Error(w, "no such room, or this device may not read it", http.StatusNotFound)
			return
		}
		l.publish(w, Op{Kind: KindMessage, ID: NewMessageID(l.Name), Room: room, Body: strings.TrimSpace(req.Body)})
	})
	mux.HandleFunc("DELETE /rooms/{room}/messages/{id...}", func(w http.ResponseWriter, r *http.Request) {
		l.publish(w, Op{Kind: KindDelete, ID: r.PathValue("id"), Room: r.PathValue("room")})
	})
	mux.HandleFunc("PUT /rooms/{room}", func(w http.ResponseWriter, r *http.Request) {
		var cfg RoomConfig
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&cfg); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		room := r.PathValue("room")
		l.publish(w, Op{Kind: KindRoom, ID: room, Room: room, Config: &cfg})
	})
	if l.Extra != nil {
		l.Extra(mux)
	}
	return mux
}

func (l *Local) publish(w http.ResponseWriter, op Op) {
	sr, err := l.Publish(op)
	if err != nil {
		// Validation errors say what's not allowed; that is the useful answer.
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	var stored Op
	_ = json.Unmarshal(sr.Record, &stored)
	writeJSON(w, http.StatusCreated, stored)
}

// Serve listens on the Unix socket at path until ctx is done.
func (l *Local) Serve(ctx context.Context, path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("chat: remove stale socket: %w", err)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return fmt.Errorf("chat: listen on %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return err
	}
	srv := &http.Server{Handler: l.Handler()}
	go func() {
		<-ctx.Done()
		srv.Close()
		os.Remove(path)
	}()
	go srv.Serve(ln)
	return nil
}

// Client returns an HTTP client that talks to the local API socket; use
// it with URLs like "http://chat/rooms".
func Client(socketPath string) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
	}}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func nonNil(rooms []Room) []Room {
	if rooms == nil {
		return []Room{}
	}
	return rooms
}

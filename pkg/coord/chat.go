package coord

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"time"
)

// ChatRoom is a named channel devices can send messages to.
type ChatRoom struct {
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	Pinned      bool      `json:"pinned,omitempty"`
}

// ChatMessage is a single message in a room.
type ChatMessage struct {
	ID     int       `json:"id"`
	Room   string    `json:"room"`
	Sender string    `json:"sender"`
	Body   string    `json:"body"`
	SentAt time.Time `json:"sent_at"`
}

// ChatState holds all rooms and messages, persisted alongside network state.
type ChatState struct {
	Rooms    []ChatRoom    `json:"rooms"`
	Messages []ChatMessage `json:"messages"`
	NextID   int           `json:"next_id"`
}

func (s *Server) initChat() {
	if s.chat == nil {
		s.chat = &ChatState{NextID: 1}
	}
	for _, r := range s.chat.Rooms {
		if r.Name == "ask-the-network" {
			return
		}
	}
	s.chat.Rooms = append(s.chat.Rooms, ChatRoom{
		Name:        "ask-the-network",
		Description: "Ask questions, get answers from the network",
		CreatedAt:   time.Now(),
		Pinned:      true,
	})
}

func (s *Server) chatHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/admin/rooms", s.handleRooms)
	mux.HandleFunc("/v1/admin/rooms/", s.handleRoom)
	return mux
}

func (s *Server) handleRooms(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuthorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	switch r.Method {
	case http.MethodGet:
		s.mu.RLock()
		rooms := s.chat.Rooms
		counts := make(map[string]int)
		for _, m := range s.chat.Messages {
			counts[m.Room]++
		}
		s.mu.RUnlock()

		type roomInfo struct {
			ChatRoom
			MessageCount int `json:"message_count"`
		}
		out := make([]roomInfo, len(rooms))
		for i, rm := range rooms {
			out[i] = roomInfo{ChatRoom: rm, MessageCount: counts[rm.Name]}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out)

	case http.MethodPost:
		var room ChatRoom
		if err := json.NewDecoder(r.Body).Decode(&room); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		room.Name = strings.TrimSpace(strings.ToLower(room.Name))
		if room.Name == "" {
			http.Error(w, "name required", http.StatusBadRequest)
			return
		}
		room.CreatedAt = time.Now()

		s.mu.Lock()
		for _, existing := range s.chat.Rooms {
			if existing.Name == room.Name {
				s.mu.Unlock()
				http.Error(w, "room already exists", http.StatusConflict)
				return
			}
		}
		s.chat.Rooms = append(s.chat.Rooms, room)
		s.mu.Unlock()
		s.broadcast(Event{Type: "room_add", Data: map[string]string{"name": room.Name}})
		w.WriteHeader(http.StatusCreated)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleRoom(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuthorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	path := strings.TrimPrefix(r.URL.Path, "/v1/admin/rooms/")
	parts := strings.SplitN(path, "/", 2)
	roomName := parts[0]
	sub := ""
	if len(parts) > 1 {
		sub = parts[1]
	}

	if roomName == "" {
		http.Error(w, "missing room name", http.StatusBadRequest)
		return
	}

	s.mu.RLock()
	found := false
	for _, room := range s.chat.Rooms {
		if room.Name == roomName {
			found = true
			break
		}
	}
	s.mu.RUnlock()
	if !found {
		http.Error(w, "room not found", http.StatusNotFound)
		return
	}

	if sub == "messages" {
		s.handleMessages(w, r, roomName)
		return
	}

	if sub == "" && r.Method == http.MethodDelete {
		if roomName == "ask-the-network" {
			http.Error(w, "cannot delete the default room", http.StatusForbidden)
			return
		}
		s.mu.Lock()
		for i, room := range s.chat.Rooms {
			if room.Name == roomName {
				s.chat.Rooms = append(s.chat.Rooms[:i], s.chat.Rooms[i+1:]...)
				break
			}
		}
		filtered := s.chat.Messages[:0]
		for _, m := range s.chat.Messages {
			if m.Room != roomName {
				filtered = append(filtered, m)
			}
		}
		s.chat.Messages = filtered
		s.mu.Unlock()
		s.broadcast(Event{Type: "room_remove", Data: map[string]string{"name": roomName}})
		w.WriteHeader(http.StatusOK)
		return
	}

	http.Error(w, "not found", http.StatusNotFound)
}

func (s *Server) handleMessages(w http.ResponseWriter, r *http.Request, room string) {
	switch r.Method {
	case http.MethodGet:
		s.mu.RLock()
		var msgs []ChatMessage
		for _, m := range s.chat.Messages {
			if m.Room == room {
				msgs = append(msgs, m)
			}
		}
		s.mu.RUnlock()
		if len(msgs) > 100 {
			msgs = msgs[len(msgs)-100:]
		}
		if msgs == nil {
			msgs = []ChatMessage{}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(msgs)

	case http.MethodPost:
		var req struct {
			Sender string `json:"sender"`
			Body   string `json:"body"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		req.Body = strings.TrimSpace(req.Body)
		if req.Body == "" {
			http.Error(w, "body required", http.StatusBadRequest)
			return
		}
		if req.Sender == "" {
			req.Sender = "admin"
		}

		s.mu.Lock()
		msg := ChatMessage{
			ID:     s.chat.NextID,
			Room:   room,
			Sender: req.Sender,
			Body:   req.Body,
			SentAt: time.Now(),
		}
		s.chat.NextID++
		s.chat.Messages = append(s.chat.Messages, msg)
		s.mu.Unlock()

		s.broadcast(Event{Type: "message", Data: msg})

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(msg)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) chatPath() string {
	if s.statePath == "" {
		return ""
	}
	return s.statePath + ".chat"
}

func (s *Server) loadChat() {
	p := s.chatPath()
	if p == "" {
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return
	}
	var cs ChatState
	if json.Unmarshal(raw, &cs) == nil {
		s.chat = &cs
	}
}

func (s *Server) saveChat() {
	p := s.chatPath()
	if p == "" {
		return
	}
	s.mu.RLock()
	data, err := json.Marshal(s.chat)
	s.mu.RUnlock()
	if err != nil {
		return
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return
	}
	os.Rename(tmp, p)
}

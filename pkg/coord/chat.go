package coord

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/I232826/Ratlines/pkg/roles"
)

// RoomPermissions controls who can read/post/manage a specific room.
// Empty slices mean no restriction (all roles allowed for that action).
type RoomPermissions struct {
	Read   []string `json:"read,omitempty"`
	Post   []string `json:"post,omitempty"`
	Manage []string `json:"manage,omitempty"`
}

// ChatRoom is a named channel devices can send messages to.
type ChatRoom struct {
	Name        string           `json:"name"`
	Description string           `json:"description,omitempty"`
	CreatedAt   time.Time        `json:"created_at"`
	Pinned      bool             `json:"pinned,omitempty"`
	Permissions *RoomPermissions `json:"permissions,omitempty"`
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
	// Same handlers for devices; access is decided per caller.
	mux.HandleFunc("/v1/rooms", s.handleRooms)
	mux.HandleFunc("/v1/rooms/", s.handleRoom)
	mux.HandleFunc("/v1/admin/chat/permissions", s.handleChatPermissions)
	return mux
}

// Chat authorization. The admin token (or a device with CapAdmin) can do
// anything. A device needs, for a room:
//   read:   its roles grant the channel (Role.Channels, "*" = all), and
//           the room's Read list is empty or names one of its roles
//   post:   read, plus CapChatPost, plus the room's Post list allows it
//   manage: CapChatManage, plus the room's Manage list allows it
// Creating rooms needs CapChatManage; editing room permissions is
// admin-only.

func rolesAllowed(allowed, have []string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, a := range allowed {
		for _, h := range have {
			if a == h {
				return true
			}
		}
	}
	return false
}

func roomPerms(room ChatRoom) RoomPermissions {
	if room.Permissions == nil {
		return RoomPermissions{}
	}
	return *room.Permissions
}

func (p *principal) canRead(room ChatRoom) bool {
	return p.admin || (p.grants.CanAccessChannel(room.Name) && rolesAllowed(roomPerms(room).Read, p.roles))
}

func (p *principal) canPost(room ChatRoom) bool {
	return p.admin || (p.canRead(room) && p.grants.Has(roles.CapChatPost) && rolesAllowed(roomPerms(room).Post, p.roles))
}

func (p *principal) canManage(room ChatRoom) bool {
	return p.admin || (p.grants.Has(roles.CapChatManage) && rolesAllowed(roomPerms(room).Manage, p.roles))
}

// chatPrincipal authenticates a chat request, writing 401 on failure.
func (s *Server) chatPrincipal(w http.ResponseWriter, r *http.Request) (*principal, bool) {
	p, err := s.principal(r)
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return nil, false
	}
	return p, true
}

func (s *Server) room(name string) (ChatRoom, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, rm := range s.chat.Rooms {
		if rm.Name == name {
			return rm, true
		}
	}
	return ChatRoom{}, false
}

func (s *Server) handleRooms(w http.ResponseWriter, r *http.Request) {
	p, ok := s.chatPrincipal(w, r)
	if !ok {
		return
	}

	switch r.Method {
	case http.MethodGet:
		s.mu.RLock()
		rooms := append([]ChatRoom(nil), s.chat.Rooms...)
		counts := make(map[string]int)
		for _, m := range s.chat.Messages {
			counts[m.Room]++
		}
		s.mu.RUnlock()

		type roomInfo struct {
			ChatRoom
			MessageCount int `json:"message_count"`
		}
		out := make([]roomInfo, 0, len(rooms))
		for _, rm := range rooms {
			if p.canRead(rm) {
				out = append(out, roomInfo{ChatRoom: rm, MessageCount: counts[rm.Name]})
			}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out)

	case http.MethodPost:
		if !p.admin && !p.grants.Has(roles.CapChatManage) {
			http.Error(w, "forbidden: creating rooms needs chat_manage", http.StatusForbidden)
			return
		}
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
	p, ok := s.chatPrincipal(w, r)
	if !ok {
		return
	}

	path := strings.TrimPrefix(r.URL.Path, "/v1/admin/rooms/")
	path = strings.TrimPrefix(path, "/v1/rooms/")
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

	room, found := s.room(roomName)
	// A room the caller may not read is indistinguishable from a missing
	// one, so room names don't leak.
	if !found || !p.canRead(room) && !p.canManage(room) {
		http.Error(w, "room not found", http.StatusNotFound)
		return
	}

	switch {
	case sub == "messages":
		s.handleMessages(w, r, p, room)

	case sub == "permissions":
		if !p.admin {
			http.Error(w, "forbidden: room permissions are admin-only", http.StatusForbidden)
			return
		}
		s.handleRoomPermissions(w, r, roomName)

	// DELETE /v1/admin/rooms/{name}/messages/{id}
	case strings.HasPrefix(sub, "messages/"):
		if !p.canManage(room) {
			http.Error(w, "forbidden: deleting messages needs chat_manage in this room", http.StatusForbidden)
			return
		}
		s.handleMessageDelete(w, r, roomName, strings.TrimPrefix(sub, "messages/"))

	case sub == "" && r.Method == http.MethodDelete:
		if !p.canManage(room) {
			http.Error(w, "forbidden: deleting rooms needs chat_manage in this room", http.StatusForbidden)
			return
		}
		if roomName == "ask-the-network" {
			http.Error(w, "cannot delete the default room", http.StatusForbidden)
			return
		}
		s.mu.Lock()
		for i, rm := range s.chat.Rooms {
			if rm.Name == roomName {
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

	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

func (s *Server) handleMessages(w http.ResponseWriter, r *http.Request, p *principal, chatRoom ChatRoom) {
	room := chatRoom.Name
	switch r.Method {
	case http.MethodGet:
		if !p.canRead(chatRoom) {
			http.Error(w, "room not found", http.StatusNotFound)
			return
		}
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
		if !p.canPost(chatRoom) {
			http.Error(w, "forbidden: posting here needs chat_post and this room's post permission", http.StatusForbidden)
			return
		}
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
		switch {
		case !p.admin:
			// A device always posts as itself; it can't pick a name.
			req.Sender = p.device
		case req.Sender == "" && p.device != "":
			// An admin device still posts as itself unless it names someone.
			req.Sender = p.device
		case req.Sender == "":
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

func (s *Server) handleRoomPermissions(w http.ResponseWriter, r *http.Request, roomName string) {
	switch r.Method {
	case http.MethodGet:
		s.mu.RLock()
		var perms *RoomPermissions
		for _, room := range s.chat.Rooms {
			if room.Name == roomName {
				perms = room.Permissions
				break
			}
		}
		s.mu.RUnlock()
		if perms == nil {
			perms = &RoomPermissions{}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(perms)

	case http.MethodPut:
		var perms RoomPermissions
		if err := json.NewDecoder(r.Body).Decode(&perms); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		for i, room := range s.chat.Rooms {
			if room.Name == roomName {
				s.chat.Rooms[i].Permissions = &perms
				break
			}
		}
		s.mu.Unlock()
		s.broadcast(Event{Type: "permissions_update", Data: map[string]string{"room": roomName}})
		w.WriteHeader(http.StatusOK)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleMessageDelete(w http.ResponseWriter, r *http.Request, roomName, idStr string) {
	if r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	msgID, err := strconv.Atoi(idStr)
	if err != nil {
		http.Error(w, "invalid message id", http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	found := false
	for i, m := range s.chat.Messages {
		if m.Room == roomName && m.ID == msgID {
			s.chat.Messages = append(s.chat.Messages[:i], s.chat.Messages[i+1:]...)
			found = true
			break
		}
	}
	s.mu.Unlock()

	if !found {
		http.Error(w, "message not found", http.StatusNotFound)
		return
	}
	s.broadcast(Event{Type: "message_delete", Data: map[string]any{"room": roomName, "id": msgID}})
	w.WriteHeader(http.StatusOK)
}

// handleChatPermissions returns a summary of all room permissions for the admin view.
func (s *Server) handleChatPermissions(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuthorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	switch r.Method {
	case http.MethodGet:
		s.mu.RLock()
		type roomPermsInfo struct {
			Room        string           `json:"room"`
			Permissions *RoomPermissions `json:"permissions"`
		}
		out := make([]roomPermsInfo, len(s.chat.Rooms))
		for i, room := range s.chat.Rooms {
			p := room.Permissions
			if p == nil {
				p = &RoomPermissions{}
			}
			out[i] = roomPermsInfo{Room: room.Name, Permissions: p}
		}
		s.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out)

	case http.MethodPut:
		var req struct {
			Room        string          `json:"room"`
			Permissions RoomPermissions `json:"permissions"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Room == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		found := false
		for i, room := range s.chat.Rooms {
			if room.Name == req.Room {
				s.chat.Rooms[i].Permissions = &req.Permissions
				found = true
				break
			}
		}
		s.mu.Unlock()
		if !found {
			http.Error(w, fmt.Sprintf("room %q not found", req.Room), http.StatusNotFound)
			return
		}
		s.broadcast(Event{Type: "permissions_update", Data: map[string]string{"room": req.Room}})
		w.WriteHeader(http.StatusOK)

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

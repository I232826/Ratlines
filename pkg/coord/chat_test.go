package coord

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestChatDefaultRoom(t *testing.T) {
	srv := NewServer(testNetwork(), "tok", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp, _ := adminGet(ts, "/v1/admin/rooms", "tok")
	defer resp.Body.Close()

	var rooms []struct {
		Name   string `json:"name"`
		Pinned bool   `json:"pinned"`
	}
	json.NewDecoder(resp.Body).Decode(&rooms)
	if len(rooms) != 1 {
		t.Fatalf("expected 1 default room, got %d", len(rooms))
	}
	if rooms[0].Name != "ask-the-network" {
		t.Errorf("expected ask-the-network, got %q", rooms[0].Name)
	}
	if !rooms[0].Pinned {
		t.Error("ask-the-network should be pinned")
	}
}

func TestChatCreateRoom(t *testing.T) {
	srv := NewServer(testNetwork(), "tok", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	room := map[string]string{"name": "general", "description": "General chat"}
	resp, _ := adminPost(ts, "/v1/admin/rooms", "tok", room)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create room: expected 201, got %d", resp.StatusCode)
	}

	// Duplicate
	resp, _ = adminPost(ts, "/v1/admin/rooms", "tok", room)
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("duplicate: expected 409, got %d", resp.StatusCode)
	}

	// List
	resp, _ = adminGet(ts, "/v1/admin/rooms", "tok")
	defer resp.Body.Close()
	var rooms []struct{ Name string }
	json.NewDecoder(resp.Body).Decode(&rooms)
	if len(rooms) != 2 {
		t.Errorf("expected 2 rooms, got %d", len(rooms))
	}
}

func TestChatSendAndReceive(t *testing.T) {
	srv := NewServer(testNetwork(), "tok", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	msg := map[string]string{"sender": "srv", "body": "hello world"}
	resp, _ := adminPost(ts, "/v1/admin/rooms/ask-the-network/messages", "tok", msg)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("send: expected 201, got %d", resp.StatusCode)
	}
	var sent ChatMessage
	json.NewDecoder(resp.Body).Decode(&sent)
	resp.Body.Close()
	if sent.ID != 1 || sent.Body != "hello world" || sent.Sender != "srv" {
		t.Errorf("unexpected message: %+v", sent)
	}

	// Fetch messages
	resp, _ = adminGet(ts, "/v1/admin/rooms/ask-the-network/messages", "tok")
	defer resp.Body.Close()
	var msgs []ChatMessage
	json.NewDecoder(resp.Body).Decode(&msgs)
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}
	if msgs[0].Body != "hello world" {
		t.Errorf("unexpected body: %q", msgs[0].Body)
	}
}

func TestChatDeleteRoom(t *testing.T) {
	srv := NewServer(testNetwork(), "tok", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Create room
	adminPost(ts, "/v1/admin/rooms", "tok", map[string]string{"name": "temp"})

	// Send a message
	adminPost(ts, "/v1/admin/rooms/temp/messages", "tok", map[string]string{"body": "hi"})

	// Delete
	req, _ := http.NewRequest("DELETE", ts.URL+"/v1/admin/rooms/temp", nil)
	req.Header.Set("Authorization", "Bearer tok")
	resp, _ := http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete: expected 200, got %d", resp.StatusCode)
	}

	// Can't delete ask-the-network
	req, _ = http.NewRequest("DELETE", ts.URL+"/v1/admin/rooms/ask-the-network", nil)
	req.Header.Set("Authorization", "Bearer tok")
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("delete default: expected 403, got %d", resp.StatusCode)
	}
}

func TestChatPersistence(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/network.json"
	raw, _ := json.Marshal(testNetwork())
	os.WriteFile(path, raw, 0o644)

	srv := NewServer(testNetwork(), "tok", path)
	ts := httptest.NewServer(srv.Handler())

	// Send a message
	adminPost(ts, "/v1/admin/rooms/ask-the-network/messages", "tok", map[string]string{"sender": "pc", "body": "test persist"})

	// Save
	resp, _ := adminPost(ts, "/v1/admin/state/save", "tok", nil)
	resp.Body.Close()
	ts.Close()

	// Verify chat file exists
	chatPath := path + ".chat"
	data, err := os.ReadFile(chatPath)
	if err != nil {
		t.Fatalf("chat file not created: %v", err)
	}
	var cs ChatState
	json.Unmarshal(data, &cs)
	if len(cs.Messages) != 1 || cs.Messages[0].Body != "test persist" {
		t.Errorf("unexpected chat state: %+v", cs)
	}

	// New server loads chat
	srv2 := NewServer(testNetwork(), "tok", path)
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()

	resp, _ = adminGet(ts2, "/v1/admin/rooms/ask-the-network/messages", "tok")
	var msgs []ChatMessage
	json.NewDecoder(resp.Body).Decode(&msgs)
	resp.Body.Close()
	if len(msgs) != 1 || msgs[0].Body != "test persist" {
		t.Errorf("messages not persisted: %+v", msgs)
	}
}

func TestChatRoomPermissions(t *testing.T) {
	srv := NewServer(testNetwork(), "tok", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Get default permissions (should be empty = unrestricted)
	resp, _ := adminGet(ts, "/v1/admin/chat/permissions", "tok")
	var perms []struct {
		Room        string          `json:"room"`
		Permissions RoomPermissions `json:"permissions"`
	}
	json.NewDecoder(resp.Body).Decode(&perms)
	resp.Body.Close()
	if len(perms) < 1 {
		t.Fatal("expected at least 1 room in permissions")
	}

	// Set permissions on ask-the-network
	resp, _ = adminPut(ts, "/v1/admin/chat/permissions", "tok", map[string]any{
		"room": "ask-the-network",
		"permissions": map[string]any{
			"post":   []string{"owner", "server"},
			"manage": []string{"owner"},
		},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("set permissions: expected 200, got %d", resp.StatusCode)
	}

	// Verify permissions were saved
	resp, _ = adminGet(ts, "/v1/admin/chat/permissions", "tok")
	json.NewDecoder(resp.Body).Decode(&perms)
	resp.Body.Close()
	found := false
	for _, rp := range perms {
		if rp.Room == "ask-the-network" {
			found = true
			if len(rp.Permissions.Post) != 2 {
				t.Errorf("expected 2 post roles, got %d", len(rp.Permissions.Post))
			}
			if len(rp.Permissions.Manage) != 1 {
				t.Errorf("expected 1 manage role, got %d", len(rp.Permissions.Manage))
			}
		}
	}
	if !found {
		t.Error("ask-the-network not found in permissions response")
	}
}

func TestChatDeleteMessage(t *testing.T) {
	srv := NewServer(testNetwork(), "tok", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Send a message
	resp, _ := adminPost(ts, "/v1/admin/rooms/ask-the-network/messages", "tok",
		map[string]string{"sender": "srv", "body": "delete me"})
	var msg ChatMessage
	json.NewDecoder(resp.Body).Decode(&msg)
	resp.Body.Close()

	// Delete it
	req, _ := http.NewRequest("DELETE", fmt.Sprintf("%s/v1/admin/rooms/ask-the-network/messages/%d", ts.URL, msg.ID), nil)
	req.Header.Set("Authorization", "Bearer tok")
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete message: expected 200, got %d", resp.StatusCode)
	}

	// Verify gone
	resp, _ = adminGet(ts, "/v1/admin/rooms/ask-the-network/messages", "tok")
	var msgs []ChatMessage
	json.NewDecoder(resp.Body).Decode(&msgs)
	resp.Body.Close()
	if len(msgs) != 0 {
		t.Errorf("expected 0 messages after delete, got %d", len(msgs))
	}

	// Delete nonexistent
	req, _ = http.NewRequest("DELETE", ts.URL+"/v1/admin/rooms/ask-the-network/messages/999", nil)
	req.Header.Set("Authorization", "Bearer tok")
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("delete nonexistent: expected 404, got %d", resp.StatusCode)
	}
}

func TestChatRequiresAuth(t *testing.T) {
	srv := NewServer(testNetwork(), "secret", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp, _ := adminGet(ts, "/v1/admin/rooms", "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("rooms without auth: expected 401, got %d", resp.StatusCode)
	}

	resp, _ = adminGet(ts, "/v1/admin/rooms/ask-the-network/messages", "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("messages without auth: expected 401, got %d", resp.StatusCode)
	}
}

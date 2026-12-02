package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/I232826/Ratlines/pkg/agentapi"
	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/chat"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/node"
	"github.com/I232826/Ratlines/pkg/p2p"
)

// The agent API's backends: what chat, safety and admin mean in each mode.

// --- coordinator mode: forward to the coordinator, signed as this device

type coordChat struct {
	src *coord.HTTPSource
	n   *node.Node
}

// nameAuthors says who wrote each message, as people call them: the
// owner's name, with their number where two different people in the room
// go by the same one, and the device's name where it's nobody's.
func nameAuthors(msgs []agentapi.Message, owner func(i int) cert.Owner, self, me string) {
	same := map[string]map[string]bool{} // name → owners
	fold := func(o cert.Owner) string { return strings.ToLower(strings.TrimSpace(o.Name)) }
	for i := range msgs {
		if o := owner(i); o.ID != "" {
			if same[fold(o)] == nil {
				same[fold(o)] = map[string]bool{}
			}
			same[fold(o)][o.ID] = true
		}
	}
	for i := range msgs {
		o := owner(i)
		switch {
		case o.ID == "":
			msgs[i].By, msgs[i].Mine = msgs[i].Author, msgs[i].Author == self
			continue
		case fold(o) == "" || len(same[fold(o)]) > 1:
			msgs[i].By = o.String()
		default:
			msgs[i].By = strings.TrimSpace(o.Name)
		}
		msgs[i].Mine = o.ID == me
	}
}

func (c coordChat) do(ctx context.Context, method, path string, in, out any) error {
	var body []byte
	if in != nil {
		body, _ = json.Marshal(in)
	}
	resp, err := c.src.Request(ctx, method, path, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return fmt.Errorf("%w: %s", agentapi.ErrNotFound, readMsg(resp))
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized:
		return fmt.Errorf("%w: %s", agentapi.ErrForbidden, readMsg(resp))
	case resp.StatusCode >= 300:
		return errors.New(readMsg(resp))
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func (c coordChat) Rooms(ctx context.Context) ([]agentapi.Room, error) {
	var rooms []struct {
		Name         string `json:"name"`
		Description  string `json:"description"`
		MessageCount int    `json:"message_count"`
	}
	if err := c.do(ctx, http.MethodGet, "/v1/rooms", nil, &rooms); err != nil {
		return nil, err
	}
	out := make([]agentapi.Room, 0, len(rooms))
	for _, r := range rooms {
		out = append(out, agentapi.Room{Name: r.Name, Description: r.Description, MessageCount: r.MessageCount})
	}
	return out, nil
}

func (c coordChat) Messages(ctx context.Context, room string) ([]agentapi.Message, error) {
	var msgs []struct {
		ID     int       `json:"id"`
		Sender string    `json:"sender"`
		Body   string    `json:"body"`
		SentAt time.Time `json:"sent_at"`
	}
	if err := c.do(ctx, http.MethodGet, "/v1/rooms/"+url.PathEscape(room)+"/messages", nil, &msgs); err != nil {
		return nil, err
	}
	out := make([]agentapi.Message, 0, len(msgs))
	for _, m := range msgs {
		out = append(out, agentapi.Message{ID: strconv.Itoa(m.ID), Author: m.Sender, Body: m.Body, SentAt: m.SentAt})
	}
	owners := map[string]cert.Owner{}
	for _, d := range c.n.Network().Devices {
		owners[d.Name] = cert.Owner{ID: d.Owner, Name: d.OwnerName}
	}
	me := c.n.Status().Name
	nameAuthors(out, func(i int) cert.Owner { return owners[out[i].Author] }, me, owners[me].ID)
	return out, nil
}

func (c coordChat) Post(ctx context.Context, room, body string) error {
	return c.do(ctx, http.MethodPost, "/v1/rooms/"+url.PathEscape(room)+"/messages", map[string]string{"body": body}, nil)
}

func (c coordChat) Delete(ctx context.Context, room, id string) error {
	return c.do(ctx, http.MethodDelete, "/v1/rooms/"+url.PathEscape(room)+"/messages/"+url.PathEscape(id), nil, nil)
}

func (c coordChat) SetRoom(ctx context.Context, room, desc string) error {
	return c.do(ctx, http.MethodPost, "/v1/rooms", map[string]string{"name": room, "description": desc}, nil)
}

type coordSafety struct{ src *coord.HTTPSource }

func (s coordSafety) Panic(ctx context.Context) error {
	return coordChat{src: s.src}.do(ctx, http.MethodPost, "/v1/panic", nil, nil)
}

func (s coordSafety) QuarantineSelf(ctx context.Context, reason string) error {
	return coordChat{src: s.src}.do(ctx, http.MethodPost, "/v1/quarantine-self", map[string]string{"reason": reason}, nil)
}

func (s coordSafety) key(name string) (string, error) {
	n, err := s.src.FetchAdmin()
	if err != nil {
		return "", fmt.Errorf("%w: %v", agentapi.ErrForbidden, err)
	}
	d, ok := n.Device(name)
	if !ok {
		return "", fmt.Errorf("%w: no device named %q", agentapi.ErrNotFound, name)
	}
	return d.PublicKey, nil
}

func (s coordSafety) act(ctx context.Context, path, name, reason string) error {
	k, err := s.key(name)
	if err != nil {
		return err
	}
	return coordChat{src: s.src}.do(ctx, http.MethodPost, path, map[string]string{"public_key": k, "reason": reason}, nil)
}

func (s coordSafety) Quarantine(ctx context.Context, name string) error {
	return s.act(ctx, "/v1/admin/quarantine", name, "quarantined from the Ratlines app")
}
func (s coordSafety) Restore(ctx context.Context, name string) error {
	return s.act(ctx, "/v1/admin/restore", name, "")
}
func (s coordSafety) Revoke(ctx context.Context, name string) error {
	return s.act(ctx, "/v1/admin/revoke", name, "revoked from the Ratlines app")
}

// coordAdmin forwards /admin/... to the coordinator's /v1/admin/...,
// signed as this device (which needs the admin capability there).
type coordAdmin struct{ src *coord.HTTPSource }

func (a coordAdmin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if len(body) == 0 {
			body = nil
		}
	}
	path := "/v1" + r.URL.Path
	if r.URL.RawQuery != "" {
		path += "?" + r.URL.RawQuery
	}
	resp, err := a.src.Request(r.Context(), r.Method, path, body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

func readMsg(resp *http.Response) string {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if m := strings.TrimSpace(string(b)); m != "" {
		return m
	}
	return resp.Status
}

// --- decentralized mode: the local chat replica and gossip

type p2pChat struct {
	store *chat.Store
	sync  *p2p.ChatSync
	self  chat.Viewer
	// This device and its owner's ID.
	name, owner string
	revoked     chat.Revoked
}

func (c p2pChat) Rooms(context.Context) ([]agentapi.Room, error) {
	out := []agentapi.Room{}
	for _, r := range c.store.Rooms(c.self, c.revoked) {
		out = append(out, agentapi.Room{Name: r.Name, Description: r.Config.Description, MessageCount: r.MessageCount, Encrypted: true})
	}
	return out, nil
}

func (c p2pChat) Messages(_ context.Context, room string) ([]agentapi.Message, error) {
	msgs, ok := c.store.Messages(c.self, room, c.revoked)
	if !ok {
		return nil, fmt.Errorf("%w: no such room, or this device may not read it", agentapi.ErrNotFound)
	}
	out := make([]agentapi.Message, 0, len(msgs))
	for _, m := range msgs {
		out = append(out, agentapi.Message{ID: m.ID, Author: m.Author, Body: m.Body, SentAt: m.SentAt, Encrypted: m.Encrypted, Unreadable: m.Unreadable})
	}
	nameAuthors(out, func(i int) cert.Owner { return msgs[i].Owner }, c.name, c.owner)
	return out, nil
}

func (c p2pChat) publish(op chat.Op) error {
	if _, err := c.sync.Publish(op); err != nil {
		return fmt.Errorf("%w: %v", agentapi.ErrForbidden, err)
	}
	return nil
}

func (c p2pChat) Post(_ context.Context, room, body string) error {
	if !c.store.CanRead(c.self, room) {
		return fmt.Errorf("%w: no such room, or this device may not read it", agentapi.ErrNotFound)
	}
	return c.publish(chat.Op{Kind: chat.KindMessage, ID: chat.NewMessageID(c.sync.Name()), Room: room, Body: strings.TrimSpace(body)})
}

func (c p2pChat) Delete(_ context.Context, room, id string) error {
	return c.publish(chat.Op{Kind: chat.KindDelete, ID: id, Room: room})
}

func (c p2pChat) SetRoom(_ context.Context, room, desc string) error {
	return c.publish(chat.Op{Kind: chat.KindRoom, ID: room, Room: room, Config: &chat.RoomConfig{Description: desc}})
}

type p2pSafety struct{ g *p2p.Gossip }

func (s p2pSafety) Panic(context.Context) error {
	return s.g.RevokeSelf("panic: revoked by the device itself")
}

func (s p2pSafety) QuarantineSelf(_ context.Context, reason string) error {
	return s.g.QuarantineSelf("autopanic: " + reason)
}

func (s p2pSafety) withKey(name string, do func(key string) error) error {
	k, ok := s.g.KeyFor(name)
	if !ok {
		return fmt.Errorf("%w: no device named %q in this node's view", agentapi.ErrNotFound, name)
	}
	if err := do(k); err != nil {
		return fmt.Errorf("%w: %v", agentapi.ErrForbidden, err)
	}
	return nil
}

func (s p2pSafety) Quarantine(_ context.Context, name string) error {
	return s.withKey(name, func(k string) error { return s.g.Quarantine(k, "quarantined from the Ratlines app") })
}
func (s p2pSafety) Restore(_ context.Context, name string) error {
	return s.withKey(name, s.g.Restore)
}
func (s p2pSafety) Revoke(_ context.Context, name string) error {
	return s.withKey(name, func(k string) error { return s.g.RevokeChecked(k, "revoked from the Ratlines app") })
}

package agentapi

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/identity"
	"github.com/I232826/Ratlines/pkg/mesh"
	"github.com/I232826/Ratlines/pkg/node"
)

type fakeWG struct{}

func (fakeWG) Apply(mesh.DeviceConfig) error        { return nil }
func (fakeWG) Peers(string) ([]wgtypes.Peer, error) { return nil, nil }
func (fakeWG) Close() error                         { return nil }

type fakeChat struct{ posted []string }

func (f *fakeChat) Rooms(context.Context) ([]Room, error) {
	return []Room{{Name: "ask-the-network", MessageCount: len(f.posted)}}, nil
}
func (f *fakeChat) Messages(_ context.Context, room string) ([]Message, error) {
	if room != "ask-the-network" {
		return nil, ErrNotFound
	}
	var out []Message
	for i, b := range f.posted {
		out = append(out, Message{ID: string(rune('a' + i)), Author: "me", Body: b, SentAt: time.Now()})
	}
	return out, nil
}
func (f *fakeChat) Post(_ context.Context, room, body string) error {
	if room == "secret" {
		return ErrForbidden
	}
	f.posted = append(f.posted, body)
	return nil
}
func (f *fakeChat) Delete(context.Context, string, string) error  { return nil }
func (f *fakeChat) SetRoom(context.Context, string, string) error { return nil }

type fakeSafety struct{ panicked atomic.Bool }

func (f *fakeSafety) Panic(context.Context) error                  { f.panicked.Store(true); return nil }
func (f *fakeSafety) QuarantineSelf(context.Context, string) error { return nil }
func (f *fakeSafety) Quarantine(context.Context, string) error     { return nil }
func (f *fakeSafety) Restore(context.Context, string) error        { return nil }
func (f *fakeSafety) Revoke(_ context.Context, name string) error {
	if name == "ghost" {
		return ErrNotFound
	}
	return nil
}

type staticSrc struct{ n coord.Network }

func (s staticSrc) Fetch(context.Context) (coord.Network, error) { return s.n, nil }

func TestAgentAPI(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, _ := identity.LoadOrCreate(t.TempDir())
	src := staticSrc{coord.Network{Devices: []coord.Device{{Name: "laptop", PublicKey: id.PublicKey.String(), MeshIP: "10.44.0.2", Roles: []string{"desktop"}}}}}
	n := node.New(node.Config{DeviceName: "laptop", InterfaceName: "rat0"}, id, src, nil, fakeWG{}, nil)
	n.Sync(ctx)

	chat, safety := &fakeChat{}, &fakeSafety{}
	var afterPanic atomic.Bool
	s := &Server{Mode: "p2p", Node: n, Chat: chat, Safety: safety, AfterPanic: func() { afterPanic.Store(true) }}
	sock := filepath.Join(t.TempDir(), "agent.sock")
	if err := Serve(ctx, s.Handler(), sock, ""); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(sock); info.Mode().Perm() != 0o600 {
		t.Errorf("socket mode %v, want 0600 (only its owner may control the agent)", info.Mode().Perm())
	}
	c := Client(sock)
	get := func(path string, out any) int {
		resp, err := c.Get("http://agent" + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if out != nil {
			json.NewDecoder(resp.Body).Decode(out)
		}
		return resp.StatusCode
	}
	post := func(path, body string) int {
		resp, err := c.Post("http://agent"+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	var raw map[string]any
	get("/status", &raw)
	if raw["name"] != "laptop" || raw["mode"] != "p2p" || raw["mesh_ip"] != "10.44.0.2" || raw["has_admin"] != false || raw["has_chat"] != true {
		t.Errorf("status = %v", raw)
	}

	var devs []Device
	get("/devices", &devs)
	if len(devs) != 1 || !devs[0].Self {
		t.Errorf("devices = %+v", devs)
	}

	if code := post("/rooms/ask-the-network/messages", `{"body":"hello"}`); code != 204 {
		t.Errorf("post: %d", code)
	}
	if code := post("/rooms/ask-the-network/messages", `{"body":""}`); code != 400 {
		t.Errorf("empty post: %d", code)
	}
	if code := post("/rooms/secret/messages", `{"body":"x"}`); code != 403 {
		t.Errorf("forbidden post: %d", code)
	}
	var msgs []Message
	if code := get("/rooms/ask-the-network/messages", &msgs); code != 200 || len(msgs) != 1 || msgs[0].Body != "hello" {
		t.Errorf("messages: %d %+v", code, msgs)
	}
	if code := get("/rooms/nope/messages", nil); code != 404 {
		t.Errorf("unknown room: %d", code)
	}
	if code := post("/devices/ghost/revoke", ""); code != 404 {
		t.Errorf("revoke unknown: %d", code)
	}
	if code := get("/admin/devices", nil); code != http.StatusNotImplemented {
		t.Errorf("admin without a coordinator: %d", code)
	}
	if code := post("/panic", ""); code != 200 || !safety.panicked.Load() {
		t.Errorf("panic: %d", code)
	}
	time.Sleep(50 * time.Millisecond)
	if !afterPanic.Load() {
		t.Error("panic didn't run the wipe-and-exit step")
	}
}

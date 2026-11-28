package mobile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/mesh"
)

func call(t *testing.T, e *Engine, req string) Response {
	t.Helper()
	var r Response
	raw := e.Call([]byte(req))
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatalf("%s: %s", req, raw)
	}
	return r
}

func ok(t *testing.T, e *Engine, req string) any {
	t.Helper()
	r := call(t, e, req)
	if r.Error != "" {
		t.Fatalf("%s: %s", req, r.Error)
	}
	return r.Result
}

func TestEngine(t *testing.T) {
	dir := t.TempDir()
	e, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	keys := ok(t, e, `{"op":"keys"}`).(map[string]any)
	wg, sk := keys["wireguard_key"].(string), keys["signing_key"].(string)
	if wg == "" || sk == "" || keys["cert"] != nil {
		t.Fatalf("keys: %v", keys)
	}
	if r := call(t, e, `{"op":"prepare"}`); !strings.Contains(r.Error, "no name") {
		t.Fatalf("prepare without a name: %+v", r)
	}

	// A certificate for someone else is refused; ours is taken, and names us.
	owner, _ := cert.NewSigningIdentity()
	other, _ := cert.SignCertificate("phone", "someone-elses-key", sk, []string{"mobile"}, timeZero, owner)
	raw, _ := json.Marshal(other)
	if r := call(t, e, `{"op":"cert.import","cert":`+string(raw)+`}`); !strings.Contains(r.Error, "another device") {
		t.Fatalf("foreign cert: %+v", r)
	}
	mine, _ := cert.SignCertificate("phone", wg, sk, []string{"mobile"}, timeZero, owner)
	raw, _ = json.Marshal(mine)
	ok(t, e, `{"op":"cert.import","cert":`+string(raw)+`}`)
	cfg := ok(t, e, `{"op":"config.get"}`).(map[string]any)
	if cfg["name"] != "phone" {
		t.Fatalf("config after import: %v", cfg)
	}

	// A static network for the test.
	state := `{"policy":{"roles":[{"name":"mobile","rules":[{"to":["server"]}]},{"name":"server","rules":[{"to":["mobile"]}]}]},
	 "devices":[{"name":"phone","public_key":"` + wg + `","mesh_ip":"10.44.0.3","roles":["mobile"]},
	            {"name":"srv","public_key":"` + srvKey + `","mesh_ip":"10.44.0.1","endpoint":"127.0.0.1:1","roles":["server"]}]}`
	path := filepath.Join(dir, "net.json")
	os.WriteFile(path, []byte(state), 0o600)
	c, _ := e.config()
	c.stateFile = path
	e.saveConfig(c)
	cfgOverride = &c // config() drops unexported fields on the round trip
	defer func() { cfgOverride = nil }()

	p := ok(t, e, `{"op":"prepare"}`).(map[string]any)
	if p["mesh_ip"] != "10.44.0.3" || p["route"] != "10.44.0.0/24" || p["prefix"].(float64) != 24 {
		t.Fatalf("prepared: %v", p)
	}
	if r := call(t, e, `{"op":"api","path":"/status"}`); r.Error != "not connected" {
		t.Fatalf("api before start: %+v", r)
	}
	dev, err := mesh.NewTUNDevice(tuntest.NewChannelTUN().TUN())
	if err != nil {
		t.Fatal(err)
	}
	if err := e.startWith(dev); err != nil {
		t.Fatal(err)
	}
	waitStatus := func() map[string]any {
		for i := 0; i < 50; i++ {
			res := ok(t, e, `{"op":"api","path":"/status"}`).(map[string]any)
			body, _ := res["body"].(map[string]any)
			if body != nil && body["mesh_ip"] == "10.44.0.3" && len(body["peers"].([]any)) == 1 {
				return body
			}
			sleep()
		}
		t.Fatal("status never showed the peer")
		return nil
	}
	st := waitStatus()
	if st["wireguard"] != "wireguard-go" || st["name"] != "phone" {
		t.Fatalf("status: %v", st)
	}
	if s := ok(t, e, `{"op":"state"}`).(map[string]any); s["running"] != true {
		t.Fatalf("state: %v", s)
	}
	ok(t, e, `{"op":"stop"}`)
	if s := ok(t, e, `{"op":"state"}`).(map[string]any); s["running"] == true || s["prepared"] == true {
		t.Fatalf("state after stop: %v", s)
	}
	if logs := ok(t, e, `{"op":"logs"}`).(string); !strings.Contains(logs, "connected") {
		t.Fatalf("logs: %s", logs)
	}
	if r := call(t, e, `{"op":"nonsense"}`); r.Error == "" {
		t.Fatal("unknown op accepted")
	}
}

var timeZero = time.Time{}

const srvKey = "YHq8n5ix0Vzx0AJ0pU2gQ1d0qkWCFaE3jJ0O+Q6g1kU="

func sleep() { time.Sleep(200 * time.Millisecond) }

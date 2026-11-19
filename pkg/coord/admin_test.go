package coord

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func adminGet(ts *httptest.Server, path, token string) (*http.Response, error) {
	req, _ := http.NewRequest("GET", ts.URL+path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return http.DefaultClient.Do(req)
}

func adminPost(ts *httptest.Server, path, token string, body any) (*http.Response, error) {
	data, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", ts.URL+path, bytes.NewReader(data))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return http.DefaultClient.Do(req)
}

func adminPut(ts *httptest.Server, path, token string, body any) (*http.Response, error) {
	data, _ := json.Marshal(body)
	req, _ := http.NewRequest("PUT", ts.URL+path, bytes.NewReader(data))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return http.DefaultClient.Do(req)
}

func TestAdminNetworkRequiresAuth(t *testing.T) {
	srv := NewServer(testNetwork(), "secret", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp, _ := adminGet(ts, "/v1/admin/network", "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401 without token, got %s", resp.Status)
	}

	resp, _ = adminGet(ts, "/v1/admin/network", "secret")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200 with token, got %s", resp.Status)
	}

	var n Network
	json.NewDecoder(resp.Body).Decode(&n)
	if len(n.Devices) != 4 {
		t.Errorf("expected 4 devices (unfiltered), got %d", len(n.Devices))
	}
}

func TestAdminDevicesList(t *testing.T) {
	srv := NewServer(testNetwork(), "tok", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp, _ := adminGet(ts, "/v1/admin/devices", "tok")
	defer resp.Body.Close()

	var devs []adminDevice
	json.NewDecoder(resp.Body).Decode(&devs)
	if len(devs) != 4 {
		t.Fatalf("expected 4 devices, got %d", len(devs))
	}
	for _, d := range devs {
		if d.Status != "inactive" {
			t.Errorf("device %q should be inactive (no announces yet), got %q", d.Name, d.Status)
		}
	}
}

func TestAdminAddAndDeleteDevice(t *testing.T) {
	srv := NewServer(testNetwork(), "tok", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	newDev := Device{Name: "tablet", PublicKey: "keyTABLET", MeshIP: "10.44.0.5", Roles: []string{"mobile"}}
	resp, _ := adminPost(ts, "/v1/admin/devices", "tok", newDev)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("add device: expected 201, got %s", resp.Status)
	}

	n := srv.Network()
	if len(n.Devices) != 5 {
		t.Fatalf("expected 5 devices after add, got %d", len(n.Devices))
	}

	// Duplicate name → conflict.
	resp, _ = adminPost(ts, "/v1/admin/devices", "tok", newDev)
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("duplicate name: expected 409, got %s", resp.Status)
	}

	// Delete.
	req, _ := http.NewRequest("DELETE", ts.URL+"/v1/admin/devices/tablet", nil)
	req.Header.Set("Authorization", "Bearer tok")
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete device: expected 200, got %s", resp.Status)
	}

	n = srv.Network()
	if len(n.Devices) != 4 {
		t.Fatalf("expected 4 devices after delete, got %d", len(n.Devices))
	}
}

func TestAdminRevoke(t *testing.T) {
	srv := NewServer(testNetwork(), "tok", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	body := map[string]string{"public_key": "keyGUEST", "reason": "stolen"}
	resp, _ := adminPost(ts, "/v1/admin/revoke", "tok", body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke: expected 200, got %s", resp.Status)
	}

	n := srv.Network()
	if !n.IsRevoked("keyGUEST") {
		t.Error("keyGUEST should be revoked")
	}
}

func TestAdminTopology(t *testing.T) {
	srv := NewServer(testNetwork(), "tok", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp, _ := adminGet(ts, "/v1/admin/topology", "tok")
	defer resp.Body.Close()

	var topo topologyResponse
	json.NewDecoder(resp.Body).Decode(&topo)

	if len(topo.Nodes) != 4 {
		t.Errorf("expected 4 nodes, got %d", len(topo.Nodes))
	}
	if len(topo.Tunnels) == 0 {
		t.Error("expected at least one tunnel")
	}
	if len(topo.Reach) == 0 {
		t.Error("expected at least one reach edge")
	}
}

func TestAdminStateSave(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/network.json"
	raw, _ := json.Marshal(testNetwork())
	os.WriteFile(path, raw, 0o644)

	srv := NewServer(testNetwork(), "tok", path)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Add a device then save.
	newDev := Device{Name: "tablet", PublicKey: "keyTABLET", MeshIP: "10.44.0.5", Roles: []string{"mobile"}}
	resp, _ := adminPost(ts, "/v1/admin/devices", "tok", newDev)
	resp.Body.Close()

	resp, _ = adminPost(ts, "/v1/admin/state/save", "tok", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("save: expected 200, got %s", resp.Status)
	}

	// Re-read the file and verify the new device is there.
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var n Network
	json.Unmarshal(saved, &n)
	if len(n.Devices) != 5 {
		t.Errorf("expected 5 devices in saved file, got %d", len(n.Devices))
	}
}

func TestAdminPolicy(t *testing.T) {
	srv := NewServer(testNetwork(), "tok", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp, _ := adminGet(ts, "/v1/admin/policy", "tok")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("policy: expected 200, got %s", resp.Status)
	}

	var p struct {
		Roles []struct{ Name string } `json:"roles"`
	}
	json.NewDecoder(resp.Body).Decode(&p)
	if len(p.Roles) != 5 {
		t.Errorf("expected 5 roles, got %d", len(p.Roles))
	}
}

func TestAdminUpdateDevice(t *testing.T) {
	srv := NewServer(testNetwork(), "tok", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	update := Device{Roles: []string{"server", "desktop"}}
	data, _ := json.Marshal(update)
	req, _ := http.NewRequest("PUT", ts.URL+"/v1/admin/devices/srv", bytes.NewReader(data))
	req.Header.Set("Authorization", "Bearer tok")
	req.Header.Set("Content-Type", "application/json")
	resp, _ := http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update: expected 200, got %s", resp.Status)
	}

	d, _ := srv.Network().Device("srv")
	if len(d.Roles) != 2 || d.Roles[0] != "server" || d.Roles[1] != "desktop" {
		t.Errorf("unexpected roles after update: %v", d.Roles)
	}
}

func TestLastSeenPersistence(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/network.json"
	raw, _ := json.Marshal(testNetwork())
	os.WriteFile(path, raw, 0o644)

	srv := NewServer(testNetwork(), "tok", path)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Announce to set lastSeen.
	ann := Announcement{Name: "srv", PublicKey: "keySRV", Endpoint: "1.2.3.4:51820"}
	adminPost(ts, "/v1/announce", "tok", ann)

	// Save state (also saves lastSeen).
	resp, _ := adminPost(ts, "/v1/admin/state/save", "tok", nil)
	resp.Body.Close()

	// Check lastSeen file exists.
	lsPath := path + ".lastseen"
	data, err := os.ReadFile(lsPath)
	if err != nil {
		t.Fatalf("lastSeen file not created: %v", err)
	}
	var ls map[string]time.Time
	json.Unmarshal(data, &ls)
	if _, ok := ls["srv"]; !ok {
		t.Error("srv should have lastSeen entry")
	}

	// Create new server from same path — should load lastSeen.
	srv2 := NewServer(testNetwork(), "tok", path)
	if _, ok := srv2.LastSeen("srv"); !ok {
		t.Error("srv2 should have loaded lastSeen for srv")
	}
}

func TestSSEEvents(t *testing.T) {
	srv := NewServer(testNetwork(), "tok", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Connect SSE client.
	req, _ := http.NewRequest("GET", ts.URL+"/v1/admin/events?token=tok", nil)
	req.Header.Set("Accept", "text/event-stream")
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("SSE: expected 200, got %d", resp.StatusCode)
	}

	// Trigger an announce in a goroutine.
	go func() {
		time.Sleep(50 * time.Millisecond)
		ann := Announcement{Name: "srv", PublicKey: "keySRV", Endpoint: "9.9.9.9:51820"}
		adminPost(ts, "/v1/announce", "tok", ann)
	}()

	// Read SSE event.
	scanner := bufio.NewScanner(resp.Body)
	deadline := time.After(3 * time.Second)
	gotEvent := false
	for {
		select {
		case <-deadline:
			if !gotEvent {
				t.Error("timed out waiting for SSE event")
			}
			return
		default:
		}

		if !scanner.Scan() {
			break
		}
		line := scanner.Text()
		if strings.HasPrefix(line, "event: announce") {
			gotEvent = true
			return
		}
	}
	if !gotEvent {
		t.Error("never received announce event")
	}
}

func TestDeviceCertInfo(t *testing.T) {
	srv := NewServer(testNetwork(), "tok", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Devices should have no cert info initially.
	resp, _ := adminGet(ts, "/v1/admin/devices", "tok")
	var devs []adminDevice
	json.NewDecoder(resp.Body).Decode(&devs)
	resp.Body.Close()
	for _, d := range devs {
		if d.CertInfo != nil {
			t.Errorf("device %q should have no cert_info initially", d.Name)
		}
	}
}

func TestAdminProfile(t *testing.T) {
	srv := NewServer(testNetwork(), "secret", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	var got struct {
		Features struct {
			Preset  string `json:"preset"`
			Onion   bool   `json:"onion"`
			Credits bool   `json:"credits"`
		} `json:"features"`
	}
	resp, _ := adminGet(ts, "/v1/admin/profile", "secret")
	json.NewDecoder(resp.Body).Decode(&got)
	resp.Body.Close()
	if got.Features.Preset != "friends" || got.Features.Onion {
		t.Fatalf("default profile: %+v", got)
	}
	if resp, _ := adminPut(ts, "/v1/admin/profile", "", map[string]any{"preset": "community"}); resp.StatusCode != 401 {
		t.Errorf("unauthenticated change: %s", resp.Status)
	}
	if resp, _ := adminPut(ts, "/v1/admin/profile", "secret", map[string]any{"attestation": true}); resp.StatusCode != 400 {
		t.Errorf("attestation without verification: %s", resp.Status)
	}
	resp, _ = adminPut(ts, "/v1/admin/profile", "secret", map[string]any{"preset": "community", "onion": false})
	json.NewDecoder(resp.Body).Decode(&got)
	resp.Body.Close()
	if resp.StatusCode != 200 || got.Features.Preset != "community" || got.Features.Onion || !got.Features.Credits {
		t.Fatalf("community without onion: %s %+v", resp.Status, got)
	}
	// Devices see it in their view of the network.
	if f := FilterFor(srv.net, "pc").Policy.Profile.Features(); f.Preset != "community" {
		t.Fatalf("device view: %+v", f)
	}
}

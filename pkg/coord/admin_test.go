package coord

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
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

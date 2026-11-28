package coord

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/roles"
)

func testNetwork() Network {
	return Network{
		Policy: roles.DefaultPolicy(),
		Devices: []Device{
			{Name: "srv", PublicKey: "keySRV", MeshIP: "10.44.0.1", Endpoint: "203.0.113.1:51820", Roles: []string{"server"}},
			{Name: "pc", PublicKey: "keyPC", MeshIP: "10.44.0.2", Endpoint: "203.0.113.2:51820", Roles: []string{"desktop"}},
			{Name: "phone", PublicKey: "keyPHONE", MeshIP: "10.44.0.3", Roles: []string{"mobile"}},
			{Name: "visitor", PublicKey: "keyGUEST", MeshIP: "10.44.0.4", Roles: []string{"guest"}},
		},
	}
}

func deviceNames(n Network) map[string]bool {
	out := make(map[string]bool, len(n.Devices))
	for _, d := range n.Devices {
		out[d.Name] = true
	}
	return out
}

func TestNetworkValidate(t *testing.T) {
	if err := testNetwork().Validate(); err != nil {
		t.Fatalf("valid network rejected: %v", err)
	}

	bad := testNetwork()
	bad.Devices[0].MeshIP = "not-an-ip"
	if err := bad.Validate(); err == nil {
		t.Error("expected error for invalid mesh IP")
	}

	dupKey := testNetwork()
	dupKey.Devices[1].PublicKey = "keySRV"
	if err := dupKey.Validate(); err == nil {
		t.Error("expected error for duplicate public key")
	}

	undefRole := testNetwork()
	undefRole.Devices[0].Roles = []string{"wizard"}
	if err := undefRole.Validate(); err == nil {
		t.Error("expected error for undefined role")
	}
}

func TestFilterForGuestSeesOnlyServersAndItself(t *testing.T) {
	got := deviceNames(FilterFor(testNetwork(), "visitor"))

	if !got["visitor"] {
		t.Error("device should always see itself")
	}
	if !got["srv"] {
		t.Error("guest should see the server it may reach")
	}
	if got["pc"] {
		t.Error("guest must not receive the desktop's key/endpoint")
	}
	if got["phone"] {
		t.Error("guest must not receive the phone's key/endpoint")
	}
}

func TestFilterForDesktopSeesFullMesh(t *testing.T) {
	got := deviceNames(FilterFor(testNetwork(), "pc"))
	for _, want := range []string{"srv", "pc", "phone"} {
		if !got[want] {
			t.Errorf("desktop should see %q", want)
		}
	}
	if got["visitor"] {
		t.Error("desktop should not see guests: no role grants reaching guest")
	}
}

func TestFilterForIsSymmetric(t *testing.T) {
	// The guest may reach the server, so the server must also learn the
	// guest's key — otherwise no tunnel can be established at all.
	srvView := deviceNames(FilterFor(testNetwork(), "srv"))
	if !srvView["visitor"] {
		t.Error("server should see the guest it shares a tunnel with")
	}

	// But the desktop shares no grant with the guest in either
	// direction, so neither learns the other's key.
	pcView := deviceNames(FilterFor(testNetwork(), "pc"))
	if pcView["visitor"] {
		t.Error("desktop and guest share no grant; neither should see the other")
	}
	guestView := deviceNames(FilterFor(testNetwork(), "visitor"))
	if guestView["pc"] {
		t.Error("guest must never learn the desktop's key")
	}
}

func TestFilterForDropsRevokedDevices(t *testing.T) {
	n := testNetwork()
	n.Revoked = []string{"keyPHONE"}

	got := deviceNames(FilterFor(n, "pc"))
	if got["phone"] {
		t.Error("revoked device must not appear in any peer view")
	}
	if !got["srv"] {
		t.Error("non-revoked peers should still appear")
	}
}

func TestFilterForUnknownDeviceGetsNothing(t *testing.T) {
	got := FilterFor(testNetwork(), "impostor")
	if len(got.Devices) != 0 {
		t.Errorf("unknown device should receive no devices, got %d", len(got.Devices))
	}
}

func TestServerServesFilteredViewAndRequiresToken(t *testing.T) {
	srv := NewServer(testNetwork(), "secret", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// No token → rejected.
	resp, err := http.Get(ts.URL + "/v1/network?device=visitor")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401 without token, got %s", resp.Status)
	}

	// With token → filtered view.
	src := NewHTTPSource(ts.URL, "visitor", "secret")
	n, err := src.Fetch(context.Background())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	got := deviceNames(n)
	if got["pc"] || got["phone"] {
		t.Error("server leaked devices outside the guest's role scope")
	}
	if !got["srv"] {
		t.Error("guest should have received the server")
	}
}

func TestServerAnnounceUpdatesEndpoint(t *testing.T) {
	srv := NewServer(testNetwork(), "", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	src := NewHTTPSource(ts.URL, "phone", "")
	err := src.Announce(context.Background(), Announcement{
		Name: "phone", PublicKey: "keyPHONE", Endpoint: "198.51.100.7:51820",
	})
	if err != nil {
		t.Fatalf("Announce: %v", err)
	}

	d, _ := srv.Network().Device("phone")
	if d.Endpoint != "198.51.100.7:51820" {
		t.Errorf("endpoint = %q, want the announced one", d.Endpoint)
	}
}

func TestServerAnnounceRejectsKeyMismatch(t *testing.T) {
	srv := NewServer(testNetwork(), "", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	src := NewHTTPSource(ts.URL, "phone", "")
	err := src.Announce(context.Background(), Announcement{
		Name: "phone", PublicKey: "someoneElsesKey", Endpoint: "198.51.100.9:51820",
	})
	if err == nil {
		t.Fatal("expected announce with mismatched key to be rejected")
	}

	d, _ := srv.Network().Device("phone")
	if d.Endpoint != "" {
		t.Error("endpoint should not have been updated on rejected announce")
	}
}

func TestServerCertAuth(t *testing.T) {
	owner, err := cert.NewSigningIdentity()
	if err != nil {
		t.Fatal(err)
	}
	dev, err := cert.NewSigningIdentity()
	if err != nil {
		t.Fatal(err)
	}

	ta, err := cert.NewTrustAnchors([]string{owner.PublicKeyHex()})
	if err != nil {
		t.Fatal(err)
	}

	deviceCert, err := cert.SignCertificate("visitor", "keyGUEST", dev.PublicKeyHex(), []string{"guest"}, time.Time{}, owner)
	if err != nil {
		t.Fatal(err)
	}
	certJSON, _ := json.Marshal(deviceCert)

	srv := NewServer(testNetwork(), "", "")
	srv.SetTrustAnchors(ta)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// No cert → rejected
	resp, err := http.Get(ts.URL + "/v1/network?device=visitor")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401 without cert, got %s", resp.Status)
	}

	// A bare cert is not proof of identity — certs are public (gossiped).
	req, _ := http.NewRequest("GET", ts.URL+"/v1/network?device=visitor", nil)
	req.Header.Set("X-Device-Cert", string(certJSON))
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("an unsigned cert must not authenticate, got %s", resp.Status)
	}

	// Signed by the device's own key → gets visitor's filtered view
	req, _ = http.NewRequest("GET", ts.URL+"/v1/network?device=visitor", nil)
	if err := SignRequest(req, nil, deviceCert, dev); err != nil {
		t.Fatal(err)
	}
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with a signed request, got %s", resp.Status)
	}

	var n Network
	json.NewDecoder(resp.Body).Decode(&n)
	got := deviceNames(n)
	if got["pc"] {
		t.Error("visitor cert should not leak desktop's data")
	}

	// Signed as "visitor" but requesting "pc"'s view → rejected
	req2, _ := http.NewRequest("GET", ts.URL+"/v1/network?device=pc", nil)
	SignRequest(req2, nil, deviceCert, dev)
	resp2, _ := http.DefaultClient.Do(req2)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Errorf("visitor requesting pc's view should be 401, got %s", resp2.Status)
	}
}

func TestStaticSourceRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/network.json"

	raw, err := json.Marshal(testNetwork())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	n, err := NewStaticSource(path).Fetch(context.Background())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(n.Devices) != 4 {
		t.Errorf("got %d devices, want 4", len(n.Devices))
	}
}

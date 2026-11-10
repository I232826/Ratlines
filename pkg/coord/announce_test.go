package coord

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestObservedEndpoint(t *testing.T) {
	cases := []struct {
		a      Announcement
		remote string
		want   string
	}{
		{Announcement{ListenPort: 51820}, "198.51.100.4:39211", "198.51.100.4:51820"},
		{Announcement{Endpoint: "vpn.example:4500", ListenPort: 51820}, "198.51.100.4:39211", "vpn.example:4500"},
		{Announcement{ListenPort: 51820}, "[2001:db8::1]:39211", "[2001:db8::1]:51820"},
		{Announcement{}, "198.51.100.4:39211", ""},
		{Announcement{ListenPort: 70000}, "198.51.100.4:39211", ""},
	}
	for _, c := range cases {
		if got := observedEndpoint(c.a, c.remote); got != c.want {
			t.Errorf("observedEndpoint(%+v, %q) = %q, want %q", c.a, c.remote, got, c.want)
		}
	}
}

func TestValidLocalEndpointsDropsJunkAndCaps(t *testing.T) {
	in := []string{"192.168.1.5:51820", "not-an-address", "evil.example:1"}
	for i := 0; i < 20; i++ {
		in = append(in, "10.0.0.1:51820")
	}
	got := validLocalEndpoints(in)
	if len(got) != maxLocalEndpoints || got[0] != "192.168.1.5:51820" {
		t.Fatalf("got %v", got)
	}
	for _, ep := range got {
		if strings.Contains(ep, "example") || ep == "not-an-address" {
			t.Fatalf("hostname or junk leaked through: %q", ep)
		}
	}
}

func TestAnnounceRecordsObservedEndpoint(t *testing.T) {
	srv := NewServer(testNetwork(), "", "")
	name := srv.Network().Devices[0].Name
	body := `{"name":"` + name + `","listen_port":51820,"local_endpoints":["192.168.178.20:51820"]}`
	req := httptest.NewRequest(http.MethodPost, "/v1/announce", strings.NewReader(body))
	req.RemoteAddr = "198.51.100.4:39211"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("announce: %d %s", rec.Code, rec.Body)
	}
	d, _ := srv.Network().Device(name)
	if d.Endpoint != "198.51.100.4:51820" {
		t.Errorf("endpoint = %q, want observed 198.51.100.4:51820", d.Endpoint)
	}
	if len(d.LocalEndpoints) != 1 || d.LocalEndpoints[0] != "192.168.178.20:51820" {
		t.Errorf("local endpoints = %v", d.LocalEndpoints)
	}
}

func TestAnnounceWithoutEndpointKeepsConfiguredOne(t *testing.T) {
	n := testNetwork()
	n.Devices[0].Endpoint = "static.example:51820"
	srv := NewServer(n, "", "")
	body := `{"name":"` + n.Devices[0].Name + `"}`
	req := httptest.NewRequest(http.MethodPost, "/v1/announce", strings.NewReader(body))
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	d, _ := srv.Network().Device(n.Devices[0].Name)
	if d.Endpoint != "static.example:51820" {
		t.Errorf("an announcement with nothing to say wiped the configured endpoint: got %q", d.Endpoint)
	}
}

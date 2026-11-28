package coord

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/I232826/ratlines/pkg/cert"
)

// authNet is a coordinator with cert auth on, an admin token, and a
// signing identity + owner-signed cert for every device.
type authNet struct {
	t     *testing.T
	srv   *Server
	ts    *httptest.Server
	certs map[string]cert.Certificate
	keys  map[string]*cert.SigningIdentity
}

func newAuthNet(t *testing.T) *authNet {
	t.Helper()
	owner, _ := cert.NewSigningIdentity()
	anchors, err := cert.NewTrustAnchors([]string{owner.PublicKeyHex()})
	if err != nil {
		t.Fatal(err)
	}
	n := testNetwork()
	n.Devices = append(n.Devices, Device{Name: "boss", PublicKey: "keyBOSS", MeshIP: "10.44.0.9", Roles: []string{"owner"}})

	an := &authNet{t: t, certs: map[string]cert.Certificate{}, keys: map[string]*cert.SigningIdentity{}}
	for _, d := range n.Devices {
		k, _ := cert.NewSigningIdentity()
		c, err := cert.SignCertificate(d.Name, d.PublicKey, k.PublicKeyHex(), d.Roles, time.Time{}, owner)
		if err != nil {
			t.Fatal(err)
		}
		an.certs[d.Name], an.keys[d.Name] = c, k
	}
	an.srv = NewServer(n, "admintok", "")
	an.srv.SetTrustAnchors(anchors)
	an.ts = httptest.NewServer(an.srv.Handler())
	t.Cleanup(an.ts.Close)
	return an
}

// as sends a request signed by device dev ("" = admin token).
func (an *authNet) as(dev, method, path string, body any) *http.Response {
	an.t.Helper()
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	req, _ := http.NewRequest(method, an.ts.URL+path, bytes.NewReader(raw))
	if dev == "" {
		req.Header.Set("Authorization", "Bearer admintok")
	} else if err := SignRequest(req, raw, an.certs[dev], an.keys[dev]); err != nil {
		an.t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		an.t.Fatal(err)
	}
	an.t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func (an *authNet) roomNames(dev string) map[string]bool {
	an.t.Helper()
	var rooms []struct{ Name string }
	json.NewDecoder(an.as(dev, "GET", "/v1/rooms", nil).Body).Decode(&rooms)
	out := map[string]bool{}
	for _, r := range rooms {
		out[r.Name] = true
	}
	return out
}

func wantStatus(t *testing.T, what string, resp *http.Response, want int) {
	t.Helper()
	if resp.StatusCode != want {
		t.Errorf("%s: got %d, want %d", what, resp.StatusCode, want)
	}
}

func TestChatDevicePostsAsItself(t *testing.T) {
	an := newAuthNet(t)
	resp := an.as("phone", "POST", "/v1/rooms/ask-the-network/messages", map[string]string{"sender": "boss", "body": "hi"})
	wantStatus(t, "phone posts", resp, http.StatusCreated)
	var m ChatMessage
	json.NewDecoder(resp.Body).Decode(&m)
	if m.Sender != "phone" {
		t.Errorf("sender = %q; a device must not choose its sender name", m.Sender)
	}
}

func TestChatGuestHasNoChannels(t *testing.T) {
	an := newAuthNet(t)
	if rooms := an.roomNames("visitor"); len(rooms) != 0 {
		t.Errorf("guest (no channels) sees rooms: %v", rooms)
	}
	wantStatus(t, "guest reads", an.as("visitor", "GET", "/v1/rooms/ask-the-network/messages", nil), http.StatusNotFound)
	wantStatus(t, "guest posts", an.as("visitor", "POST", "/v1/rooms/ask-the-network/messages", map[string]string{"body": "x"}), http.StatusNotFound)
}

func TestChatManageNeedsCapability(t *testing.T) {
	an := newAuthNet(t)
	wantStatus(t, "phone creates room", an.as("phone", "POST", "/v1/rooms", map[string]string{"name": "x"}), http.StatusForbidden)

	resp := an.as("srv", "POST", "/v1/rooms/ask-the-network/messages", map[string]string{"body": "to delete"})
	var m ChatMessage
	json.NewDecoder(resp.Body).Decode(&m)
	path := "/v1/rooms/ask-the-network/messages/" + strconv.Itoa(m.ID)
	wantStatus(t, "phone deletes a message", an.as("phone", "DELETE", path, nil), http.StatusForbidden)
	wantStatus(t, "owner device deletes it", an.as("boss", "DELETE", path, nil), http.StatusOK)
	wantStatus(t, "owner device creates a room", an.as("boss", "POST", "/v1/rooms", map[string]string{"name": "ops"}), http.StatusCreated)
}

func TestChatRoomPostAndReadLists(t *testing.T) {
	an := newAuthNet(t)
	wantStatus(t, "admin creates ops", an.as("", "POST", "/v1/admin/rooms", map[string]string{"name": "ops"}), http.StatusCreated)
	wantStatus(t, "admin restricts", an.as("", "PUT", "/v1/admin/chat/permissions", map[string]any{
		"room": "ops", "permissions": map[string]any{"read": []string{"server"}},
	}), http.StatusOK)
	wantStatus(t, "admin restricts posting", an.as("", "PUT", "/v1/admin/chat/permissions", map[string]any{
		"room": "ask-the-network", "permissions": map[string]any{"post": []string{"server"}},
	}), http.StatusOK)

	if !an.roomNames("srv")["ops"] {
		t.Error("server should see ops")
	}
	if an.roomNames("phone")["ops"] {
		t.Error("mobile must not see ops (read: server only)")
	}
	wantStatus(t, "phone reads ops", an.as("phone", "GET", "/v1/rooms/ops/messages", nil), http.StatusNotFound)

	wantStatus(t, "phone posts where only servers may", an.as("phone", "POST", "/v1/rooms/ask-the-network/messages", map[string]string{"body": "x"}), http.StatusForbidden)
	wantStatus(t, "phone can still read it", an.as("phone", "GET", "/v1/rooms/ask-the-network/messages", nil), http.StatusOK)
	wantStatus(t, "server posts", an.as("srv", "POST", "/v1/rooms/ask-the-network/messages", map[string]string{"body": "x"}), http.StatusCreated)
}

func TestChatPermissionsAreAdminOnly(t *testing.T) {
	an := newAuthNet(t)
	wantStatus(t, "phone edits room perms", an.as("phone", "PUT", "/v1/rooms/ask-the-network/permissions", map[string]any{"post": []string{"mobile"}}), http.StatusForbidden)
	wantStatus(t, "phone uses admin perms API", an.as("phone", "PUT", "/v1/admin/chat/permissions", map[string]any{"room": "ask-the-network"}), http.StatusUnauthorized)
	wantStatus(t, "owner device (CapAdmin) may", an.as("boss", "PUT", "/v1/rooms/ask-the-network/permissions", map[string]any{"post": []string{"mobile"}}), http.StatusOK)
}

func TestDeviceAuthRejectsForgeries(t *testing.T) {
	an := newAuthNet(t)
	url := an.ts.URL + "/v1/admin/devices"
	send := func(req *http.Request) int {
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	// Regression: a bare cert claiming owner roles used to pass the
	// admin check without any signature verification.
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("X-Device-Cert", `{"name":"x","roles":["owner"]}`)
	if got := send(req); got != http.StatusUnauthorized {
		t.Errorf("unverified owner-claiming cert: got %d, want 401", got)
	}

	// Cert signed by someone who isn't a trust anchor.
	rogue, _ := cert.NewSigningIdentity()
	self, _ := cert.NewSigningIdentity()
	fake, _ := cert.SignCertificate("boss", "keyBOSS", self.PublicKeyHex(), []string{"owner"}, time.Time{}, rogue)
	req, _ = http.NewRequest("GET", url, nil)
	SignRequest(req, nil, fake, self)
	if got := send(req); got != http.StatusUnauthorized {
		t.Errorf("cert from a non-anchor: got %d, want 401", got)
	}

	// Someone else's real cert, signed with the wrong key (stolen cert).
	req, _ = http.NewRequest("GET", url, nil)
	SignRequest(req, nil, an.certs["boss"], an.keys["phone"])
	if got := send(req); got != http.StatusUnauthorized {
		t.Errorf("stolen cert: got %d, want 401", got)
	}

	// Body changed after signing.
	body := []byte(`{"body":"original"}`)
	req, _ = http.NewRequest("POST", an.ts.URL+"/v1/rooms/ask-the-network/messages", bytes.NewReader([]byte(`{"body":"tampered"}`)))
	SignRequest(req, body, an.certs["phone"], an.keys["phone"])
	if got := send(req); got != http.StatusUnauthorized {
		t.Errorf("tampered body: got %d, want 401", got)
	}

	// Replay of a valid request.
	req, _ = http.NewRequest("GET", url, nil)
	SignRequest(req, nil, an.certs["boss"], an.keys["boss"])
	replay := req.Clone(req.Context())
	if got := send(req); got != http.StatusOK {
		t.Fatalf("original request: got %d, want 200", got)
	}
	if got := send(replay); got != http.StatusUnauthorized {
		t.Errorf("replayed request: got %d, want 401", got)
	}

	// Stale timestamp.
	req, _ = http.NewRequest("GET", url, nil)
	old := time.Now().Add(-10 * time.Minute).Unix()
	raw, _ := json.Marshal(an.certs["boss"])
	req.Header.Set(HeaderDeviceCert, base64.StdEncoding.EncodeToString(raw))
	req.Header.Set(HeaderDeviceTime, strconv.FormatInt(old, 10))
	req.Header.Set(HeaderDeviceNonce, "00112233445566778899aabbccddeeff")
	req.Header.Set(HeaderDeviceSignature, hex.EncodeToString(ed25519.Sign(an.keys["boss"].Private, requestSigningString("GET", req.URL.RequestURI(), old, "00112233445566778899aabbccddeeff", nil))))
	if got := send(req); got != http.StatusUnauthorized {
		t.Errorf("stale timestamp: got %d, want 401", got)
	}
}

func TestDeviceAuthIdenticalRequestsBothPass(t *testing.T) {
	an := newAuthNet(t)
	// Same method, path, body and second: must not look like a replay.
	wantStatus(t, "first", an.as("pc", "GET", "/v1/network?device=pc", nil), http.StatusOK)
	wantStatus(t, "identical second", an.as("pc", "GET", "/v1/network?device=pc", nil), http.StatusOK)
}

func TestDeviceAuthAnnounce(t *testing.T) {
	an := newAuthNet(t)
	// The announce handler reads the body to learn the device name; the
	// signature check must still see the body it was signed over.
	wantStatus(t, "signed announce", an.as("pc", "POST", "/v1/announce", map[string]any{"name": "pc", "listen_port": 51820}), http.StatusOK)
	wantStatus(t, "announce as someone else", an.as("pc", "POST", "/v1/announce", map[string]any{"name": "phone", "listen_port": 51820}), http.StatusUnauthorized)
}

func TestDeviceAuthRespectsStateAndRevocation(t *testing.T) {
	an := newAuthNet(t)
	wantStatus(t, "boss before", an.as("boss", "GET", "/v1/admin/devices", nil), http.StatusOK)

	an.srv.Revoke("keyBOSS")
	wantStatus(t, "revoked device", an.as("boss", "GET", "/v1/admin/devices", nil), http.StatusUnauthorized)

	// Re-keyed in state (e.g. re-enrolled): the old cert no longer matches.
	n := an.srv.Network()
	for i := range n.Devices {
		if n.Devices[i].Name == "phone" {
			n.Devices[i].PublicKey = "keyPHONE2"
		}
	}
	an.srv.SetNetwork(n)
	wantStatus(t, "cert for an old key", an.as("phone", "GET", "/v1/rooms", nil), http.StatusUnauthorized)
}

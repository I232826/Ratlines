package cloud

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"ratlines/pkg/cert"
	"ratlines/pkg/coord"
)

type webClient struct {
	t  *testing.T
	c  *http.Client
	ts *httptest.Server
}

// testNet is a network's anchor and one device per owner.
type testNet struct {
	anchor  *cert.SigningIdentity
	devices map[string]testDevice
}

type testDevice struct {
	c   cert.Certificate
	key *cert.SigningIdentity
}

func (n *testNet) device(t *testing.T, owner string) testDevice {
	if d, ok := n.devices[owner]; ok {
		return d
	}
	key, _ := cert.NewSigningIdentity()
	wg, _ := wgtypes.GeneratePrivateKey()
	c, err := cert.SignOwnedCertificate(owner+"-pc", wg.PublicKey().String(), key.PublicKeyHex(), []string{"desktop"}, time.Time{},
		cert.Owner{ID: "login:" + owner, Name: owner}, n.anchor)
	if err != nil {
		t.Fatal(err)
	}
	n.devices[owner] = testDevice{c, key}
	return n.devices[owner]
}

func newWeb(t *testing.T) (*httptest.Server, *testNet) {
	t.Helper()
	s, meta := newTestStorage(t, startNodes(t, 2), 2)
	anchor, _ := cert.NewSigningIdentity()
	ta, _ := cert.NewTrustAnchors([]string{anchor.PublicKeyHex()})
	ts := httptest.NewServer(NewServer(meta, s, false, ta, nil).Handler())
	t.Cleanup(ts.Close)
	return ts, &testNet{anchor: anchor, devices: map[string]testDevice{}}
}

// deviceDo sends a request signed by d.
func deviceDo(t *testing.T, ts *httptest.Server, d testDevice, method, path string, body []byte) (int, []byte) {
	req, _ := http.NewRequest(method, ts.URL+path, bytes.NewReader(body))
	if err := coord.SignRequest(req, body, d.c, d.key); err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

type webClientFactory struct {
	ts  *httptest.Server
	net *testNet
}

// as is a browser signed in as owner (approved on owner's device).
func (f webClientFactory) as(t *testing.T, owner string) *webClient {
	jar, _ := cookiejar.New(nil)
	w := &webClient{t, &http.Client{Jar: jar}, f.ts}
	if owner == "" {
		return w
	}
	id, code := w.startLogin()
	d := f.net.device(t, owner)
	if st, b := deviceDo(t, f.ts, d, "GET", "/api/device-login?code="+code, nil); st != 200 || !strings.Contains(string(b), "Go-http-client") {
		t.Fatalf("device sees the sign-in: %d %s", st, b)
	}
	if st, b := deviceDo(t, f.ts, d, "POST", "/api/device-login", []byte(`{"code":"`+strings.ToLower(code)+`","server":"`+f.ts.URL+`"}`)); st != 200 {
		t.Fatalf("approve: %d %s", st, b)
	}
	if st, b := w.do("GET", "/api/login/"+id, nil, false); st != 200 {
		t.Fatalf("pick up the session: %d %s", st, b)
	}
	return w
}

func (w *webClient) startLogin() (id, code string) {
	st, b := w.do("POST", "/api/login", nil, true)
	var v struct{ ID, Code string }
	json.Unmarshal(b, &v)
	if st != 200 || v.ID == "" {
		w.t.Fatalf("start sign-in: %d %s", st, b)
	}
	return v.ID, v.Code
}

func (w *webClient) do(method, path string, body []byte, header bool) (int, []byte) {
	req, _ := http.NewRequest(method, w.ts.URL+path, bytes.NewReader(body))
	if header {
		req.Header.Set("X-Ratlines", "1")
	}
	resp, err := w.c.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func TestDeviceLogin(t *testing.T) {
	ts, nw := newWeb(t)
	f := webClientFactory{ts, nw}
	anon := f.as(t, "")
	id, code := anon.startLogin()
	if st, _ := anon.do("GET", "/api/login/"+id, nil, false); st != 202 {
		t.Errorf("before approval: %d", st)
	}
	// Unsigned, or signed by a device of another network: refused.
	if st, _ := anon.do("POST", "/api/device-login", []byte(`{"code":"`+code+`","server":"`+ts.URL+`"}`), true); st != 401 {
		t.Errorf("unsigned approval: %d", st)
	}
	stranger := &testNet{devices: map[string]testDevice{}}
	stranger.anchor, _ = cert.NewSigningIdentity()
	if st, _ := deviceDo(t, ts, stranger.device(t, "eve"), "POST", "/api/device-login", []byte(`{"code":"`+code+`","server":"`+ts.URL+`"}`)); st != 401 {
		t.Errorf("another network's device: %d", st)
	}
	if st, _ := deviceDo(t, ts, nw.device(t, "rat"), "POST", "/api/device-login", []byte(`{"code":"WRON-GCOD","server":"`+ts.URL+`"}`)); st != 404 {
		t.Errorf("wrong code: %d", st)
	}
	if st, _ := deviceDo(t, ts, nw.device(t, "rat"), "POST", "/api/device-login", []byte(`{"code":"`+code+`","server":"https://cloud.evil.example"}`)); st != 403 {
		t.Errorf("approval meant for a look-alike: %d", st)
	}
	if st, _ := deviceDo(t, ts, nw.device(t, "rat"), "POST", "/api/device-login", []byte(`{"code":"`+code+`","server":"`+ts.URL+`"}`)); st != 200 {
		t.Fatalf("approve: %d", st)
	}
	if st, _ := deviceDo(t, ts, nw.device(t, "mouse"), "POST", "/api/device-login", []byte(`{"code":"`+code+`","server":"`+ts.URL+`"}`)); st != 409 {
		t.Errorf("second approval: %d", st)
	}
	if st, b := anon.do("GET", "/api/login/"+id, nil, false); st != 200 || !strings.Contains(string(b), "rat") {
		t.Fatalf("session: %d %s", st, b)
	}
	if st, _ := anon.do("GET", "/api/login/"+id, nil, false); st != 410 {
		t.Errorf("the session is handed out once: %d", st)
	}
	if st, b := anon.do("GET", "/api/me", nil, false); st != 200 || !strings.Contains(string(b), `"rat"`) {
		t.Errorf("me: %d %s", st, b)
	}
}

func TestCloudWebFlow(t *testing.T) {
	ts, nw := newWeb(t)
	f := webClientFactory{ts, nw}

	anon := f.as(t, "")
	if st, _ := anon.do("GET", "/api/files", nil, true); st != 401 {
		t.Errorf("unauthenticated list: %d", st)
	}

	rat := f.as(t, "rat")
	content := bytes.Repeat([]byte("ratlines "), 50000)
	if st, _ := rat.do("POST", "/api/files?name=notes.txt", content, false); st != 403 {
		t.Errorf("upload without the CSRF header: %d, want 403", st)
	}
	st, body := rat.do("POST", "/api/files?name=../../etc/notes.txt", content, true)
	if st != 201 {
		t.Fatalf("upload: %d %s", st, body)
	}
	var file File
	json.Unmarshal(body, &file)
	if file.Name != "notes.txt" {
		t.Errorf("stored name %q; path parts must be stripped", file.Name)
	}
	if st, _ := rat.do("POST", "/api/files?name=notes.txt", content, true); st != 409 {
		t.Errorf("duplicate name: %d, want 409", st)
	}

	st, body = rat.do("GET", "/api/files", nil, false)
	if st != 200 || !strings.Contains(string(body), "notes.txt") {
		t.Fatalf("list: %d %s", st, body)
	}
	id := strings.TrimSpace(strings.Split(strings.Split(string(body), `"id":`)[1], ",")[0])
	st, got := rat.do("GET", "/api/files/"+id, nil, false)
	if st != 200 || !bytes.Equal(got, content) {
		t.Fatalf("download: %d, %d bytes (want %d)", st, len(got), len(content))
	}

	// Another account sees nothing and can't touch it.
	mouse := f.as(t, "mouse")
	if _, b := mouse.do("GET", "/api/files", nil, false); strings.Contains(string(b), "notes.txt") {
		t.Error("another account sees the file")
	}
	if st, _ := mouse.do("GET", "/api/files/"+id, nil, false); st != 404 {
		t.Errorf("another account downloading: %d", st)
	}
	if st, _ := mouse.do("DELETE", "/api/files/"+id, nil, true); st != 404 {
		t.Errorf("another account deleting: %d", st)
	}

	if st, _ := rat.do("DELETE", "/api/files/"+id, nil, false); st != 403 {
		t.Errorf("delete without the CSRF header: %d", st)
	}
	if st, _ := rat.do("DELETE", "/api/files/"+id, nil, true); st != 204 {
		t.Errorf("delete: %d", st)
	}
	if st, _ := rat.do("POST", "/api/logout", nil, true); st != 204 {
		t.Errorf("logout: %d", st)
	}
	if st, _ := rat.do("GET", "/api/files", nil, false); st != 401 {
		t.Errorf("after logout: %d", st)
	}
}

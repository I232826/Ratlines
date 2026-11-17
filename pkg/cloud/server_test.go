package cloud

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
)

type webClient struct {
	t  *testing.T
	c  *http.Client
	ts *httptest.Server
}

func newWeb(t *testing.T) (*httptest.Server, Meta) {
	t.Helper()
	s, meta := newTestStorage(t, startNodes(t, 2), 2)
	for _, u := range []string{"rat", "mouse"} {
		h, err := HashPassword(u + "-long-password")
		if err != nil {
			t.Fatal(err)
		}
		meta.CreateUser(context.Background(), u, h)
	}
	ts := httptest.NewServer(NewServer(meta, s, false, nil).Handler())
	t.Cleanup(ts.Close)
	return ts, meta
}

func (ts webClientFactory) as(t *testing.T, user string) *webClient {
	jar, _ := cookiejar.New(nil)
	w := &webClient{t, &http.Client{Jar: jar}, ts.ts}
	if user != "" {
		if st := w.login(user, user+"-long-password"); st != 200 {
			t.Fatalf("login as %s: %d", user, st)
		}
	}
	return w
}

type webClientFactory struct{ ts *httptest.Server }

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

func (w *webClient) login(name, pw string) int {
	body, _ := json.Marshal(map[string]string{"name": name, "password": pw})
	st, _ := w.do("POST", "/api/login", body, true)
	return st
}

func TestCloudWebFlow(t *testing.T) {
	ts, _ := newWeb(t)
	f := webClientFactory{ts}

	anon := f.as(t, "")
	if st, _ := anon.do("GET", "/api/files", nil, true); st != 401 {
		t.Errorf("unauthenticated list: %d", st)
	}
	if st := anon.login("rat", "wrong-password-here"); st != 401 {
		t.Errorf("wrong password: %d", st)
	}
	if st := anon.login("nobody", "whatever-password"); st != 401 {
		t.Errorf("unknown user: %d", st)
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

func TestShortPasswordsRefused(t *testing.T) {
	if _, err := HashPassword("short"); err == nil {
		t.Error("a 5-character password was accepted")
	}
}

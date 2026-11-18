package aiproxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// Alice queues five requests, then Bob one: Bob goes second, not sixth.
func TestFairTurnsAndLimits(t *testing.T) {
	var mu sync.Mutex
	var order []string
	gate := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-gate
		mu.Lock()
		order = append(order, r.URL.Query().Get("who"))
		mu.Unlock()
		io.WriteString(w, "token token token")
	}))
	defer up.Close()
	p, err := New(Config{Listen: "x", Upstream: up.URL, Concurrent: 1, RequestsPerDay: 6})
	if err != nil {
		t.Fatal(err)
	}
	call := func(ip, who string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/api/generate?who="+who, strings.NewReader("{}"))
		r.RemoteAddr = ip + ":5555"
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		return w
	}
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); call("10.44.0.2", "alice") }()
		time.Sleep(10 * time.Millisecond)
	}
	wg.Add(1)
	go func() { defer wg.Done(); call("10.44.0.3", "bob") }()
	time.Sleep(20 * time.Millisecond)
	if st := p.Stats(); st.Running != 1 || st.Waiting["10.44.0.2"] != 4 || st.Waiting["10.44.0.3"] != 1 {
		t.Fatalf("queue: %+v", st)
	}
	for i := 0; i < 6; i++ {
		gate <- struct{}{}
	}
	wg.Wait()
	if strings.Join(order, ",") != "alice,bob,alice,alice,alice,alice" {
		t.Fatalf("order %v", order)
	}
	// Daily cap: alice has used 5 of 6.
	go func() { gate <- struct{}{} }()
	if w := call("10.44.0.2", "alice"); w.Code != 200 || w.Body.String() != "token token token" {
		t.Fatalf("sixth: %d %q", w.Code, w.Body.String())
	}
	if w := call("10.44.0.2", "alice"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("seventh: %d", w.Code)
	}
	// A new day.
	p.Now = func() time.Time { return time.Now().Add(24 * time.Hour) }
	go func() { gate <- struct{}{} }()
	if w := call("10.44.0.2", "alice"); w.Code != 200 {
		t.Fatalf("next day: %d", w.Code)
	}
}

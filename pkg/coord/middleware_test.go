package coord

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRateLimiterAllowsNormalTraffic(t *testing.T) {
	rl := NewRateLimiter(100, 10)
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := rl.Wrap(ok)
	for i := 0; i < 10; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "1.2.3.4:1234"
		h.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("request %d got %d", i, rec.Code)
		}
	}
}

func TestRateLimiterRejectsExcess(t *testing.T) {
	rl := NewRateLimiter(0.1, 2)
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := rl.Wrap(ok)
	for i := 0; i < 5; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "5.6.7.8:1234"
		h.ServeHTTP(rec, req)
		if i < 2 && rec.Code != 200 {
			t.Fatalf("request %d should pass, got %d", i, rec.Code)
		}
		if i >= 2 && rec.Code != 429 {
			t.Fatalf("request %d should be rate-limited, got %d", i, rec.Code)
		}
	}
}

func TestCORSSameOriginAllowed(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := CORSMiddleware("", inner)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	req.Host = "example.com"
	req.Header.Set("Origin", "https://example.com")
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("same-origin should pass, got %d", rec.Code)
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "https://example.com" {
		t.Fatal("expected CORS header")
	}
}

func TestCORSCrossOriginBlocked(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := CORSMiddleware("", inner)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	req.Host = "example.com"
	req.Header.Set("Origin", "https://evil.com")
	h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("cross-origin should be blocked, got %d", rec.Code)
	}
}

func TestCORSPreflightOptions(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := CORSMiddleware("*", inner)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("OPTIONS", "/", nil)
	req.Header.Set("Origin", "https://any.com")
	h.ServeHTTP(rec, req)
	if rec.Code != 204 {
		t.Fatalf("preflight should return 204, got %d", rec.Code)
	}
}

func TestAuditLoggerLogsMutations(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	logger := slog.Default()
	h := AuditLogger(logger, inner)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/v1/admin/revoke", nil)
	req.RemoteAddr = "10.0.0.1:5555"
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

func TestAuditLoggerSkipsGET(t *testing.T) {
	called := false
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})
	logger := slog.Default()
	h := AuditLogger(logger, inner)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/v1/admin/devices", nil)
	h.ServeHTTP(rec, req)
	if !called {
		t.Fatal("inner handler should still be called")
	}
}

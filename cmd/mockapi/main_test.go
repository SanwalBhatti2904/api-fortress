package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func fakeClock(l *windowLimiter) *time.Time {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l.now = func() time.Time { return now }
	return &now
}

func TestLimiterDeterministicCycle(t *testing.T) {
	l := newWindowLimiter(3, 8*time.Second)
	now := fakeClock(l)
	for i := 1; i <= 3; i++ {
		d := l.check("a")
		if !d.Allowed || d.Remaining != 3-i {
			t.Fatalf("request %d: %+v", i, d)
		}
	}
	d := l.check("a")
	if d.Allowed || d.RetryAfter != 8 {
		t.Fatalf("4th request must be 429 with Retry-After 8, got %+v", d)
	}
	*now = now.Add(3 * time.Second)
	if d := l.check("a"); d.Allowed || d.RetryAfter != 5 {
		t.Fatalf("after 3s Retry-After must be 5, got %+v", d)
	}
	*now = now.Add(5 * time.Second) // window over
	if d := l.check("a"); !d.Allowed || d.Remaining != 2 {
		t.Fatalf("new window must allow again: %+v", d)
	}
}

func TestLimiterIsPerClient(t *testing.T) {
	l := newWindowLimiter(2, 10*time.Second)
	fakeClock(l)
	l.check("a")
	l.check("a")
	if l.check("a").Allowed {
		t.Fatal("client a should be limited")
	}
	if d := l.check("b"); !d.Allowed || d.Remaining != 1 {
		t.Fatalf("client b must be unaffected by a: %+v", d)
	}
}

func TestLimiterEvictsStaleClients(t *testing.T) {
	l := newWindowLimiter(1, time.Second)
	now := fakeClock(l)
	for _, c := range []string{"a", "b", "c"} {
		l.check(c)
	}
	*now = now.Add(10 * time.Second)
	l.check("d")
	if len(l.clients) != 1 {
		t.Fatalf("stale windows not evicted: %d tracked", len(l.clients))
	}
}

func TestThrottleDemoHTTPContract(t *testing.T) {
	m := newMockAPI()
	fakeClock(m.throttle)
	h := m.limited(m.throttle, "throttle-demo", m.handleThrottleDemo)
	get := func(client string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/api/v1/throttle-demo", nil)
		r.RemoteAddr = "127.0.0.1:5555"
		if client != "" {
			r.Header.Set("X-Demo-Client", client)
		}
		w := httptest.NewRecorder()
		h(w, r)
		return w
	}
	for i := 0; i < 3; i++ {
		if w := get(""); w.Code != 200 || w.Header().Get("RateLimit-Limit") != "3" {
			t.Fatalf("request %d: %d %v", i, w.Code, w.Header())
		}
	}
	w := get("")
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "8" || w.Header().Get("RateLimit-Remaining") != "0" {
		t.Fatalf("expected 429 + Retry-After: 8, got %d %v", w.Code, w.Header())
	}
	if w := get("other-client"); w.Code != 200 {
		t.Fatalf("a different client must not be limited, got %d", w.Code)
	}
	m.handleReset(httptest.NewRecorder(), httptest.NewRequest("POST", "/api/v1/__reset", nil))
	if w := get(""); w.Code != 200 {
		t.Fatalf("after reset the cycle must restart, got %d", w.Code)
	}
}

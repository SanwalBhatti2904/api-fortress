package httpclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/SanwalBhatti2904/api-fortress/internal/authz"
)

// policyWith authorizes the full origin (host:port) of the given URL so
// cross-origin redirects are genuinely out of scope.
func policyWith(rawURL string, private bool) *authz.Policy {
	p := authz.DefaultPolicy()
	p.AllowPrivateNetworks = private
	u, _ := url.Parse(rawURL)
	if u.Port() != "" {
		p.AddHost(u.Hostname() + ":" + u.Port())
	} else {
		p.AddHost(u.Hostname())
	}
	return p
}

func TestPolicyBlocksUnauthorizedHost(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("server must not be contacted for unauthorized host")
		w.WriteHeader(200)
	}))
	defer srv.Close()
	// policy allows a different host than the test server
	c := NewClient(Options{Policy: policyWith("http://allowed.example", false), Timeout: 3 * time.Second}, nil)
	if _, err := c.Get(context.Background(), srv.URL); err == nil {
		t.Fatal("expected policy error")
	} else if !IsPolicyError(err) {
		t.Fatalf("expected PolicyError, got %v", err)
	}
}

func TestBudgetEnforced(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()
	host := hostOf(srv.URL)
	b := NewBudget(3, 100, 0)
	for i := 0; i < 3; i++ {
		if err := b.Take(host); err != nil {
			t.Fatalf("request %d should be allowed: %v", i, err)
		}
	}
	if err := b.Take(host); err == nil {
		t.Fatal("budget should be exhausted")
	}
	if b.Total() != 3 {
		t.Errorf("total = %d", b.Total())
	}
}

func TestPerHostBudget(t *testing.T) {
	b := NewBudget(100, 2, 0)
	if err := b.Take("a.test"); err != nil {
		t.Fatal(err)
	}
	if err := b.Take("a.test"); err != nil {
		t.Fatal(err)
	}
	if err := b.Take("a.test"); err == nil {
		t.Fatal("per-host budget should be exhausted")
	}
	if err := b.Take("b.test"); err != nil {
		t.Errorf("other host must still be allowed: %v", err)
	}
}

func TestRedirectSameHostFollowed(t *testing.T) {
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/old":
			http.Redirect(w, r, srvURL+"/new", 302)
		case "/new":
			w.WriteHeader(200)
			w.Write([]byte("final"))
		}
	}))
	defer srv.Close()
	srvURL = srv.URL
	c := NewClient(Options{Policy: policyWith(srv.URL, true), Timeout: 3 * time.Second}, nil)
	resp, err := c.Get(context.Background(), srv.URL+"/old")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 || string(resp.Body) != "final" {
		t.Errorf("redirect not followed: %d %q", resp.StatusCode, resp.Body)
	}
	if len(resp.Redirects) != 1 || resp.Redirects[0].Status != 302 {
		t.Errorf("redirect hop not recorded: %+v", resp.Redirects)
	}
}

func TestRedirectToUnauthorizedHostBlocked(t *testing.T) {
	// target redirects to a different host that is NOT authorized
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("evil server must not be contacted")
	}))
	defer evil.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+"/steal", 302)
	}))
	defer srv.Close()
	c := NewClient(Options{Policy: policyWith(srv.URL, true), Timeout: 3 * time.Second}, nil)
	resp, err := c.Get(context.Background(), srv.URL+"/redirect")
	if err != nil {
		t.Fatal(err)
	}
	if resp.BlockedRedirect == "" {
		t.Fatal("cross-host redirect must be blocked")
	}
	if resp.StatusCode != 302 {
		t.Errorf("original redirect response should be returned, got %d", resp.StatusCode)
	}
	if len(resp.Redirects) != 1 {
		t.Errorf("hop not recorded: %+v", resp.Redirects)
	}
}

func TestRedirectChainBudget(t *testing.T) {
	// a redirect loop must terminate, not hang
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srvURL+"/loop", 307)
	}))
	defer srv.Close()
	srvURL = srv.URL
	c := NewClient(Options{Policy: policyWith(srv.URL, true), Timeout: 3 * time.Second}, NewBudget(20, 20, 0))
	done := make(chan struct{})
	var resp *Response
	var err error
	go func() {
		resp, err = c.Get(context.Background(), srv.URL+"/loop")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("redirect loop did not terminate")
	}
	if err != nil {
		t.Fatalf("loop should end gracefully: %v", err)
	}
	if len(resp.Redirects) < 5 {
		t.Errorf("expected >=5 hops recorded, got %d", len(resp.Redirects))
	}
}

func TestCORSHeadersCaptured(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.WriteHeader(200)
	}))
	defer srv.Close()
	c := NewClient(Options{Policy: policyWith(srv.URL, true), Timeout: 3 * time.Second}, nil)
	resp, err := c.Get(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Headers.Get("Access-Control-Allow-Origin") != "*" {
		t.Error("CORS header not captured")
	}
}

func TestTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
		w.WriteHeader(200)
	}))
	defer srv.Close()
	c := NewClient(Options{Policy: policyWith(srv.URL, true), Timeout: 300 * time.Millisecond}, nil)
	start := time.Now()
	_, err := c.Get(context.Background(), srv.URL)
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if time.Since(start) > time.Second {
		t.Error("timeout did not fire in time")
	}
}

func TestContextCancel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
		w.WriteHeader(200)
	}))
	defer srv.Close()
	c := NewClient(Options{Policy: policyWith(srv.URL, true), Timeout: 5 * time.Second}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(200 * time.Millisecond); cancel() }()
	if _, err := c.Get(ctx, srv.URL); err == nil {
		t.Fatal("expected context cancellation error")
	}
}

// Defensive-only invariant: mutating methods never reach the network.
func TestMutatingMethodsNeverSent(t *testing.T) {
	var hits []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits = append(hits, r.Method)
		w.WriteHeader(200)
	}))
	defer srv.Close()
	c := NewClient(Options{Policy: policyWith(srv.URL, true), Timeout: 3 * time.Second}, nil)
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE", "TRACE", "CONNECT", "post", " delete ", "PROPFIND", ""} {
		_, err := c.Do(context.Background(), m, srv.URL+"/x", nil, nil)
		if err == nil || !IsPolicyError(err) {
			t.Fatalf("method %q: expected PolicyError, got %v", m, err)
		}
	}
	if len(hits) != 0 {
		t.Fatalf("server received mutating requests: %v", hits)
	}
	for _, m := range []string{"GET", "HEAD", "OPTIONS", "get"} {
		if _, err := c.Do(context.Background(), m, srv.URL+"/x", nil, nil); err != nil {
			t.Fatalf("safe method %q rejected: %v", m, err)
		}
	}
	if len(hits) != 4 {
		t.Fatalf("expected 4 safe requests, got %v", hits)
	}
}

func TestIsSafeMethod(t *testing.T) {
	for m, want := range map[string]bool{"GET": true, "head": true, "OPTIONS": true, "POST": false, "DELETE": false, "": false} {
		if IsSafeMethod(m) != want {
			t.Errorf("IsSafeMethod(%q) = %v, want %v", m, !want, want)
		}
	}
}

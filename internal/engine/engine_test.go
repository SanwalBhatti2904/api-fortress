package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/SanwalBhatti2904/api-fortress/internal/authz"
	"github.com/SanwalBhatti2904/api-fortress/internal/storage"
	"github.com/SanwalBhatti2904/api-fortress/internal/types"
)

// fixtureAPI is a small in-test API mirroring the standalone mockapi server.
type fixtureAPI struct {
	hitCount map[string]int
}

func (f *fixtureAPI) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/public", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.24.0")
		w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/api/private", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.Header().Set("WWW-Authenticate", "Bearer")
			w.WriteHeader(401)
			w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		w.Write([]byte(`{"id":"abc"}`))
	})
	mux.HandleFunc("/api/ratelimited", func(w http.ResponseWriter, r *http.Request) {
		f.hitCount["rl"]++
		w.Header().Set("RateLimit-Limit", "3")
		if f.hitCount["rl"] > 3 {
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(429)
			w.Write([]byte(`{"error":"slow down"}`))
			return
		}
		w.Write([]byte(`{"ok":true}`))
	})
	return mux
}

func setupEngine(t *testing.T) (*storage.Store, *Engine, *types.Project, *httptest.Server) {
	t.Helper()
	fx := &fixtureAPI{hitCount: map[string]int{}}
	srv := httptest.NewServer(fx.handler())
	t.Cleanup(srv.Close)

	store, err := storage.Open(t.TempDir() + "/engine.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })

	eng := New(store, nil, nil)

	// project + authorized target
	p := &types.Project{Name: "Engine Test", Environment: types.EnvDevelopment}
	store.CreateProject(p)
	u := parseURL(srv.URL)
	store.AddTarget(&storage.Target{ProjectID: p.ID, Host: u})

	// endpoints
	store.UpsertEndpoint(&types.Endpoint{ProjectID: p.ID, Host: u, Scheme: "http", Method: "GET", Path: "/api/public", AuthType: types.AuthNone, Status: "pending", Source: "manual"})
	store.UpsertEndpoint(&types.Endpoint{ProjectID: p.ID, Host: u, Scheme: "http", Method: "GET", Path: "/api/private", AuthType: types.AuthBearer, Status: "pending", Source: "manual"})
	store.UpsertEndpoint(&types.Endpoint{ProjectID: p.ID, Host: u, Scheme: "http", Method: "GET", Path: "/api/ratelimited", AuthType: types.AuthNone, Status: "pending", Source: "manual"})

	return store, eng, p, srv
}

func policyForTarget(srvURL string, private bool) *authz.Policy {
	p := authz.DefaultPolicy()
	p.AllowPrivateNetworks = private
	p.AddHost(parseURL(srvURL))
	return p
}

func TestActiveAssessmentEndToEnd(t *testing.T) {
	store, eng, p, srv := setupEngine(t)

	a := &types.Assessment{ProjectID: p.ID, Mode: "active", Status: "running"}
	if err := store.CreateAssessment(a); err != nil {
		t.Fatal(err)
	}
	cfg := Config{ProjectID: p.ID, Mode: ModeActive, Settings: types.AppSettings{
		MaxConcurrency: 2, RequestTimeoutSec: 5, MaxRequestsPerRun: 100, ReqDelayMs: 0, RateProbeCount: 3, VerifyTLS: true,
	}}
	if err := eng.Start(a, cfg, policyForTarget(srv.URL, true)); err != nil {
		t.Fatal(err)
	}

	// wait for completion
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		got, _ := store.GetAssessment(a.ID)
		if got.Status != "running" {
			a = got
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if a.Status != "completed" {
		t.Fatalf("status = %s (err: %s)", a.Status, a.Error)
	}
	if a.Targets != 3 {
		t.Errorf("targets = %d", a.Targets)
	}
	if a.Requests == 0 {
		t.Error("active mode must send requests")
	}

	findings, _ := store.ListFindings(storage.FindingFilter{AssessmentID: a.ID, Limit: 200})
	if len(findings) == 0 {
		t.Fatal("expected findings")
	}
	byCheck := map[string]bool{}
	for _, f := range findings {
		byCheck[f.CheckID] = true
		if f.AssessmentID != a.ID {
			t.Errorf("finding %d has wrong assessment id", f.ID)
		}
	}
	// fixture guarantees: public endpoint has version disclosure + no headers
	if !byCheck["DISC-001"] {
		t.Error("server disclosure check did not fire")
	}
	if !byCheck["HDR-001"] {
		t.Error("security headers check did not fire")
	}
	// private endpoint: AUTH-002 fires on the 401 (Bearer challenge present → ok;
	// without credentials we got 401 so AUTH-001 must NOT fire)
	for _, f := range findings {
		if f.CheckID == "AUTH-001" {
			t.Error("AUTH-001 must not fire when the endpoint returns 401 without credentials")
		}
	}
	// rate limited endpoint: probe must stop at 429
	rlFired := false
	for _, f := range findings {
		if f.CheckID == "RATE-001" {
			rlFired = true
		}
	}
	if !rlFired {
		t.Error("rate limit check did not fire")
	}

	// endpoints updated
	eps, _ := store.ListEndpoints(p.ID)
	for _, e := range eps {
		if e.Status != "tested" {
			t.Errorf("endpoint %s status = %s", e.Path, e.Status)
		}
		if e.LastTested == nil {
			t.Errorf("endpoint %s last_tested not set", e.Path)
		}
	}
}

func TestPassiveAssessmentSendsNoRequests(t *testing.T) {
	contacted := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		contacted = true
		w.WriteHeader(200)
	}))
	defer srv.Close()

	store, err := storage.Open(t.TempDir() + "/passive.db")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	p := &types.Project{Name: "Passive", Environment: types.EnvStaging}
	store.CreateProject(p)
	u := parseURL(srv.URL)
	store.AddTarget(&storage.Target{ProjectID: p.ID, Host: u})
	store.UpsertEndpoint(&types.Endpoint{ProjectID: p.ID, Host: u, Scheme: "http", Method: "GET", Path: "/x", AuthType: types.AuthNone, Status: "pending", Source: "manual"})

	eng := New(store, nil, nil)
	a := &types.Assessment{ProjectID: p.ID, Mode: "passive", Status: "running"}
	store.CreateAssessment(a)
	cfg := Config{ProjectID: p.ID, Mode: ModePassive, Settings: types.DefaultSettings()}
	if err := eng.Start(a, cfg, policyForTarget(srv.URL, true)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		got, _ := store.GetAssessment(a.ID)
		if got.Status != "running" {
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	final, _ := store.GetAssessment(a.ID)
	if final.Status != "completed" {
		t.Fatalf("status = %s", final.Status)
	}
	if final.Requests != 0 {
		t.Errorf("passive mode must not send requests, sent %d", final.Requests)
	}
	if contacted {
		t.Error("passive mode contacted the target!")
	}
}

func TestCancellation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		w.WriteHeader(200)
	}))
	defer srv.Close()
	store, _ := storage.Open(t.TempDir() + "/cancel.db")
	defer store.Close()
	p := &types.Project{Name: "Cancel", Environment: types.EnvDevelopment}
	store.CreateProject(p)
	u := parseURL(srv.URL)
	store.AddTarget(&storage.Target{ProjectID: p.ID, Host: u})
	for i := 0; i < 6; i++ {
		store.UpsertEndpoint(&types.Endpoint{ProjectID: p.ID, Host: u, Scheme: "http", Method: "GET", Path: "/slow", AuthType: types.AuthNone, Status: "pending", Source: "manual"})
	}
	eng := New(store, nil, nil)
	a := &types.Assessment{ProjectID: p.ID, Mode: "active", Status: "running"}
	store.CreateAssessment(a)
	cfg := Config{ProjectID: p.ID, Mode: ModeActive, Settings: types.AppSettings{MaxConcurrency: 1, RequestTimeoutSec: 10, MaxRequestsPerRun: 50, ReqDelayMs: 50, RateProbeCount: 0, VerifyTLS: true}}
	if err := eng.Start(a, cfg, policyForTarget(srv.URL, true)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if !eng.Cancel(a.ID) {
		t.Fatal("cancel should return true while running")
	}
	// note: a second cancel racing with goroutine cleanup is an acceptable
	// idempotent no-op, so no assertion here.
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		got, _ := store.GetAssessment(a.ID)
		if got.Status != "running" {
			a = got
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if a.Status != "cancelled" {
		t.Errorf("status = %s, want cancelled", a.Status)
	}
}

func TestPolicyBlocksOutOfScopeDuringAssessment(t *testing.T) {
	// endpoints exist for a host that is NOT authorized
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("out-of-scope server must not be contacted")
		w.WriteHeader(200)
	}))
	defer srv.Close()
	store, _ := storage.Open(t.TempDir() + "/scope.db")
	defer store.Close()
	p := &types.Project{Name: "Scope", Environment: types.EnvProduction}
	store.CreateProject(p)
	u := parseURL(srv.URL)
	// NOTE: no target authorized for this host
	store.UpsertEndpoint(&types.Endpoint{ProjectID: p.ID, Host: u, Scheme: "http", Method: "GET", Path: "/x", AuthType: types.AuthNone, Status: "pending", Source: "manual"})

	eng := New(store, nil, nil)
	a := &types.Assessment{ProjectID: p.ID, Mode: "active", Status: "running"}
	store.CreateAssessment(a)
	cfg := Config{ProjectID: p.ID, Mode: ModeActive, Settings: types.AppSettings{MaxConcurrency: 2, RequestTimeoutSec: 5, MaxRequestsPerRun: 20, ReqDelayMs: 0, RateProbeCount: 2, VerifyTLS: true}}
	// empty policy (no hosts allowed) — private allowed so only scope blocks
	pol := authz.DefaultPolicy()
	pol.AllowPrivateNetworks = true
	if err := eng.Start(a, cfg, pol); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		got, _ := store.GetAssessment(a.ID)
		if got.Status != "running" {
			a = got
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if a.Status != "completed" {
		t.Fatalf("status = %s", a.Status)
	}
	findings, _ := store.ListFindings(storage.FindingFilter{AssessmentID: a.ID, Limit: 100})
	found := false
	for _, f := range findings {
		if f.CheckID == "SCOPE-001" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected SCOPE-001 finding for blocked request, got %d findings", len(findings))
	}
}

func TestBuildURLScheme(t *testing.T) {
	cases := []struct {
		ep   types.Endpoint
		want string
	}{
		{types.Endpoint{Host: "a.test", Path: "/x"}, "https://a.test/x"},
		{types.Endpoint{Host: "a.test", Scheme: "http", Path: "/x"}, "http://a.test/x"},
		{types.Endpoint{Host: "a.test:8080", Scheme: "http", Path: "x"}, "http://a.test:8080/x"},
		{types.Endpoint{Host: "https://a.test", Path: "/x"}, "https://a.test/x"},
		{types.Endpoint{Host: "", Path: "/x"}, ""},
	}
	for _, c := range cases {
		got, err := buildURL(c.ep)
		if c.want == "" {
			if err == nil {
				t.Errorf("expected error for %+v", c.ep)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("buildURL(%+v) = %q %v, want %q", c.ep, got, err, c.want)
		}
	}
}

func TestBasicEncode(t *testing.T) {
	// verify against the stdlib
	got := basicEncode("user:pass")
	want := "dXNlcjpwYXNz"
	if got != want {
		t.Errorf("basicEncode = %q, want %q", got, want)
	}
}

func TestSelectEndpointsSubset(t *testing.T) {
	store, eng, p, _ := setupEngine(t)
	eps, _ := store.ListEndpoints(p.ID)
	if len(eps) < 3 {
		t.Fatal("setup error")
	}
	cfg := Config{ProjectID: p.ID, EndpointIDs: []int64{eps[0].ID}}
	got, err := eng.selectEndpoints(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != eps[0].ID {
		t.Errorf("subset = %+v", got)
	}
	_ = context.Background
}

func parseURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return u.Host
}

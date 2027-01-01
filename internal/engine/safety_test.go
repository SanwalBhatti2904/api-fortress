package engine

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SanwalBhatti2904/api-fortress/internal/storage"
	"github.com/SanwalBhatti2904/api-fortress/internal/types"
)

func activeCfg(p *types.Project) Config {
	return Config{ProjectID: p.ID, Mode: ModeActive, Settings: types.AppSettings{
		MaxConcurrency: 2, RequestTimeoutSec: 5, MaxRequestsPerRun: 200, ReqDelayMs: 0, RateProbeCount: 3, VerifyTLS: true,
	}}
}

// runAssessment starts an assessment and waits for it to finish.
func runAssessment(t *testing.T, store *storage.Store, eng *Engine, p *types.Project, srvURL string, cfg Config) *types.Assessment {
	t.Helper()
	a := &types.Assessment{ProjectID: p.ID, Mode: string(cfg.Mode), Status: "running"}
	if err := store.CreateAssessment(a); err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(a, cfg, policyForTarget(srvURL, true)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		got, _ := store.GetAssessment(a.ID)
		if got.Status != "running" {
			return got
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("assessment did not finish")
	return nil
}

// Defensive-only invariant at engine level: documented POST/PUT/PATCH/DELETE
// operations are never executed against the target.
func TestMutatingEndpointsNeverExecuted(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	store, eng, p, _ := setupEngine(t)
	host := parseURL(srv.URL)
	store.AddTarget(&storage.Target{ProjectID: p.ID, Host: host})
	for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE"} {
		store.UpsertEndpoint(&types.Endpoint{ProjectID: p.ID, Host: host, Scheme: "http", Method: m, Path: "/items/{id}", AuthType: types.AuthBearer, Status: "pending", Source: "openapi"})
	}
	a := runAssessment(t, store, eng, p, srv.URL, activeCfg(p))
	if a.Status != "completed" {
		t.Fatalf("status %s (%s)", a.Status, a.Error)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, s := range seen {
		m := strings.Fields(s)[0]
		if m != "GET" && m != "OPTIONS" && m != "HEAD" {
			t.Fatalf("server received a mutating request: %q (all: %v)", s, seen)
		}
		if strings.Contains(s, "%7B") || strings.Contains(s, "{") {
			t.Errorf("path template was sent unresolved: %q", s)
		}
	}
	if len(seen) == 0 {
		t.Fatal("expected GET/OPTIONS traffic")
	}
	findings, _ := store.ListFindings(storage.FindingFilter{AssessmentID: a.ID, Limit: 500})
	skipped := 0
	for _, f := range findings {
		if f.CheckID == "SCOPE-002" {
			skipped++
			if f.Severity != types.SeverityInfo {
				t.Errorf("SCOPE-002 must be info, got %s", f.Severity)
			}
		}
	}
	if skipped != 4 {
		t.Errorf("expected 4 SCOPE-002 findings (POST/PUT/PATCH/DELETE), got %d", skipped)
	}
}

func TestStatusCodesRecordedAndCharted(t *testing.T) {
	store, eng, p, srv := setupEngine(t)
	a := runAssessment(t, store, eng, p, srv.URL, activeCfg(p))
	if a.Status != "completed" {
		t.Fatalf("status %s", a.Status)
	}
	eps, _ := store.ListEndpoints(p.ID)
	got := map[string]int{}
	for _, e := range eps {
		got[e.Path] = e.LastStatusCode
	}
	// No credentials are configured in this fixture, so /api/private answers 401.
	if got["/api/public"] != 200 || got["/api/private"] != 401 || got["/api/ratelimited"] != 200 {
		t.Fatalf("unexpected last_status_code values: %v", got)
	}
	st, err := store.DashboardStats()
	if err != nil {
		t.Fatal(err)
	}
	if st.HTTPStatusDist["2xx"] != 2 || st.HTTPStatusDist["4xx"] != 1 || st.HTTPStatusDist["none"] != 0 {
		t.Fatalf("http_status_dist = %v", st.HTTPStatusDist)
	}
}

func TestBuildURLPathParams(t *testing.T) {
	ep := types.Endpoint{Host: "h:1", Scheme: "http", Path: "/a/{id}/b/{other_id}"}
	got, _ := buildURL(ep)
	if got != "http://h:1/a/1/b/1" {
		t.Fatalf("got %s", got)
	}
}

// Regression (v1.0 hard-coded 120 requests/host): a large single-host inventory
// must be assessed in full, not silently truncated.
func TestLargeSingleHostInventoryNotTruncated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"ok":true}`)) }))
	defer srv.Close()
	store, eng, _, _ := setupEngine(t)
	p := &types.Project{Name: "bulk", Environment: "development"}
	if err := store.CreateProject(p); err != nil {
		t.Fatal(err)
	}
	host := parseURL(srv.URL)
	store.AddTarget(&storage.Target{ProjectID: p.ID, Host: host})
	const n = 80
	for i := 0; i < n; i++ {
		store.UpsertEndpoint(&types.Endpoint{ProjectID: p.ID, Host: host, Scheme: "http", Method: "GET", Path: "/bulk/" + string(rune('a'+i%26)) + string(rune('a'+i/26)), AuthType: types.AuthNone, Status: "pending", Source: "openapi"})
	}
	a := runAssessment(t, store, eng, p, srv.URL, activeCfg(p))
	if a.Status != "completed" || a.Error != "" {
		t.Fatalf("status=%s error=%q", a.Status, a.Error)
	}
	if a.Requests <= 120 {
		t.Fatalf("only %d requests sent: per-host budget truncated the run", a.Requests)
	}
	eps, _ := store.ListEndpoints(p.ID)
	for _, e := range eps {
		if e.Status != "tested" || e.LastStatusCode != 200 {
			t.Fatalf("endpoint %s not fully assessed: status=%s code=%d", e.Path, e.Status, e.LastStatusCode)
		}
	}
}

// When the budget really is exhausted the operator must be told.
func TestBudgetExhaustionIsReported(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer srv.Close()
	store, eng, _, _ := setupEngine(t)
	p := &types.Project{Name: "tight", Environment: "development"}
	if err := store.CreateProject(p); err != nil {
		t.Fatal(err)
	}
	host := parseURL(srv.URL)
	store.AddTarget(&storage.Target{ProjectID: p.ID, Host: host})
	for i := 0; i < 10; i++ {
		store.UpsertEndpoint(&types.Endpoint{ProjectID: p.ID, Host: host, Scheme: "http", Method: "GET", Path: "/e/" + string(rune('a'+i)), AuthType: types.AuthBearer, Status: "pending", Source: "openapi"})
	}
	cfg := activeCfg(p)
	cfg.Settings.MaxRequestsPerRun = 1
	cfg.Settings.RateProbeCount = 0
	// total budget = 1 + 10*(2+0) = 21 < the 30 requests (primary + no-auth + OPTIONS) this run needs
	cfg.Settings.MaxConcurrency = 1
	a := runAssessment(t, store, eng, p, srv.URL, cfg)
	if !strings.Contains(a.Error, "budget") {
		t.Fatalf("expected a budget warning in a.Error, got %q (requests=%d)", a.Error, a.Requests)
	}
}

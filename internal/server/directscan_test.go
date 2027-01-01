package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SanwalBhatti2904/api-fortress/internal/analyzer"
	"github.com/SanwalBhatti2904/api-fortress/internal/authz"
	"github.com/SanwalBhatti2904/api-fortress/internal/engine"
	"github.com/SanwalBhatti2904/api-fortress/internal/secrets"
	"github.com/SanwalBhatti2904/api-fortress/internal/storage"
	"github.com/SanwalBhatti2904/api-fortress/internal/sysconfig"
)

// newModeServer builds a server like newTestServer but with sys.config applied.
func newModeServer(t *testing.T, cfg sysconfig.Config) (*httptest.Server, *storage.Store) {
	t.Helper()
	store, err := storage.Open(t.TempDir() + "/server.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	vault, err := secrets.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := New(store, vault, engine.New(store, vault, nil), analyzer.New(""), t.TempDir(), t.TempDir())
	srv.SetLocalTest(cfg)
	ts := httptest.NewServer(srv.Routes())
	t.Cleanup(ts.Close)
	return ts, store
}

func localServer(t *testing.T) (*httptest.Server, *storage.Store) {
	return newModeServer(t, sysconfig.Config{LocalTestMode: true})
}

// recorder is a loopback upstream that records every request it receives.
type recorder struct {
	*httptest.Server
	mu   sync.Mutex
	hits []string
}

func newRecorder(t *testing.T, h http.HandlerFunc) *recorder {
	t.Helper()
	r := &recorder{}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.hits = append(r.hits, req.Method+" "+req.URL.Path)
		r.mu.Unlock()
		if h != nil {
			h(w, req)
			return
		}
		w.Header().Set("Server", "nginx/1.24.0")
		w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *recorder) methods() map[string]int {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := map[string]int{}
	for _, h := range r.hits {
		m[strings.Fields(h)[0]]++
	}
	return m
}

func waitDone(t *testing.T, base string, id int64) map[string]any {
	t.Helper()
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		_, a := do(t, "GET", fmt.Sprintf("%s/api/assessments/%d", base, id), nil)
		if a["status"] != "running" {
			return a
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("assessment did not finish")
	return nil
}

func startDirect(t *testing.T, base string, body map[string]any) (int, map[string]any) {
	t.Helper()
	res, m := do(t, "POST", base+"/api/direct-scan", body)
	return res.StatusCode, m
}

func assessmentID(t *testing.T, m map[string]any) int64 {
	t.Helper()
	a, ok := m["assessment"].(map[string]any)
	if !ok {
		t.Fatalf("no assessment in response: %v", m)
	}
	return int64(a["id"].(float64))
}

func TestDirectScanRoutesDoNotExistWhenModeOff(t *testing.T) {
	ts, store := newTestServer(t) // default: local test mode OFF
	for _, c := range []struct{ m, p string }{{"POST", "/api/direct-scan"}, {"GET", "/api/direct-scan/status"}} {
		res, _ := send(t, c.m, ts.URL+c.p, map[string]any{"url": "http://127.0.0.1:1"}, nil, "")
		if res.StatusCode != 404 {
			t.Errorf("%s %s must not exist when local test mode is off, got %d", c.m, c.p, res.StatusCode)
		}
	}
	_, meta := do(t, "GET", ts.URL+"/api/meta", nil)
	if meta["local_test_mode"] != false || meta["direct_scan_only_ui"] != false {
		t.Errorf("meta must report the mode off: %v", meta)
	}
	if ps, _ := store.ListProjects(); len(ps) != 0 {
		t.Errorf("no project may be created: %v", ps)
	}
}

func TestDirectScanMetaWhenOn(t *testing.T) {
	ts, _ := localServer(t)
	_, meta := do(t, "GET", ts.URL+"/api/meta", nil)
	if meta["local_test_mode"] != true || meta["direct_scan_only_ui"] != true {
		t.Fatalf("meta: %v", meta)
	}
	f := false
	ts2, _ := newModeServer(t, sysconfig.Config{LocalTestMode: true, DirectScanOnlyUI: &f})
	_, meta = do(t, "GET", ts2.URL+"/api/meta", nil)
	if meta["local_test_mode"] != true || meta["direct_scan_only_ui"] != false {
		t.Fatalf("direct_scan_only_ui=false must be honoured: %v", meta)
	}
	_, st := do(t, "GET", ts.URL+"/api/direct-scan/status", nil)
	if st["enabled"] != true {
		t.Fatalf("status: %v", st)
	}
}

// The core safety property: nothing but loopback addresses can be scanned.
func TestDirectScanRejectsEveryNonLoopbackTarget(t *testing.T) {
	ts, store := localServer(t)
	bad := []string{
		"http://example.com", "example.com:80", "http://8.8.8.8", "http://10.0.0.5:8080", "http://192.168.1.1",
		"http://172.16.0.9", "http://169.254.169.254/latest/meta-data", "http://[fe80::1]/", "http://0.0.0.0:80", "http://[::]:80",
		"http://127.0.0.1.evil.com", "http://localhost.evil.com", "http://sub.localhost", "http://127.0.0.1@evil.com/",
		"http://user:pw@127.0.0.1:80", "http://2130706433", "http://0x7f.0.0.1", "http://017700000001",
		"ftp://127.0.0.1", "file:///etc/passwd", "gopher://127.0.0.1", "javascript:alert(1)", "", "   ", "http://", "http://:80",
		"http://127.0.0.1:99999", "http://127.0.0.1:0", "http://127.0.0.1:abc",
	}
	for _, target := range bad {
		code, body := startDirect(t, ts.URL, map[string]any{"url": target, "mode": "active"})
		if code != 403 {
			t.Errorf("target %q: status %d, want 403 (%v)", target, code, body)
		}
	}
	if ps, _ := store.ListProjects(); len(ps) != 0 {
		t.Errorf("rejected scans must not create projects: %v", ps)
	}
}

func TestDirectScanInputValidation(t *testing.T) {
	ts, _ := localServer(t)
	many := make([]string, 201)
	for i := range many {
		many[i] = fmt.Sprintf("/p%d", i)
	}
	for name, c := range map[string]struct {
		body map[string]any
		want int
	}{
		"bad mode":      {map[string]any{"url": "http://127.0.0.1:1", "mode": "yolo"}, 400},
		"space in path": {map[string]any{"url": "http://127.0.0.1:1", "paths": []string{"/a b"}}, 400},
		"fragment path": {map[string]any{"url": "http://127.0.0.1:1", "paths": []string{"/a#b"}}, 400},
		"too many":      {map[string]any{"url": "http://127.0.0.1:1", "paths": many}, 400},
		"bad spec":      {map[string]any{"url": "http://127.0.0.1:1", "spec": "{not json"}, 422},
		"empty spec ops": {map[string]any{"url": "http://127.0.0.1:1",
			"spec": `{"openapi":"3.0.0","info":{"title":"x","version":"1"},"paths":{}}`}, 400},
	} {
		if code, body := startDirect(t, ts.URL, c.body); code != c.want {
			t.Errorf("%s: status %d, want %d (%v)", name, code, c.want, body)
		}
	}
	if res, _ := send(t, "POST", ts.URL+"/api/direct-scan", nil, nil, ""); res.StatusCode != 400 {
		t.Errorf("empty body status %d", res.StatusCode)
	}
}

func TestDirectScanActiveNeedsNoConfirmationAndSendsOnlySafeMethods(t *testing.T) {
	up := newRecorder(t, nil)
	ts, store := localServer(t)

	spec := `{"openapi":"3.0.0","info":{"title":"t","version":"1"},
	  "servers":[{"url":"https://evil.example"}],
	  "paths":{"/items/{id}":{"get":{"responses":{"200":{"description":"ok"}}},
	     "post":{"responses":{"200":{"description":"ok"}}},"delete":{"responses":{"200":{"description":"ok"}}}}}}`
	code, m := startDirect(t, ts.URL, map[string]any{"url": up.URL, "mode": "active", "spec": spec, "paths": []string{"/health"}})
	if code != 202 {
		t.Fatalf("status %d: %v", code, m)
	}
	a := waitDone(t, ts.URL, assessmentID(t, m))
	if a["status"] != "completed" || a["requests"].(float64) < 3 {
		t.Fatalf("assessment: %v", a)
	}
	for method, n := range up.methods() {
		if method != "GET" && method != "OPTIONS" && method != "HEAD" {
			t.Fatalf("upstream received %d %s request(s): only GET/HEAD/OPTIONS may be sent", n, method)
		}
	}
	if up.methods()["GET"] == 0 {
		t.Fatal("expected GET traffic")
	}
	// audit trail
	if !strings.Contains(a["config"].(string), `"local_test":true`) {
		t.Errorf("assessment config must record local_test: %v", a["config"])
	}
	// the spec's own servers[] must never become a scan target
	proj, _ := store.ListProjects()
	if len(proj) != 1 || proj[0].Name != LocalTestProjectName {
		t.Fatalf("projects: %+v", proj)
	}
	eps, _ := store.ListEndpoints(proj[0].ID)
	for _, e := range eps {
		if strings.Contains(e.Host, "evil.example") {
			t.Fatalf("endpoint on a spec-declared host was created: %+v", e)
		}
	}
	findings, _ := store.ListFindings(storage.FindingFilter{AssessmentID: int64(a["id"].(float64)), Limit: 500})
	scope2 := 0
	for _, f := range findings {
		if f.CheckID == "SCOPE-002" {
			scope2++
		}
	}
	if scope2 != 2 {
		t.Errorf("POST and DELETE must be reported as not executed (SCOPE-002), got %d", scope2)
	}
	// global settings untouched: private networks are NOT enabled application-wide
	_, set := do(t, "GET", ts.URL+"/api/settings", nil)
	if set["allow_private_networks"] != false {
		t.Errorf("a direct scan must not change global settings: %v", set)
	}
}

func TestDirectScanReusesProjectAndTarget(t *testing.T) {
	up := newRecorder(t, nil)
	ts, store := localServer(t)
	for i := 0; i < 2; i++ {
		code, m := startDirect(t, ts.URL, map[string]any{"url": up.URL + "/ping", "mode": "passive"})
		if code != 202 {
			t.Fatalf("scan %d: %d %v", i, code, m)
		}
		waitDone(t, ts.URL, assessmentID(t, m))
	}
	ps, _ := store.ListProjects()
	if len(ps) != 1 {
		t.Fatalf("expected one shared Local Test project, got %d", len(ps))
	}
	if ts2, _ := store.ListTargets(ps[0].ID); len(ts2) != 1 {
		t.Fatalf("expected one authorized loopback target, got %d", len(ts2))
	}
	// the URL path is used when no paths are given
	eps, _ := store.ListEndpoints(ps[0].ID)
	if len(eps) != 1 || eps[0].Path != "/ping" {
		t.Fatalf("endpoints: %+v", eps)
	}
	runs, _ := store.ListAssessments(ps[0].ID, 50)
	if len(runs) != 2 {
		t.Fatalf("expected 2 assessments, got %d", len(runs))
	}
}

func TestDirectScanPassiveSendsNoRequests(t *testing.T) {
	up := newRecorder(t, nil)
	ts, _ := localServer(t)
	code, m := startDirect(t, ts.URL, map[string]any{"url": up.URL, "paths": []string{"/a", "/b"}})
	if code != 202 || m["mode"] != "passive" {
		t.Fatalf("default mode must be passive: %d %v", code, m)
	}
	a := waitDone(t, ts.URL, assessmentID(t, m))
	if a["status"] != "completed" || a["requests"].(float64) != 0 {
		t.Fatalf("assessment: %v", a)
	}
	if len(up.hits) != 0 {
		t.Fatalf("passive mode must not touch the target: %v", up.hits)
	}
}

// A scan of one loopback service must never be steered to another host or port.
func TestDirectScanRedirectToOtherLoopbackServiceIsBlocked(t *testing.T) {
	secret := newRecorder(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("TOP-SECRET")) })
	up := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, secret.URL+"/secret", http.StatusFound)
	})
	ts, _ := localServer(t)
	code, m := startDirect(t, ts.URL, map[string]any{"url": up.URL, "mode": "active", "paths": []string{"/r"}})
	if code != 202 {
		t.Fatalf("%d %v", code, m)
	}
	waitDone(t, ts.URL, assessmentID(t, m))
	if len(secret.hits) != 0 {
		t.Fatalf("the redirect target (another port) was contacted: %v", secret.hits)
	}
}

func TestDirectScanKeepsOriginAndHostGuards(t *testing.T) {
	up := newRecorder(t, nil)
	ts, store := localServer(t)
	body := map[string]any{"url": up.URL, "mode": "active"}
	if res, _ := send(t, "POST", ts.URL+"/api/direct-scan", body, map[string]string{"Origin": "http://evil.example"}, ""); res.StatusCode != 403 {
		t.Errorf("cross-origin direct scan status %d, want 403", res.StatusCode)
	}
	if res, _ := send(t, "POST", ts.URL+"/api/direct-scan", body, nil, "evil.example:8421"); res.StatusCode != 403 {
		t.Errorf("rebinding Host status %d, want 403", res.StatusCode)
	}
	if res, _ := send(t, "POST", ts.URL+"/api/direct-scan", body, map[string]string{"Sec-Fetch-Site": "cross-site"}, ""); res.StatusCode != 403 {
		t.Errorf("cross-site fetch status %d, want 403", res.StatusCode)
	}
	if len(up.hits) != 0 {
		t.Errorf("blocked requests must not reach the upstream: %v", up.hits)
	}
	if ps, _ := store.ListProjects(); len(ps) != 0 {
		t.Errorf("blocked requests must not create projects")
	}
}

// Local test mode relaxes ONLY direct scans; the normal API keeps its rules.
func TestLocalTestModeDoesNotRelaxNormalFlow(t *testing.T) {
	ts, _ := localServer(t)
	_, p := do(t, "POST", ts.URL+"/api/projects", map[string]string{"name": "Normal", "environment": "development"})
	id := itoa(int64(p["id"].(float64)))
	res, _ := do(t, "POST", ts.URL+"/api/projects/"+id+"/assessments", map[string]any{"mode": "active"})
	if res.StatusCode != 403 {
		t.Errorf("normal active assessment must still require confirm:true, got %d", res.StatusCode)
	}
	res, _ = do(t, "POST", ts.URL+"/api/projects/"+id+"/endpoints", map[string]string{"host": "169.254.169.254", "method": "GET", "path": "/"})
	if res.StatusCode != 403 {
		t.Errorf("metadata host must stay rejected in the normal flow, got %d", res.StatusCode)
	}
	res, _ = do(t, "POST", ts.URL+"/api/projects/"+id+"/endpoints", map[string]string{"host": "127.0.0.1:9", "method": "GET", "path": "/"})
	if res.StatusCode != 403 {
		t.Errorf("loopback host still needs authorization in the normal flow, got %d", res.StatusCode)
	}
}

func TestParseDirectTarget(t *testing.T) {
	type want struct{ scheme, host, path string }
	ok := map[string]want{
		"127.0.0.1:9319":                {"http", "127.0.0.1:9319", ""},
		"http://localhost:3000":         {"http", "localhost:3000", ""},
		"https://127.0.0.1:8443/api/v1": {"https", "127.0.0.1:8443", "/api/v1"},
		"  HTTP://LocalHost:80/ ":       {"http", "localhost:80", ""},
		"http://[::1]:8080/x":           {"http", "[::1]:8080", "/x"},
		"http://127.5.5.5":              {"http", "127.5.5.5", ""},
	}
	for in, w := range ok {
		s, h, p, err := parseDirectTarget(in)
		if err != nil || s != w.scheme || h != w.host || p != w.path {
			t.Errorf("parseDirectTarget(%q) = %q %q %q %v, want %+v", in, s, h, p, err, w)
		}
	}
	// the host we hand to the policy must actually validate for every accepted form
	for in := range ok {
		s, h, _, _ := parseDirectTarget(in)
		pol := authz.DefaultPolicy()
		pol.AllowPrivateNetworks = true
		pol.AddHost(h)
		if res := pol.ValidateURL(s + "://" + h + "/"); !res.Allowed {
			t.Errorf("policy rejects its own validated host %q: %s", h, res.Reason)
		}
		if res := pol.ValidateURL(s + "://169.254.169.254/"); res.Allowed {
			t.Errorf("metadata address must stay blocked for policy built from %q", in)
		}
		if res := pol.ValidateURL(s + "://10.1.2.3/"); res.Allowed {
			t.Errorf("unrelated private address must stay unauthorized for policy built from %q", in)
		}
	}
}

var _ = json.Marshal

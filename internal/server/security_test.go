package server

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/SanwalBhatti2904/api-fortress/internal/storage"
	"github.com/SanwalBhatti2904/api-fortress/internal/types"
)

// send issues a request with fully controlled Host/Origin/Referer/Sec-Fetch-Site.
func send(t *testing.T, method, url string, body any, hdr map[string]string, host string) (*http.Response, []byte) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		json.NewEncoder(&buf).Encode(body)
	}
	req, err := http.NewRequest(method, url, &buf)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	if host != "" {
		req.Host = host
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b := new(bytes.Buffer)
	b.ReadFrom(res.Body)
	res.Body.Close()
	return res, b.Bytes()
}

func projectCount(t *testing.T, ts string) int {
	t.Helper()
	_, raw := send(t, "GET", ts+"/api/projects", nil, nil, "")
	var ps []any
	json.Unmarshal(raw, &ps)
	return len(ps)
}

func TestOriginAndHostGuard(t *testing.T) {
	ts, _ := newTestServer(t)
	self := ts.URL // http://127.0.0.1:PORT
	cases := []struct {
		name   string
		method string
		hdr    map[string]string
		host   string
		want   int
	}{
		{"curl-style POST without Origin is allowed", "POST", nil, "", 201},
		{"same-origin POST allowed", "POST", map[string]string{"Origin": self}, "", 201},
		{"evil origin blocked", "POST", map[string]string{"Origin": "http://evil.example"}, "", 403},
		{"other localhost port blocked", "POST", map[string]string{"Origin": "http://localhost:3000"}, "", 403},
		{"null origin blocked", "POST", map[string]string{"Origin": "null"}, "", 403},
		{"https lookalike origin blocked", "POST", map[string]string{"Origin": "https://127.0.0.1.evil.example"}, "", 403},
		{"evil Referer without Origin blocked", "POST", map[string]string{"Referer": "http://evil.example/page"}, "", 403},
		{"same-origin Referer allowed", "POST", map[string]string{"Referer": self + "/#/settings"}, "", 201},
		{"Sec-Fetch-Site cross-site blocked", "POST", map[string]string{"Sec-Fetch-Site": "cross-site"}, "", 403},
		{"Sec-Fetch-Site same-origin allowed", "POST", map[string]string{"Sec-Fetch-Site": "same-origin"}, "", 201},
		{"DNS rebinding GET blocked", "GET", nil, "evil.example:8421", 403},
		{"DNS rebinding POST with matching evil origin blocked", "POST", map[string]string{"Origin": "http://evil.example:8421"}, "evil.example:8421", 403},
		{"localhost Host header allowed", "GET", nil, "localhost:8421", 200},
		{"IPv6 loopback Host header allowed", "GET", nil, "[::1]:8421", 200},
	}
	for _, c := range cases {
		before := projectCount(t, self)
		var body any
		if c.method == "POST" {
			body = map[string]string{"name": "p-" + c.name, "environment": "development"}
		}
		res, raw := send(t, c.method, self+"/api/"+map[bool]string{true: "projects", false: "health"}[c.method == "POST"], body, c.hdr, c.host)
		if res.StatusCode != c.want {
			t.Errorf("%s: status %d, want %d (%s)", c.name, res.StatusCode, c.want, raw)
		}
		if c.want == 403 {
			if after := projectCount(t, self); after != before {
				t.Errorf("%s: blocked request still created a project", c.name)
			}
		}
	}
}

func TestOriginGuardProtectsPutAndDelete(t *testing.T) {
	ts, _ := newTestServer(t)
	_, p := do(t, "POST", ts.URL+"/api/projects", map[string]string{"name": "keep", "environment": "development"})
	id := itoa(int64(p["id"].(float64)))
	evil := map[string]string{"Origin": "http://evil.example"}
	if res, _ := send(t, "DELETE", ts.URL+"/api/projects/"+id, nil, evil, ""); res.StatusCode != 403 {
		t.Errorf("cross-origin DELETE status %d", res.StatusCode)
	}
	if res, _ := send(t, "PUT", ts.URL+"/api/settings", map[string]any{"allow_private_networks": true}, evil, ""); res.StatusCode != 403 {
		t.Errorf("cross-origin PUT status %d", res.StatusCode)
	}
	if res, _ := send(t, "POST", ts.URL+"/api/settings/purge", map[string]any{"confirm": true}, evil, ""); res.StatusCode != 403 {
		t.Errorf("cross-origin purge status %d", res.StatusCode)
	}
	if res, _ := send(t, "GET", ts.URL+"/api/projects/"+id, nil, nil, ""); res.StatusCode != 200 {
		t.Errorf("project must survive blocked DELETE, got %d", res.StatusCode)
	}
	if st := do2(t, ts.URL+"/api/settings"); st["allow_private_networks"] != false {
		t.Errorf("blocked PUT changed settings: %v", st)
	}
}

func do2(t *testing.T, url string) map[string]any {
	t.Helper()
	_, m := do(t, "GET", url, nil)
	return m
}

func TestCSPAndSecurityHeaders(t *testing.T) {
	ts, _ := newTestServer(t)
	res, _ := send(t, "GET", ts.URL+"/api/health", nil, nil, "")
	csp := res.Header.Get("Content-Security-Policy")
	for _, must := range []string{"default-src 'self'", "script-src 'self'", "object-src 'none'", "frame-ancestors 'none'", "connect-src 'self'", "base-uri 'none'"} {
		if !strings.Contains(csp, must) {
			t.Errorf("CSP missing %q: %s", must, csp)
		}
	}
	scriptSrc := csp[strings.Index(csp, "script-src"):]
	scriptSrc = scriptSrc[:strings.Index(scriptSrc, ";")]
	if strings.Contains(scriptSrc, "unsafe") || strings.Contains(csp, "http://") || strings.Contains(csp, "https://") || strings.Contains(csp, " *") {
		t.Errorf("CSP must not allow inline/eval scripts or remote origins: %s", csp)
	}
	for h, want := range map[string]string{"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"} {
		if res.Header.Get(h) != want {
			t.Errorf("%s = %q", h, res.Header.Get(h))
		}
	}
}

// Regression: v1.0 reset omitted booleans, so a partial PUT disabled TLS verification.
func TestSettingsPartialUpdatePreservesOtherFields(t *testing.T) {
	ts, _ := newTestServer(t)
	before := do2(t, ts.URL+"/api/settings")
	if before["verify_tls"] != true {
		t.Fatalf("default verify_tls must be true: %v", before)
	}
	res, after := do(t, "PUT", ts.URL+"/api/settings", map[string]any{"allow_private_networks": true})
	if res.StatusCode != 200 {
		t.Fatalf("status %d", res.StatusCode)
	}
	if after["verify_tls"] != true || after["request_delay_ms"] != before["request_delay_ms"] || after["rate_probe_count"] != before["rate_probe_count"] {
		t.Fatalf("partial update clobbered other settings: before=%v after=%v", before, after)
	}
	if after["allow_private_networks"] != true {
		t.Fatal("requested field not applied")
	}
	// persisted
	if got := do2(t, ts.URL+"/api/settings"); got["verify_tls"] != true || got["allow_private_networks"] != true {
		t.Fatalf("not persisted: %v", got)
	}
	// explicit false still works
	_, after = do(t, "PUT", ts.URL+"/api/settings", map[string]any{"verify_tls": false})
	if after["verify_tls"] != false || after["allow_private_networks"] != true {
		t.Fatalf("explicit false: %v", after)
	}
	// validation
	for _, bad := range []map[string]any{{"theme": "neon"}, {"max_concurrency": 99}, {"request_delay_ms": -5}, {"default_mode": "yolo"}} {
		if res, _ := do(t, "PUT", ts.URL+"/api/settings", bad); res.StatusCode != 400 {
			t.Errorf("%v should be rejected, got %d", bad, res.StatusCode)
		}
	}
}

func TestProjectScopedAccess(t *testing.T) {
	ts, store := newTestServer(t)
	mk := func(name string) string {
		_, p := do(t, "POST", ts.URL+"/api/projects", map[string]string{"name": name, "environment": "development"})
		return itoa(int64(p["id"].(float64)))
	}
	a, b := mk("A"), mk("B")
	// B owns a target, an endpoint and a credential
	_, tgt := do(t, "POST", ts.URL+"/api/projects/"+b+"/targets", map[string]string{"host": "b.example.test"})
	tid := itoa(int64(tgt["id"].(float64)))
	_, ep := do(t, "POST", ts.URL+"/api/projects/"+b+"/endpoints", map[string]string{"host": "b.example.test", "method": "GET", "path": "/x"})
	eid := itoa(int64(ep["id"].(float64)))
	do(t, "POST", ts.URL+"/api/vault/passphrase", map[string]string{"passphrase": "long-enough-pass"})
	_, sec := do(t, "POST", ts.URL+"/api/projects/"+b+"/secrets", map[string]string{"name": "t", "kind": "bearer", "value": "tok-123456789"})
	sid := itoa(int64(sec["id"].(float64)))

	// A cannot delete B's resources
	for _, path := range []string{"/targets/" + tid, "/endpoints/" + eid, "/secrets/" + sid} {
		if res, _ := do(t, "DELETE", ts.URL+"/api/projects/"+a+path, nil); res.StatusCode != 404 {
			t.Errorf("DELETE /projects/A%s = %d, want 404", path, res.StatusCode)
		}
	}
	if res, body := do(t, "POST", ts.URL+"/api/projects/"+a+"/endpoints/delete", map[string]any{"ids": []int64{int64(ep["id"].(float64))}}); res.StatusCode != 200 || body["deleted"] != float64(0) {
		t.Errorf("bulk delete across projects: %d %v", res.StatusCode, body)
	}
	if ts2, _ := store.ListTargets(parseID(b)); len(ts2) != 1 {
		t.Error("B's target was deleted through project A")
	}
	if eps, _ := store.ListEndpoints(parseID(b)); len(eps) != 1 {
		t.Error("B's endpoint was deleted through project A")
	}
	if refs, _ := store.ListSecretRefs(parseID(b)); len(refs) != 1 {
		t.Error("B's credential was deleted through project A")
	}
	// the owner can
	if res, _ := do(t, "DELETE", ts.URL+"/api/projects/"+b+"/targets/"+tid, nil); res.StatusCode != 200 {
		t.Errorf("owner delete target = %d", res.StatusCode)
	}
	if res, body := do(t, "POST", ts.URL+"/api/projects/"+b+"/endpoints/delete", map[string]any{"ids": []int64{int64(ep["id"].(float64)), 999999}}); res.StatusCode != 200 || body["deleted"] != float64(1) {
		t.Errorf("owner bulk delete: %d %v", res.StatusCode, body)
	}

	// unknown project => 404 on every nested route
	for _, r := range []struct{ m, p string }{
		{"GET", "/targets"}, {"POST", "/targets"}, {"GET", "/endpoints"}, {"POST", "/endpoints"},
		{"POST", "/endpoints/import"}, {"GET", "/assessments"}, {"POST", "/assessments"},
		{"GET", "/secrets"}, {"POST", "/secrets"}, {"DELETE", "/targets/1"}, {"DELETE", "/endpoints/1"}, {"DELETE", "/secrets/1"},
	} {
		if res, _ := do(t, r.m, ts.URL+"/api/projects/99999"+r.p, map[string]string{"host": "x"}); res.StatusCode != 404 {
			t.Errorf("%s /projects/99999%s = %d, want 404", r.m, r.p, res.StatusCode)
		}
	}
}

func parseID(s string) int64 {
	var n int64
	for _, c := range s {
		n = n*10 + int64(c-'0')
	}
	return n
}

func TestEndpointPaginationSortAndFilter(t *testing.T) {
	ts, store := newTestServer(t)
	_, p := do(t, "POST", ts.URL+"/api/projects", map[string]string{"name": "Big", "environment": "development"})
	id := itoa(int64(p["id"].(float64)))
	pid := parseID(id)
	for i := 0; i < 25; i++ {
		m := "GET"
		if i%5 == 0 {
			m = "POST"
		}
		path := "/api/v1/items/" + string(rune('a'+i))
		if i == 3 {
			path = "/api/100%_done"
		}
		store.UpsertEndpoint(&types.Endpoint{ProjectID: pid, Host: "h.test", Scheme: "https", Method: m, Path: path, AuthType: types.AuthNone, Status: "pending", Source: "manual"})
	}
	// compatibility: no paging params => plain array + X-Total-Count
	res, raw := send(t, "GET", ts.URL+"/api/projects/"+id+"/endpoints", nil, nil, "")
	var arr []map[string]any
	if err := json.Unmarshal(raw, &arr); err != nil || len(arr) != 25 || res.Header.Get("X-Total-Count") != "25" {
		t.Fatalf("legacy shape broken: err=%v len=%d total=%s", err, len(arr), res.Header.Get("X-Total-Count"))
	}
	// paged
	_, raw = send(t, "GET", ts.URL+"/api/projects/"+id+"/endpoints?limit=10&offset=20", nil, nil, "")
	var pg struct {
		Endpoints []map[string]any `json:"endpoints"`
		Total     int              `json:"total"`
		Limit     int              `json:"limit"`
		Offset    int              `json:"offset"`
	}
	json.Unmarshal(raw, &pg)
	if len(pg.Endpoints) != 5 || pg.Total != 25 || pg.Limit != 10 || pg.Offset != 20 {
		t.Fatalf("page 3: %+v", pg)
	}
	// filter by method (total reflects the filter, not the page)
	_, raw = send(t, "GET", ts.URL+"/api/projects/"+id+"/endpoints?limit=2&method=post", nil, nil, "")
	json.Unmarshal(raw, &pg)
	if pg.Total != 5 || len(pg.Endpoints) != 2 {
		t.Fatalf("method filter: %+v", pg)
	}
	// LIKE wildcards in q are literal
	_, raw = send(t, "GET", ts.URL+"/api/projects/"+id+"/endpoints?limit=50&q=100%25_", nil, nil, "")
	json.Unmarshal(raw, &pg)
	if pg.Total != 1 {
		t.Fatalf("literal %%_ search matched %d rows", pg.Total)
	}
	// sort desc by path, then validate order; unknown sort column falls back safely
	_, raw = send(t, "GET", ts.URL+"/api/projects/"+id+"/endpoints?limit=3&sort=path&dir=desc", nil, nil, "")
	json.Unmarshal(raw, &pg)
	if len(pg.Endpoints) != 3 || pg.Endpoints[0]["path"].(string) < pg.Endpoints[1]["path"].(string) {
		t.Fatalf("desc sort wrong: %+v", pg.Endpoints)
	}
	if res, _ := send(t, "GET", ts.URL+"/api/projects/"+id+"/endpoints?limit=3&sort=path%3BDROP%20TABLE%20endpoints", nil, nil, ""); res.StatusCode != 200 {
		t.Errorf("hostile sort param must be ignored, got %d", res.StatusCode)
	}
	// limit is capped
	_, raw = send(t, "GET", ts.URL+"/api/projects/"+id+"/endpoints?limit=999999", nil, nil, "")
	json.Unmarshal(raw, &pg)
	if pg.Limit != 1000 {
		t.Errorf("limit cap = %d", pg.Limit)
	}
}

func TestAddEndpointScheme(t *testing.T) {
	ts, _ := newTestServer(t)
	_, p := do(t, "POST", ts.URL+"/api/projects", map[string]string{"name": "S", "environment": "development"})
	id := itoa(int64(p["id"].(float64)))
	do(t, "PUT", ts.URL+"/api/settings", map[string]any{"allow_private_networks": true})
	do(t, "POST", ts.URL+"/api/projects/"+id+"/targets", map[string]string{"host": "127.0.0.1:9319"})
	res, ep := do(t, "POST", ts.URL+"/api/projects/"+id+"/endpoints", map[string]string{"host": "127.0.0.1:9319", "method": "GET", "path": "/a", "scheme": "http"})
	if res.StatusCode != 201 || ep["scheme"] != "http" {
		t.Fatalf("http scheme: %d %v", res.StatusCode, ep)
	}
	_, ep = do(t, "POST", ts.URL+"/api/projects/"+id+"/endpoints", map[string]string{"host": "127.0.0.1:9319", "method": "GET", "path": "/b"})
	if ep["scheme"] != "https" {
		t.Errorf("default scheme must be https, got %v", ep["scheme"])
	}
	if res, _ := do(t, "POST", ts.URL+"/api/projects/"+id+"/endpoints", map[string]string{"host": "127.0.0.1:9319", "method": "GET", "path": "/c", "scheme": "ftp"}); res.StatusCode != 400 {
		t.Errorf("ftp scheme must be rejected, got %d", res.StatusCode)
	}
}

func TestCSVExport(t *testing.T) {
	ts, store := newTestServer(t)
	_, p := do(t, "POST", ts.URL+"/api/projects", map[string]string{"name": "CSV", "environment": "development"})
	pid := parseID(itoa(int64(p["id"].(float64))))
	a := &types.Assessment{ProjectID: pid, Mode: "active", Status: "completed"}
	store.CreateAssessment(a)
	mkf := func(sev types.Severity, title, ev string) {
		if err := store.AddFinding(&types.Finding{CheckID: "T-1", Title: title, Severity: sev, Confidence: types.ConfidenceConfirmed, Category: "headers",
			ProjectID: pid, AssessmentID: a.ID, EndpointLabel: "GET /x on h", Evidence: ev, Explanation: "e", Remediation: "r", Observations: "confirmed"}); err != nil {
			t.Fatal(err)
		}
	}
	mkf(types.SeverityHigh, "=HYPERLINK(\"http://evil\")", "comma, \"quote\" and\nnewline Bearer eyJhbGciOiJIUzI1NiJ9.abcdefghij.klmnopqrst")
	mkf(types.SeverityLow, "+SUM(1,2)", "ok")
	mkf(types.SeverityLow, "@cmd", "ok")
	mkf(types.SeverityInfo, "plain", "ok")

	res, raw := send(t, "GET", ts.URL+"/api/findings/export.csv?assessment_id="+itoa(a.ID), nil, nil, "")
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/csv") || !strings.Contains(res.Header.Get("Content-Disposition"), "attachment") {
		t.Fatalf("headers: %d %v", res.StatusCode, res.Header)
	}
	rows, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil {
		t.Fatalf("output is not valid CSV: %v\n%s", err, raw)
	}
	if len(rows) != 5 || rows[0][0] != "id" || rows[0][3] != "check_id" {
		t.Fatalf("expected header+4 rows, got %d: %v", len(rows), rows[0])
	}
	for _, r := range rows[1:] {
		for _, cell := range r {
			if cell != "" && strings.ContainsRune("=+-@", rune(cell[0])) {
				t.Errorf("unneutralised formula cell: %q", cell)
			}
		}
	}
	if !strings.Contains(string(raw), "'=HYPERLINK") {
		t.Error("formula-injection title should be apostrophe-prefixed")
	}
	if strings.Contains(string(raw), "eyJhbGciOiJIUzI1NiJ9.abcdefghij") {
		t.Error("bearer token leaked into CSV")
	}
	// filter
	_, raw = send(t, "GET", ts.URL+"/api/findings/export.csv?assessment_id="+itoa(a.ID)+"&severity=low", nil, nil, "")
	rows, _ = csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if len(rows) != 3 {
		t.Errorf("severity=low expected 2 data rows, got %d", len(rows)-1)
	}
	if res, _ := send(t, "GET", ts.URL+"/api/findings/export.csv?project_id=abc", nil, nil, ""); res.StatusCode != 400 {
		t.Errorf("bad project_id status %d", res.StatusCode)
	}
}

var _ = storage.ErrNotFound

// Empty collections must serialise as [] (never null): the dashboard calls .length on them.
func TestEmptyListsAreArraysNotNull(t *testing.T) {
	ts, _ := newTestServer(t)
	_, p := do(t, "POST", ts.URL+"/api/projects", map[string]string{"name": "Empty", "environment": "development"})
	id := itoa(int64(p["id"].(float64)))
	for _, path := range []string{"/targets", "/endpoints", "/assessments", "/secrets"} {
		_, raw := send(t, "GET", ts.URL+"/api/projects/"+id+path, nil, nil, "")
		if strings.TrimSpace(string(raw)) != "[]" {
			t.Errorf("GET %s on an empty project = %s, want []", path, raw)
		}
	}
}

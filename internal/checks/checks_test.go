package checks

import (
	"net/http"
	"strings"
	"testing"

	"github.com/SanwalBhatti2904/api-fortress/internal/httpclient"
	"github.com/SanwalBhatti2904/api-fortress/internal/types"
)

func baseInput() Input {
	return Input{
		Endpoint: types.Endpoint{ID: 1, ProjectID: 1, Method: "GET", Path: "/v1/x", Host: "t.example", AuthType: types.AuthBearer},
		URL:      "https://t.example/v1/x",
		Settings: types.DefaultSettings(),
	}
}

func resp(status int, headers map[string]string, body string) *httpclient.Response {
	h := http.Header{}
	for k, v := range headers {
		h.Set(k, v)
	}
	return &httpclient.Response{StatusCode: status, Status: "x", Headers: h, Body: []byte(body), URL: "https://t.example/v1/x"}
}

func runCheck(t *testing.T, c Check, in Input) []types.Finding {
	t.Helper()
	var out []types.Finding
	c.Run(in, &out)
	return out
}

func find(t *testing.T, fs []types.Finding, id string) *types.Finding {
	t.Helper()
	for i := range fs {
		if fs[i].CheckID == id {
			return &fs[i]
		}
	}
	return nil
}

func TestHTTPSCheckFiresOnHTTP(t *testing.T) {
	in := baseInput()
	in.URL = "http://t.example/v1/x"
	in.Resp = resp(200, nil, "{}")
	fs := runCheck(t, httpsCheck{}, in)
	f := find(t, fs, "HTTPS-001")
	if f == nil || f.Severity != types.SeverityHigh {
		t.Fatalf("expected high HTTPS finding, got %+v", fs)
	}
	if !strings.Contains(f.Remediation, "HTTPS") {
		t.Error("remediation must mention HTTPS")
	}
}

func TestSecurityHeadersCheck(t *testing.T) {
	in := baseInput()
	in.Resp = resp(200, map[string]string{"Content-Type": "application/json"}, `{}`)
	fs := runCheck(t, securityHeadersCheck{}, in)
	if find(t, fs, "HDR-001") == nil {
		t.Fatal("missing headers should be flagged")
	}
	// all headers present -> no finding
	in.Resp = resp(200, map[string]string{
		"Strict-Transport-Security": "max-age=31536000",
		"X-Content-Type-Options":    "nosniff",
		"X-Frame-Options":           "DENY",
		"Content-Security-Policy":   "default-src 'none'",
		"Cache-Control":             "no-store",
	}, `{}`)
	if fs := runCheck(t, securityHeadersCheck{}, in); len(fs) != 0 {
		t.Errorf("complete headers should not flag, got %+v", fs)
	}
}

func TestCORSWildcardWithCredentials(t *testing.T) {
	in := baseInput()
	in.Resp = resp(200, map[string]string{
		"Access-Control-Allow-Origin":      "*",
		"Access-Control-Allow-Credentials": "true",
	}, `{}`)
	fs := runCheck(t, corsCheck{}, in)
	f := find(t, fs, "CORS-001")
	if f == nil || f.Severity != types.SeverityHigh {
		t.Fatalf("expected high CORS finding, got %+v", fs)
	}
	// wildcard without credentials: info only
	in.Resp = resp(200, map[string]string{"Access-Control-Allow-Origin": "*"}, `{}`)
	fs = runCheck(t, corsCheck{}, in)
	f = find(t, fs, "CORS-001")
	if f == nil || f.Severity != types.SeverityInfo {
		t.Errorf("wildcard without credentials should be info, got %+v", f)
	}
}

func TestCookieAttributes(t *testing.T) {
	in := baseInput()
	in.Resp = resp(200, map[string]string{
		"Set-Cookie": "session=abc123; Path=/",
	}, `{}`)
	fs := runCheck(t, cookieCheck{}, in)
	f := find(t, fs, "COOKIE-001")
	if f == nil {
		t.Fatal("weak cookie must be flagged")
	}
	if !strings.Contains(f.Evidence, "Secure") {
		t.Error("evidence should list missing Secure")
	}
	// strong cookie passes
	in.Resp = resp(200, map[string]string{
		"Set-Cookie": "session=abc123; Path=/; Secure; HttpOnly; SameSite=Lax",
	}, `{}`)
	if fs := runCheck(t, cookieCheck{}, in); len(fs) != 0 {
		t.Errorf("strong cookie should not flag, got %+v", fs)
	}
}

func TestServerVersionDisclosure(t *testing.T) {
	in := baseInput()
	in.Resp = resp(200, map[string]string{"Server": "nginx/1.24.0", "X-Powered-By": "Express"}, `{}`)
	fs := runCheck(t, serverInfoCheck{}, in)
	f := find(t, fs, "DISC-001")
	if f == nil {
		t.Fatal("version disclosure must be flagged")
	}
	if !strings.Contains(f.Evidence, "nginx/1.24.0") {
		t.Error("evidence should contain the banner")
	}
	// versionless server header is fine
	in.Resp = resp(200, map[string]string{"Server": "cloudflare"}, `{}`)
	if fs := runCheck(t, serverInfoCheck{}, in); len(fs) != 0 {
		t.Errorf("versionless banner should not flag: %+v", fs)
	}
}

func TestErrorExposure(t *testing.T) {
	in := baseInput()
	in.Resp = resp(500, map[string]string{}, "Traceback (most recent call last):\n  File \"/app/x.py\", line 1\nError")
	fs := runCheck(t, errorExposureCheck{}, in)
	f := find(t, fs, "DISC-002")
	if f == nil || f.Severity != types.SeverityMedium {
		t.Fatalf("expected medium disclosure finding, got %+v", fs)
	}
	if !strings.Contains(f.Evidence, "Traceback") {
		t.Error("evidence should include the excerpt")
	}
	// clean error body passes
	in.Resp = resp(500, map[string]string{}, `{"error":"internal"}`)
	if fs := runCheck(t, errorExposureCheck{}, in); len(fs) != 0 {
		t.Errorf("clean error should not flag: %+v", fs)
	}
}

func TestAuthMissing(t *testing.T) {
	in := baseInput()
	in.Resp = resp(200, nil, `{"data":1}`)
	in.NoAuthResp = resp(200, nil, `{"data":1}`) // 2xx without credentials!
	fs := runCheck(t, authMissingCheck{}, in)
	f := find(t, fs, "AUTH-001")
	if f == nil || f.Severity != types.SeverityCritical {
		t.Fatalf("expected critical AUTH-001, got %+v", fs)
	}
	// 401 without credentials: no finding
	in.NoAuthResp = resp(401, nil, `{"error":"no"}`)
	fs = runCheck(t, authMissingCheck{}, in)
	if find(t, fs, "AUTH-001") != nil {
		t.Error("401 must not produce AUTH-001")
	}
}

func TestJWTInspection(t *testing.T) {
	in := baseInput()
	// alg=none
	in.JWTHeader = map[string]any{"alg": "none"}
	in.JWTPayload = map[string]any{"sub": "x"}
	fs := runCheck(t, jwtCheck{}, in)
	f := find(t, fs, "AUTH-003")
	if f == nil || f.Severity != types.SeverityCritical {
		t.Fatalf("alg none must be critical: %+v", fs)
	}
	// no exp
	in.JWTHeader = map[string]any{"alg": "HS256"}
	in.JWTPayload = map[string]any{"sub": "x"}
	fs = runCheck(t, jwtCheck{}, in)
	f = find(t, fs, "AUTH-003")
	if f == nil || f.Severity != types.SeverityHigh {
		t.Fatalf("missing exp must be high: %+v", fs)
	}
	// excessive lifetime (90 days)
	in.JWTPayload = map[string]any{"sub": "x", "iat": 1000000.0, "exp": 1000000.0 + 90*24*3600}
	fs = runCheck(t, jwtCheck{}, in)
	f = find(t, fs, "AUTH-003")
	if f == nil || f.Severity != types.SeverityMedium {
		t.Fatalf("90-day token must be medium: %+v", fs)
	}
	// healthy token (1 hour)
	in.JWTPayload = map[string]any{"sub": "x", "iat": 1000000.0, "exp": 1000000.0 + 3600}
	if fs := runCheck(t, jwtCheck{}, in); len(fs) != 0 {
		t.Errorf("healthy token should not flag: %+v", fs)
	}
}

func TestDecodeJWT(t *testing.T) {
	// header {"alg":"HS256","typ":"JWT"} payload {"sub":"u","exp":9999999999}
	token := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1IiwiZXhwIjo5OTk5OTk5OTk5fQ.sig"
	h, p, err := DecodeJWT(token)
	if err != nil {
		t.Fatal(err)
	}
	if h["alg"] != "HS256" || p["sub"] != "u" {
		t.Errorf("decoded = %v %v", h, p)
	}
	if _, _, err := DecodeJWT("not-a-jwt"); err == nil {
		t.Error("garbage must error")
	}
}

func TestRateLimitCheck(t *testing.T) {
	in := baseInput()
	// no rate headers at all -> medium potential finding
	in.Resp = resp(200, nil, `{}`)
	fs := runCheck(t, rateLimitCheck{}, in)
	f := find(t, fs, "RATE-001")
	if f == nil || f.Severity != types.SeverityMedium || f.Confidence != types.ConfidencePotential {
		t.Fatalf("no-headers should be medium/potential: %+v", f)
	}
	// headers present + probe hit the limit -> informational, confirmed
	in.Resp = resp(200, map[string]string{"RateLimit-Limit": "5"}, `{}`)
	in.RateProbe = &RateProbeResult{RequestsSent: 5, Limited: true, StatusBarred: 429, RetryAfterSec: 10, RateLimitHeaders: map[string]string{"RateLimit-Limit": "5"}}
	fs = runCheck(t, rateLimitCheck{}, in)
	f = find(t, fs, "RATE-001")
	if f == nil || f.Severity != types.SeverityInfo || f.Confidence != types.ConfidenceConfirmed {
		t.Fatalf("active limiter should be info/confirmed: %+v", f)
	}
	if !strings.Contains(f.Evidence, "Retry-After: 10s") {
		t.Error("evidence should mention Retry-After")
	}
}

func TestSchemaCheck(t *testing.T) {
	in := baseInput()
	in.Schema = map[string]any{
		"type": "object", "required": []any{"id"}, "additionalProperties": false,
		"properties": map[string]any{
			"id":    map[string]any{"type": "integer"},
			"total": map[string]any{"type": "number"},
		},
	}
	// mismatched type + unexpected field
	in.Resp = resp(200, nil, `{"id":"str","total":9.5,"secret_field":"x"}`)
	fs := runCheck(t, schemaCheck{}, in)
	f := find(t, fs, "SCHEMA-001")
	if f == nil {
		t.Fatal("schema mismatch must be flagged")
	}
	if !strings.Contains(f.Evidence, "documented integer, observed string") || !strings.Contains(f.Evidence, "not documented") {
		t.Errorf("evidence should list both diffs: %s", f.Evidence)
	}
	// conforming response passes
	in.Resp = resp(200, nil, `{"id":7,"total":1.5}`)
	if fs := runCheck(t, schemaCheck{}, in); len(fs) != 0 {
		t.Errorf("conforming response should not flag: %+v", fs)
	}
}

func TestMethodConfigCheck(t *testing.T) {
	in := baseInput()
	in.OptionsResp = &httpclient.Response{StatusCode: 204, Headers: http.Header{
		"Allow": []string{"GET, POST, TRACE"},
	}, URL: "https://t.example/v1/x"}
	fs := runCheck(t, methodConfigCheck{}, in)
	f := find(t, fs, "METHOD-001")
	if f == nil || f.Severity != types.SeverityMedium {
		t.Fatalf("TRACE must be medium: %+v", fs)
	}
	if !strings.Contains(f.Evidence, "TRACE") {
		t.Error("evidence should name TRACE")
	}
}

func TestContentTypeCheck(t *testing.T) {
	in := baseInput()
	in.Resp = resp(200, map[string]string{"Content-Type": "text/html"}, `{"ok":true}`)
	fs := runCheck(t, contentTypeCheck{}, in)
	f := find(t, fs, "HDR-002")
	if f == nil {
		t.Fatal("JSON with text/html must flag")
	}
	in.Resp = resp(200, nil, `{"ok":true}`) // no content-type at all
	fs = runCheck(t, contentTypeCheck{}, in)
	if find(t, fs, "HDR-002") == nil {
		t.Error("missing content-type must flag")
	}
}

func TestAllRegistryChecksHaveMeta(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range Registry {
		if c.ID() == "" || c.Title() == "" || c.Category() == "" {
			t.Errorf("check %T missing metadata", c)
		}
		if seen[c.ID()] {
			t.Errorf("duplicate check id %s", c.ID())
		}
		seen[c.ID()] = true
	}
	want := []string{"HTTPS-001", "TLS-001", "REDIRECT-001", "HDR-001", "HDR-002", "COOKIE-001",
		"DISC-001", "DISC-002", "DISC-003", "AUTH-001", "AUTH-002", "AUTH-003", "METHOD-001", "RATE-001", "CORS-001", "SCHEMA-001"}
	for _, id := range want {
		if !seen[id] {
			t.Errorf("check %s not registered", id)
		}
	}
}

func TestDiffSchemaRules(t *testing.T) {
	schema := map[string]any{
		"type":     "object",
		"required": []any{"a", "b"},
		"properties": map[string]any{
			"a": map[string]any{"type": "string"},
			"b": map[string]any{"type": "integer"},
			"c": map[string]any{"type": "array", "items": map[string]any{"type": "number"}},
		},
	}
	diffs := DiffSchema(schema, []byte(`{"a":1,"c":["x"]}`))
	kinds := map[string]int{}
	for _, d := range diffs {
		kinds[string(d.Kind)]++
	}
	if kinds["type-mismatch"] != 2 { // a: string vs integer, c[0]: number vs string
		t.Errorf("type mismatches = %v (%+v)", kinds, diffs)
	}
	if kinds["missing-field"] != 1 { // b required but absent
		t.Errorf("missing fields = %v", kinds)
	}
}

func TestSeverityAndObservationLabels(t *testing.T) {
	in := baseInput()
	in.URL = "http://t.example/v1/x"
	in.Resp = resp(200, nil, "{}")
	fs := runCheck(t, httpsCheck{}, in)
	if len(fs) != 1 {
		t.Fatal("one finding expected")
	}
	f := fs[0]
	for _, field := range []string{f.Evidence, f.Explanation, f.Reproduction, f.Remediation, f.EndpointLabel, f.Observations} {
		if strings.TrimSpace(field) == "" {
			t.Errorf("finding field empty: %+v", f)
		}
	}
	if f.Observations != "confirmed" {
		t.Errorf("observations = %s", f.Observations)
	}
}

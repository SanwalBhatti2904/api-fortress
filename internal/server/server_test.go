package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/SanwalBhatti2904/api-fortress/internal/analyzer"
	"github.com/SanwalBhatti2904/api-fortress/internal/engine"
	"github.com/SanwalBhatti2904/api-fortress/internal/secrets"
	"github.com/SanwalBhatti2904/api-fortress/internal/storage"
)

// newTestServer builds a server backed by a temp database and a mock upstream.
func newTestServer(t *testing.T) (*httptest.Server, *storage.Store) {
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
	eng := engine.New(store, vault, nil)
	srv := New(store, vault, eng, analyzer.New(""), t.TempDir(), t.TempDir())
	ts := httptest.NewServer(srv.Routes())
	t.Cleanup(ts.Close)
	return ts, store
}

func doRaw(t *testing.T, method, url string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	buf := new(bytes.Buffer)
	buf.ReadFrom(res.Body)
	res.Body.Close()
	return res, buf.Bytes()
}

func do(t *testing.T, method, url string, body any) (*http.Response, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req, err := http.NewRequest(method, url, &buf)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	json.NewDecoder(res.Body).Decode(&out)
	res.Body.Close()
	return res, out
}

func TestHealthAndMeta(t *testing.T) {
	ts, _ := newTestServer(t)
	res, body := do(t, "GET", ts.URL+"/api/health", nil)
	if res.StatusCode != 200 || body["status"] != "ok" {
		t.Errorf("health = %d %v", res.StatusCode, body)
	}
	res, body = do(t, "GET", ts.URL+"/api/meta", nil)
	if res.StatusCode != 200 || body["app"] != "API Fortress" {
		t.Errorf("meta = %d %v", res.StatusCode, body)
	}
	if body["rust_analyzer"] != false {
		t.Error("analyzer availability should be false without a binary")
	}
}

func TestProjectLifecycle(t *testing.T) {
	ts, _ := newTestServer(t)
	res, p := do(t, "POST", ts.URL+"/api/projects", map[string]string{"name": "Lifecycle", "environment": "production"})
	if res.StatusCode != 201 {
		t.Fatalf("create = %d %v", res.StatusCode, p)
	}
	id := int64(p["id"].(float64))
	// duplicate name rejected
	res, _ = do(t, "POST", ts.URL+"/api/projects", map[string]string{"name": "Lifecycle", "environment": "production"})
	if res.StatusCode != 400 {
		t.Errorf("duplicate name should 400, got %d", res.StatusCode)
	}
	// invalid environment rejected
	res, _ = do(t, "POST", ts.URL+"/api/projects", map[string]string{"name": "Other", "environment": "qa"})
	if res.StatusCode != 400 {
		t.Errorf("bad environment should 400, got %d", res.StatusCode)
	}
	// update
	res, _ = do(t, "PUT", ts.URL+"/api/projects/"+itoa(id), map[string]string{"description": "updated"})
	if res.StatusCode != 200 {
		t.Errorf("update = %d", res.StatusCode)
	}
	// list (array response)
	res, listRaw := doRaw(t, "GET", ts.URL+"/api/projects")
	if res.StatusCode != 200 {
		t.Errorf("list = %d", res.StatusCode)
	}
	var list []map[string]any
	json.Unmarshal(listRaw, &list)
	if len(list) != 1 {
		t.Errorf("projects = %s", listRaw)
	}
	// delete
	res, _ = do(t, "DELETE", ts.URL+"/api/projects/"+itoa(id), nil)
	if res.StatusCode != 200 {
		t.Errorf("delete = %d", res.StatusCode)
	}
}

func itoa(n int64) string {
	return strings.TrimSpace(strings.Replace(strings.Replace(json.Number(int64String(n)).String(), "\"", "", -1), " ", "", -1))
}

func int64String(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestTargetValidation(t *testing.T) {
	ts, _ := newTestServer(t)
	_, p := do(t, "POST", ts.URL+"/api/projects", map[string]string{"name": "Targets", "environment": "development"})
	id := itoa(int64(p["id"].(float64)))
	// URL in host field rejected
	res, body := do(t, "POST", ts.URL+"/api/projects/"+id+"/targets", map[string]string{"host": "http://evil.com/x"})
	if res.StatusCode != 400 {
		t.Errorf("URL host should 400, got %d %v", res.StatusCode, body)
	}
	// empty host rejected
	res, _ = do(t, "POST", ts.URL+"/api/projects/"+id+"/targets", map[string]string{"host": "  "})
	if res.StatusCode != 400 {
		t.Errorf("empty host should 400")
	}
	// good host
	res, _ = do(t, "POST", ts.URL+"/api/projects/"+id+"/targets", map[string]string{"host": "api.mine.example"})
	if res.StatusCode != 201 {
		t.Errorf("valid host should 201, got %d", res.StatusCode)
	}
}

const miniSpec = `{"openapi":"3.0.3","info":{"title":"Mini","version":"1.0"},"servers":[{"url":"https://api.mine.example"}],"paths":{"/a":{"get":{"security":[{"bearerAuth":[]}],"responses":{"200":{"description":"ok","content":{"application/json":{"schema":{"type":"object","required":["id"],"properties":{"id":{"type":"integer"}}}}}}}}}},"components":{"securitySchemes":{"bearerAuth":{"type":"http","scheme":"bearer"}}}}`

func TestOpenAPIImportFlow(t *testing.T) {
	ts, _ := newTestServer(t)
	_, p := do(t, "POST", ts.URL+"/api/projects", map[string]string{"name": "Import", "environment": "staging"})
	id := itoa(int64(p["id"].(float64)))
	// import without target authorization -> 403
	res, body := do(t, "POST", ts.URL+"/api/projects/"+id+"/endpoints/import", map[string]string{"spec": miniSpec})
	if res.StatusCode != 403 {
		t.Fatalf("unauthorized import should 403, got %d %v", res.StatusCode, body)
	}
	// authorize the host then import
	do(t, "POST", ts.URL+"/api/projects/"+id+"/targets", map[string]string{"host": "api.mine.example"})
	res, body = do(t, "POST", ts.URL+"/api/projects/"+id+"/endpoints/import", map[string]string{"spec": miniSpec})
	if res.StatusCode != 201 {
		t.Fatalf("import = %d %v", res.StatusCode, body)
	}
	if int(body["imported"].(float64)) != 1 {
		t.Errorf("imported = %v", body["imported"])
	}
	// endpoint exists with auth type derived from the spec
	res, epsRaw := doRaw(t, "GET", ts.URL+"/api/projects/"+id+"/endpoints")
	if res.StatusCode != 200 {
		t.Fatalf("endpoints = %d %s", res.StatusCode, epsRaw)
	}
	var eps []map[string]any
	json.Unmarshal(epsRaw, &eps)
	if len(eps) != 1 {
		t.Fatalf("endpoints = %s", epsRaw)
	}
	ep := eps[0]
	if ep["auth_type"] != "bearer" || ep["scheme"] != "https" {
		t.Errorf("endpoint = %v", ep)
	}
	if ep["schema"] == "" || ep["schema"] == nil {
		t.Error("schema should be attached")
	}
}

func TestOpenAPIImportNoHost(t *testing.T) {
	ts, _ := newTestServer(t)
	_, p := do(t, "POST", ts.URL+"/api/projects", map[string]string{"name": "NoHost", "environment": "development"})
	id := itoa(int64(p["id"].(float64)))
	spec := `{"openapi":"3.0.3","info":{"title":"X","version":"1"},"paths":{"/a":{"get":{"responses":{"200":{"description":"ok"}}}}}}`
	res, body := do(t, "POST", ts.URL+"/api/projects/"+id+"/endpoints/import", map[string]string{"spec": spec})
	if res.StatusCode != 422 {
		t.Fatalf("no host should 422, got %d %v", res.StatusCode, body)
	}
}

func TestValidateOpenAPIEndpoint(t *testing.T) {
	ts, _ := newTestServer(t)
	res, body := do(t, "POST", ts.URL+"/api/openapi/validate", map[string]string{"spec": miniSpec})
	if res.StatusCode != 200 || body["valid"] != true {
		t.Errorf("validate = %d %v", res.StatusCode, body)
	}
	if int(body["operations"].(float64)) != 1 {
		t.Errorf("operations = %v", body["operations"])
	}
	// invalid doc
	res, body = do(t, "POST", ts.URL+"/api/openapi/validate", map[string]string{"spec": `{"nope":1}`})
	if res.StatusCode != 422 || body["valid"] != false {
		t.Errorf("invalid doc should 422/false, got %d %v", res.StatusCode, body)
	}
}

func TestActiveAssessmentRequiresConfirmation(t *testing.T) {
	ts, _ := newTestServer(t)
	_, p := do(t, "POST", ts.URL+"/api/projects", map[string]string{"name": "Confirm", "environment": "development"})
	id := itoa(int64(p["id"].(float64)))
	do(t, "POST", ts.URL+"/api/projects/"+id+"/targets", map[string]string{"host": "api.mine.example"})
	do(t, "POST", ts.URL+"/api/projects/"+id+"/endpoints/import", map[string]string{"spec": miniSpec})
	res, body := do(t, "POST", ts.URL+"/api/projects/"+id+"/assessments", map[string]any{"mode": "active"})
	if res.StatusCode != 403 {
		t.Fatalf("active without confirm should 403, got %d %v", res.StatusCode, body)
	}
	if !strings.Contains(body["error"].(string), "confirmation") {
		t.Errorf("error should explain confirmation: %v", body["error"])
	}
}

func TestVaultEndpoints(t *testing.T) {
	ts, _ := newTestServer(t)
	_, p := do(t, "POST", ts.URL+"/api/projects", map[string]string{"name": "Vault", "environment": "development"})
	id := itoa(int64(p["id"].(float64)))
	// locked vault rejects secrets
	res, body := do(t, "POST", ts.URL+"/api/projects/"+id+"/secrets", map[string]string{"name": "t", "kind": "bearer", "value": "xyz"})
	if res.StatusCode != 423 {
		t.Fatalf("locked vault should 423, got %d %v", res.StatusCode, body)
	}
	// unlock with short passphrase fails
	res, _ = do(t, "POST", ts.URL+"/api/vault/passphrase", map[string]string{"passphrase": "short"})
	if res.StatusCode != 400 {
		t.Error("short passphrase should 400")
	}
	// unlock ok
	res, _ = do(t, "POST", ts.URL+"/api/vault/passphrase", map[string]string{"passphrase": "long-enough-pass"})
	if res.StatusCode != 200 {
		t.Error("passphrase should be accepted")
	}
	// store a secret
	res, body = do(t, "POST", ts.URL+"/api/projects/"+id+"/secrets", map[string]string{"name": "prod token", "kind": "bearer", "value": "eyJhbGciOiJIUzI1NiJ9.verysecret"})
	if res.StatusCode != 201 {
		t.Fatalf("secret store = %d %v", res.StatusCode, body)
	}
	// hint must be masked
	if h, _ := body["hint"].(string); !strings.Contains(h, "****") || strings.Contains(h, "verysecret") {
		t.Errorf("hint = %q", h)
	}
	// listing shows refs and hints only
	res, listRaw := doRaw(t, "GET", ts.URL+"/api/projects/"+id+"/secrets")
	if res.StatusCode != 200 {
		t.Fatalf("secrets list = %d", res.StatusCode)
	}
	var list []map[string]any
	json.Unmarshal(listRaw, &list)
	if len(list) != 1 {
		t.Fatalf("secrets list = %s", listRaw)
	}
	s0 := list[0]
	if _, hasValue := s0["value"]; hasValue {
		t.Error("listing must never include the value")
	}
	// wrong passphrase rejected on relock+retry
	do(t, "POST", ts.URL+"/api/vault/lock", nil)
	res, _ = do(t, "POST", ts.URL+"/api/vault/passphrase", map[string]string{"passphrase": "wrong-passphrase"})
	if res.StatusCode != 400 {
		t.Error("wrong passphrase must be rejected")
	}
}

func TestSettingsFlow(t *testing.T) {
	ts, _ := newTestServer(t)
	res, st := do(t, "GET", ts.URL+"/api/settings", nil)
	if res.StatusCode != 200 {
		t.Fatal("settings get failed")
	}
	if st["allow_private_networks"] != false {
		t.Error("private networks must default to off")
	}
	// update
	res, st = do(t, "PUT", ts.URL+"/api/settings", map[string]any{
		"max_concurrency": 8, "request_timeout_sec": 20, "allow_private_networks": true, "verify_tls": false,
	})
	if res.StatusCode != 200 || st["max_concurrency"] != float64(8) {
		t.Errorf("settings put = %d %v", res.StatusCode, st)
	}
	// values persist
	res, st = do(t, "GET", ts.URL+"/api/settings", nil)
	if st["allow_private_networks"] != true || st["verify_tls"] != false {
		t.Errorf("settings did not persist: %v", st)
	}
	// reset for other tests
	do(t, "PUT", ts.URL+"/api/settings", map[string]any{"allow_private_networks": false, "verify_tls": true})
}

func TestSecurityHeadersOnAPI(t *testing.T) {
	ts, _ := newTestServer(t)
	res, _ := do(t, "GET", ts.URL+"/api/health", nil)
	for _, h := range []string{"X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"} {
		if res.Header.Get(h) == "" {
			t.Errorf("missing security header %s", h)
		}
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Error("API responses should not be cached")
	}
}

func TestPurgeRequiresConfirmation(t *testing.T) {
	ts, _ := newTestServer(t)
	res, _ := do(t, "POST", ts.URL+"/api/settings/purge", map[string]any{})
	if res.StatusCode != 403 {
		t.Errorf("purge without confirm should 403, got %d", res.StatusCode)
	}
	res, _ = do(t, "POST", ts.URL+"/api/settings/purge", map[string]any{"confirm": true})
	if res.StatusCode != 200 {
		t.Errorf("purge with confirm = %d", res.StatusCode)
	}
	// everything gone
	res, listRaw := doRaw(t, "GET", ts.URL+"/api/projects")
	if res.StatusCode != 200 || strings.TrimSpace(string(listRaw)) != "null" && len(listRaw) > 4 {
		t.Errorf("projects after purge = %s", listRaw)
	}
}

func TestFindingsFilters(t *testing.T) {
	ts, _ := newTestServer(t)
	res, body := do(t, "GET", ts.URL+"/api/findings?severity=critical&limit=5", nil)
	if res.StatusCode != 200 {
		t.Fatalf("findings = %d %v", res.StatusCode, body)
	}
	if _, ok := body["total"]; !ok {
		t.Error("response must include total")
	}
	if _, ok := body["findings"]; !ok {
		t.Error("response must include findings array")
	}
	// invalid project id param is ignored gracefully
	res, _ = do(t, "GET", ts.URL+"/api/findings?project_id=notanumber", nil)
	if res.StatusCode != 200 {
		t.Errorf("invalid param should not fail, got %d", res.StatusCode)
	}
}

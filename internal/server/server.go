// Package server implements the local REST API and static file server.
package server

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/SanwalBhatti2904/api-fortress/internal/analyzer"
	"github.com/SanwalBhatti2904/api-fortress/internal/authz"
	"github.com/SanwalBhatti2904/api-fortress/internal/engine"
	"github.com/SanwalBhatti2904/api-fortress/internal/openapi"
	"github.com/SanwalBhatti2904/api-fortress/internal/redact"
	"github.com/SanwalBhatti2904/api-fortress/internal/reports"
	"github.com/SanwalBhatti2904/api-fortress/internal/secrets"
	"github.com/SanwalBhatti2904/api-fortress/internal/storage"
	"github.com/SanwalBhatti2904/api-fortress/internal/sysconfig"
	"github.com/SanwalBhatti2904/api-fortress/internal/types"
)

// Server bundles the application dependencies.
type Server struct {
	store   *storage.Store
	secrets *secrets.Store
	engine  *engine.Engine
	bridge  *analyzer.Bridge
	webDir  string
	dataDir string
	// allowedHost is the concrete non-loopback bind address, if any.
	allowedHost string
	// local test mode (sys.config.json): loopback-only direct scans, set once at startup
	localTest  bool
	directOnly bool
}

// New creates the server.
func New(store *storage.Store, sec *secrets.Store, eng *engine.Engine, bridge *analyzer.Bridge, webDir, dataDir string) *Server {
	return &Server{store: store, secrets: sec, engine: eng, bridge: bridge, webDir: webDir, dataDir: dataDir}
}

// Version is the application version reported by /api/health and /api/meta.
const Version = "1.2.0"

// SetListenAddr tells the Origin/Host guard which concrete address the server
// is bound to, so a deliberately chosen non-loopback bind (e.g. a LAN IP) keeps
// working while every other Host header is still rejected.
func (s *Server) SetListenAddr(addr string) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return
	}
	switch host {
	case "", "0.0.0.0", "::":
		return
	}
	s.allowedHost = strings.ToLower(host)
}

// SetLocalTest applies sys.config.json. Call before Routes(); the mode cannot
// be changed afterwards and has no API to toggle it.
func (s *Server) SetLocalTest(c sysconfig.Config) {
	s.localTest = c.LocalTestMode
	s.directOnly = c.DirectScanOnly()
}

// Routes builds the router.
func (s *Server) Routes() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Use(s.securityHeaders)
	r.Use(s.originGuard)

	r.Route("/api", func(r chi.Router) {
		// health & meta
		r.Get("/health", s.handleHealth)
		r.Get("/meta", s.handleMeta)

		// local test mode only: loopback direct scans (routes do not exist otherwise)
		if s.localTest {
			r.Get("/direct-scan/status", s.handleDirectScanStatus)
			r.Post("/direct-scan", s.handleDirectScan)
		}

		// dashboard
		r.Get("/stats", s.handleStats)

		// projects
		r.Get("/projects", s.handleListProjects)
		r.Post("/projects", s.handleCreateProject)
		r.Route("/projects/{id}", func(r chi.Router) {
			// every project-scoped route 404s uniformly for unknown projects
			r.Use(s.requireProject)
			r.Get("/", s.handleGetProject)
			r.Put("/", s.handleUpdateProject)
			r.Delete("/", s.handleDeleteProject)

			// targets (authorized hosts)
			r.Get("/targets", s.handleListTargets)
			r.Post("/targets", s.handleAddTarget)
			r.Delete("/targets/{tid}", s.handleDeleteTarget)

			// endpoints
			r.Get("/endpoints", s.handleListEndpoints)
			r.Post("/endpoints", s.handleAddEndpoint)
			r.Post("/endpoints/import", s.handleImportOpenAPI)
			r.Post("/endpoints/delete", s.handleBulkDeleteEndpoints)
			r.Delete("/endpoints/{eid}", s.handleDeleteEndpoint)

			// assessments
			r.Get("/assessments", s.handleListAssessments)
			r.Post("/assessments", s.handleStartAssessment)

			// secrets (credentials)
			r.Get("/secrets", s.handleListSecrets)
			r.Post("/secrets", s.handlePutSecret)
			r.Delete("/secrets/{sid}", s.handleDeleteSecret)
		})

		r.Get("/assessments/{aid}", s.handleGetAssessment)
		r.Post("/assessments/{aid}/cancel", s.handleCancelAssessment)
		r.Get("/assessments/{aid}/findings", s.handleAssessmentFindings)

		// findings
		r.Get("/findings", s.handleListFindings)
		r.Get("/findings/export.csv", s.handleExportFindingsCSV)
		r.Get("/findings/{fid}", s.handleGetFinding)

		// vault
		r.Post("/vault/passphrase", s.handleSetPassphrase)
		r.Post("/vault/lock", s.handleLockVault)
		r.Get("/vault/status", s.handleVaultStatus)

		// settings & data management
		r.Get("/settings", s.handleGetSettings)
		r.Put("/settings", s.handlePutSettings)
		r.Post("/settings/retention", s.handleApplyRetention)
		r.Post("/settings/purge", s.handlePurge)

		// reports
		r.Get("/assessments/{aid}/report/{format}", s.handleReport)

		// openapi validation (offline)
		r.Post("/openapi/validate", s.handleValidateOpenAPI)
	})

	// static frontend
	files := http.FileServer(http.Dir(s.webDir))
	r.Handle("/assets/*", files)
	r.Handle("/favicon.svg", files)
	r.Get("/*", func(w http.ResponseWriter, r *http.Request) {
		// SPA fallback
		path := filepath.Join(s.webDir, filepath.Base(r.URL.Path))
		if r.URL.Path == "/" || !fileExists(path) {
			http.ServeFile(w, r, filepath.Join(s.webDir, "index.html"))
			return
		}
		files.ServeHTTP(w, r)
	})

	return r
}

// contentSecurityPolicy is sent with every response. The dashboard needs no
// inline script, no remote origin and no framing; inline *styles* remain
// allowed because Chart.js sizes its canvases with style attributes.
const contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; " +
	"base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

// hostOnly strips the port (and IPv6 brackets) from a Host header value.
func hostOnly(hostport string) string {
	h := hostport
	if hh, _, err := net.SplitHostPort(hostport); err == nil {
		h = hh
	}
	return strings.ToLower(strings.Trim(h, "[]"))
}

func isLoopbackHost(h string) bool {
	return h == "localhost" || h == "127.0.0.1" || h == "::1" || strings.HasSuffix(h, ".localhost")
}

// originGuard defends the local API against browser-borne attacks:
//
//   - DNS rebinding: the Host header must be a loopback name/IP (or the exact
//     address the operator bound to). A page on evil.example that rebinds its
//     name to 127.0.0.1 still sends Host: evil.example and is rejected.
//   - CSRF / cross-site requests: state-changing requests that carry an
//     Origin (or, lacking one, a Referer) must come from the dashboard's own
//     origin. Requests with no Origin at all (curl, scripts, the smoke tests)
//     are not browser-initiated cross-site requests and are allowed, unless
//     the browser itself flags them Sec-Fetch-Site: cross-site.
func (s *Server) originGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := hostOnly(r.Host)
		if !isLoopbackHost(host) && (s.allowedHost == "" || host != s.allowedHost) {
			writeErr(w, http.StatusForbidden, "request blocked: unexpected Host header (this API only answers on its own local address)")
			return
		}
		unsafe := r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions
		if unsafe {
			if site := r.Header.Get("Sec-Fetch-Site"); site == "cross-site" || site == "same-site" {
				writeErr(w, http.StatusForbidden, "cross-origin request blocked")
				return
			}
			ref := r.Header.Get("Origin")
			if ref == "" {
				ref = r.Header.Get("Referer")
			}
			if ref != "" && !s.sameOrigin(ref, r.Host) {
				writeErr(w, http.StatusForbidden, "cross-origin request blocked")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// sameOrigin reports whether an Origin/Referer value points at this server.
func (s *Server) sameOrigin(ref, requestHost string) bool {
	if ref == "null" {
		return false
	}
	u, err := url.Parse(ref)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, requestHost)
}

// requireProject 404s every /projects/{id}/... route whose project does not exist.
func (s *Server) requireProject(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := pathID(r, "id")
		if err != nil {
			writeErr(w, 400, "invalid project id")
			return
		}
		if _, err := s.store.GetProject(id); err != nil {
			writeErr(w, 404, "project not found")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// ---------- helpers ----------

func writeJSON(w http.ResponseWriter, status int, v any) {
	// a nil slice would serialise as JSON null; list endpoints must return []
	if rv := reflect.ValueOf(v); rv.IsValid() && rv.Kind() == reflect.Slice && rv.IsNil() {
		v = []any{}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func readJSON(r *http.Request, v any) error {
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, 20<<20)) // 20 MiB for large specs
	if err != nil {
		return err
	}
	return json.Unmarshal(body, v)
}

func pathID(r *http.Request, name string) (int64, error) {
	return strconv.ParseInt(chi.URLParam(r, name), 10, 64)
}

// ---------- health & meta ----------

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"status": "ok", "app": "API Fortress", "version": Version})
}

func (s *Server) handleMeta(w http.ResponseWriter, r *http.Request) {
	analyzerAvailable := false
	if s.bridge != nil {
		analyzerAvailable = s.bridge.Available()
	}
	writeJSON(w, 200, map[string]any{
		"app":           "API Fortress",
		"version":       Version,
		"rust_analyzer": analyzerAvailable,
		"data_dir":      s.dataDir,
		"privacy":       "local-first: no telemetry, no cloud, no external AI",
		// local test mode (sys.config.json); always present so the UI can decide its layout
		"local_test_mode":     s.localTest,
		"direct_scan_only_ui": s.directOnly,
	})
}

// ---------- dashboard stats ----------

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	stats, err := s.store.DashboardStats()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, stats)
}

// ---------- projects ----------

func (s *Server) handleListProjects(w http.ResponseWriter, r *http.Request) {
	projects, err := s.store.ListProjects()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// enrich with counts
	type pj struct {
		types.Project
		Targets   int `json:"targets"`
		Endpoints int `json:"endpoints"`
		Findings  int `json:"findings"`
	}
	out := []pj{}
	for _, p := range projects {
		targets, _ := s.store.ListTargets(p.ID)
		eps, _ := s.store.ListEndpoints(p.ID)
		fc, _ := s.store.CountFindings(storage.FindingFilter{ProjectID: p.ID})
		out = append(out, pj{p, len(targets), len(eps), fc})
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Environment string `json:"environment"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeErr(w, 400, "project name is required")
		return
	}
	if !validEnvironment(req.Environment) {
		writeErr(w, 400, "environment must be development, staging or production")
		return
	}
	p := types.Project{Name: req.Name, Description: req.Description, Environment: types.Environment(req.Environment)}
	if err := s.store.CreateProject(&p); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, p)
}

func validEnvironment(env string) bool {
	for _, e := range types.Environments {
		if string(e) == env {
			return true
		}
	}
	return false
}

func (s *Server) handleGetProject(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, 400, "invalid project id")
		return
	}
	p, err := s.store.GetProject(id)
	if err != nil {
		writeErr(w, 404, "project not found")
		return
	}
	writeJSON(w, 200, p)
}

func (s *Server) handleUpdateProject(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, 400, "invalid project id")
		return
	}
	p, err := s.store.GetProject(id)
	if err != nil {
		writeErr(w, 404, "project not found")
		return
	}
	var req struct {
		Name        *string `json:"name"`
		Description *string `json:"description"`
		Environment *string `json:"environment"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if req.Name != nil {
		if strings.TrimSpace(*req.Name) == "" {
			writeErr(w, 400, "name cannot be empty")
			return
		}
		p.Name = strings.TrimSpace(*req.Name)
	}
	if req.Description != nil {
		p.Description = *req.Description
	}
	if req.Environment != nil {
		if !validEnvironment(*req.Environment) {
			writeErr(w, 400, "invalid environment")
			return
		}
		p.Environment = types.Environment(*req.Environment)
	}
	if err := s.store.UpdateProject(p); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, p)
}

func (s *Server) handleDeleteProject(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, 400, "invalid project id")
		return
	}
	if err := s.store.DeleteProject(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

// ---------- targets ----------

func (s *Server) handleListTargets(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, 400, "invalid project id")
		return
	}
	targets, err := s.store.ListTargets(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, targets)
}

func (s *Server) handleAddTarget(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, 400, "invalid project id")
		return
	}
	if _, err := s.store.GetProject(id); err != nil {
		writeErr(w, 404, "project not found")
		return
	}
	var req struct {
		Host    string `json:"host"`
		BaseURL string `json:"base_url"`
		Note    string `json:"note"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	req.Host = strings.TrimSpace(req.Host)
	if req.Host == "" {
		writeErr(w, 400, "host is required")
		return
	}
	// Basic host validation: reject schemes and paths smuggled into host.
	if strings.Contains(req.Host, "/") || strings.Contains(req.Host, " ") {
		writeErr(w, 400, "host must be a bare hostname (optionally host:port), not a URL")
		return
	}
	t := storage.Target{ProjectID: id, Host: req.Host, BaseURL: req.BaseURL, Note: req.Note}
	if err := s.store.AddTarget(&t); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, t)
}

func (s *Server) handleDeleteTarget(w http.ResponseWriter, r *http.Request) {
	id, _ := pathID(r, "id") // existence validated by requireProject
	tid, err := pathID(r, "tid")
	if err != nil {
		writeErr(w, 400, "invalid target id")
		return
	}
	ok, err := s.store.DeleteTargetInProject(id, tid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !ok {
		writeErr(w, 404, "target not found in this project")
		return
	}
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

// ---------- endpoints ----------

// handleListEndpoints returns the endpoint inventory. Without paging
// parameters it returns a plain array (v1.0 compatible). With limit/offset
// (plus optional q, method, status, auth, sort, dir) it returns
// {endpoints,total,limit,offset}. X-Total-Count is always set.
func (s *Server) handleListEndpoints(w http.ResponseWriter, r *http.Request) {
	id, _ := pathID(r, "id")
	q := r.URL.Query()
	f := storage.EndpointFilter{
		ProjectID: id, Q: q.Get("q"), Method: q.Get("method"), Status: q.Get("status"),
		Auth: q.Get("auth"), Sort: q.Get("sort"), Desc: strings.EqualFold(q.Get("dir"), "desc"),
	}
	paged := q.Get("limit") != "" || q.Get("offset") != ""
	if paged {
		f.Limit = 100
		if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 {
			f.Limit = min(n, 1000)
		}
		if n, err := strconv.Atoi(q.Get("offset")); err == nil && n > 0 {
			f.Offset = n
		}
	}
	eps, total, err := s.store.ListEndpointsPage(f)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if eps == nil {
		eps = []types.Endpoint{}
	}
	w.Header().Set("X-Total-Count", strconv.Itoa(total))
	if !paged {
		writeJSON(w, 200, eps)
		return
	}
	writeJSON(w, 200, map[string]any{"endpoints": eps, "total": total, "limit": f.Limit, "offset": f.Offset})
}

// handleBulkDeleteEndpoints deletes several endpoints of this project at once.
func (s *Server) handleBulkDeleteEndpoints(w http.ResponseWriter, r *http.Request) {
	id, _ := pathID(r, "id")
	var req struct {
		IDs []int64 `json:"ids"`
	}
	if err := readJSON(r, &req); err != nil || len(req.IDs) == 0 {
		writeErr(w, 400, "ids (non-empty array) is required")
		return
	}
	if len(req.IDs) > 5000 {
		writeErr(w, 400, "at most 5000 ids per request")
		return
	}
	n, err := s.store.DeleteEndpointsInProject(id, req.IDs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n, "requested": len(req.IDs)})
}

func (s *Server) handleAddEndpoint(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, 400, "invalid project id")
		return
	}
	if _, err := s.store.GetProject(id); err != nil {
		writeErr(w, 404, "project not found")
		return
	}
	var req struct {
		Host     string `json:"host"`
		Method   string `json:"method"`
		Path     string `json:"path"`
		Group    string `json:"group"`
		AuthType string `json:"auth_type"`
		Scheme   string `json:"scheme"` // http | https (default https)
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	req.Scheme = strings.ToLower(strings.TrimSpace(req.Scheme))
	if req.Scheme == "" {
		req.Scheme = "https"
	}
	if req.Scheme != "http" && req.Scheme != "https" {
		writeErr(w, 400, "scheme must be http or https")
		return
	}
	req.Method = strings.ToUpper(strings.TrimSpace(req.Method))
	req.Host = strings.TrimSpace(req.Host)
	if req.Host == "" || req.Method == "" || req.Path == "" {
		writeErr(w, 400, "host, method and path are required")
		return
	}
	if !validMethod(req.Method) {
		writeErr(w, 400, "method must be GET, POST, PUT, PATCH, DELETE, HEAD or OPTIONS")
		return
	}
	// The host must be an authorized target of this project.
	targets, _ := s.store.ListTargets(id)
	policy := policyFor(targets, s.currentSettings())
	if res := policy.ValidateURL(req.Scheme + "://" + req.Host + normalizePath(req.Path)); !res.Allowed {
		writeErr(w, 403, "host is not in the authorized target list of this project ("+res.Reason+")")
		return
	}
	auth := types.AuthType(req.AuthType)
	if auth == "" {
		auth = types.AuthUnknown
	}
	e := types.Endpoint{
		ProjectID: id, Host: req.Host, Scheme: req.Scheme, Method: req.Method, Path: normalizePath(req.Path),
		Group: req.Group, AuthType: auth, Status: "pending", Source: "manual",
	}
	if err := s.store.UpsertEndpoint(&e); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, e)
}

func (s *Server) handleDeleteEndpoint(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, 400, "invalid project id")
		return
	}
	eid, err := pathID(r, "eid")
	if err != nil {
		writeErr(w, 400, "invalid endpoint id")
		return
	}
	// ensure the endpoint belongs to this project
	ep, err := s.store.GetEndpoint(eid)
	if err != nil || ep.ProjectID != id {
		writeErr(w, 404, "endpoint not found")
		return
	}
	if err := s.store.DeleteEndpoint(eid); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

func validMethod(m string) bool {
	switch m {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
		return true
	}
	return false
}

func normalizePath(p string) string {
	if !strings.HasPrefix(p, "/") {
		return "/" + p
	}
	return p
}

// ---------- OpenAPI import ----------

func (s *Server) handleImportOpenAPI(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, 400, "invalid project id")
		return
	}
	if _, err := s.store.GetProject(id); err != nil {
		writeErr(w, 404, "project not found")
		return
	}
	var req struct {
		Spec    string `json:"spec"`     // raw JSON/YAML content (JSON supported; YAML rejected with hint)
		BaseURL string `json:"base_url"` // optional override, e.g. https://api.example.test
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	doc, err := openapi.Parse([]byte(req.Spec))
	if err != nil {
		writeErr(w, 422, "could not parse specification: "+err.Error())
		return
	}

	// Determine the host and scheme: explicit base URL wins, then spec servers.
	host, scheme := "", ""
	if req.BaseURL != "" {
		host, scheme = hostAndSchemeFromURL(req.BaseURL)
	}
	if host == "" && len(doc.Hosts) > 0 {
		host = doc.Hosts[0]
		scheme = doc.ServerScheme
	}
	if host == "" {
		writeErr(w, 422, "specification defines no servers/host and no base_url was provided; add base_url (e.g. https://api.example.test)")
		return
	}
	if scheme != "http" && scheme != "https" {
		scheme = "https"
	}

	// The resolved host must be authorized for this project.
	targets, _ := s.store.ListTargets(id)
	policy := policyFor(targets, s.currentSettings())
	if res := policy.ValidateURL("https://" + host + "/"); !res.Allowed {
		writeErr(w, 403, "host "+host+" is not in the authorized target list of this project. Add it under Targets first. ("+res.Reason+")")
		return
	}

	imported, skipped := s.importOperations(id, doc, host, scheme)
	writeJSON(w, 201, map[string]any{
		"imported": imported,
		"skipped":  skipped,
		"title":    doc.Title,
		"flavor":   doc.SpecFlavor,
		"host":     host,
		"warnings": doc.Warnings,
	})
}

// importOperations upserts every operation of a parsed spec as an endpoint of
// the project, on the given (already authorized) host. Shared by the normal
// import endpoint and local-test direct scans.
func (s *Server) importOperations(projectID int64, doc *openapi.Doc, host, scheme string) (imported, skipped int) {
	for _, op := range doc.Operations {
		authType := authTypeFromSecurity(op.Security, doc.SpecFlavor)
		var schemaJSON string
		for _, rd := range op.Responses {
			if rd.Schema != nil && (rd.Status == "200" || rd.Status == "default") {
				if b, err := json.Marshal(rd.Schema); err == nil {
					schemaJSON = string(b)
					break
				}
			}
		}
		e := types.Endpoint{
			ProjectID: projectID, Host: host, Scheme: scheme, Method: op.Method, Path: op.Path,
			Group: strings.Join(op.Tags, ","), AuthType: authType, Status: "pending",
			SchemaJSON: schemaJSON, Source: doc.SpecFlavor,
		}
		if err := s.store.UpsertEndpoint(&e); err != nil {
			skipped++
			continue
		}
		imported++
	}
	return imported, skipped
}

func hostAndSchemeFromURL(u string) (host, scheme string) {
	u = strings.TrimSpace(u)
	if !strings.Contains(u, "://") {
		u = "https://" + u
	}
	scheme = strings.ToLower(u[:strings.Index(u, "://")])
	idx := strings.Index(u, "://") + 3
	rest := u[idx:]
	if slash := strings.Index(rest, "/"); slash >= 0 {
		rest = rest[:slash]
	}
	return strings.ToLower(strings.TrimSuffix(rest, "/")), scheme
}

func authTypeFromSecurity(schemes []string, flavor string) types.AuthType {
	if len(schemes) == 0 {
		return types.AuthNone
	}
	joined := strings.ToLower(strings.Join(schemes, " "))
	switch {
	case strings.Contains(joined, "bearer") || strings.Contains(joined, "oauth"):
		return types.AuthBearer
	case strings.Contains(joined, "apikey") || strings.Contains(joined, "api_key"):
		return types.AuthAPIKey
	case strings.Contains(joined, "basic"):
		return types.AuthBasic
	default:
		return types.AuthUnknown
	}
}

// ---------- assessments ----------

func (s *Server) handleStartAssessment(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, 400, "invalid project id")
		return
	}
	if _, err := s.store.GetProject(id); err != nil {
		writeErr(w, 404, "project not found")
		return
	}
	var req struct {
		Mode        string  `json:"mode"`
		EndpointIDs []int64 `json:"endpoint_ids"`
		Confirm     bool    `json:"confirm"` // explicit user confirmation for active mode
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	mode := req.Mode
	if mode == "" {
		mode = "passive"
	}
	if mode != "passive" && mode != "active" {
		writeErr(w, 400, "mode must be passive or active")
		return
	}
	if mode == "active" && !req.Confirm {
		writeErr(w, 403, "active assessment requires explicit confirmation (confirm: true) that all targets are owned or authorized for testing")
		return
	}
	eps, err := s.store.ListEndpoints(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if len(eps) == 0 {
		writeErr(w, 400, "project has no endpoints; import an OpenAPI spec or add endpoints first")
		return
	}

	targets, _ := s.store.ListTargets(id)
	a, err := s.startAssessment(id, mode, req.EndpointIDs, policyFor(targets, s.currentSettings()), nil)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 202, a)
}

// startAssessment records and launches an assessment with the given policy.
// extra is merged into the assessment's config JSON (audit trail, e.g. local_test).
func (s *Server) startAssessment(projectID int64, mode string, endpointIDs []int64, policy *authz.Policy, extra map[string]any) (*types.Assessment, error) {
	settings := s.currentSettings()
	a := &types.Assessment{ProjectID: projectID, Mode: mode, Status: "running"}
	cfg := map[string]any{
		"max_concurrency": settings.MaxConcurrency,
		"timeout_sec":     settings.RequestTimeoutSec,
		"max_requests":    settings.MaxRequestsPerRun,
		"delay_ms":        settings.ReqDelayMs,
		"rate_probe":      settings.RateProbeCount,
	}
	for k, v := range extra {
		cfg[k] = v
	}
	cfgJSON, _ := json.Marshal(cfg)
	a.ConfigJSON = string(cfgJSON)
	if err := s.store.CreateAssessment(a); err != nil {
		return nil, err
	}
	// The engine goroutine mutates *a (progress, counters) from here on, so the value
	// returned for JSON encoding must be a snapshot taken BEFORE it starts.
	snapshot := *a
	ecfg := engine.Config{ProjectID: projectID, Mode: engine.Mode(mode), EndpointIDs: endpointIDs, Settings: settings}
	if err := s.engine.Start(a, ecfg, policy); err != nil {
		return nil, err
	}
	return &snapshot, nil
}

func (s *Server) handleListAssessments(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, 400, "invalid project id")
		return
	}
	runs, err := s.store.ListAssessments(id, 100)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, runs)
}

func (s *Server) handleGetAssessment(w http.ResponseWriter, r *http.Request) {
	aid, err := pathID(r, "aid")
	if err != nil {
		writeErr(w, 400, "invalid assessment id")
		return
	}
	a, err := s.store.GetAssessment(aid)
	if err != nil {
		writeErr(w, 404, "assessment not found")
		return
	}
	writeJSON(w, 200, a)
}

func (s *Server) handleCancelAssessment(w http.ResponseWriter, r *http.Request) {
	aid, err := pathID(r, "aid")
	if err != nil {
		writeErr(w, 400, "invalid assessment id")
		return
	}
	if s.engine.Cancel(aid) {
		writeJSON(w, 200, map[string]string{"status": "cancelling"})
		return
	}
	writeJSON(w, 200, map[string]string{"status": "not running"})
}

func (s *Server) handleAssessmentFindings(w http.ResponseWriter, r *http.Request) {
	aid, err := pathID(r, "aid")
	if err != nil {
		writeErr(w, 400, "invalid assessment id")
		return
	}
	findings, err := s.store.ListFindings(storage.FindingFilter{AssessmentID: aid, Limit: 500})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, findings)
}

// ---------- findings ----------

func (s *Server) handleListFindings(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	fl := storage.FindingFilter{
		Severity: q.Get("severity"),
		Category: q.Get("category"),
		Q:        q.Get("q"),
	}
	if v := q.Get("project_id"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			fl.ProjectID = n
		}
	}
	if v := q.Get("assessment_id"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			fl.AssessmentID = n
		}
	}
	if v := q.Get("endpoint_id"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			fl.EndpointID = n
		}
	}
	if v := q.Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			fl.Limit = n
		}
	}
	if v := q.Get("offset"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			fl.Offset = n
		}
	}
	findings, err := s.store.ListFindings(fl)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	total, _ := s.store.CountFindings(fl)
	writeJSON(w, 200, map[string]any{"findings": findings, "total": total})
}

func (s *Server) handleGetFinding(w http.ResponseWriter, r *http.Request) {
	fid, err := pathID(r, "fid")
	if err != nil {
		writeErr(w, 400, "invalid finding id")
		return
	}
	f, err := s.store.GetFinding(fid)
	if err != nil {
		writeErr(w, 404, "finding not found")
		return
	}
	writeJSON(w, 200, f)
}

// ---------- secrets ----------

func (s *Server) handleListSecrets(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, 400, "invalid project id")
		return
	}
	refs, err := s.store.ListSecretRefs(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// strip any accidental value leakage: refs and hints only
	for i := range refs {
		refs[i].Hint = redact.String(refs[i].Hint)
	}
	writeJSON(w, 200, refs)
}

func (s *Server) handlePutSecret(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, 400, "invalid project id")
		return
	}
	if _, err := s.store.GetProject(id); err != nil {
		writeErr(w, 404, "project not found")
		return
	}
	var req struct {
		Name  string `json:"name"`
		Kind  string `json:"kind"`
		Value string `json:"value"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	switch req.Kind {
	case "bearer", "api_key_header", "api_key_val", "basic_user", "basic_pass":
	default:
		writeErr(w, 400, "kind must be one of bearer, api_key_header, api_key_val, basic_user, basic_pass")
		return
	}
	if req.Value == "" {
		writeErr(w, 400, "value is required")
		return
	}
	if !s.secrets.HasPassphrase() {
		writeErr(w, 423, "vault is locked: set a passphrase first via POST /api/vault/passphrase")
		return
	}
	ref := fmt.Sprintf("proj:%d:%s:%s", id, req.Kind, req.Name)
	if err := s.secrets.Put(ref, req.Value); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	hint := redact.Hint(req.Value)
	sid, err := s.store.UpsertSecretRef(id, req.Name, req.Kind, ref, hint)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"id": sid, "name": req.Name, "kind": req.Kind, "hint": hint})
}

func (s *Server) handleDeleteSecret(w http.ResponseWriter, r *http.Request) {
	id, _ := pathID(r, "id")
	sid, err := pathID(r, "sid")
	if err != nil {
		writeErr(w, 400, "invalid secret id")
		return
	}
	var ref string
	refs, _ := s.store.ListSecretRefs(id)
	for _, x := range refs {
		if x.ID == sid {
			ref = x.Ref
		}
	}
	if ref == "" {
		writeErr(w, 404, "credential not found in this project")
		return
	}
	if s.secrets != nil {
		_ = s.secrets.Delete(ref)
	}
	if _, err := s.store.DeleteSecretRef(id, sid); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

// ---------- vault ----------

func (s *Server) handleSetPassphrase(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Passphrase string `json:"passphrase"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if err := s.secrets.SetPassphrase(req.Passphrase); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"unlocked": true})
}

func (s *Server) handleLockVault(w http.ResponseWriter, r *http.Request) {
	s.secrets.Lock()
	writeJSON(w, 200, map[string]bool{"locked": true})
}

func (s *Server) handleVaultStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"unlocked":     s.secrets.HasPassphrase(),
		"vault_exists": s.secrets.VaultExists(),
		"secret_count": s.secrets.Count(),
	})
}

// ---------- settings ----------

func (s *Server) currentSettings() types.AppSettings {
	def := types.DefaultSettings()
	raw, err := s.store.GetSetting("settings")
	if err != nil || raw == "" {
		return def
	}
	var st types.AppSettings
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return def
	}
	// sanitize
	if st.MaxConcurrency < 1 || st.MaxConcurrency > 16 {
		st.MaxConcurrency = def.MaxConcurrency
	}
	if st.RequestTimeoutSec < 3 || st.RequestTimeoutSec > 120 {
		st.RequestTimeoutSec = def.RequestTimeoutSec
	}
	if st.MaxRequestsPerRun < 1 || st.MaxRequestsPerRun > 5000 {
		st.MaxRequestsPerRun = def.MaxRequestsPerRun
	}
	if st.ReqDelayMs < 0 || st.ReqDelayMs > 5000 {
		st.ReqDelayMs = def.ReqDelayMs
	}
	if st.RateProbeCount < 0 || st.RateProbeCount > 30 {
		st.RateProbeCount = def.RateProbeCount
	}
	if st.DataRetentionDays < 1 || st.DataRetentionDays > 3650 {
		st.DataRetentionDays = def.DataRetentionDays
	}
	if st.DefaultMode != "passive" && st.DefaultMode != "active" {
		st.DefaultMode = "passive"
	}
	return st
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.currentSettings())
}

// handlePutSettings applies a PARTIAL update: only fields present in the JSON
// body change. (v1.0 overwrote omitted booleans with false, which silently
// disabled TLS verification on e.g. {"allow_private_networks":true}.)
func (s *Server) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	st := s.currentSettings()
	var req struct {
		Theme                *string `json:"theme"`
		DefaultMode          *string `json:"default_mode"`
		MaxConcurrency       *int    `json:"max_concurrency"`
		RequestTimeoutSec    *int    `json:"request_timeout_sec"`
		MaxRequestsPerRun    *int    `json:"max_requests_per_run"`
		ReqDelayMs           *int    `json:"request_delay_ms"`
		RateProbeCount       *int    `json:"rate_probe_count"`
		AllowPrivateNetworks *bool   `json:"allow_private_networks"`
		VerifyTLS            *bool   `json:"verify_tls"`
		DataRetentionDays    *int    `json:"data_retention_days"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if req.Theme != nil {
		switch *req.Theme {
		case "dark", "light", "system":
			st.Theme = *req.Theme
		default:
			writeErr(w, 400, "theme must be dark, light or system")
			return
		}
	}
	if req.DefaultMode != nil {
		if *req.DefaultMode != "passive" && *req.DefaultMode != "active" {
			writeErr(w, 400, "default_mode must be passive or active")
			return
		}
		st.DefaultMode = *req.DefaultMode
	}
	setInt := func(dst *int, src *int, lo, hi int, name string) bool {
		if src == nil {
			return true
		}
		if *src < lo || *src > hi {
			writeErr(w, 400, fmt.Sprintf("%s must be between %d and %d", name, lo, hi))
			return false
		}
		*dst = *src
		return true
	}
	if !setInt(&st.MaxConcurrency, req.MaxConcurrency, 1, 16, "max_concurrency") ||
		!setInt(&st.RequestTimeoutSec, req.RequestTimeoutSec, 3, 120, "request_timeout_sec") ||
		!setInt(&st.MaxRequestsPerRun, req.MaxRequestsPerRun, 1, 5000, "max_requests_per_run") ||
		!setInt(&st.ReqDelayMs, req.ReqDelayMs, 0, 5000, "request_delay_ms") ||
		!setInt(&st.RateProbeCount, req.RateProbeCount, 0, 30, "rate_probe_count") ||
		!setInt(&st.DataRetentionDays, req.DataRetentionDays, 1, 3650, "data_retention_days") {
		return
	}
	if req.AllowPrivateNetworks != nil {
		st.AllowPrivateNetworks = *req.AllowPrivateNetworks
	}
	if req.VerifyTLS != nil {
		st.VerifyTLS = *req.VerifyTLS
	}

	raw, _ := json.Marshal(st)
	if err := s.store.SetSetting("settings", string(raw)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, st)
}

func (s *Server) handleApplyRetention(w http.ResponseWriter, r *http.Request) {
	st := s.currentSettings()
	removed, err := s.store.ApplyRetention(st.DataRetentionDays)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"removed_rows": removed, "retention_days": st.DataRetentionDays})
}

func (s *Server) handlePurge(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Confirm bool `json:"confirm"`
	}
	if err := readJSON(r, &req); err != nil || !req.Confirm {
		writeErr(w, 403, "purge requires confirm: true")
		return
	}
	if err := s.store.PurgeAll(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_ = s.secrets.Wipe()
	writeJSON(w, 200, map[string]string{"status": "all data deleted"})
}

// ---------- reports ----------

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	aid, err := pathID(r, "aid")
	if err != nil {
		writeErr(w, 400, "invalid assessment id")
		return
	}
	format := chi.URLParam(r, "format")
	a, err := s.store.GetAssessment(aid)
	if err != nil {
		writeErr(w, 404, "assessment not found")
		return
	}
	p, err := s.store.GetProject(a.ProjectID)
	if err != nil {
		writeErr(w, 404, "project not found")
		return
	}
	findings, _ := s.store.ListFindings(storage.FindingFilter{AssessmentID: aid, Limit: 500})
	endpoints, _ := s.store.ListEndpoints(a.ProjectID)
	targets, _ := s.store.ListTargets(a.ProjectID)
	targetNames := []string{}
	for _, t := range targets {
		targetNames = append(targetNames, t.Host)
	}
	data := reports.Build(*p, *a, findings, endpoints, targetNames)

	switch format {
	case "json":
		b, err := data.JSON()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=apifortress-report-%d.json", aid))
		w.Write(b)
	case "html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=apifortress-report-%d.html", aid))
		io.WriteString(w, data.HTML())
	case "pdf":
		b := data.PDF()
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=apifortress-report-%d.pdf", aid))
		w.Write(b)
	default:
		writeErr(w, 400, "format must be json, html or pdf")
	}
}

// ---------- OpenAPI validation ----------

func (s *Server) handleValidateOpenAPI(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Spec string `json:"spec"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	doc, err := openapi.Parse([]byte(req.Spec))
	if err != nil {
		writeJSON(w, 422, map[string]any{"valid": false, "errors": []string{err.Error()}, "warnings": []string{}})
		return
	}
	writeJSON(w, 200, map[string]any{
		"valid":      len(doc.Operations) > 0,
		"errors":     doc.Validate(),
		"warnings":   doc.Warnings,
		"title":      doc.Title,
		"version":    doc.Version,
		"flavor":     doc.SpecFlavor,
		"hosts":      doc.Hosts,
		"operations": len(doc.Operations),
	})
}

// policyFor builds the authorization policy from a project's targets.
func policyFor(targets []storage.Target, settings types.AppSettings) *authz.Policy {
	p := authz.DefaultPolicy()
	p.AllowPrivateNetworks = settings.AllowPrivateNetworks
	for _, t := range targets {
		p.AddHost(t.Host)
	}
	return p
}

// ---------- CSV export ----------

// csvCell neutralises spreadsheet formula injection: a cell that starts with
// =, +, -, @, tab or CR is prefixed with an apostrophe so Excel/Sheets treat
// it as text.
func csvCell(v string) string {
	v = redact.String(v)
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

func (s *Server) handleExportFindingsCSV(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	fl := storage.FindingFilter{Severity: q.Get("severity"), Category: q.Get("category"), Q: q.Get("q"), CheckID: q.Get("check_id")}
	for key, dst := range map[string]*int64{"project_id": &fl.ProjectID, "assessment_id": &fl.AssessmentID, "endpoint_id": &fl.EndpointID} {
		if v := q.Get(key); v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				writeErr(w, 400, "invalid "+key)
				return
			}
			*dst = n
		}
	}
	const pageSize, maxRows = 500, 50000
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="api-fortress-findings.csv"`)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"id", "assessment_id", "project_id", "check_id", "severity", "confidence", "category", "endpoint", "title", "evidence", "explanation", "remediation", "created_at"})
	for off := 0; off < maxRows; off += pageSize {
		fl.Limit, fl.Offset = pageSize, off
		page, err := s.store.ListFindings(fl)
		if err != nil || len(page) == 0 {
			break
		}
		for _, f := range page {
			_ = cw.Write([]string{
				strconv.FormatInt(f.ID, 10), strconv.FormatInt(f.AssessmentID, 10), strconv.FormatInt(f.ProjectID, 10),
				f.CheckID, string(f.Severity), string(f.Confidence), f.Category,
				csvCell(f.EndpointLabel), csvCell(f.Title), csvCell(f.Evidence), csvCell(f.Explanation), csvCell(f.Remediation),
				f.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"),
			})
		}
		if len(page) < pageSize {
			break
		}
	}
	cw.Flush()
}

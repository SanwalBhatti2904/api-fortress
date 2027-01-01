package server

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/SanwalBhatti2904/api-fortress/internal/authz"
	"github.com/SanwalBhatti2904/api-fortress/internal/openapi"
	"github.com/SanwalBhatti2904/api-fortress/internal/storage"
	"github.com/SanwalBhatti2904/api-fortress/internal/sysconfig"
	"github.com/SanwalBhatti2904/api-fortress/internal/types"
)

// LocalTestProjectName is the project that collects all local-test direct scans.
const LocalTestProjectName = "Local Test"

const (
	maxDirectPaths = 200
	maxPathLen     = 300
)

var directPathRe = regexp.MustCompile(`^/[^\s#]*$`)

// parseDirectTarget validates the target a user typed into the direct-scan form.
// Only loopback addresses are accepted: the literal name "localhost" or an IP
// literal in 127.0.0.0/8 / ::1. It returns the scheme (default http), the
// host[:port] to authorize, and the URL path if one was given.
func parseDirectTarget(raw string) (scheme, host, path string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", "", fmt.Errorf("enter a target address, e.g. http://127.0.0.1:8080")
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, perr := url.Parse(raw)
	if perr != nil {
		return "", "", "", fmt.Errorf("not a valid address")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", "", "", fmt.Errorf("only http and https addresses can be scanned")
	}
	if u.User != nil {
		return "", "", "", fmt.Errorf("credentials inside the address are not allowed (use Settings → Credentials)")
	}
	hostname := u.Hostname()
	if hostname == "" {
		return "", "", "", fmt.Errorf("the address has no host")
	}
	if !sysconfig.IsLoopbackHost(hostname) {
		return "", "", "", fmt.Errorf("local test mode only scans loopback addresses (localhost, 127.x.x.x, ::1); %q is not one. Use the normal flow (project → authorized target) for other hosts", hostname)
	}
	if p := u.Port(); p != "" {
		n, e := strconv.Atoi(p)
		if e != nil || n < 1 || n > 65535 {
			return "", "", "", fmt.Errorf("invalid port %q", p)
		}
	}
	path = u.EscapedPath()
	if path == "/" {
		path = ""
	}
	return u.Scheme, strings.ToLower(u.Host), path, nil
}

// cleanDirectPaths validates the optional list of paths to scan.
func cleanDirectPaths(in []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, p := range in {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		if len(p) > maxPathLen || !directPathRe.MatchString(p) {
			return nil, fmt.Errorf("invalid path %q (must start with / and contain no spaces or #)", truncStr(p, 60))
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) > maxDirectPaths {
		return nil, fmt.Errorf("at most %d paths per direct scan", maxDirectPaths)
	}
	return out, nil
}

func truncStr(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// localTestProject returns the shared "Local Test" project, creating it once.
func (s *Server) localTestProject() (*types.Project, error) {
	projects, err := s.store.ListProjects()
	if err != nil {
		return nil, err
	}
	for i := range projects {
		if projects[i].Name == LocalTestProjectName {
			return &projects[i], nil
		}
	}
	p := &types.Project{
		Name:        LocalTestProjectName,
		Description: "Created automatically by local test mode (sys.config.json). Loopback-only direct scans.",
		Environment: "development",
	}
	if err := s.store.CreateProject(p); err != nil {
		return nil, err
	}
	return p, nil
}

func (s *Server) handleDirectScanStatus(w http.ResponseWriter, r *http.Request) {
	var pid int64
	if projects, err := s.store.ListProjects(); err == nil {
		for _, p := range projects {
			if p.Name == LocalTestProjectName {
				pid = p.ID
			}
		}
	}
	writeJSON(w, 200, map[string]any{
		"enabled":             true,
		"project_id":          pid,
		"project_name":        LocalTestProjectName,
		"direct_scan_only_ui": s.directOnly,
	})
}

// handleDirectScan runs a scan of a loopback address without a prior project,
// target authorization or active-scan confirmation. Registered only when
// sys.config.json enables local test mode.
//
// What this does NOT relax: only GET/HEAD/OPTIONS are ever sent (httpclient),
// cloud-metadata addresses stay blocked, the authorized-host list contains only
// the validated loopback host (so every redirect hop to anywhere else is
// refused), and the Origin/Host guard still protects this endpoint.
func (s *Server) handleDirectScan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL   string   `json:"url"`
		Mode  string   `json:"mode"`
		Paths []string `json:"paths"`
		Spec  string   `json:"spec"`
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
	scheme, host, urlPath, err := parseDirectTarget(req.URL)
	if err != nil {
		writeErr(w, 403, err.Error())
		return
	}
	paths, err := cleanDirectPaths(req.Paths)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var doc *openapi.Doc
	if strings.TrimSpace(req.Spec) != "" {
		if doc, err = openapi.Parse([]byte(req.Spec)); err != nil {
			writeErr(w, 422, "could not parse specification: "+err.Error())
			return
		}
	}
	if doc == nil && len(paths) == 0 {
		if urlPath != "" {
			paths = []string{urlPath}
		} else {
			paths = []string{"/"}
		}
	}

	proj, err := s.localTestProject()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// authorize exactly this validated loopback host in the Local Test project
	targets, _ := s.store.ListTargets(proj.ID)
	have := false
	for _, t := range targets {
		if strings.EqualFold(t.Host, host) {
			have = true
		}
	}
	if !have {
		if err := s.store.AddTarget(&storage.Target{ProjectID: proj.ID, Host: host, Note: "local test mode (loopback)"}); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}

	// inventory: spec operations on the TYPED host (the spec's own servers are ignored)
	want := map[string]bool{}
	if doc != nil {
		s.importOperations(proj.ID, doc, host, scheme)
		for _, op := range doc.Operations {
			want[strings.ToUpper(op.Method)+" "+op.Path] = true
		}
	}
	for _, p := range paths {
		e := types.Endpoint{ProjectID: proj.ID, Host: host, Scheme: scheme, Method: "GET", Path: p,
			Group: "direct-scan", AuthType: types.AuthUnknown, Status: "pending", Source: "direct-scan"}
		if err := s.store.UpsertEndpoint(&e); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		want["GET "+p] = true
	}
	all, err := s.store.ListEndpoints(proj.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var ids []int64
	for _, e := range all {
		if strings.EqualFold(e.Host, host) && want[strings.ToUpper(e.Method)+" "+e.Path] {
			ids = append(ids, e.ID)
		}
	}
	if len(ids) == 0 {
		writeErr(w, 400, "nothing to scan: the specification defines no operations")
		return
	}

	// The scan policy authorizes ONLY the validated loopback host. Private-network
	// access is enabled for this scan alone so loopback is reachable; no other
	// host (and no redirect to one) is authorized, and metadata IPs stay blocked.
	policy := authz.DefaultPolicy()
	policy.AllowPrivateNetworks = true
	policy.AddHost(host)

	a, err := s.startAssessment(proj.ID, mode, ids, policy, map[string]any{
		"local_test": true, "direct_scan": true, "target": host,
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 202, map[string]any{
		"assessment": a, "project_id": proj.ID, "host": host, "endpoints": len(ids), "mode": mode, "local_test": true,
	})
}

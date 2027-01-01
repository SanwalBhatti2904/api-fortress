// Package engine orchestrates assessments: passive checks (spec analysis)
// and active checks (bounded, authorized requests) with cancellation and
// progress reporting.
package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SanwalBhatti2904/api-fortress/internal/analyzer"
	"github.com/SanwalBhatti2904/api-fortress/internal/authz"
	"github.com/SanwalBhatti2904/api-fortress/internal/checks"
	"github.com/SanwalBhatti2904/api-fortress/internal/httpclient"
	"github.com/SanwalBhatti2904/api-fortress/internal/redact"
	"github.com/SanwalBhatti2904/api-fortress/internal/secrets"
	"github.com/SanwalBhatti2904/api-fortress/internal/storage"
	"github.com/SanwalBhatti2904/api-fortress/internal/types"
)

// Mode selects the assessment mode.
type Mode string

const (
	ModePassive Mode = "passive"
	ModeActive  Mode = "active"
)

// Config controls one run.
type Config struct {
	ProjectID   int64
	Mode        Mode
	EndpointIDs []int64 // empty = all endpoints of the project
	Settings    types.AppSettings
}

// Engine runs assessments.
type Engine struct {
	store   *storage.Store
	secrets *secrets.Store
	bridge  *analyzer.Bridge
	mu      sync.Mutex
	running map[int64]context.CancelFunc
}

// New creates an engine.
func New(store *storage.Store, sec *secrets.Store, bridge *analyzer.Bridge) *Engine {
	return &Engine{store: store, secrets: sec, bridge: bridge, running: map[int64]context.CancelFunc{}}
}

// Cancel aborts a running assessment.
func (e *Engine) Cancel(assessmentID int64) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if cancel, ok := e.running[assessmentID]; ok {
		cancel()
		return true
	}
	return false
}

// IsRunning reports whether an assessment is currently active.
func (e *Engine) IsRunning(assessmentID int64) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ok := e.running[assessmentID]
	return ok
}

// Start launches an assessment in the background and returns its id.
// The caller must have already persisted the assessment row (status running).
func (e *Engine) Start(a *types.Assessment, cfg Config, policy *authz.Policy) error {
	if _, err := e.store.GetProject(a.ProjectID); err != nil {
		return fmt.Errorf("project %d not found", a.ProjectID)
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.mu.Lock()
	e.running[a.ID] = cancel
	e.mu.Unlock()
	go func() {
		defer func() {
			e.mu.Lock()
			delete(e.running, a.ID)
			e.mu.Unlock()
			cancel()
		}()
		e.run(ctx, a, cfg, policy)
	}()
	return nil
}

// run executes the whole assessment.
func (e *Engine) run(ctx context.Context, a *types.Assessment, cfg Config, policy *authz.Policy) {
	mode := Mode(cfg.Mode)
	endpoints, err := e.selectEndpoints(cfg)
	if err != nil {
		a.Status = "failed"
		a.Error = err.Error()
		now := time.Now().UTC()
		a.FinishedAt = &now
		e.store.UpdateAssessment(a)
		return
	}
	if len(endpoints) == 0 {
		a.Status = "failed"
		a.Error = "no endpoints to assess"
		now := time.Now().UTC()
		a.FinishedAt = &now
		e.store.UpdateAssessment(a)
		return
	}
	a.Targets = len(endpoints)

	// Per-host request budget: active mode needs more room.
	maxTotal := cfg.Settings.MaxRequestsPerRun
	if mode == ModeActive {
		// each endpoint may consume: 1 primary + 1 no-auth + 1 OPTIONS + up to N rate probes
		maxTotal = cfg.Settings.MaxRequestsPerRun + len(endpoints)*(2+cfg.Settings.RateProbeCount)
	}
	// Per-host cap: never below 120, but sized from the work actually planned for the
	// busiest host so a large single-host inventory is not silently truncated.
	perEndpoint := 2 + cfg.Settings.RateProbeCount
	perHostCount := map[string]int{}
	busiest := 0
	for _, ep := range endpoints {
		perHostCount[ep.Host]++
		if perHostCount[ep.Host] > busiest {
			busiest = perHostCount[ep.Host]
		}
	}
	maxPerHost := busiest * perEndpoint
	if maxPerHost < 120 {
		maxPerHost = 120
	}
	budget := httpclient.NewBudget(maxTotal, maxPerHost, cfg.Settings.ReqDelayMs)

	client := httpclient.NewClient(httpclient.Options{
		Policy:          policy,
		Timeout:         time.Duration(cfg.Settings.RequestTimeoutSec) * time.Second,
		VerifyTLS:       cfg.Settings.VerifyTLS,
		MaxConnsPerHost: cfg.Settings.MaxConcurrency,
	}, budget)

	// Resolve credentials for this project (never logged).
	cred := e.resolveCredentials(cfg.ProjectID)

	var (
		wg          sync.WaitGroup
		findingsMu  sync.Mutex
		findings    []types.Finding
		completed   int64
		requestsNow int64
		mergeTotal  MergeStats
		statusCodes = map[int64]int{}
		epFailed    = map[int64]bool{}
		budgetHit   int
	)

	sem := make(chan struct{}, max(1, cfg.Settings.MaxConcurrency))
	var lastErr string

	for i := range endpoints {
		ep := endpoints[i]
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(ep types.Endpoint) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			res := e.assessEndpoint(ctx, client, ep, mode, cfg, a.ID, cred)
			findingsMu.Lock()
			findings = append(findings, res.findings...)
			requestsNow += int64(res.requests)
			mergeTotal.add(res.merge)
			if res.statusCode > 0 {
				statusCodes[ep.ID] = res.statusCode
			}
			if res.err != nil || res.blocked {
				epFailed[ep.ID] = true
			}
			if res.err != nil {
				lastErr = res.err.Error()
				if strings.Contains(lastErr, "budget exhausted") {
					budgetHit++
				}
			}
			completed++
			a.Progress = float64(completed) / float64(len(endpoints)) * 100
			a.Requests = int(requestsNow)
			a.Findings = len(findings)
			_ = e.store.UpdateAssessment(a)
			findingsMu.Unlock()
		}(ep)
	}
	wg.Wait()

	a.Requests = budget.Total()
	a.Findings = len(findings)
	a.Progress = 100

	// Persist findings and update endpoint risk.
	riskByEndpoint := map[int64]int{}
	for i := range findings {
		f := findings[i]
		if err := e.store.AddFinding(&f); err != nil {
			continue
		}
		sevWeight := map[types.Severity]int{
			types.SeverityCritical: 40, types.SeverityHigh: 20, types.SeverityMedium: 8, types.SeverityLow: 3, types.SeverityInfo: 1,
		}[f.Severity]
		riskByEndpoint[f.EndpointID] += sevWeight
	}
	for _, ep := range endpoints {
		risk := riskByEndpoint[ep.ID]
		if risk > 100 {
			risk = 100
		}
		status := "tested"
		if epFailed[ep.ID] {
			status = "error"
		}
		if err := e.store.UpdateEndpointStatus(ep.ID, status, risk, time.Now().UTC(), ep.AuthType, statusCodes[ep.ID]); err != nil {
			continue
		}
	}

	if budgetHit > 0 {
		a.Error = fmt.Sprintf("%d endpoint(s) were not fully assessed: the request budget was exhausted (raise max_requests_per_run or split the inventory)", budgetHit)
	} else if a.Error == "" && lastErr != "" && len(epFailed) == len(endpoints) {
		a.Error = "every endpoint failed; last error: " + lastErr
	}
	a.ConfigJSON = withAnalyzerStats(a.ConfigJSON, e.bridge != nil && e.bridge.Available(), mergeTotal)
	if ctx.Err() != nil {
		a.Status = "cancelled"
	} else {
		a.Status = "completed"
	}
	now := time.Now().UTC()
	a.FinishedAt = &now
	_ = e.store.UpdateAssessment(a)
}

// assessEndpointStatus is a small helper for endpoint status transitions.

func (e *Engine) selectEndpoints(cfg Config) ([]types.Endpoint, error) {
	all, err := e.store.ListEndpoints(cfg.ProjectID)
	if err != nil {
		return nil, err
	}
	if len(cfg.EndpointIDs) == 0 {
		return all, nil
	}
	wanted := map[int64]bool{}
	for _, id := range cfg.EndpointIDs {
		wanted[id] = true
	}
	var out []types.Endpoint
	for _, ep := range all {
		if wanted[ep.ID] {
			out = append(out, ep)
		}
	}
	return out, nil
}

// credentials carries resolved (decrypted) credentials for a project.
type credentials struct {
	Bearer    string
	APIKeyHdr string
	APIKeyVal string
	BasicUser string
	BasicPass string
}

func (e *Engine) resolveCredentials(projectID int64) credentials {
	var c credentials
	if e.secrets == nil {
		return c
	}
	refs, err := e.store.ListSecretRefs(projectID)
	if err != nil {
		return c
	}
	for _, r := range refs {
		val, err := e.secrets.Get(r.Ref)
		if err != nil || val == "" {
			continue
		}
		switch r.Kind {
		case "bearer":
			c.Bearer = val
		case "api_key_header":
			c.APIKeyHdr = val
		case "api_key_val":
			c.APIKeyVal = val
		case "basic_user":
			c.BasicUser = val
		case "basic_pass":
			c.BasicPass = val
		}
	}
	return c
}

// authHeaders builds the request headers carrying credentials.
func (c credentials) headers() map[string]string {
	h := map[string]string{}
	if c.Bearer != "" {
		h["Authorization"] = "Bearer " + c.Bearer
	} else if c.BasicUser != "" && c.BasicPass != "" {
		h["Authorization"] = "Basic " + basicEncode(c.BasicUser+":"+c.BasicPass)
	}
	if c.APIKeyHdr != "" && c.APIKeyVal != "" {
		h[c.APIKeyHdr] = c.APIKeyVal
	}
	return h
}

func basicEncode(s string) string {
	const b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	src := []byte(s)
	var out strings.Builder
	for i := 0; i < len(src); i += 3 {
		var b [3]byte = [3]byte{}
		n := copy(b[:], src[i:])
		out.WriteByte(b64[b[0]>>2])
		out.WriteByte(b64[(b[0]&0x03)<<4|b[1]>>4])
		if n > 1 {
			out.WriteByte(b64[(b[1]&0x0f)<<2|b[2]>>6])
		} else {
			out.WriteByte('=')
		}
		if n > 2 {
			out.WriteByte(b64[b[2]&0x3f])
		} else {
			out.WriteByte('=')
		}
	}
	return out.String()
}

// endpointResult is the outcome of assessing a single endpoint.
type endpointResult struct {
	findings   []types.Finding
	requests   int
	statusCode int  // HTTP status of the primary probe; 0 when none was observed
	blocked    bool // the authorization boundary refused the request
	merge      MergeStats
	err        error
}

// assessEndpoint runs all checks for one endpoint and returns the result.
//
// Active mode only ever sends GET, HEAD and OPTIONS (see httpclient.IsSafeMethod).
// Endpoints documented with a mutating method (POST/PUT/PATCH/DELETE ...) get a
// single OPTIONS probe and an informational SCOPE-002 finding; their method is
// never executed against the target.
func (e *Engine) assessEndpoint(ctx context.Context, client *httpclient.Client, ep types.Endpoint, mode Mode, cfg Config, assessmentID int64, cred credentials) endpointResult {
	var res endpointResult
	targetURL, err := buildURL(ep)
	if err != nil {
		res.err = err
		return res
	}

	input := checks.Input{
		Endpoint: ep,
		URL:      targetURL,
		Settings: cfg.Settings,
	}

	// Load the documented schema (OpenAPI) if present.
	if ep.SchemaJSON != "" {
		var schema map[string]any
		if err := json.Unmarshal([]byte(ep.SchemaJSON), &schema); err == nil {
			input.Schema = schema
		}
	}

	runChecks := func() []types.Finding {
		var out []types.Finding
		for _, c := range checks.Registry {
			c.Run(input, &out)
		}
		return out
	}
	finish := func(out []types.Finding) endpointResult {
		for i := range out {
			out[i].AssessmentID = assessmentID
		}
		res.findings = out
		return res
	}

	// --- Passive mode: only spec-derived checks (no requests) ---
	if mode == ModePassive {
		return finish(runChecks())
	}

	// --- Active mode ---
	authHdrs := cred.headers()

	// Mutating methods are never executed: OPTIONS probe only.
	if !httpclient.IsSafeMethod(ep.Method) {
		if ctx.Err() == nil {
			optResp, err := client.Do(ctx, "OPTIONS", targetURL, nil, map[string]string{
				"Origin":                        "https://apifortress.invalid",
				"Access-Control-Request-Method": ep.Method,
			})
			if err == nil {
				res.requests++
				input.OptionsResp = optResp
				res.statusCode = optResp.StatusCode
			} else if httpclient.IsPolicyError(err) {
				res.blocked = true
				return finish([]types.Finding{blockedFinding(ep, err.Error(), assessmentID)})
			}
		}
		out := runChecks()
		out = append(out, unsafeMethodFinding(ep, assessmentID))
		return finish(out)
	}

	// 1. Primary request WITH credentials.
	resp, err := client.Do(ctx, ep.Method, targetURL, nil, authHdrs)
	if err != nil {
		if httpclient.IsPolicyError(err) {
			// blocked by authorization boundary: record informational finding
			res.blocked = true
			return finish([]types.Finding{blockedFinding(ep, err.Error(), assessmentID)})
		}
		res.err = err
		return res
	}
	res.requests++
	res.statusCode = resp.StatusCode
	input.Resp = resp

	// JWT inspection when a bearer token is configured.
	if cred.Bearer != "" && strings.HasPrefix(cred.Bearer, "eyJ") {
		if hdr, payload, err := checks.DecodeJWT(cred.Bearer); err == nil {
			input.JWTHeader, input.JWTPayload = hdr, payload
		}
	}

	// 2. Same request WITHOUT credentials (skip when endpoint is public by design).
	if ep.AuthType != types.AuthNone {
		noAuth, err := client.Do(ctx, ep.Method, targetURL, nil, map[string]string{})
		if err == nil {
			res.requests++
			input.NoAuthResp = noAuth
		}
	}

	// 3. OPTIONS probe for CORS and method configuration.
	if ctx.Err() == nil {
		optResp, err := client.Do(ctx, "OPTIONS", targetURL, nil, map[string]string{
			"Origin":                        "https://apifortress.invalid",
			"Access-Control-Request-Method": ep.Method,
		})
		if err == nil {
			res.requests++
			input.OptionsResp = optResp
		}
	}

	// 4. Conservative rate-limit verification (only on 2xx endpoints, capped).
	if ctx.Err() == nil && resp.StatusCode < 300 && cfg.Settings.RateProbeCount > 0 {
		probe := e.rateProbe(ctx, client, targetURL, ep.Method, authHdrs, cfg.Settings.RateProbeCount, resp.Headers)
		res.requests += probe.RequestsSent
		input.RateProbe = probe
	}

	// 5. Run all checks.
	out := runChecks()

	// 6. Rust analyzer: merge its observations into the findings.
	if e.bridge != nil && e.bridge.Available() {
		res.merge = e.enrichWithAnalyzer(&input, &out, assessmentID, ep)
	}
	return finish(out)
}

// unsafeMethodFinding documents that a mutating operation was deliberately not executed.
func unsafeMethodFinding(ep types.Endpoint, assessmentID int64) types.Finding {
	return types.Finding{
		CheckID:       "SCOPE-002",
		Title:         "Mutating operation not actively tested",
		Severity:      types.SeverityInfo,
		Confidence:    types.ConfidenceConfirmed,
		Category:      "scope",
		EndpointID:    ep.ID,
		EndpointLabel: fmt.Sprintf("%s %s on %s", ep.Method, ep.Path, ep.Host),
		ProjectID:     ep.ProjectID,
		AssessmentID:  assessmentID,
		Evidence:      "The endpoint is documented with method " + ep.Method + ". Only an OPTIONS probe was sent; no " + ep.Method + " request was issued.",
		Explanation:   "API Fortress is a defensive auditor: it sends only GET, HEAD and OPTIONS requests so an assessment can never create, modify or delete data on a target.",
		Reproduction:  "Not applicable: the operation was intentionally skipped.",
		Remediation:   "Verify authentication, authorization and input validation of this operation manually, in a non-production environment, with your own tooling.",
		Observations:  "confirmed",
	}
}

// rateProbe performs a conservative, user-configured rate-limit verification.
// It stops immediately on 429/503 or Retry-After, and never exceeds probeCount.
func (e *Engine) rateProbe(ctx context.Context, client *httpclient.Client, targetURL, method string, hdrs map[string]string, probeCount int, initial map[string][]string) *checks.RateProbeResult {
	probe := &checks.RateProbeResult{RateLimitHeaders: map[string]string{}}
	for k, v := range collectRateHeaders(initial) {
		probe.RateLimitHeaders[k] = v
	}
	for i := 0; i < probeCount; i++ {
		if ctx.Err() != nil {
			break
		}
		r, err := client.Do(ctx, method, targetURL, nil, hdrs)
		if err != nil {
			break
		}
		probe.RequestsSent++
		for k, v := range collectRateHeaders(r.Headers) {
			probe.RateLimitHeaders[k] = v
		}
		if r.StatusCode == 429 || r.StatusCode == 503 {
			probe.Limited = true
			probe.StatusBarred = r.StatusCode
			if ra := r.Headers.Get("Retry-After"); ra != "" {
				if n, err := strconv.Atoi(strings.TrimSpace(ra)); err == nil {
					probe.RetryAfterSec = n
				}
			}
			break // stop immediately: respect the protective response
		}
	}
	return probe
}

func collectRateHeaders(h map[string][]string) map[string]string {
	out := map[string]string{}
	for k, v := range h {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "ratelimit") || strings.Contains(lk, "rate-limit") || lk == "retry-after" {
			if len(v) > 0 {
				out[k] = v[0]
			}
		}
	}
	return out
}

func blockedFinding(ep types.Endpoint, reason string, assessmentID int64) types.Finding {
	return types.Finding{
		CheckID:       "SCOPE-001",
		Title:         "Request blocked by authorization boundary",
		Severity:      types.SeverityInfo,
		Confidence:    types.ConfidenceConfirmed,
		Category:      "scope",
		EndpointID:    ep.ID,
		EndpointLabel: fmt.Sprintf("%s %s on %s", ep.Method, ep.Path, ep.Host),
		ProjectID:     ep.ProjectID,
		AssessmentID:  assessmentID,
		Evidence:      redact.String(reason),
		Explanation:   "API Fortress only issues requests to hosts in the authorized target list of the project. This request was blocked before it left the machine.",
		Reproduction:  "Review the authorized hosts in project settings.",
		Remediation:   "Add the host to the authorized target list if (and only if) you own it or are authorized to test it.",
		Observations:  "confirmed",
	}
}

// pathParamRe matches OpenAPI path templates such as {id}. They are replaced
// with the neutral placeholder "1" so a probe hits a well-formed URL instead of
// a literal "{id}" that would only ever yield 404s.
var pathParamRe = regexp.MustCompile(`\{[^/{}]+\}`)

// buildURL derives the request URL for an endpoint. The scheme recorded on
// the endpoint (from the OpenAPI server URL or base URL) is honored; it
// defaults to https. The host must still pass the authorization boundary.
func buildURL(ep types.Endpoint) (string, error) {
	host := ep.Host
	if host == "" {
		return "", fmt.Errorf("endpoint %s %s has no host", ep.Method, ep.Path)
	}
	scheme := ep.Scheme
	if scheme == "" {
		scheme = "https"
	}
	if strings.HasPrefix(host, "http://") {
		scheme = "http"
		host = strings.TrimPrefix(host, "http://")
	} else if strings.HasPrefix(host, "https://") {
		host = strings.TrimPrefix(host, "https://")
	}
	host = strings.TrimSuffix(host, "/")
	path := pathParamRe.ReplaceAllString(ep.Path, "1")
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return fmt.Sprintf("%s://%s%s", scheme, host, path), nil
}

// enrichWithAnalyzer asks the Rust analyzer for a second opinion on the primary
// response and merges the result into out (see mergeAnalyzerResponse). On any
// analyzer failure the Go findings stand unchanged.
func (e *Engine) enrichWithAnalyzer(in *checks.Input, out *[]types.Finding, assessmentID int64, ep types.Endpoint) MergeStats {
	req := &analyzer.Request{
		AnalyzeHeaders:    true,
		AnalyzeDisclosure: true,
		Response:          analyzerResponse(in.Resp),
	}
	if in.Schema != nil && in.Resp != nil && in.Resp.StatusCode >= 200 && in.Resp.StatusCode < 300 {
		req.AnalyzeSchema = true
		if b, err := json.Marshal(in.Schema); err == nil {
			req.Schema = b
		}
	}
	resp, err := e.bridge.Analyze(req)
	if err != nil {
		return MergeStats{}
	}
	st := mergeAnalyzerResponse(resp, out, ep, assessmentID)
	st.Calls = 1
	return st
}

// withAnalyzerStats records whether the Rust analyzer was active and how much
// it contributed, inside the assessment's JSON config.
func withAnalyzerStats(cfgJSON string, active bool, m MergeStats) string {
	cfg := map[string]any{}
	if cfgJSON != "" {
		_ = json.Unmarshal([]byte(cfgJSON), &cfg)
	}
	cfg["analyzer"] = map[string]any{"active": active, "calls": m.Calls, "corroborated": m.Corroborated, "added": m.Added}
	b, err := json.Marshal(cfg)
	if err != nil {
		return cfgJSON
	}
	return string(b)
}

func analyzerResponse(r *httpclient.Response) *analyzer.Response {
	if r == nil {
		return nil
	}
	headers := map[string]string{}
	for k, v := range r.Headers {
		if len(v) > 0 {
			headers[k] = v[0]
		}
	}
	return &analyzer.Response{
		StatusCode: r.StatusCode,
		Status:     r.Status,
		Headers:    headers,
		Body:       string(r.Body[:min(len(r.Body), 256*1024)]),
		URL:        r.URL,
		ElapsedMs:  float64(r.Elapsed.Milliseconds()),
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

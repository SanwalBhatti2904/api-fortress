package checks

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/SanwalBhatti2904/api-fortress/internal/types"
)

// ---------- Missing authentication (active mode) ----------

type authMissingCheck struct{}

func (authMissingCheck) ID() string       { return "AUTH-001" }
func (authMissingCheck) Title() string    { return "Authentication enforcement" }
func (authMissingCheck) Category() string { return "authentication" }
func (authMissingCheck) OWASP() string    { return "API1:2023 Broken Object Level Authorization" }

func (c authMissingCheck) Run(in Input, out *[]types.Finding) {
	r := in.Resp
	if r == nil {
		return
	}
	// Endpoint documented (or configured) with auth but returns data without any
	documented := in.Endpoint.AuthType != types.AuthNone && in.Endpoint.AuthType != types.AuthUnknown
	// With the unauthenticated probe (active mode), an authenticated endpoint
	// that still yields 2xx without credentials is a strong signal.
	if in.NoAuthResp != nil && documented && in.NoAuthResp.StatusCode < 300 {
		*out = append(*out, finding(c, in, types.SeverityCritical, types.ConfidenceConfirmed,
			"Endpoint returns data without authentication",
			fmt.Sprintf("Request without any credentials returned status %d; with credentials the status was %d.", in.NoAuthResp.StatusCode, r.StatusCode),
			"The endpoint appears to enforce no authentication: removing the Authorization header and all credentials still returned a successful response. Anyone who can reach the API can read this data.",
			fmt.Sprintf("Send %s %s without an Authorization header or API key and observe a 2xx response.", in.Endpoint.Method, in.Endpoint.Path),
			"Require authentication on every endpoint that is not intentionally public, and return 401/403 for anonymous access. Verify the gateway does not fall back to anonymous when the header is absent."))
	}
	// Passive signal: endpoints documented without any security scheme are
	// reported by AUTH-002 when a 2xx is observed with credentials present.
}

// ---------- Authentication configuration ----------

type authConfigCheck struct{}

func (authConfigCheck) ID() string       { return "AUTH-002" }
func (authConfigCheck) Title() string    { return "Authentication configuration" }
func (authConfigCheck) Category() string { return "authentication" }
func (authConfigCheck) OWASP() string    { return "API2:2023 Broken Authentication" }

func (c authConfigCheck) Run(in Input, out *[]types.Finding) {
	r := in.Resp
	if r == nil {
		return
	}
	// WWW-Authenticate on 401 responses is expected; note its absence.
	if r.StatusCode == 401 && r.Headers.Get("WWW-Authenticate") == "" {
		*out = append(*out, finding(c, in, types.SeverityInfo, types.ConfidenceConfirmed,
			"401 response without WWW-Authenticate challenge",
			fmt.Sprintf("Status 401 carried no WWW-Authenticate header."),
			"Standard clients use the WWW-Authenticate challenge to discover which scheme to use. Its absence is not a vulnerability but degrades interoperability and can hide misrouted gateways.",
			"Request the endpoint without credentials and inspect the 401 response.",
			"Return WWW-Authenticate: Bearer (or the applicable scheme) with 401 responses."))
	}
	// Basic auth usage — informational unless over HTTP (HTTPS-001 covers that)
	if r.StatusCode == 401 {
		if wa := r.Headers.Get("WWW-Authenticate"); strings.HasPrefix(strings.ToLower(wa), "basic") {
			*out = append(*out, finding(c, in, types.SeverityLow, types.ConfidenceConfirmed,
				"Basic authentication in use",
				fmt.Sprintf("WWW-Authenticate: %s.", wa),
				"Basic authentication sends base64-encoded credentials on every request. It is acceptable over TLS with strong passwords, but it cannot expire tokens and pairs poorly with API clients that cache credentials.",
				"Inspect the WWW-Authenticate header on a 401 response.",
				"Prefer short-lived bearer tokens (OAuth2/OIDC) for APIs; if Basic must stay, enforce TLS, rate limiting and MFA for credential use."))
		}
	}
	// 200 with an HTML login page would be caught by DISC-003.
}

// ---------- JWT configuration inspection ----------

type jwtCheck struct{}

func (jwtCheck) ID() string       { return "AUTH-003" }
func (jwtCheck) Title() string    { return "JWT configuration inspection" }
func (jwtCheck) Category() string { return "authentication" }
func (jwtCheck) OWASP() string    { return "API2:2023 Broken Authentication" }

// decodeJWT parses a JWT's header and payload without verifying the signature.
// It never leaves the local process.
func decodeJWT(token string) (map[string]any, map[string]any, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return nil, nil, fmt.Errorf("token has %d segments, expected 3", len(parts))
	}
	dec := func(s string) ([]byte, error) {
		s = strings.ReplaceAll(s, "-", "+")
		s = strings.ReplaceAll(s, "_", "/")
		switch len(s) % 4 {
		case 2:
			s += "=="
		case 3:
			s += "="
		}
		return base64.StdEncoding.DecodeString(s)
	}
	hb, err := dec(parts[0])
	if err != nil {
		return nil, nil, fmt.Errorf("header: %w", err)
	}
	pb, err := dec(parts[1])
	if err != nil {
		return nil, nil, fmt.Errorf("payload: %w", err)
	}
	var header, payload map[string]any
	if err := json.Unmarshal(hb, &header); err != nil {
		return nil, nil, err
	}
	if err := json.Unmarshal(pb, &payload); err != nil {
		return nil, nil, err
	}
	return header, payload, nil
}

func (c jwtCheck) Run(in Input, out *[]types.Finding) {
	if in.JWTPayload == nil {
		return
	}
	alg, _ := in.JWTHeader["alg"].(string)
	if strings.ToLower(alg) == "none" {
		*out = append(*out, finding(c, in, types.SeverityCritical, types.ConfidenceConfirmed,
			"JWT allows the \u201cnone\u201d algorithm",
			fmt.Sprintf("Token header alg=%q.", alg),
			"The none algorithm means unsigned tokens are accepted. An attacker can alter the payload (e.g. change sub or role claims) and the server will trust it.",
			"Decode the access token header (this is done locally by API Fortress; the signature is never verified or required).",
			"Reject tokens with alg none; pin an explicit allow-list of algorithms (RS256/ES256) in the verifier."))
	}
	// exp / iat sanity
	if _, ok := in.JWTPayload["exp"]; !ok {
		*out = append(*out, finding(c, in, types.SeverityHigh, types.ConfidenceConfirmed,
			"JWT has no expiration claim",
			"Token payload contains no exp claim.",
			"A token without exp never expires on its own: a leaked token remains valid until manually revoked.",
			"Decode the token payload locally and check for the exp claim.",
			"Always issue short-lived tokens with exp, plus refresh tokens with rotation."))
	}
	// long-lived tokens
	if exp, ok := in.JWTPayload["exp"].(float64); ok {
		// a JWT valid for more than 30 days is unusually long-lived
		// exp is epoch seconds; we cannot know "now" server side without a
		// clock, so approximate against the assessment time.
		if iat, ok2 := in.JWTPayload["iat"].(float64); ok2 && exp-iat > 30*24*3600 {
			*out = append(*out, finding(c, in, types.SeverityMedium, types.ConfidenceConfirmed,
				"JWT lifetime exceeds 30 days",
				fmt.Sprintf("Token lifetime derived from exp-iat = %.0f hours.", (exp-iat)/3600),
				"Long-lived access tokens multiply the impact of token leakage because revocation windows are longer and rotation is infrequent.",
				"Decode the token locally and compute exp-iat.",
				"Keep access token lifetimes in minutes to hours; use refresh tokens for longer sessions."))
		}
	}
}

// ---------- HTTP method configuration ----------

type methodConfigCheck struct{}

func (methodConfigCheck) ID() string       { return "METHOD-001" }
func (methodConfigCheck) Title() string    { return "HTTP method configuration" }
func (methodConfigCheck) Category() string { return "methods" }
func (methodConfigCheck) OWASP() string    { return "API8:2023 Security Misconfiguration" }

func (c methodConfigCheck) Run(in Input, out *[]types.Finding) {
	if in.OptionsResp == nil {
		return
	}
	allow := in.OptionsResp.Headers.Get("Allow")
	acam := in.OptionsResp.Headers.Get("Access-Control-Allow-Methods")
	combined := strings.ToLower(allow + " " + acam)
	if combined == "" {
		return
	}
	var risky []string
	for _, m := range []string{"trace", "track", "connect", "put", "delete", "patch"} {
		if strings.Contains(combined, m) {
			risky = append(risky, strings.ToUpper(m))
		}
	}
	if len(risky) == 0 {
		return
	}
	var dangerous []string
	for _, m := range risky {
		if m == "TRACE" || m == "TRACK" {
			dangerous = append(dangerous, m)
		}
	}
	if len(dangerous) > 0 {
		*out = append(*out, finding(c, in, types.SeverityMedium, types.ConfidenceConfirmed,
			"Risky HTTP methods enabled (TRACE/TRACK)",
			fmt.Sprintf("Allow/A-C-Allow-Methods include: %s.", strings.Join(risky, ", ")),
			"TRACE can reflect request bodies back, aiding cross-site tracing attacks; TRACK is its Microsoft alias. State-changing methods should exist only where the API design requires them.",
			fmt.Sprintf("Send OPTIONS %s and read the Allow and Access-Control-Allow-Methods headers.", in.Endpoint.Path),
			"Disable TRACE/TRACK at the web server. Expose PUT/PATCH/DELETE only on documented operations and protect them with authentication and authorization."))
		return
	}
	*out = append(*out, finding(c, in, types.SeverityInfo, types.ConfidenceConfirmed,
		"State-changing HTTP methods exposed",
		fmt.Sprintf("Allow/A-C-Allow-Methods include: %s.", strings.Join(risky, ", ")),
		"State-changing methods (PUT/PATCH/DELETE) increase the blast radius of CSRF and confused-deputy bugs when auth is token-based rather than cookie-based.",
		fmt.Sprintf("Send OPTIONS %s and read the Allow header.", in.Endpoint.Path),
		"Keep only the methods the API actually implements, verify authorization per method, and never rely on CORS as the sole protection for state changes."))
}

// ---------- Rate-limit verification ----------

type rateLimitCheck struct{}

func (rateLimitCheck) ID() string       { return "RATE-001" }
func (rateLimitCheck) Title() string    { return "Rate-limit configuration" }
func (rateLimitCheck) Category() string { return "rate-limit" }
func (rateLimitCheck) OWASP() string    { return "API4:2023 Unrestricted Resource Consumption" }

func (c rateLimitCheck) Run(in Input, out *[]types.Finding) {
	r := in.Resp
	if r == nil {
		return
	}
	// Collect rate-limit related headers from the primary response.
	rlHeaders := collectRateHeaders(r.Headers)
	if in.RateProbe != nil {
		for k, v := range in.RateProbe.RateLimitHeaders {
			rlHeaders[k] = v
		}
	}
	if len(rlHeaders) == 0 && (in.RateProbe == nil || !in.RateProbe.Limited) {
		*out = append(*out, finding(c, in, types.SeverityMedium, types.ConfidencePotential,
			"No rate-limit headers observed",
			fmt.Sprintf("Response to %s %s exposed no X-RateLimit-*/RateLimit-*/Retry-After headers%s.",
				in.Endpoint.Method, in.Endpoint.Path, rateProbeNote(in)),
			"The API advertises no rate-limit contract. Without observable limits, automated abuse can consume CPU, database connections or third-party quotas. Absence of headers is not proof that no limiter exists — it may be enforced invisibly — hence 'potential'.",
			fmt.Sprintf("Request %s repeatedly (API Fortress sends a small, capped probe) and inspect headers and status codes for limit signals.", in.Endpoint.Path),
			"Enforce per-key/per-IP limits at the gateway and advertise them with standardized RateLimit-* headers (IETF draft) and Retry-After on 429 responses."))
		return
	}
	// Headers present: informational summary of the observed contract.
	var parts []string
	keys := make([]string, 0, len(rlHeaders))
	for k := range rlHeaders {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s: %s", k, rlHeaders[k]))
	}
	// Check 429 behavior
	if in.RateProbe != nil && in.RateProbe.Limited {
		extra := fmt.Sprintf(" A protective response (%d) was observed after %d requests.", in.RateProbe.StatusBarred, in.RateProbe.RequestsSent)
		if in.RateProbe.RetryAfterSec > 0 {
			extra += fmt.Sprintf(" Retry-After: %ds.", in.RateProbe.RetryAfterSec)
		}
		*out = append(*out, finding(c, in, types.SeverityInfo, types.ConfidenceConfirmed,
			"Rate limiting active with observable contract",
			strings.Join(parts, "; ")+"."+extra,
			"The API advertises rate limits and enforces them with a protective response. This is the expected configuration for resource-consumption protection.",
			"Send sequential requests and observe 429/503 plus Retry-After.",
			"No action required; ensure limits are per-credential (not just per-IP) and that 429 responses include Retry-After."))
		return
	}
	*out = append(*out, finding(c, in, types.SeverityInfo, types.ConfidenceConfirmed,
		"Rate-limit headers present",
		strings.Join(parts, "; ")+rateProbeNote(in),
		"Rate-limit headers make the consumption contract explicit for well-behaved clients.",
		"Inspect response headers.",
		"No action required."))
}

func rateProbeNote(in Input) string {
	if in.RateProbe != nil {
		return fmt.Sprintf("; conservative probe (%d requests) did not trigger a limit", in.RateProbe.RequestsSent)
	}
	return ""
}

func collectRateHeaders(h map[string][]string) map[string]string {
	out := map[string]string{}
	for k, v := range h {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "ratelimit") || strings.Contains(lk, "rate-limit") || lk == "retry-after" || lk == "x-ratelimit-remaining" {
			if len(v) > 0 {
				out[k] = v[0]
			}
		}
	}
	return out
}

// ---------- Schema validation ----------

type schemaCheck struct{}

func (schemaCheck) ID() string       { return "SCHEMA-001" }
func (schemaCheck) Title() string    { return "Documented schema vs observed response" }
func (schemaCheck) Category() string { return "schema" }
func (schemaCheck) OWASP() string    { return "API6:2023 Unrestricted Access to Sensitive Business Flows" }

func (c schemaCheck) Run(in Input, out *[]types.Finding) {
	if in.Schema == nil || in.Resp == nil {
		return
	}
	if !successStatus(in.Resp.StatusCode) {
		return
	}
	diffs := DiffSchema(in.Schema, in.Resp.Body)
	if len(diffs) == 0 {
		return
	}
	var parts []string
	for _, d := range diffs {
		parts = append(parts, d.String())
	}
	// Classify severity by the nature of the first few diffs
	sev := types.SeverityLow
	for _, d := range diffs {
		if d.Kind == DiffTypeMismatch && strings.Contains(strings.ToLower(d.Path), "id") {
			sev = types.SeverityMedium
			break
		}
	}
	*out = append(*out, finding(c, in, sev, types.ConfidenceConfirmed,
		fmt.Sprintf("Response does not match documented schema (%d differences)", len(diffs)),
		strings.Join(parts, "; "),
		"Deviations between the documented and the observed contract break clients and often expose sensitive properties that were added without review (a common property-level authorization gap).",
		fmt.Sprintf("Request %s with valid credentials and compare the JSON body with the OpenAPI response schema.", in.Endpoint.Path),
		"Update the specification to match reality, or remove undocumented fields. Sensitive properties must be explicitly authorized per role before appearing in responses."))
}

func successStatus(code int) bool { return code >= 200 && code < 300 }

// DecodeJWT decodes a JWT's header and payload locally without verifying the
// signature. Exposed for the engine's AUTH-003 inspection.
func DecodeJWT(token string) (map[string]any, map[string]any, error) { return decodeJWT(token) }

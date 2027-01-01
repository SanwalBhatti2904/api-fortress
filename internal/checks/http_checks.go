package checks

import (
	"fmt"
	"strings"
	"time"

	"github.com/SanwalBhatti2904/api-fortress/internal/httpclient"
	"github.com/SanwalBhatti2904/api-fortress/internal/redact"
	"github.com/SanwalBhatti2904/api-fortress/internal/types"
)

// ---------- HTTPS enforcement ----------

type httpsCheck struct{}

func (httpsCheck) ID() string       { return "HTTPS-001" }
func (httpsCheck) Title() string    { return "HTTPS enforcement" }
func (httpsCheck) Category() string { return "transport" }
func (httpsCheck) OWASP() string    { return "API8:2023 Security Misconfiguration" }

func (c httpsCheck) Run(in Input, out *[]types.Finding) {
	if in.Resp == nil {
		return
	}
	if !strings.HasPrefix(strings.ToLower(in.URL), "https://") {
		f := finding(c, in, types.SeverityHigh, types.ConfidenceConfirmed,
			"Endpoint is served over plain HTTP",
			fmt.Sprintf("Request URL %s uses an insecure scheme.", redact.String(in.URL)),
			"Data exchanged over plain HTTP — including API credentials, tokens and business payloads — travels unencrypted and can be read or modified by anyone on the network path.",
			fmt.Sprintf("Send a request to %s and observe it completes over http:// without TLS.", in.URL),
			"Serve the API over HTTPS only. Redirect http:// to https:// with a 308/301 and set HSTS on the HTTPS response so clients stop falling back.")
		*out = append(*out, f)
	}
}

// ---------- TLS certificate ----------

type certCheck struct{}

func (certCheck) ID() string       { return "TLS-001" }
func (certCheck) Title() string    { return "TLS certificate validity and expiration" }
func (certCheck) Category() string { return "transport" }
func (certCheck) OWASP() string    { return "API8:2023 Security Misconfiguration" }

func (c certCheck) Run(in Input, out *[]types.Finding) {
	if in.Resp == nil || len(in.Resp.Certs) == 0 {
		return
	}
	cert := in.Resp.Certs[0]
	now := time.Now()
	if now.Before(cert.NotBefore) {
		f := finding(c, in, types.SeverityCritical, types.ConfidenceConfirmed,
			"TLS certificate is not yet valid",
			fmt.Sprintf("Certificate subject=%s notBefore=%s.", cert.Subject, cert.NotBefore.Format(time.RFC3339)),
			"The presented certificate's validity period has not started. Standard clients will reject the connection; monitoring that ignores this can mask a misissued or substituted certificate.",
			"Inspect the certificate served for this host with an HTTPS request and compare the notBefore field against the current date.",
			"Reissue the certificate with a correct validity window and confirm the server presents the intended chain.")
		*out = append(*out, f)
	}
	daysLeft := time.Until(cert.NotAfter).Hours() / 24
	switch {
	case daysLeft < 0:
		*out = append(*out, finding(c, in, types.SeverityCritical, types.ConfidenceConfirmed,
			"TLS certificate has expired",
			fmt.Sprintf("Certificate subject=%s expired %s (%.0f days ago).", cert.Subject, cert.NotAfter.Format("2006-01-02"), -daysLeft),
			"An expired certificate causes hard failures for standard clients and frequently signals that automated renewal has broken.",
			"Request the endpoint over HTTPS and read the certificate expiration date.",
			"Renew the certificate immediately and fix the automated renewal job (ACME) so it runs well before expiry."))
	case daysLeft <= 14:
		*out = append(*out, finding(c, in, types.SeverityMedium, types.ConfidenceConfirmed,
			"TLS certificate expires soon",
			fmt.Sprintf("Certificate subject=%s expires %s (%.0f days left).", cert.Subject, cert.NotAfter.Format("2006-01-02"), daysLeft),
			"A certificate expiring within two weeks leaves little margin for renewal problems and planned maintenance windows.",
			"Request the endpoint over HTTPS and read the certificate expiration date.",
			"Confirm automated renewal is scheduled and has run successfully in the last 30 days."))
	}
	if in.Resp.TLSVersion == "TLS 1.0" || in.Resp.TLSVersion == "TLS 1.1" || in.Resp.TLSVersion == "SSL 3.0" {
		*out = append(*out, finding(c, in, types.SeverityHigh, types.ConfidenceConfirmed,
			"Obsolete TLS version negotiated",
			fmt.Sprintf("Connection negotiated %s.", in.Resp.TLSVersion),
			"TLS 1.0/1.1 are deprecated (RFC 8996) and lack modern protections; many compliance regimes explicitly forbid them.",
			"Connect to the endpoint and observe the negotiated TLS version reported by the client.",
			"Disable TLS 1.0/1.1 and support TLS 1.2+ (preferably 1.3) in the load balancer or server configuration."))
	}
}

// ---------- Redirect behavior ----------

type redirectCheck struct{}

func (redirectCheck) ID() string       { return "REDIRECT-001" }
func (redirectCheck) Title() string    { return "Redirect behavior" }
func (redirectCheck) Category() string { return "transport" }
func (redirectCheck) OWASP() string    { return "API8:2023 Security Misconfiguration" }

func (c redirectCheck) Run(in Input, out *[]types.Finding) {
	if in.Resp == nil {
		return
	}
	for _, hop := range in.Resp.Redirects {
		lower := strings.ToLower(hop.To)
		if strings.HasPrefix(lower, "http://") && strings.HasPrefix(strings.ToLower(hop.From), "https://") {
			*out = append(*out, finding(c, in, types.SeverityHigh, types.ConfidenceConfirmed,
				"HTTPS to HTTP redirect downgrade",
				fmt.Sprintf("%s redirected to %s (status %d).", hop.From, hop.To, hop.Status),
				"A redirect from HTTPS to plain HTTP drops the encrypted channel. Clients that follow it silently expose tokens and payloads.",
				"Request the endpoint and follow redirects while logging each hop.",
				"Redirect only to https:// destinations and set HSTS to prevent downgrade attempts."))
		}
	}
	if in.Resp.BlockedRedirect != "" {
		*out = append(*out, finding(c, in, types.SeverityInfo, types.ConfidenceConfirmed,
			"Redirect left the authorized scope and was not followed",
			fmt.Sprintf("Redirect blocked: %s.", redact.String(in.Resp.BlockedRedirect)),
			"API Fortress refuses to follow redirects to hosts outside the authorized target list. The redirect itself was observed and recorded; it may be legitimate (e.g. a CDN) or an open-redirect indicator.",
			"Compare the redirect Location with your authorized host list.",
			"If the destination is expected, add it to the authorized targets. Otherwise validate redirect destinations server-side against an allow-list."))
	}
}

// ---------- Security headers ----------

type securityHeadersCheck struct{}

func (securityHeadersCheck) ID() string       { return "HDR-001" }
func (securityHeadersCheck) Title() string    { return "Security response headers" }
func (securityHeadersCheck) Category() string { return "headers" }
func (securityHeadersCheck) OWASP() string    { return "API8:2023 Security Misconfiguration" }

var recommendedHeaders = []struct {
	Header string
	Why    string
	Fix    string
}{
	{"Strict-Transport-Security", "Forces HTTPS on future requests, preventing protocol downgrade and cookie hijacking on first revisit.", "Add Strict-Transport-Security: max-age=31536000 once HTTPS is enforced everywhere."},
	{"X-Content-Type-Options", "Stops browsers MIME-sniffing API responses into executable content.", "Add X-Content-Type-Options: nosniff."},
	{"X-Frame-Options", "Prevents clickjacking when a response could be rendered as a page.", "Add X-Frame-Options: DENY (or frame-ancestors via CSP) unless embedding is intended."},
	{"Content-Security-Policy", "Restricts what embedded content a browser may load or execute for HTML responses.", "Add a restrictive Content-Security-Policy, e.g. default-src 'none'; frame-ancestors 'none'."},
	{"Cache-Control", "Prevents proxies and browsers from caching potentially sensitive API responses.", "Add Cache-Control: no-store on responses carrying personal or session data."},
}

func (c securityHeadersCheck) Run(in Input, out *[]types.Finding) {
	if in.Resp == nil {
		return
	}
	h := in.Resp.Headers
	var missing []string
	for _, rh := range recommendedHeaders {
		if h.Get(rh.Header) == "" {
			missing = append(missing, rh.Header)
		}
	}
	if len(missing) > 0 {
		// Severity depends on how many and which ones
		sev := types.SeverityLow
		if len(missing) >= 3 {
			sev = types.SeverityMedium
		}
		if h.Get("Strict-Transport-Security") == "" && strings.HasPrefix(strings.ToLower(in.Resp.URL), "https") && len(missing) >= 2 {
			sev = types.SeverityMedium
		}
		ev := fmt.Sprintf("Response to %s %s returned status %d without: %s.",
			in.Endpoint.Method, redact.String(in.Resp.URL), in.Resp.StatusCode, strings.Join(missing, ", "))
		var fixes []string
		for _, rh := range recommendedHeaders {
			for _, m := range missing {
				if m == rh.Header {
					fixes = append(fixes, rh.Fix)
				}
			}
		}
		*out = append(*out, finding(c, in, sev, types.ConfidenceConfirmed,
			"Missing recommended security headers",
			ev,
			"Security response headers are a cheap, effective mitigation layer against clickjacking, MIME confusion, downgrade and caching of sensitive data. Their absence is a configuration gap, not proof of exploitation.",
			fmt.Sprintf("Request %s and inspect the response headers for the missing list above.", redact.String(in.Resp.URL)),
			strings.Join(fixes, " ")))
	}
	// HSTS specifically on HTTPS responses
	if strings.HasPrefix(strings.ToLower(in.Resp.URL), "https") && h.Get("Strict-Transport-Security") == "" {
		*out = append(*out, finding(c, in, types.SeverityLow, types.ConfidenceConfirmed,
			"HTTP Strict Transport Security not set",
			fmt.Sprintf("HTTPS response to %s has no Strict-Transport-Security header.", redact.String(in.Resp.URL)),
			"Without HSTS, a network attacker can force a first-visit or revisit client back to plain HTTP and capture credentials.",
			"Inspect response headers of the HTTPS endpoint.",
			"Add Strict-Transport-Security: max-age=31536000; includeSubDomains after ensuring every subdomain serves HTTPS."))
	}
}

// ---------- Content-Type handling ----------

type contentTypeCheck struct{}

func (contentTypeCheck) ID() string       { return "HDR-002" }
func (contentTypeCheck) Title() string    { return "Content-Type handling" }
func (contentTypeCheck) Category() string { return "headers" }
func (contentTypeCheck) OWASP() string    { return "API8:2023 Security Misconfiguration" }

func (c contentTypeCheck) Run(in Input, out *[]types.Finding) {
	if in.Resp == nil {
		return
	}
	ct := in.Resp.Headers.Get("Content-Type")
	body := string(in.Resp.Body)
	if len(body) > 0 {
		if ct == "" {
			*out = append(*out, finding(c, in, types.SeverityMedium, types.ConfidenceConfirmed,
				"Response body without Content-Type",
				fmt.Sprintf("Status %d with %d bytes of body returned no Content-Type header.", in.Resp.StatusCode, len(body)),
				"Without an explicit Content-Type, browsers may sniff the payload and interpret non-HTML data as markup or script, enabling XSS-style attacks in browser contexts.",
				"Request the endpoint and inspect the raw response headers.",
				"Always set an accurate Content-Type (application/json for APIs) together with X-Content-Type-Options: nosniff."))
			return
		}
		ctLower := strings.ToLower(strings.TrimSpace(strings.Split(ct, ";")[0]))
		trimmed := strings.TrimSpace(body)
		isJSON := strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")
		if isJSON && !strings.Contains(ctLower, "json") {
			*out = append(*out, finding(c, in, types.SeverityLow, types.ConfidenceConfirmed,
				"JSON body served with non-JSON Content-Type",
				fmt.Sprintf("Body appears to be JSON but Content-Type is %q.", ct),
				"A Content-Type that disagrees with the payload confuses clients and middleboxes, weakens content sniffing protections and complicates caching.",
				"Request the endpoint and compare the body shape with the Content-Type header.",
				"Serve JSON payloads as application/json (or application/problem+json for errors)."))
		}
	}
}

// ---------- Cookie security ----------

type cookieCheck struct{}

func (cookieCheck) ID() string       { return "COOKIE-001" }
func (cookieCheck) Title() string    { return "Cookie security attributes" }
func (cookieCheck) Category() string { return "headers" }
func (cookieCheck) OWASP() string    { return "API8:2023 Security Misconfiguration" }

func (c cookieCheck) Run(in Input, out *[]types.Finding) {
	if in.Resp == nil {
		return
	}
	cookies := in.Resp.Headers.Values("Set-Cookie")
	if len(cookies) == 0 {
		return
	}
	for _, raw := range cookies {
		lower := strings.ToLower(raw)
		var missing []string
		if !strings.Contains(lower, "secure") {
			missing = append(missing, "Secure")
		}
		if !strings.Contains(lower, "httponly") {
			missing = append(missing, "HttpOnly")
		}
		if !strings.Contains(lower, "samesite") {
			missing = append(missing, "SameSite")
		}
		if len(missing) > 0 {
			name := redact.SetCookie(raw)
			ev := fmt.Sprintf("Set-Cookie %s lacks: %s.", name, strings.Join(missing, ", "))
			why := map[string]string{
				"Secure":   "Without Secure the cookie is also transmitted over plain HTTP, exposing it to network interception.",
				"HttpOnly": "Without HttpOnly, JavaScript (including injected script) can read the cookie value.",
				"SameSite": "Without SameSite the cookie is attached to cross-site requests, enabling CSRF-style flows.",
			}
			var whys []string
			for _, m := range missing {
				whys = append(whys, why[m])
			}
			*out = append(*out, finding(c, in, types.SeverityMedium, types.ConfidenceConfirmed,
				"Cookie missing security attributes",
				ev,
				strings.Join(whys, " "),
				"Inspect the Set-Cookie header of the response.",
				"Set Secure; HttpOnly; SameSite=Lax (or Strict) on all session cookies."))
		}
	}
}

// ---------- Server information disclosure ----------

type serverInfoCheck struct{}

func (serverInfoCheck) ID() string       { return "DISC-001" }
func (serverInfoCheck) Title() string    { return "Server information disclosure" }
func (serverInfoCheck) Category() string { return "disclosure" }
func (serverInfoCheck) OWASP() string    { return "API3:2023 Broken Object Property Level Authorization" }

func (c serverInfoCheck) Run(in Input, out *[]types.Finding) {
	if in.Resp == nil {
		return
	}
	h := in.Resp.Headers
	var leaks []string
	if v := h.Get("Server"); v != "" && len(v) > 0 && hasVersion(v) {
		leaks = append(leaks, "Server: "+v)
	}
	if v := h.Get("X-Powered-By"); v != "" {
		leaks = append(leaks, "X-Powered-By: "+v)
	}
	if v := h.Get("X-AspNet-Version"); v != "" {
		leaks = append(leaks, "X-AspNet-Version: "+v)
	}
	if v := h.Get("X-Runtime"); v != "" {
		leaks = append(leaks, "X-Runtime: "+v)
	}
	if len(leaks) > 0 {
		*out = append(*out, finding(c, in, types.SeverityLow, types.ConfidenceConfirmed,
			"Server technology and version disclosed",
			strings.Join(leaks, "; "),
			"Version banners let an attacker map the deployment to known CVEs without touching it. On their own they are not vulnerabilities, but they remove cost from reconnaissance.",
			"Inspect the Server / X-Powered-By headers of any response.",
			"Strip or generalize version banners at the reverse proxy (e.g. server_tokens off; proxy_hide_header X-Powered-By)."))
	}
}

func hasVersion(s string) bool {
	return strings.ContainsAny(s, "0123456789")
}

// ---------- CORS configuration ----------

type corsCheck struct{}

func (corsCheck) ID() string       { return "CORS-001" }
func (corsCheck) Title() string    { return "CORS configuration" }
func (corsCheck) Category() string { return "cors" }
func (corsCheck) OWASP() string    { return "API8:2023 Security Misconfiguration" }

func (c corsCheck) Run(in Input, out *[]types.Finding) {
	r := in.Resp
	if r == nil {
		return
	}
	h := r.Headers
	acao := h.Get("Access-Control-Allow-Origin")
	acac := h.Get("Access-Control-Allow-Credentials")
	// Prefer the OPTIONS probe when available (active mode)
	if in.OptionsResp != nil {
		h = in.OptionsResp.Headers
		acao = h.Get("Access-Control-Allow-Origin")
		acac = h.Get("Access-Control-Allow-Credentials")
		r = in.OptionsResp
	}
	if acao == "" && in.OptionsResp == nil {
		// No CORS headers on a normal response and no probe: informational only.
		return
	}
	if acao == "" {
		return
	}
	if strings.TrimSpace(acao) == "*" && strings.TrimSpace(strings.ToLower(acac)) == "true" {
		*out = append(*out, finding(c, in, types.SeverityHigh, types.ConfidenceConfirmed,
			"CORS allows any origin with credentials",
			fmt.Sprintf("Access-Control-Allow-Origin: %s; Access-Control-Allow-Credentials: %s.", acao, acac),
			"Reflecting credentials-enabled CORS for every origin lets any website make authenticated calls to the API and read the responses with the victim's session.",
			"Send an OPTIONS preflight (or a cross-origin styled GET) and inspect the Access-Control-* headers.",
			"Echo a fixed allow-list of origins in Access-Control-Allow-Origin; never combine a wildcard origin with Allow-Credentials: true."))
		return
	}
	if strings.TrimSpace(acao) == "*" {
		*out = append(*out, finding(c, in, types.SeverityInfo, types.ConfidenceConfirmed,
			"CORS open to any origin (no credentials)",
			fmt.Sprintf("Access-Control-Allow-Origin: %s.", acao),
			"A wildcard CORS policy is acceptable for fully public, credential-free data. For anything else it widens who can read responses from a browser context.",
			"Send an OPTIONS preflight and inspect Access-Control-Allow-Origin.",
			"If the data is public this is fine; otherwise restrict the origin allow-list."))
	}
}

// ---------- Error message information exposure ----------

type errorExposureCheck struct{}

func (errorExposureCheck) ID() string       { return "DISC-002" }
func (errorExposureCheck) Title() string    { return "Error message information exposure" }
func (errorExposureCheck) Category() string { return "disclosure" }
func (errorExposureCheck) OWASP() string {
	return "API3:2023 Broken Object Property Level Authorization"
}

func (c errorExposureCheck) Run(in Input, out *[]types.Finding) {
	resp := firstErrResp(in)
	if resp == nil {
		return
	}
	body := string(resp.Body)
	markers := []struct {
		pat   string
		label string
	}{
		{"stack trace", "a stack trace"},
		{"Traceback (most recent call last)", "a Python traceback"},
		{"at java.", "a Java stack trace"},
		{"at ", "a .NET-style stack frame"},
		{"SQL syntax", "an SQL error"},
		{"syntax error", "a syntax error from the database or interpreter"},
		{"PDOException", "a PDO/PHP database error"},
		{"Warning:", "an interpreter warning"},
		{"Fatal error", "a fatal error message"},
	}
	var hits []string
	for _, m := range markers {
		if m.pat == "at " && len(hits) > 0 {
			continue // generic; only when nothing else matched
		}
		if strings.Contains(body, m.pat) {
			hits = append(hits, m.label)
		}
	}
	if len(hits) > 0 {
		snippet := excerpt(body, 300)
		*out = append(*out, finding(c, in, types.SeverityMedium, types.ConfidenceConfirmed,
			"Verbose error response leaks implementation details",
			fmt.Sprintf("Status %d body contains %s. Excerpt: %s", resp.StatusCode, strings.Join(hits, ", "), snippet),
			"Stack traces and database errors disclose frameworks, file paths, library versions and SQL structure — a free map for an attacker planning injection or logic attacks.",
			"Trigger an error state (e.g. request without credentials) and read the response body.",
			"Return generic error envelopes (e.g. application/problem+json with a correlation id) and log the details server-side only."))
	}
}

// unexpectedContentCheck flags unexpected response content (ads, redirects to
// login pages on APIs, HTML on JSON APIs).
type unexpectedContentCheck struct{}

func (unexpectedContentCheck) ID() string       { return "DISC-003" }
func (unexpectedContentCheck) Title() string    { return "Unexpected response content" }
func (unexpectedContentCheck) Category() string { return "disclosure" }
func (unexpectedContentCheck) OWASP() string    { return "API8:2023 Security Misconfiguration" }

func (c unexpectedContentCheck) Run(in Input, out *[]types.Finding) {
	resp := firstResp(in)
	if resp == nil {
		return
	}
	ct := resp.Headers.Get("Content-Type")
	body := strings.TrimSpace(string(resp.Body))
	if body == "" {
		return
	}
	if strings.Contains(ct, "text/html") && resp.StatusCode < 300 {
		// An API returning HTML in a 2xx response is at least suspicious.
		if strings.Contains(body, "<form") && strings.Contains(strings.ToLower(body), "password") {
			*out = append(*out, finding(c, in, types.SeverityInfo, types.ConfidenceConfirmed,
				"API endpoint returned an HTML login form",
				fmt.Sprintf("Status %d Content-Type %s contains a <form> with a password field.", resp.StatusCode, ct),
				"An API path returning an interactive login page usually means the gateway routes the API behind a web login flow instead of API authentication. Automated clients cannot complete it and may be tempted to disable validation.",
				"Request the endpoint and inspect the Content-Type and body.",
				"Return 401 with a WWW-Authenticate challenge for API paths; keep interactive login on web routes."))
		}
	}
}

func firstResp(in Input) *httpclient.Response {
	if in.Resp != nil {
		return in.Resp
	}
	return in.NoAuthResp
}

func firstErrResp(in Input) *httpclient.Response {
	// prefer error responses
	for _, r := range []*httpclient.Response{in.NoAuthResp, in.Resp} {
		if r != nil && r.StatusCode >= 400 {
			return r
		}
	}
	if in.Resp != nil {
		return in.Resp
	}
	return in.NoAuthResp
}

func excerpt(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

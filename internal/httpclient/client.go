// Package httpclient provides a policy-enforcing HTTP client with timeouts,
// request budgets, bounded concurrency, and redirect re-validation.
package httpclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/SanwalBhatti2904/api-fortress/internal/authz"
)

// Budget bounds total requests, requests per host and enforces pacing.
type Budget struct {
	MaxTotal   int
	MaxPerHost int
	ReqDelayMs int

	mu        sync.Mutex
	total     int
	perHost   map[string]int
	lastReqAt map[string]time.Time
}

// NewBudget creates a budget with sensible caps.
func NewBudget(maxTotal, maxPerHost, delayMs int) *Budget {
	if maxTotal <= 0 {
		maxTotal = 400
	}
	if maxPerHost <= 0 {
		maxPerHost = 120
	}
	return &Budget{MaxTotal: maxTotal, MaxPerHost: maxPerHost, ReqDelayMs: delayMs,
		perHost: map[string]int{}, lastReqAt: map[string]time.Time{}}
}

// Take reserves one request slot. Returns an error when the budget is exhausted.
func (b *Budget) Take(host string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.total >= b.MaxTotal {
		return fmt.Errorf("request budget exhausted (%d/%d)", b.total, b.MaxTotal)
	}
	if b.perHost[host] >= b.MaxPerHost {
		return fmt.Errorf("per-host budget exhausted for %s (%d requests)", host, b.perHost[host])
	}
	b.total++
	b.perHost[host]++
	return nil
}

// Total reports consumed requests.
func (b *Budget) Total() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.total
}

// Options configures a Client.
type Options struct {
	Policy          *authz.Policy
	Timeout         time.Duration
	VerifyTLS       bool
	MaxConnsPerHost int
}

// Client is a hardened HTTP client.
type Client struct {
	policy *authz.Policy
	http   *http.Client
	budget *Budget
	opt    Options
}

// Response is a captured response safe for analysis.
type Response struct {
	StatusCode      int
	Status          string
	Proto           string
	Headers         http.Header
	Body            []byte
	URL             string // final URL actually used for this response
	Elapsed         time.Duration
	TLSVersion      string
	Certs           []CertInfo
	Redirects       []RedirectHop
	BlockedRedirect string // non-empty when a redirect was blocked by policy
	FromCache       bool
}

// CertInfo carries certificate details needed by checks.
type CertInfo struct {
	Subject   string
	Issuer    string
	NotBefore time.Time
	NotAfter  time.Time
	DNSNames  []string
	IsCA      bool
}

// RedirectHop records one redirect step (for evidence and scope audit).
type RedirectHop struct {
	From   string
	To     string
	Status int
}

const userAgent = "API-Fortress/1.0 (defensive security audit; authorized targets only)"

// NewClient builds a client whose Transport enforces the authorization
// policy on every outgoing request, including redirect hops.
func NewClient(opt Options, budget *Budget) *Client {
	if opt.Timeout <= 0 {
		opt.Timeout = 15 * time.Second
	}
	if opt.MaxConnsPerHost <= 0 {
		opt.MaxConnsPerHost = 4
	}
	pol := opt.Policy
	if pol == nil {
		pol = authz.DefaultPolicy()
	}
	transport := &http.Transport{
		Proxy: nil, // never use ambient proxies; prevents SSRF via env proxy
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:        16,
		MaxConnsPerHost:     opt.MaxConnsPerHost,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		ForceAttemptHTTP2:   false,
	}
	if !opt.VerifyTLS {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // explicitly disabled by the user for lab targets
	}
	c := &Client{policy: pol, budget: budget, opt: opt}
	c.http = &http.Client{
		Transport: &policyTransport{inner: transport, policy: pol},
		Timeout:   opt.Timeout,
		// Redirects are followed manually so every hop is re-validated.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return c
}

// policyTransport validates every outgoing request URL against the policy.
type policyTransport struct {
	inner  http.RoundTripper
	policy *authz.Policy
}

func (t *policyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if res := t.policy.ValidateURL(req.URL.String()); !res.Allowed {
		return nil, &PolicyError{res.Reason}
	}
	return t.inner.RoundTrip(req)
}

// PolicyError is returned when the authorization boundary blocks a request.
type PolicyError struct{ Reason string }

func (e *PolicyError) Error() string { return "blocked by authorization policy: " + e.Reason }

// IsSafeMethod reports whether a method is read-only/idempotent and therefore
// allowed to leave the machine. Mutating methods (POST, PUT, PATCH, DELETE ...)
// are never sent, whatever an imported specification documents.
func IsSafeMethod(m string) bool {
	switch strings.ToUpper(strings.TrimSpace(m)) {
	case "GET", "HEAD", "OPTIONS":
		return true
	}
	return false
}

// IsPolicyError reports whether err is a policy rejection.
func IsPolicyError(err error) bool {
	var pe *PolicyError
	return errors.As(err, &pe)
}

// Do executes a validated, budgeted request. Redirects (max 5 hops) are each
// re-validated against the policy. Bodies are capped at 2 MiB.
func (c *Client) Do(ctx context.Context, method, rawURL string, body io.Reader, hdrs map[string]string) (*Response, error) {
	method = strings.ToUpper(strings.TrimSpace(method))
	if !IsSafeMethod(method) {
		return nil, &PolicyError{"method " + method + " is not permitted: API Fortress is defensive-only and sends GET, HEAD and OPTIONS requests exclusively"}
	}
	if res := c.policy.ValidateURL(rawURL); !res.Allowed {
		return nil, &PolicyError{res.Reason}
	}
	if err := c.takeBudget(hostOf(rawURL)); err != nil {
		return nil, err
	}
	c.pace(hostOf(rawURL))

	current := rawURL
	var redirects []RedirectHop
	var last *Response

	for hop := 0; hop <= 5; hop++ {
		start := time.Now()
		req, err := http.NewRequestWithContext(ctx, method, current, body)
		if err != nil {
			return nil, err
		}
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		req.Header.Set("User-Agent", userAgent)

		httpResp, err := c.http.Do(req)
		if err != nil {
			return nil, err
		}
		resp := capture(httpResp, current, time.Since(start))

		if !isRedirect(httpResp.StatusCode) {
			data, rerr := io.ReadAll(io.LimitReader(httpResp.Body, 2*1024*1024+1))
			httpResp.Body.Close()
			resp.Body = data
			resp.Redirects = redirects
			last = resp
			return resp, rerr
		}

		// redirect: drain small remainder and evaluate the hop
		io.Copy(io.Discard, io.LimitReader(httpResp.Body, 64*1024))
		httpResp.Body.Close()

		loc := httpResp.Header.Get("Location")
		redirects = append(redirects, RedirectHop{From: current, To: loc, Status: httpResp.StatusCode})
		resp.Redirects = redirects

		vres := c.policy.ValidateRedirect(current, loc)
		if !vres.Allowed {
			resp.BlockedRedirect = vres.Reason
			return resp, nil
		}
		next := resolveRef(current, loc)
		if res := c.policy.ValidateURL(next); !res.Allowed {
			resp.BlockedRedirect = res.Reason
			return resp, nil
		}
		if err := c.takeBudget(hostOf(next)); err != nil {
			return resp, nil
		}
		c.pace(hostOf(next))
		current = next
		body = nil
		last = resp
	}
	return last, nil
}

// Get is a convenience wrapper for GET requests without custom headers.
func (c *Client) Get(ctx context.Context, rawURL string) (*Response, error) {
	return c.Do(ctx, http.MethodGet, rawURL, nil, nil)
}

func (c *Client) takeBudget(host string) error {
	if c.budget == nil {
		return nil
	}
	return c.budget.Take(host)
}

// pace enforces per-host pacing to stay gentle with targets.
func (c *Client) pace(host string) {
	if c.budget == nil || c.budget.ReqDelayMs <= 0 {
		return
	}
	c.budget.mu.Lock()
	last, ok := c.budget.lastReqAt[host]
	c.budget.lastReqAt[host] = time.Now()
	c.budget.mu.Unlock()
	if ok {
		wait := time.Duration(c.budget.ReqDelayMs)*time.Millisecond - time.Since(last)
		if wait > 0 {
			time.Sleep(wait)
		}
	}
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return strings.ToLower(u.Hostname())
}

func resolveRef(base, ref string) string {
	b, err := url.Parse(base)
	if err != nil {
		return ref
	}
	r, err := b.Parse(ref)
	if err != nil {
		return ref
	}
	return r.String()
}

func isRedirect(code int) bool {
	return code == 301 || code == 302 || code == 303 || code == 307 || code == 308
}

func capture(r *http.Response, finalURL string, elapsed time.Duration) *Response {
	resp := &Response{
		StatusCode: r.StatusCode,
		Status:     r.Status,
		Proto:      r.Proto,
		Headers:    r.Header.Clone(),
		URL:        finalURL,
		Elapsed:    elapsed,
	}
	if r.TLS != nil {
		resp.TLSVersion = TLSVersionName(r.TLS.Version)
		for _, cert := range r.TLS.PeerCertificates {
			resp.Certs = append(resp.Certs, CertInfo{
				Subject:   cert.Subject.String(),
				Issuer:    cert.Issuer.String(),
				NotBefore: cert.NotBefore,
				NotAfter:  cert.NotAfter,
				DNSNames:  cert.DNSNames,
				IsCA:      cert.IsCA,
			})
		}
	}
	return resp
}

// TLSVersionName maps a TLS version constant to a display name.
func TLSVersionName(v uint16) string {
	switch v {
	case 0x0300:
		return "SSL 3.0"
	case 0x0301:
		return "TLS 1.0"
	case 0x0302:
		return "TLS 1.1"
	case 0x0303:
		return "TLS 1.2"
	case 0x0304:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

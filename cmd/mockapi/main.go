// Command mockapi is a deliberately vulnerable local API for safely testing
// API Fortress end to end. It runs on 127.0.0.1 only and exposes multiple
// endpoints with a range of intentional (and realistic) security weaknesses.
//
// This server exists so users can exercise the whole application without
// contacting external targets. It is not a real service; do not expose it.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:9319", "listen address (loopback only by default)")
	flag.Parse()
	if !strings.HasPrefix(*addr, "127.0.0.1") && !strings.HasPrefix(*addr, "localhost") {
		fmt.Println("WARNING: binding the mock server to a non-loopback address exposes its intentionally vulnerable endpoints.")
	}
	m := newMockAPI()
	mux := http.NewServeMux()

	// Public, unauthenticated endpoint (missing-auth finding)
	mux.HandleFunc("GET /api/v1/status", m.handleStatus)
	// Bearer-protected endpoint
	mux.HandleFunc("GET /api/v1/orders", m.requireBearer(m.handleOrders))
	mux.HandleFunc("GET /api/v1/orders/{id}", m.requireBearer(m.handleOrder))
	mux.HandleFunc("POST /api/v1/orders", m.requireBearer(m.handleCreateOrder))
	mux.HandleFunc("DELETE /api/v1/orders/{id}", m.requireBearer(m.handleDeleteOrder))
	// API-key protected endpoint (header based)
	mux.HandleFunc("GET /api/v1/inventory", m.requireAPIKey(m.handleInventory))
	// Basic-auth endpoint
	mux.HandleFunc("GET /api/v1/admin/stats", m.requireBasic(m.handleAdminStats))
	// Error disclosure endpoint (verbose errors)
	mux.HandleFunc("GET /api/v1/products", m.handleProducts)
	// Rate-limited endpoint: 5 requests / 10 s per client, then 429 + Retry-After
	mux.HandleFunc("GET /api/v1/search", m.limited(m.search, "search", m.handleSearch))
	// Performance fixture: any /api/v1/bulk/{n} answers 200 (used by scripts/perf_smoke.sh)
	mux.HandleFunc("GET /api/v1/bulk/{n}", func(w http.ResponseWriter, r *http.Request) {
		weakHeaders(w)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"item":%q,"ok":true}`, r.PathValue("n"))
	})
	// Deterministic 429 cycle for demos: 3 x 200, then 429 + Retry-After, then 200 again
	mux.HandleFunc("GET /api/v1/throttle-demo", m.limited(m.throttle, "throttle-demo", m.handleThrottleDemo))
	// Resets limiter state (POST is never sent by API Fortress)
	mux.HandleFunc("POST /api/v1/__reset", m.handleReset)
	// CORS wildcard endpoint
	mux.HandleFunc("GET /api/v1/public/announcements", m.corsWildcard(m.handleAnnouncements))
	// OpenAPI document (served locally)
	mux.HandleFunc("GET /openapi.json", m.handleOpenAPI)
	// Insecure redirect (http only) — the server itself is HTTP, so this is
	// mainly a fixture for redirect checks when mounted behind TLS.

	log.Printf("mock API listening on http://%s (deliberately vulnerable; for local testing only)", *addr)
	if err := http.ListenAndServe(*addr, mux); err != nil {
		log.Fatal(err)
	}
}

type mockAPI struct {
	start time.Time
	// search: 5 requests / 10 s per client. throttle-demo: 3 requests / 8 s per client.
	search   *windowLimiter
	throttle *windowLimiter
}

func newMockAPI() *mockAPI {
	return &mockAPI{
		start:    time.Now(),
		search:   newWindowLimiter(5, 10*time.Second),
		throttle: newWindowLimiter(3, 8*time.Second),
	}
}

// windowLimiter is a fixed-window rate limiter keyed per client. A client's
// window starts at its first request; once `limit` requests were served the
// remaining ones get 429 with Retry-After = seconds until the window ends,
// after which the cycle repeats. The clock is injectable for tests.
type windowLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	now     func() time.Time
	clients map[string]*windowState
}

type windowState struct {
	start time.Time
	n     int
}

func newWindowLimiter(limit int, window time.Duration) *windowLimiter {
	return &windowLimiter{limit: limit, window: window, now: time.Now, clients: map[string]*windowState{}}
}

// decision is the outcome of one limiter check.
type decision struct {
	Allowed    bool
	Remaining  int
	RetryAfter int // whole seconds, >= 1 when !Allowed
	ResetIn    int // seconds until the window resets
}

func (l *windowLimiter) check(client string) decision {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	// drop windows that ended long ago so the map cannot grow without bound
	for k, st := range l.clients {
		if now.Sub(st.start) > 2*l.window {
			delete(l.clients, k)
		}
	}
	st, ok := l.clients[client]
	if !ok || now.Sub(st.start) >= l.window {
		st = &windowState{start: now}
		l.clients[client] = st
	}
	left := l.window - now.Sub(st.start)
	reset := int((left + time.Second - 1) / time.Second)
	if st.n >= l.limit {
		retry := reset
		if retry < 1 {
			retry = 1
		}
		return decision{Allowed: false, Remaining: 0, RetryAfter: retry, ResetIn: reset}
	}
	st.n++
	return decision{Allowed: true, Remaining: l.limit - st.n, ResetIn: reset}
}

func (l *windowLimiter) reset() {
	l.mu.Lock()
	l.clients = map[string]*windowState{}
	l.mu.Unlock()
}

// clientKey identifies the caller: the X-Demo-Client header when present (so a
// demo or test can simulate several clients from one machine), else the IP.
func clientKey(r *http.Request) string {
	if c := strings.TrimSpace(r.Header.Get("X-Demo-Client")); c != "" {
		if len(c) > 64 {
			c = c[:64]
		}
		return "hdr:" + c
	}
	host := r.RemoteAddr
	if i := strings.LastIndex(host, ":"); i > 0 {
		host = host[:i]
	}
	return "ip:" + host
}

// limited wraps a handler with the limiter and emits the RateLimit-* contract.
func (m *mockAPI) limited(l *windowLimiter, name string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		d := l.check(clientKey(r))
		w.Header().Set("RateLimit-Limit", fmt.Sprint(l.limit))
		w.Header().Set("RateLimit-Remaining", fmt.Sprint(d.Remaining))
		w.Header().Set("RateLimit-Reset", fmt.Sprint(d.ResetIn))
		w.Header().Set("RateLimit-Policy", fmt.Sprintf("%d;w=%d", l.limit, int(l.window/time.Second)))
		if !d.Allowed {
			w.Header().Set("Retry-After", fmt.Sprint(d.RetryAfter))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprintf(w, `{"error":"rate limit exceeded","limiter":%q,"retry_after_seconds":%d}`, name, d.RetryAfter)
			return
		}
		weakHeaders(w)
		next(w, r)
	}
}

// handleThrottleDemo is the deterministic UI-demo fixture: 3 x 200, then 429 +
// Retry-After until the 8 s window ends, then 200 again.
func (m *mockAPI) handleThrottleDemo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"ok": true, "demo": "throttle", "window_seconds": 8, "limit": 3})
}

// handleReset clears all limiter state (mock administration; not part of the audited surface).
func (m *mockAPI) handleReset(w http.ResponseWriter, r *http.Request) {
	m.search.reset()
	m.throttle.reset()
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, `{"status":"reset"}`)
}

// ---------- middleware fixtures ----------

const validBearer = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0ZXN0LXVzZXIiLCJpYXQiOjE3MDAwMDAwMDB9.lFlhN2LzjXnLm0rstGfJTQZiYmOawvxqoJQv_lW8IxA"
const validAPIKey = "mk_test_5f4dcc3b5aa765d61d8327deb882cf99"
const validBasicUser = "admin"
const validBasicPass = "s3cretpw"

func (m *mockAPI) requireBearer(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth != "Bearer "+validBearer {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, `{"error":"missing or invalid bearer token"}`, http.StatusUnauthorized)
			return
		}
		weakHeaders(w)
		next(w, r)
	}
}

func (m *mockAPI) requireAPIKey(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != validAPIKey {
			http.Error(w, `{"error":"missing api key"}`, http.StatusUnauthorized)
			return
		}
		weakHeaders(w)
		w.Header().Set("X-RateLimit-Limit", "120")
		w.Header().Set("X-RateLimit-Remaining", "77")
		next(w, r)
	}
}

func (m *mockAPI) requireBasic(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != validBasicUser || pass != validBasicPass {
			w.Header().Set("WWW-Authenticate", `Basic realm="mock"`)
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		weakHeaders(w)
		w.Header().Set("Server", "MockAPI/2.3.1")
		next(w, r)
	}
}

func (m *mockAPI) corsWildcard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE")
		weakHeaders(w)
		next(w, r)
	}
}

// weakHeaders simulates a service missing security headers.
func weakHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	if w.Header().Get("Server") == "" {
		w.Header().Set("Server", "nginx/1.24.0") // version disclosure fixture
	}
}

func max(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// ---------- handlers ----------

func (m *mockAPI) handleStatus(w http.ResponseWriter, r *http.Request) {
	weakHeaders(w)
	json.NewEncoder(w).Encode(map[string]any{
		"status": "ok", "version": "1.4.2", "uptime_sec": int(time.Since(m.start).Seconds()),
	})
}

func (m *mockAPI) handleOrders(w http.ResponseWriter, r *http.Request) {
	weakHeaders(w)
	json.NewEncoder(w).Encode([]map[string]any{
		{"id": 1001, "customer_id": 42, "total": 59.99, "currency": "USD", "status": "shipped"},
		{"id": 1002, "customer_id": 43, "total": 129.50, "currency": "USD", "status": "pending"},
	})
}

func (m *mockAPI) handleOrder(w http.ResponseWriter, r *http.Request) {
	weakHeaders(w)
	id := r.PathValue("id")
	// Deliberate mismatch with the OpenAPI doc: "total" is a string here.
	json.NewEncoder(w).Encode(map[string]any{
		"id": id, "customer_id": 42, "total": "59.99", "currency": "USD", "status": "shipped",
		"internal_note": "vip customer", // undocumented field fixture
	})
}

func (m *mockAPI) handleCreateOrder(w http.ResponseWriter, r *http.Request) {
	weakHeaders(w)
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]any{"id": 1003, "status": "created"})
}

func (m *mockAPI) handleDeleteOrder(w http.ResponseWriter, r *http.Request) {
	weakHeaders(w)
	w.WriteHeader(http.StatusNoContent)
}

func (m *mockAPI) handleInventory(w http.ResponseWriter, r *http.Request) {
	weakHeaders(w)
	json.NewEncoder(w).Encode(map[string]any{
		"sku_count": 1284, "warehouses": []string{"eu-central", "us-east"},
	})
}

func (m *mockAPI) handleAdminStats(w http.ResponseWriter, r *http.Request) {
	weakHeaders(w)
	json.NewEncoder(w).Encode(map[string]any{
		"requests_24h": 483920, "errors_24h": 291, "db_pool": "8/20",
	})
}

// handleProducts leaks a stack trace on error (information disclosure fixture).
func (m *mockAPI) handleProducts(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("category") == "" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, "Traceback (most recent call last):\n  File \"/opt/app/api/products.py\", line 88, in list_products\n    cats = db.query('SELECT * FROM categories')\n  File \"/usr/lib/python3/dist-packages/pymysql/__init__.py\", line 220, in query\nOperationalError: (1049, \"Unknown database 'inventory_prod'\")\n")
		return
	}
	weakHeaders(w)
	json.NewEncoder(w).Encode([]map[string]any{
		{"sku": "TS-001", "name": "Thermal sensor", "price": 19.9},
	})
}

func (m *mockAPI) handleSearch(w http.ResponseWriter, r *http.Request) {
	json.NewEncoder(w).Encode(map[string]any{
		"query": r.URL.Query().Get("q"), "results": 3,
	})
}

func (m *mockAPI) handleAnnouncements(w http.ResponseWriter, r *http.Request) {
	json.NewEncoder(w).Encode([]map[string]any{
		{"id": 7, "title": "Maintenance window", "public": true},
	})
}

// handleOpenAPI serves the sample OpenAPI 3 document describing this mock.
func (m *mockAPI) handleOpenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(sampleOpenAPI))
}

// sampleOpenAPI intentionally documents some details differently from the
// implementation (schema mismatch fixtures for SCHEMA-001).
const sampleOpenAPI = `{
  "openapi": "3.0.3",
  "info": {"title": "Mock Retail API", "version": "1.4.2", "description": "Local test fixture for API Fortress"},
  "servers": [{"url": "http://127.0.0.1:9319"}],
  "paths": {
    "/api/v1/status": {
      "get": {"summary": "Service status (public)", "security": [], "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {"type": "object", "required": ["status"], "properties": {"status": {"type": "string"}, "version": {"type": "string"}}}}}}}}
    },
    "/api/v1/orders": {
      "get": {"summary": "List orders", "security": [{"bearerAuth": []}], "responses": {"200": {"description": "orders", "content": {"application/json": {"schema": {"type": "array", "items": {"$ref": "#/components/schemas/Order"}}}}}}},
      "post": {"summary": "Create order", "security": [{"bearerAuth": []}], "responses": {"201": {"description": "created"}}}
    },
    "/api/v1/orders/{id}": {
      "get": {"summary": "Get order", "security": [{"bearerAuth": []}], "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}], "responses": {"200": {"description": "order", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Order"}}}}}},
      "delete": {"summary": "Delete order", "security": [{"bearerAuth": []}], "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}], "responses": {"204": {"description": "deleted"}}}
    },
    "/api/v1/inventory": {
      "get": {"summary": "Inventory summary", "security": [{"apiKeyAuth": []}], "responses": {"200": {"description": "inventory", "content": {"application/json": {"schema": {"type": "object", "properties": {"sku_count": {"type": "integer"}, "warehouses": {"type": "array", "items": {"type": "string"}}}}}}}}}
    },
    "/api/v1/admin/stats": {
      "get": {"summary": "Admin stats", "security": [{"basicAuth": []}], "responses": {"200": {"description": "stats"}}}
    },
    "/api/v1/products": {
      "get": {"summary": "Products", "security": [], "responses": {"200": {"description": "products"}}}
    },
    "/api/v1/search": {
      "get": {"summary": "Search (rate limited)", "security": [], "responses": {"200": {"description": "results"}}}
    },
    "/api/v1/throttle-demo": {
      "get": {"summary": "Deterministic 429 + Retry-After demo (3 requests / 8 s per client)", "security": [], "responses": {"200": {"description": "ok"}, "429": {"description": "rate limited"}}}
    },
    "/api/v1/public/announcements": {
      "get": {"summary": "Announcements (CORS *)", "security": [], "responses": {"200": {"description": "announcements"}}}
    }
  },
  "components": {
    "securitySchemes": {
      "bearerAuth": {"type": "http", "scheme": "bearer"},
      "apiKeyAuth": {"type": "apiKey", "in": "header", "name": "X-API-Key"},
      "basicAuth": {"type": "http", "scheme": "basic"}
    },
    "schemas": {
      "Order": {"type": "object", "required": ["id", "total"], "properties": {"id": {"type": "string"}, "customer_id": {"type": "integer"}, "total": {"type": "number"}, "currency": {"type": "string"}, "status": {"type": "string"}}}
    }
  }
}`

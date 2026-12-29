# Architecture

```
┌────────────────────────────────────────────────────────────┐
│ Browser (web/: vanilla JS SPA + Chart.js, offline)         │
└───────────────┬────────────────────────────────────────────┘
                │ REST /api/*
┌───────────────▼────────────────────────────────────────────┐
│ cmd/apifortress  internal/server (chi router)              │
│  ├─ internal/storage    SQLite (modernc, WAL, single conn) │
│  ├─ internal/secrets    scrypt+AES-GCM vault               │
│  ├─ internal/engine     orchestration, budgets, cancel     │
│  │   ├─ internal/authz      authorization boundary         │
│  │   ├─ internal/httpclient hardened client, redirects     │
│  │   ├─ internal/checks     16 security checks             │
│  │   ├─ internal/openapi    3.x / 2.0 parsing              │
│  │   └─ internal/analyzer   ── JSON stdin/stdout ──►       │
│  └─ internal/reports    HTML / PDF / JSON                  │
└────────────────────────────────────────────────────────────┘
                ──► rust-analyzer (Rust): header analysis,
                     disclosure detection, JSON schema diff
```

## Key design decisions

**Authorization boundary first.** `internal/authz.Policy` is consulted in
three places: before the first request (ValidateURL), on every redirect hop
(ValidateRedirect) and inside the HTTP transport itself (policyTransport).
Even a bug in the engine cannot bypass scope: the transport is the last line
of defense. Metadata IPs are unconditionally blocked.

**Budgets over speed.** Every request consumes a slot from a per-run and
per-host budget; per-host pacing enforces a delay. Rate probes stop at the
first protective response. Cancellation propagates via context. The per-host
cap is `max(120, endpoints-on-busiest-host × (2 + rate_probe_count))`, so a large
single-host inventory is never silently truncated; if the budget is still
exhausted the assessment's `error` field says how many endpoints were affected.

**Safe methods only.** `httpclient.Client.Do` rejects every method except GET,
HEAD and OPTIONS with a `PolicyError` before any network activity, and the
engine independently skips the primary/no-auth/rate-probe requests for endpoints
documented with a mutating method (OPTIONS probe + informational `SCOPE-002`
finding only). Two layers, because the invariant must survive a bug in either.

**Checks are pure.** Check implementations never issue requests; the engine
performs all probes and hands results in via `checks.Input`. This makes
checks trivially unit-testable and prevents accidental scope violations.

**Go/Rust split.** The Rust analyzer owns hot parsing work (schema diff,
disclosure scanning, header analysis). It is stateless (one process per
batch, JSON over stdio) so a crash or absence degrades gracefully to the Go
implementation of the same rules. Cross-language consistency is covered by
mirrored test cases.

**Storage.** Single-writer SQLite with WAL, busy timeout and cascade
deletes. Timestamps are stored as RFC3339 TEXT and adapted via a custom
scanner (driver returns strings). Migrations are versioned and idempotent.

**Frontend.** No framework, no build step, no CDN (Chart.js bundled). Views
are plain render functions resolved lazily from `window`, enabling simple
splitting across files. All state lives in the backend; the SPA is
stateless aside from theme + selected project.

## Data flow (active assessment)

1. POST /api/projects/:id/assessments {mode:active, confirm:true} → 202.
2. Server builds Policy from the project's targets + settings.
3. Engine fans out (bounded by MaxConcurrency) per endpoint. For GET/HEAD/OPTIONS
   endpoints: primary authed request → unauthed probe → OPTIONS probe → rate probe.
   For mutating-method endpoints: OPTIONS probe only (+ `SCOPE-002`).
4. Responses feed checks.Input; checks emit findings; the Rust analyzer's answer
   is merged (next section).
5. Findings persist; each endpoint's status, risk score and `last_status_code`
   update; the assessment row tracks progress/requests and the analyzer summary
   (`config.analyzer`); reports can then be generated.

## Analyzer merge path (v1.1)

`engine.enrichWithAnalyzer` sends the primary response (headers, body, and the
documented schema when the status is 2xx) to `internal/analyzer`, which runs the
Rust binary (or reports unavailable). `mergeAnalyzerResponse` (pure, no I/O)
then folds the result into that endpoint's findings:

| Analyzer output | Maps to Go check |
| --- | --- |
| header note `missing` | `HDR-001` |
| header note `weak-attributes` | `COOKIE-001` |
| header note `unsafe-cors` | `CORS-001` |
| header note `version-disclosure` | `DISC-001` |
| header note `no-rate-limit-headers` | `RATE-001` |
| disclosure hit | `DISC-002` |
| schema diff | `SCHEMA-001` |

If the Go checks already produced a finding with that ID on the endpoint, a
single `[Rust analyzer] independently observed: …` line is appended to its
evidence (once; idempotent). If not, an additional finding `ANL-<id>` is created
with *potential* confidence. All analyzer text is redacted and bounded first.
Per-assessment counters (`calls`, `corroborated`, `added`, `active`) are stored
in the assessment's `config` JSON. Analyzer failure or absence leaves the Go
findings untouched.

## Local API protection (v1.1)

Because the server listens on loopback, *any web page in the user's browser* could
otherwise talk to it. `server.originGuard` therefore enforces, for every request:

1. **Host check (DNS rebinding):** the `Host` header must be `localhost`,
   `127.0.0.1`, `::1`, `*.localhost`, or the exact address given via `-addr`.
2. **Origin check (CSRF):** state-changing requests (anything but GET/HEAD/OPTIONS)
   that carry an `Origin` — or, without one, a `Referer` — must match the request
   `Host` exactly (same origin). `Origin: null` is refused. Browsers' own
   `Sec-Fetch-Site: cross-site|same-site` on such requests is refused too.
   Requests with no `Origin`/`Referer` (curl, scripts, smoke tests) are allowed:
   they are not browser-initiated cross-site requests.

Every response carries `Content-Security-Policy: default-src 'self'; script-src
'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self';
object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`
plus `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy: no-referrer`,
`Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy: same-origin`.
The frontend therefore has no inline scripts or handlers: behavior is attached
with `data-action` attributes and event delegation (`web/app.js`).
Inline *styles* stay allowed because Chart.js sizes canvases with them.

## Project scoping (v1.1)

All `/api/projects/{id}/…` routes sit under one sub-router whose
`requireProject` middleware returns 404 for unknown projects. Delete operations
are scoped in SQL (`… WHERE id=? AND project_id=?`); a resource ID belonging to
another project is a 404 and is never touched (targets, endpoints incl. bulk
delete, credentials). Assessment and finding routes are not nested under a
project, so they have no cross-project URL ambiguity.

## Storage schema v3

Migration v3 adds `endpoints.last_status_code INTEGER NOT NULL DEFAULT 0`
(0 = never observed). `UpdateEndpointStatus` records the status of the primary
probe (the OPTIONS probe's status for mutating-method endpoints) and never
overwrites a known code with 0. The dashboard's `http_status_dist` is a
`GROUP BY` over this column (2xx/3xx/4xx/5xx/none). Databases created by v1.0
upgrade in place (covered by `TestMigrationV3UpgradesV1Database`).
`ListEndpointsPage` backs the paginated, sortable, filterable endpoints API
(sort columns are whitelisted; `LIKE` wildcards in user input are escaped).

## Frontend structure (v1.1)

`index.html` loads, in order: `assets/chart.umd.min.js`, `icons.js`, `logic.js`
(pure functions — pagination, sort state, run comparison, onboarding, sparkline
geometry, command scoring; unit-tested in Node), `app.js` (api helper, action
delegation, focus-trapped modal stack, toasts, router, chart helpers),
`views1-3.js`, `cmdk.js` (command palette, shortcuts), `boot.js`. Still no
framework and no build step.

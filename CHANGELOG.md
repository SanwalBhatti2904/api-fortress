# Changelog

All notable changes to API Fortress. Format follows Keep a Changelog;
versioning is semantic.

## [1.2.0] — 2026-12-30

### Added — local test mode for team testing
- **`sys.config.json`** (project root; startup-only, strictly validated). `"local_test_mode": true` turns the dashboard into a
  **Direct Scan** page: type a loopback address, press *Scan now* — no project setup, no target authorization, no
  active-scan confirmation dialog. Optional `"direct_scan_only_ui"` (default `true`) restricts the dashboard to
  *Direct Scan, Dashboard, Vulnerabilities, Assessment History, Settings*; `false` keeps the full UI and adds Direct Scan.
- **`POST /api/direct-scan`** and **`GET /api/direct-scan/status`**, registered **only** when the mode is on (404 otherwise).
  Accepts `url`, `mode` (`passive` default | `active`), `paths` (≤ 200) and an optional OpenAPI `spec` (its own `servers` are ignored).
  Creates/reuses the project **Local Test** and authorizes the validated host there. Each run is recorded with `"local_test": true`.
- `/api/meta` reports `local_test_mode` and `direct_scan_only_ui`.
- `-sysconfig <path>` flag, `$APIFORTRESS_SYSCONFIG`, and discovery next to the binary / up to two folders above it.
  `config/sys.config.local-test.example.json` is a ready-to-copy "on" file.
- Startup banner, amber in-app banner, sidebar footer note; command palette and `g n` shortcut aware of the mode.
- New scripts: `scripts/smoke_local.sh`, `scripts/e2e_local.sh` (+ `e2e/local_test_mode.js`). Existing scripts now pass an explicit
  `-sysconfig` so a user's own `sys.config.json` never changes their results.

### Security properties of local test mode (all tested)
- **Never relaxed:** GET/HEAD/OPTIONS only; cloud-metadata addresses blocked; redirects re-validated (a redirect to another host *or
  another loopback port* is not followed); Origin/Host guard applies; the normal `/api/projects/...` flow still requires
  authorization and `confirm:true`.
- **Loopback only:** literal `localhost`, `127.0.0.0/8` IPv4 literals, `::1`. DNS names, `userinfo@` tricks, decimal/hex/octal IPv4, `0.0.0.0`,
  private/link-local ranges, non-http schemes and bad ports are rejected (403).
- **The app refuses to start** in this mode unless `-addr` is a loopback address, and refuses an unknown key, a non-boolean value, or a
  malformed file. A test asserts the shipped `sys.config.json` has the mode **off**.
- Global settings are never modified by a direct scan (`allow_private_networks` stays as configured).

### Changed
- **Go module path is now `github.com/SanwalBhatti2904/api-fortress`** (was a placeholder) to match the repository.
- Spec import and assessment start were refactored into shared helpers (`importOperations`, `startAssessment`) used by both flows.
- Documentation: repository links everywhere, clone-based setup, `sys.config.json` configuration, flow diagrams (Mermaid) for the normal and local test flows.
- Version bump to 1.2.0 (server, Rust crate, docs).

### Fixed
- **Latent data race** (found by `go test -race` while testing the new endpoint): handlers JSON-encoded the live `*Assessment` while the
  engine goroutine was updating it. Handlers now return a snapshot taken before the engine starts (affects the normal start-assessment
  endpoint too).
- Direct Scan form kept resetting after each scan; the cached project list was stale after the first scan created the *Local Test* project
  (History/Settings showed "no projects"). Both found by the new browser E2E.

### Verification (Linux x86_64, Go 1.24.13, Rust 1.89.0)
- Go: `go vet` clean; **129 tests pass** in 12 packages (111 in 1.1.0; +18 for `sysconfig` and direct scans); the whole suite is also
  clean under `-race`. Coverage: authz 73.6 % and redact 77.1 % (unchanged), httpclient 74.4 %, sysconfig 97.9 %.
  (Without a built Rust analyzer — e.g. the extracted ZIP — `TestRealRustAnalyzerInfluencesAssessment` skips: 128 pass + 1 skipped.)
- Mutation checks: with the loopback check neutralised, 16 non-loopback targets were accepted and the test failed; with the direct-scan
  routes registered while the mode was off, a scan started (`202`) and the test failed.
- Rust: 17 tests pass. Node: 26 tests pass (adds 3 for client-side loopback validation).
- `smoke.sh` 52/52, **`smoke_local.sh` 43/43**, `smoke.ps1` 39/39 (PowerShell 7.7 on Linux), `test_authz_live.sh` 11/11.
- Browser E2E (headless Chromium, UI only): full dashboard flow 24 checks (mode off) and **local test mode 13 checks** — zero console
  errors/warnings, zero page errors, zero non-local requests in both.
- Performance (60 endpoints, active): 0.43 s, peak RSS 20 MB, `/api/stats` max 2.7 ms (unchanged from 1.1.0).
- All of the above re-run from a fresh extraction of the release ZIP.

### Known limitations
- Local test mode is for one operator on one machine: it only ever scans that machine's loopback interface. To test a service elsewhere on
  your network, use the normal flow (project → authorized target).
- IPv6 loopback is supported by the validator (`[::1]`) but was only exercised in unit tests, not against a live IPv6 service.
- Windows/macOS binaries remain cross-compiled but never executed; the Rust analyzer ships for Linux x86_64 only.
- All limitations of 1.1.0 below still apply.

## [1.1.0] — 2026-12-29

A test-upgrade-deliver release: every claim below was exercised by an automated
test or script in this release (see *Verification*). Architecture and invariants
are unchanged.

### Security (fixes — please upgrade)
- **Active assessments no longer send mutating requests.** v1.0.0 executed the
  documented method of every endpoint, so an imported `POST`/`PUT`/`PATCH`/`DELETE`
  operation was actually sent (once as the primary request, again unauthenticated,
  and up to 8 more times by the rate-limit probe). Reproduced against a logging
  server: 9 requests per mutating method. Now only GET, HEAD and OPTIONS ever leave
  the machine — enforced in `httpclient` (policy error) *and* skipped in the engine,
  which records an informational `SCOPE-002` finding instead.
- **Partial `PUT /api/settings` no longer clobbers other settings.** Omitted
  booleans/numbers were reset: `{"allow_private_networks":true}` silently set
  `verify_tls=false`, `request_delay_ms=0`, `rate_probe_count=0` and zeroed the
  request budget. Updates are now field-by-field with range validation.
- **Origin/Host protection for the local API.** Foreign `Host` headers (DNS rebinding)
  and cross-origin state-changing requests (CSRF; foreign/`null` `Origin`, foreign
  `Referer`, cross-site `Sec-Fetch-Site`) get 403. No-`Origin` clients (curl) work.
- **Content-Security-Policy** (`script-src 'self'`, no inline script, no remote
  origins, no framing) plus COOP/CORP headers on every response. The dashboard's
  inline icon script and 8 inline `onclick` handlers were moved to external JS with
  event delegation.
- **Project scoping:** `DELETE /projects/{id}/targets/{tid}` did not check that the
  target belonged to the project. All `/projects/{id}/…` routes now 404 for unknown
  projects; target, endpoint (incl. new bulk delete) and credential deletes are
  project-scoped in SQL; deleting an unknown credential is a 404.
- CSV export neutralises spreadsheet formula injection and redacts secrets.

### Added
- **Rust analyzer results are merged into findings** (was computed and discarded):
  matching findings gain `[Rust analyzer]` evidence; observations the Go checks missed
  become `ANL-*` findings (*potential*). Per-assessment summary in `config.analyzer`,
  shown in the assessment detail. See ARCHITECTURE.md.
- **Credentials card** (Settings): per-project bearer / API-key / basic-auth credentials,
  write-only, masked hints, delete; usable end to end from the UI.
- **Real HTTP status-code chart.** Schema migration **v3** adds
  `endpoints.last_status_code`; `/api/stats` returns `http_status_dist`
  (2xx/3xx/4xx/5xx/none); the dashboard charts it and the endpoint table shows it.
- **Server-side pagination, sort, search and filters** for `/api/projects/{id}/endpoints`
  (`limit`, `offset`, `q`, `method`, `status`, `auth`, `sort`, `dir`; paged responses are
  `{endpoints,total,limit,offset}`, `X-Total-Count` is always set, the legacy array shape
  is kept when no paging parameter is sent); `POST …/endpoints/delete` bulk delete.
- **`GET /api/findings/export.csv`** and CSV buttons (Vulnerabilities, History, assessment detail).
- `scheme` (`http`/`https`) on `POST …/endpoints` (manual endpoints could not be `http` before).
- OpenAPI path templates (`/orders/{id}`) are requested as `/orders/1` (v1.0 sent a literal `%7Bid%7D`).
- Mock API: per-client fixed-window rate limiter (`X-Demo-Client` to simulate clients),
  deterministic `/api/v1/throttle-demo` (3 × 200 → 429 + countdown `Retry-After` → 200),
  `POST /api/v1/__reset`, `/api/v1/bulk/{n}` performance fixture.
- **UI/UX:** refined tokens (4 px spacing scale, type scale, softer shadows); mixed
  bar+line trend chart with gradients, richer tooltips, rounded bars, KPI sparklines;
  first-run 4-step checklist that ticks off automatically; persistent animated run
  tracker with Stop; toast actions ("View findings"); sticky, sortable, paginated
  endpoint table with bulk selection; per-check run comparison (new / resolved / better / worse);
  command palette (`Ctrl/Cmd+K`: views, actions, live endpoint search) and `g`-prefixed
  shortcuts (`?` for help); focus-trapped, Escape-closable modal stack restoring focus;
  shimmer skeletons with fade-in; illustrated empty states; inline error banners with a
  working **Retry**; ARIA roles/labels, `aria-sort`, `aria-current`, skip link, visible focus
  rings, severity pills with glyphs as well as text; `prefers-reduced-motion`; mobile
  sidebar drawer; AA-contrast tokens in both themes (see *Fixed*).
- Nav badge now counts **critical + high** findings, with a tooltip.
- Scripts: `smoke.sh`, `smoke.ps1`, `perf_smoke.sh` (+ `gen_perf_spec.py`), `e2e.sh`
  (+ `e2e/happy_path.js`), `build-all.sh` (cross-compile), `build/<os>-<arch>/` layout.
- Binary finds `web/` up to two directories above itself.

### Fixed
- **Large single-host inventories were silently truncated:** the per-host request cap
  was a hard-coded 120, so e.g. 60 endpoints × 2 requests used it all (55 of 80 endpoints
  were dropped in a regression test). The cap now scales with the planned work, and an
  exhausted budget is reported in the assessment's `error` field.
- PDF reports: em dashes, bullets, curly quotes and `·` were rendered as `?` / mojibake
  (UTF-8 bytes written into a WinAnsi PDF). Proper Windows-1252 mapping.
- `UpdateAssessment` never persisted `config_json`.
- Empty collections serialised as JSON `null` (crashed the credentials card); now `[]`.
- Unsynchronised read of `fallback` in `analyzer.Bridge.Available()` (now locked).
- Dashboard overflowed horizontally at 1280 px (grid `fr` columns grew with Chart.js
  canvases); header controls were crushed at 375 px; two more views overflowed at 375 px.
  All 13 views now render with no horizontal overflow at 375, 768 and 1280 px.
- Light theme contrast: `--med` was 1.53:1 and `--muted-2` 3.40:1 on white; all text
  tokens now meet WCAG AA (4.5:1) in both themes (enforced by `web/tests/contrast.test.js`).
- The "Retry" button in error empty-states did nothing.
- `scripts/test_authz_live.sh` hard-coded project id 1.
- Removed dead code in the engine (`respHeadersOf`, `sortedKeys`, the `url.Parse` import hack,
  trivial `assessEndpointStatus`).
- `INSTALLATION.md` claimed Go ≥ 1.22 although `go.mod` requires 1.24.4.

### Changed
- `rateProbe` seeds its header sample from the primary response.
- Assessment start returns `202 Accepted` (unchanged behaviour, now documented/tested).
- Chart.js remains bundled (4.4.7); no new runtime dependencies were added.

### Verification (Linux x86_64, Ubuntu 24.04 sandbox; Go 1.24.13, Rust 1.89.0)
- Go: `go vet` clean; **111 tests pass** in 11 packages (84 in v1.0.0); also clean under `-race`.
  (From a tree without a built Rust analyzer — e.g. the extracted ZIP — `TestRealRustAnalyzerInfluencesAssessment`
  skips itself: 110 pass + 1 skipped. It passes when `rust-analyzer/target/release` exists or
  `APIFORTRESS_ANALYZER_BIN` points at the binary; verified against the shipped binary.)
  Coverage — authz 73.6 % (unchanged), redact 77.1 % (unchanged), httpclient 73.2 % → 74.4 %.
- Rust: 17 tests pass. Node: 23 tests pass (5 existing + 10 UI-logic + 8 contrast).
- `smoke.sh`: 52 assertions pass; the same script run against the v1.0.0 binaries fails 22
  (negative control: the defects above). `smoke.ps1`: 39 pass under PowerShell 7.7 (Linux).
- `test_authz_live.sh`: 11/11 (5 original + 6 new).
- All of the above were re-run from a fresh extraction of the release ZIP (binaries and source).
- Browser E2E (headless Chromium, UI only): 24 checks, zero console errors/warnings, zero
  page errors, zero non-local requests.
- Performance (60 endpoints, active, mock API): 600 requests / 240 findings in 0.37 s with no
  pacing and 18.6 s with the default 150 ms pacing; peak RSS 20 MB; `/api/stats` max 2.0 ms.
- PDF: 17 pages, every page carries text; punctuation extracted correctly.

### Known limitations
- Windows and macOS binaries are **cross-compiled but have never been executed**; the Rust
  analyzer is built for Linux x86_64 only (other platforms use the Go analysis).
- Credentials are project-wide: a stored credential is sent to *every* authorized host in the project.
- The Origin guard deliberately allows requests with no `Origin`/`Referer` (CLI tools); it protects
  against browsers, not against other local processes.
- Active mode does not exercise mutating operations at all, by design.
- The status chip of a mutating-method endpoint is its OPTIONS probe's status.
- Specifications must be JSON (no YAML).

## [1.0.0] — 2026-12-25

### Added
- Project management with development/staging/production environments.
- Authorized target lists (IP Lists) enforcing the request scope boundary.
- API inventory: manual endpoints, OpenAPI 3.x and Swagger 2.0 imports with
  schema capture, endpoint grouping and filtering.
- Offline OpenAPI structural validation.
- 16 security checks: HTTPS enforcement, TLS certificate validity/expiry and
  protocol versions, redirect safety (incl. downgrade and cross-scope
  blocking), security headers, Content-Type handling, cookie attributes,
  server version disclosure, verbose error exposure, unexpected content,
  authentication enforcement (unauth probe), authentication configuration,
  JWT inspection (local decode), HTTP method exposure, conservative
  rate-limit verification (stops on 429/503, honors Retry-After), CORS
  configuration, documented-schema conformance.
- Passive and active assessment modes with explicit confirmation, live
  progress, cancellation, request budgets, pacing and bounded concurrency.
- OWASP API Security Top 10 (2023) informational mapping.
- Dashboard with 13 views, Chart.js analytics, search/filter/sort/paging,
  dark/light themes, responsive layout, skeleton loading, empty states,
  toasts.
- HTML / PDF (dependency-free writer) / JSON reports with methodology,
  evidence, remediation and limitations; explicit non-certification
  disclaimers.
- Encrypted credential vault (scrypt + AES-256-GCM) with masked hints.
- Secret redaction across findings, logs, UI and reports.
- Local mock API server (`mockapi`) with deliberate, realistic weaknesses and
  a matching sample OpenAPI document; second Swagger 2.0 sample.
- SQLite storage with versioned migrations, retention and full purge.
- Test suites: Go (10 packages), Rust analyzer, frontend logic, live
  authorization-boundary script.
- Build scripts for Linux and Windows; macOS instructions.

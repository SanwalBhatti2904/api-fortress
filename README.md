# API Fortress — API Security Auditor

**A local-first, privacy-first API security auditing tool for Go + Rust.**  ·  **v1.1.0**

API Fortress helps developers and security researchers inventory APIs, inspect
their security configuration, identify common weaknesses and evaluate API
behavior — entirely from your own machine.

> ⚠️ **Authorized testing only.** API Fortress performs active requests only
> against hosts you explicitly authorize. Testing systems you do not own or
> lack written permission to assess may be unlawful. You are responsible for
> compliance with all applicable laws and the rules of the systems you test.

![Dashboard (dark theme)](docs/img/dashboard-dark.png)

## What it does

- **API inventory** — manual endpoints, OpenAPI 3.x and Swagger 2.0 imports,
  server-side search / sort / pagination, bulk delete.
- **Security checks** (16 checks, evidence-based): HTTPS enforcement, TLS
  certificate validity and protocol versions, redirect safety, security
  headers, content-type handling, cookie attributes, server/error information
  disclosure, CORS configuration, authentication enforcement and
  configuration, JWT claim inspection (local decode only), HTTP method
  exposure, conservative rate-limit verification, documented-schema
  conformance and unexpected content.
- **Passive and active modes** — passive analysis never sends a single
  request; active assessments require explicit confirmation and stay inside
  strict budgets.
- **Defensive only, enforced in code** — active mode sends **only GET, HEAD and
  OPTIONS**. Documented POST/PUT/PATCH/DELETE operations are inventoried and
  flagged `probe-only`; they receive one OPTIONS probe and an informational
  `SCOPE-002` finding, never the method itself. The HTTP client refuses
  mutating methods outright, regardless of what the engine asks for.
- **Two analysis engines that cooperate** — the Go checks plus the optional Rust
  response analyzer. Analyzer observations are merged into findings
  (`[Rust analyzer]` evidence on matching findings, extra `ANL-*` findings for
  things the Go checks missed) and summarised per assessment.
- **Findings with full context** — ID, severity, confidence (confirmed /
  potential / informational), evidence, explanation, reproduction steps and
  remediation advice.
- **OWASP API Security Top 10 (2023) mapping** for triage (informational —
  not a certification).
- **Reports and exports** — self-contained HTML, PDF (dependency-free
  generator), JSON, and CSV export of findings.
- **Privacy by design** — no telemetry, no analytics, no cloud, no external
  AI, secrets encrypted at rest (scrypt + AES-256-GCM), sensitive data
  redacted everywhere. Strict Content-Security-Policy; Chart.js is bundled.

## What's new in 1.1

| Area | Highlights |
| --- | --- |
| Safety | Mutating HTTP methods are never sent (was: v1.0 sent them). Origin/Host guard against CSRF and DNS rebinding, CSP on every response, project-scoped API routes. |
| Correctness | Rust analyzer output is now merged into findings; partial `PUT /api/settings` no longer disables TLS verification; large single-host inventories are no longer silently truncated at 120 requests; PDF punctuation encodes correctly; path templates (`{id}`) are substituted. |
| Dashboard | Real HTTP status-code chart (2xx–5xx), mixed bar+line trend, KPI sparklines, first-run checklist, persistent animated run tracker. |
| Workflow | Credentials card (per project, masked), command palette (`Ctrl+K`) and `g`-shortcuts, sortable/sticky/paginated endpoint table with bulk delete, per-check run comparison, CSV export, toast actions. |
| Quality | Accessible (ARIA, focus rings, reduced motion, AA-contrast tokens verified for both themes), responsive 375 px → desktop, smoke / performance / browser E2E scripts. |

Full list: **CHANGELOG.md**.

| Endpoint inventory with real status codes | Finding detail with analyzer evidence |
| --- | --- |
| ![Endpoints](docs/img/endpoints.png) | ![Finding detail](docs/img/finding-detail.png) |

| Light theme | Mobile (375 px) | Command palette |
| --- | --- | --- |
| ![Light](docs/img/dashboard-light.png) | ![Mobile](docs/img/mobile-dashboard.png) | ![Palette](docs/img/command-palette.png) |

## Quick start

```bash
# build everything (see INSTALLATION.md for prerequisites)
./scripts/build-linux.sh

# terminal 1: the deliberately vulnerable local mock API (safe test target)
./build/linux-amd64/mockapi &

# terminal 2: the app (finds ./web and the Rust analyzer automatically)
./build/linux-amd64/apifortress
```

Then open http://127.0.0.1:8421. The dashboard's first-run checklist walks you
through four steps: **create a project → authorize a target → import a spec →
run an assessment**. For the mock API: authorize `127.0.0.1:9319` (after
enabling private-network testing in Settings — it is your own machine) and
import `samples/mock-retail-openapi.json` (paste it into *Import OpenAPI*).
Full walkthrough: **USAGE.md**.

## Architecture

- `cmd/apifortress` — application server (Go): REST API, static dashboard,
  assessment engine.
- `cmd/mockapi` — deliberately vulnerable local mock API for safe testing
  (per-client rate limiting, a deterministic 429 + `Retry-After` fixture).
- `rust-analyzer/` — high-performance response analyzer (Rust): header
  analysis, disclosure detection, JSON schema diffing. Communicates over
  JSON stdin/stdout; the app falls back to the Go engine if the binary is
  absent. Its results are merged into findings.
- `internal/` — Go packages: authz (authorization boundary), httpclient
  (hardened client), checks (16 security checks), engine (orchestration),
  openapi (spec parsing), storage (SQLite, schema v3), secrets (encrypted
  vault), reports (HTML/PDF/JSON), redact, server.
- `web/` — vanilla JS/HTML/CSS dashboard (no build step) with Chart.js
  bundled locally, works offline.

Details: **ARCHITECTURE.md**.

## Documentation

| File | Contents |
| --- | --- |
| USAGE.md | Complete walkthrough: setup, projects, imports, assessments, credentials, findings, reports, CSV, shortcuts, test scripts, troubleshooting |
| INSTALLATION.md | Prerequisites, dependency installation, build instructions per OS, platform matrix |
| ARCHITECTURE.md | Component design, data flow, authorization boundary, analyzer merge, Origin guard |
| PRIVACY.md | Privacy commitments and data handling |
| SECURITY.md | Security model, what the tool never does, reporting vulnerabilities |
| CONTRIBUTING.md | How to contribute, code standards |
| CHANGELOG.md | Release history |
| THIRD_PARTY_NOTICES.md | Attributions (Apache-2.0) |

## Testing

```bash
go test ./...                                  # Go unit + integration tests (one test needs the Rust analyzer built, else it skips)
cd rust-analyzer && cargo test                 # Rust analyzer tests
node --test web/tests/*.test.js                # frontend logic + contrast tests
bash scripts/test_authz_live.sh                # live authorization-boundary tests (needs a running app)
bash scripts/smoke.sh                          # end-to-end curl smoke test with hard assertions
pwsh scripts/smoke.ps1                         # same flow in PowerShell
bash scripts/perf_smoke.sh                     # 60-endpoint performance smoke
bash scripts/e2e.sh                            # headless-browser happy path (needs Node + Playwright)
```

## License

Apache-2.0. See LICENSE.

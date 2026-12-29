# Usage Guide

> ⚠️ **Authorized testing only.** Run assessments solely against systems you
> own or have explicit written permission to test. Unauthorized testing may be
> unlawful.

## 1. Initial setup

1. Build (see INSTALLATION.md) or unpack a release ZIP.
2. Start the mock API (optional, for a safe first run): `./build/linux-amd64/mockapi`
3. Start the app: `./build/linux-amd64/apifortress` — it finds `web/` and the Rust
   analyzer automatically; the dashboard opens at
   http://127.0.0.1:8421 (add `-open=false` to skip auto-open).
4. **Settings** (first visit): review defaults. If you will test services on
   your own machine/LAN (like the mock server), enable *Allow private
   networks*. Keep *Verify TLS* on unless a lab target uses self-signed certs.

## 2. Creating an API project

On a fresh install the **Dashboard shows a 4-step checklist** (create project →
authorize target → import spec → run assessment). Each step ticks off by
itself as you complete it, and the card disappears when all four are done.


Settings → Projects → **New Project** (or the empty-state button on any
view). Pick a name and environment label (development / staging / production).
Projects scope everything: targets, endpoints, credentials, history.

## 3. Adding authorized targets (IP Lists view)

Add each host you own and want to assess, e.g. `api.staging.example.com` or
`127.0.0.1:9319`. Only these hosts can ever be contacted. Cloud metadata
endpoints are always blocked; loopback/private ranges additionally require the
private-network setting. Removing a target immediately blocks further
requests to it.

## 4. Importing OpenAPI specifications

API Discovery → **Import OpenAPI**: paste an OpenAPI 3.x or **Swagger 2.0**
JSON document (YAML is not supported — export JSON). If the spec has no
`servers` entry, provide a Base URL. The resolved host must already be an
authorized target. Import creates endpoints with method, path, auth type
(derived from `security` schemes) and the documented response schema used
later for conformance testing. `samples/` contains two safe example specs.
API Specifications → **Validate** performs offline structural validation.

## 5. Adding endpoints manually, and the endpoint inventory

API Discovery → **Add Endpoint**: host (must be authorized), **scheme**
(`https` by default; pick `http` for plain-HTTP lab targets), method, path,
optional group and auth type. Use this for APIs without specs.

The inventory is searched, sorted and paged **on the server**, so it stays
fast on large specs: type in the search box (matches host, path and group),
filter by method or auth type, click a column header to sort (click again to
reverse), and page with the controls under the table. Tick rows to select them
(selection persists across pages) and use **Delete selected** for a bulk
delete. Endpoints whose documented method is POST/PUT/PATCH/DELETE carry a
`probe-only` marker: see section 7.

## 6. Running passive checks

Assessment History → **Run Passive Assessment**. Sends **zero** requests:
validates imported specifications and stored configuration only. No
confirmation needed.

## 7. Running active assessments

Assessment History → **Run Active Assessment**. A confirmation dialog
requires you to attest all targets are yours/authorized. Then the engine, per
endpoint: one request with credentials, one without (to verify authentication
enforcement), an OPTIONS probe (CORS/methods), and a small capped rate-limit
probe that stops at the first 429/503 and honors Retry-After.

**Only GET, HEAD and OPTIONS are ever sent.** An endpoint documented as POST,
PUT, PATCH or DELETE receives a single OPTIONS probe and an informational
`SCOPE-002` finding ("Mutating operation not actively tested"); the mutating
method itself is never executed. Test those operations manually in a
non-production environment. OpenAPI path templates such as `/orders/{id}` are
requested with the neutral placeholder `1` (`/orders/1`).

Progress is shown in a **persistent bar under the header** that follows you
across views (animated; `Stop` cancels after in-flight requests finish). When
the run completes a toast offers **View findings**, which opens the Vulnerabilities
view filtered to that run. If the request budget is exhausted the assessment
detail shows a notice (raise *max requests per run* in Settings).

## 8. Understanding findings

Each finding has: ID, title, severity (critical→info), **confidence**
(confirmed = directly observed; potential = needs manual review;
informational), category, affected endpoint, evidence, explanation,
reproduction steps, remediation, timestamp. Views: **Vulnerabilities**
(search/filter/paging), **Incidents** (critical+high), **Attacks**
(attack-surface indicators), **OWASP API Security** (Top-10 2023 mapping —
informational, not a certification), **Threat Prevention** (control posture),
**Dashboard** (charts from your real data — including a real **HTTP status-code
distribution**: the last observed status of each endpoint, bucketed 2xx/3xx/4xx/5xx).

If the Rust analyzer is active, its observations are merged into the results:
a matching finding gains an extra `[Rust analyzer] independently observed: …`
line of evidence (and an *analyzer* tag in the list), and anything the Go
checks missed appears as an additional finding whose check ID starts with
`ANL-` (always *potential* confidence). The assessment detail dialog shows how
many calls were made and how many findings were corroborated or added. Without
the analyzer binary the Go checks run alone (the sidebar footer says which).

The navigation badge on **Vulnerabilities** counts **critical + high**
findings; hover it for the breakdown.

### Comparing runs
Assessment History → **Compare Runs** shows, for two completed runs, a
severity summary (before → after) and a **per-check table** (finding count in
each run, delta, and whether the check is *new*, *resolved*, *better* or
*worse*).

### CSV export
Vulnerabilities → **Export CSV** (honours the current search/severity/run
filters), History → **Export all findings (CSV)**, or
`GET /api/findings/export.csv?project_id=…&assessment_id=…&severity=…`.
Secrets are redacted and cells that start with `= + - @` are prefixed with an
apostrophe so spreadsheets cannot execute them as formulas.

## 9. Reviewing rate limits

Findings of check `RATE-001` show the observed rate-limit contract
(`RateLimit-*` headers), whether the probe triggered a protective response,
and Retry-After values. "No rate-limit headers" is *potential* — a limiter
may exist invisibly.

The mock API has two rate-limited fixtures for demos: `/api/v1/search`
(5 requests / 10 s per client) and `/api/v1/throttle-demo` (3 requests / 8 s per
client, then `429` with a countdown `Retry-After`, then `200` again — fully
deterministic). Send `X-Demo-Client: name` to simulate separate clients from one
machine; `POST /api/v1/__reset` clears the limiter state.

## 10. Generating reports

Open an assessment (History → Details) and download **HTML**, **PDF**,
**JSON** or **CSV**. Reports include project info, scope, methodology, tested endpoints,
findings with evidence and remediation, severity breakdown and limitations.
They disclaim OWASP certification and any security guarantee.

## 11. Managing secrets and credentials

1. Settings → **Credential Vault**: set a passphrase (min 8 chars; derives the
   scrypt key, never stored) or unlock with it.
2. Settings → **Credentials** card: choose the **project**, then a type —
   *Bearer token*, *API key (header name + value)* or *Basic auth (username +
   password)* — fill the fields and **Save credential**.
3. Run an active assessment: the credential is sent on the primary request
   (never on the deliberate no-credentials request).

Values are AES-256-GCM encrypted on disk, **write-only** in the UI (the field
is cleared after saving and only a masked hint such as `eyJh****` is listed),
never logged, and redacted from all reports. There is one slot per credential
type per project: saving again replaces it. Delete a slot with the trash button.
Lock the vault anytime. The same operations are available over the API
(`POST /api/projects/:id/secrets`).

## 11a. Command palette and keyboard shortcuts

| Keys | Action |
| --- | --- |
| `Ctrl`/`Cmd` + `K` | Command palette: jump to any view, run a passive/active assessment, export CSV, toggle theme, create a project, import a spec, **search endpoints** of the active project |
| `g` then `d` `t` `e` `o` `a` `i` `v` `s` `p` `l` `r` `h` `c` | Go to Dashboard, Threat, Endpoints (discovery), OWASP, Attacks, Incidents, Vulnerabilities, Specs, OpenAPI testing, IP lists (targets), Rules, History, Settings (config) |
| `?` | Show the shortcut list |
| `Esc` | Close the dialog or palette (focus returns to where you were) |

Shortcuts are ignored while you are typing in a field.

## 12. Privacy and data retention

Everything is local (see PRIVACY.md). Settings → *Data retention* prunes old
findings/assessments when applied. **Delete ALL history & data** purges
everything including the vault.

## 13. Troubleshooting

| Symptom | Fix |
| --- | --- |
| "host is not in the authorized target list" | Add the host under IP Lists first |
| "private/loopback addresses are blocked" | Settings → enable private networks (own systems only) |
| Import fails "no servers/host" | Provide Base URL in the import dialog |
| 0 findings / every request failed on an active run | Ensure the endpoint scheme matches (`http` vs `https` — choose it when adding endpoints; imported specs take it from `servers`); add credentials for authenticated endpoints |
| "cross-origin request blocked" / "unexpected Host header" | The API only answers its own origin and loopback hostnames. Browsers must use the dashboard URL; scripts (curl) without an `Origin` header are fine. If you bind to a LAN IP with `-addr`, use exactly that address |
| Assessment notice "request budget was exhausted" | Raise *Max requests per run* in Settings (the per-host cap now scales with your inventory) |
| A POST/DELETE endpoint shows only status 405 | That is the OPTIONS probe's status: mutating methods are never sent |
| Vault "locked" | Set the passphrase in Settings |
| Rust analyzer inactive (meta badge) | Build `rust-analyzer` or pass `-analyzer <path>`; Go fallback keeps all features |
| Port already in use | `-addr 127.0.0.1:PORT` |

## 14. Test scripts

| Script | What it does |
| --- | --- |
| `scripts/smoke.sh [bin-dir]` | Starts the mock + app on a throw-away data dir and walks the whole flow with hard assertions (HTTP codes, JSON fields, expected finding categories, report validity incl. `%PDF`/`%%EOF`, CSV, credential masking, Origin/Host guards, project scoping, and a logging "safety probe" proving no mutating request reaches a target). Exits non-zero on any failure. |
| `scripts/smoke.ps1` | The same flow for PowerShell (`pwsh` 7+ or Windows PowerShell). |
| `scripts/perf_smoke.sh [bin-dir] [N]` | Generates an N-endpoint spec (`scripts/gen_perf_spec.py`), runs an active assessment and asserts completion < 60 s, peak RSS < 400 MB, `/api/stats` < 200 ms. `AF_DELAY_MS=150` uses the app's default pacing. |
| `scripts/e2e.sh [bin-dir]` | Headless-Chromium happy path through the UI only (needs Node + the `playwright` package; a development tool, not part of the app). Asserts zero console errors and zero non-local requests. |
| `scripts/test_authz_live.sh [url]` | Authorization-boundary checks against a running app. |

`AF_PORT=NNNN` changes the app port used by the scripts.

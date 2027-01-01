# Usage Guide

> ⚠️ **Authorized testing only.** Run assessments solely against systems you
> own or have explicit written permission to test. Unauthorized testing may be
> unlawful.

## 0. Local test mode (team testing)

**What it is.** A startup option for people who just want to try or test API Fortress on
their own machine. Instead of *create project → authorize target → import spec → confirm →
scan*, you open the **Direct Scan** page, type a local address and press **Scan now**.

**What it is not.** It is not a way to scan other people's systems. It accepts **loopback
addresses only** and changes nothing about what the tool is allowed to send. See the table
below. Real assessments always use the normal flow (sections 1–11).

### Turn it on

1. Open `sys.config.json` in the project root (it ships with `"local_test_mode": false`).
   Easiest: copy the ready-made example over it —
   ```bash
   cp config/sys.config.local-test.example.json sys.config.json
   ```
   or edit the value yourself:
   ```json
   { "local_test_mode": true, "direct_scan_only_ui": true }
   ```
2. **Restart** API Fortress (the file is read once at startup):
   ```bash
   ./build/linux-amd64/apifortress          # or the .exe / macOS binary
   ```
   You will see a **LOCAL TEST MODE IS ON** box in the terminal, an amber banner in the
   dashboard, and "Local test mode" in the sidebar footer.
3. Start the mock API in another terminal (`./build/linux-amd64/mockapi`) if you want something to scan.

Where the file is looked up: `-sysconfig <path>`, then `$APIFORTRESS_SYSCONFIG`, then
`./sys.config.json`, then next to the binary and up to two folders above it (so
`build/linux-amd64/apifortress` finds the one in the project root). The file is strictly
validated — a typo such as `"local_test_mod"` or `"yes"` instead of `true` makes the app
**refuse to start** with a clear message instead of silently ignoring it.

| Key | Default | Meaning |
| --- | --- | --- |
| `local_test_mode` | `false` | Master switch. |
| `direct_scan_only_ui` | `true` | With local test mode on: show only *Direct Scan, Dashboard, Vulnerabilities, Assessment History, Settings*. `false` keeps the full dashboard and just adds a Direct Scan page. |
| `_readme` | — | Free text for humans. |

### Use it

1. The landing page is **Direct Scan**.
2. **Target address** — e.g. `http://127.0.0.1:9319`, `localhost:3000`, `https://127.0.0.1:8443`. Anything that is not
   `localhost`, `127.x.x.x` or `::1` is rejected, instantly in the form and again by the server.
3. **Mode** — *Active* (sends GET / HEAD / OPTIONS requests, the default in the UI) or *Passive* (sends nothing).
4. **Paths to scan** — one per line. Empty means "the path in the address, or `/`". The **Fill mock API example**
   button fills in the mock API's endpoints.
5. **OpenAPI spec (optional)** — paste JSON to scan every documented operation. The spec's own `servers`
   are **ignored**: operations are always scanned on the address you typed. POST/PUT/PATCH/DELETE operations are
   inventoried but never sent (`SCOPE-002`).
6. **Scan now.** The progress bar under the header follows you; when it finishes, use **View findings**, the
   *Findings* button in *Recent direct scans*, or *Assessment History* → Details for the HTML / PDF / JSON / CSV reports.

The form remembers its values while the page is open, so repeated scans do not mean re-typing.
The first scan automatically creates a project called **Local Test** and authorizes the loopback host in it;
all direct scans collect there. To send a token, add it under **Settings → Credentials** for that project.

### Exactly what changes (and what never does)

| In local test mode | Normal flow | Local test mode |
| --- | --- | --- |
| Project and target authorization before scanning | required | automatic, loopback only |
| "I am authorized" confirmation for active scans | required | not asked (direct scans only) |
| *Allow private networks* setting | needed for 127.0.0.1 | not needed; not changed (applies to that one scan, loopback only) |
| Hosts you can scan | any authorized host | **loopback only** |
| HTTP methods sent | GET, HEAD, OPTIONS | **GET, HEAD, OPTIONS** (unchanged) |
| Cloud-metadata addresses (169.254.169.254 …) | blocked | **blocked** (unchanged) |
| Redirects | every hop re-validated | **every hop re-validated; any other host or port is refused** (unchanged) |
| Origin / Host protection against malicious web pages | on | **on** (unchanged) |
| Who can switch the mode on | — | only whoever edits the file and restarts; **no API, dashboard or web page can** |
| Normal project API (`/api/projects/...`) | strict | **still strict**: confirmation, authorization, metadata blocking all unchanged |
| Start-up on a non-loopback `-addr` (e.g. `0.0.0.0`) | allowed | **refused** (it would let your network make the server probe its own localhost) |

Every direct-scan assessment is marked `"local_test": true` in its recorded settings (shown in the
assessment details), so local test results are always distinguishable from real assessments.

### Suggested team workflow

1. Each tester clones the repository, builds (or unzips the release) and copies the example config over `sys.config.json` **on their own machine**.
2. Start the service under test (or the bundled mock API) on localhost, run a Direct Scan, review findings and reports.
3. Before any real assessment, set `"local_test_mode": false`, restart, and use the normal flow. **Never commit a `sys.config.json` with the mode on** — the default in the repository is `false`, and a test (`TestShippedConfigs`) fails if it is not.

### Turn it off

Set `"local_test_mode": false` (or delete the file), restart. Your data is kept (the *Local Test* project stays in the normal
project list); the Direct Scan routes disappear completely (`/api/direct-scan` returns 404).

### API (for scripts, available only in local test mode)

```bash
curl -X POST http://127.0.0.1:8421/api/direct-scan -H 'Content-Type: application/json' \
  -d '{"url":"http://127.0.0.1:9319","mode":"active","paths":["/api/v1/status","/api/v1/products"]}'
# -> 202 {"assessment":{...},"project_id":1,"host":"127.0.0.1:9319","endpoints":2,"mode":"active","local_test":true}
curl http://127.0.0.1:8421/api/assessments/<id>      # poll until status != running
curl http://127.0.0.1:8421/api/direct-scan/status    # {"enabled":true,"project_id":1,...}
```
Body fields: `url` (required), `mode` (`passive` default | `active`), `paths` (≤ 200), `spec` (OpenAPI JSON text).
Non-loopback targets return **403**, malformed input **400**, an unparsable spec **422**. Browser requests with a foreign
`Origin` are refused like everywhere else.

## 1. Initial setup

1. Get the code — `git clone https://github.com/SanwalBhatti2904/api-fortress.git` — and build it (see INSTALLATION.md), or unpack a release ZIP.
   *Only want to try it quickly on your own machine? See section 0 (local test mode) first.*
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
| "refusing to start" / `unknown field` on startup | `sys.config.json` is invalid or local test mode is on with a non-loopback `-addr`. Fix the file (keys: `local_test_mode`, `direct_scan_only_ui`, `_readme`) or use `-addr 127.0.0.1:8421` |
| Direct Scan says "not a loopback address" | Only `localhost`, `127.x.x.x` and `::1` are accepted. For anything else use the normal flow (project → authorized target) |
| Direct Scan page says "Local test mode is off" | Set `"local_test_mode": true` in `sys.config.json` and restart; check the startup log line `sys config: <path>` shows the file you edited |
| A POST/DELETE endpoint shows only status 405 | That is the OPTIONS probe's status: mutating methods are never sent |
| Vault "locked" | Set the passphrase in Settings |
| Rust analyzer inactive (meta badge) | Build `rust-analyzer` or pass `-analyzer <path>`; Go fallback keeps all features |
| Port already in use | `-addr 127.0.0.1:PORT` |

## 14. Test scripts

| Script | What it does |
| --- | --- |
| `scripts/smoke.sh [bin-dir]` | Starts the mock + app on a throw-away data dir and walks the whole flow with hard assertions (HTTP codes, JSON fields, expected finding categories, report validity incl. `%PDF`/`%%EOF`, CSV, credential masking, Origin/Host guards, project scoping, and a logging "safety probe" proving no mutating request reaches a target). Exits non-zero on any failure. |
| `scripts/smoke_local.sh [bin-dir]` | Local test mode: feature absent when off, startup refusals (non-loopback bind, typo, non-boolean), 18 rejected non-loopback targets, active/passive direct scans, only-safe-methods and cross-port-redirect proofs with logging servers, global settings untouched, normal flow still strict. |
| `scripts/smoke.ps1` | The same flow for PowerShell (`pwsh` 7+ or Windows PowerShell). |
| `scripts/perf_smoke.sh [bin-dir] [N]` | Generates an N-endpoint spec (`scripts/gen_perf_spec.py`), runs an active assessment and asserts completion < 60 s, peak RSS < 400 MB, `/api/stats` < 200 ms. `AF_DELAY_MS=150` uses the app's default pacing. |
| `scripts/e2e.sh [bin-dir]` | Headless-Chromium happy path through the UI only (needs Node + the `playwright` package; a development tool, not part of the app). Asserts zero console errors and zero non-local requests. |
| `scripts/e2e_local.sh [bin-dir]` | Headless-Chromium run of the Direct Scan flow with a temporary local-test config. |
| `scripts/test_authz_live.sh [url]` | Authorization-boundary checks against a running app. |

`AF_PORT=NNNN` changes the app port used by the scripts. Every script starts its own app with an explicit `-sysconfig` file, so your own `sys.config.json` never changes their behavior.

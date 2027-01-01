# Security Policy

## Threat model and design boundaries

API Fortress is a **defensive** auditing tool. Its own security posture:

### Authorization boundary (core invariant)

- Requests are issued only to hosts on the project's authorized target list.
- Cloud metadata endpoints (AWS/GCP/Azure/Alibaba IMDS) are **always**
  blocked, even if listed.
- Loopback, private, link-local and CGNAT ranges are blocked unless the user
  explicitly enables private-network testing.
- Every redirect hop is re-validated: cross-host redirects to unauthorized
  hosts are blocked; redirects that change the port of a port-pinned
  authorization are blocked.
- Ambient HTTP proxies are ignored (`Proxy: nil`) to prevent SSRF via
  environment configuration.
- Only `http`/`https` schemes; `file:`, `ftp:`, etc. are rejected.

### Request hygiene

- Per-run and per-host request budgets; per-host pacing delay.
- Bounded concurrency, connect and request timeouts, 2 MiB response cap.
- Rate-limit probes stop at the first 429/503 and honor Retry-After.
- A distinctive User-Agent identifies the tool to target operators.

### What API Fortress never does

- No credential guessing, brute-forcing, or authentication bypass attempts.
- No vulnerability exploitation, payloads, or destructive tests. **Only GET, HEAD
  and OPTIONS are ever sent**; the HTTP client rejects every other method.
  (v1.0.0 would send documented POST/PUT/PATCH/DELETE operations during active
  assessments; this was fixed in 1.1.0 — see CHANGELOG.)
- No crawling outside authorized hosts, no uncontrolled discovery.
- No storage of plaintext secrets.

### Application hardening

- API responses set `X-Content-Type-Options: nosniff`, `X-Frame-Options:
  DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
- The server binds to 127.0.0.1 by default (local use; not an internet service).
- **Origin/Host protection (1.1):** requests whose `Host` is not a loopback name
  (or the explicit `-addr` address) are rejected (DNS-rebinding defence), and
  state-changing requests with a foreign `Origin`/`Referer`, `Origin: null`, or a
  cross-site `Sec-Fetch-Site` are rejected with 403 (CSRF defence). Requests
  without an `Origin` (curl/scripts) are allowed.
- **Content-Security-Policy (1.1)** on every response: same-origin scripts only,
  no inline script, no remote origins, no framing.
- **Project-scoped routes (1.1):** resources of another project are never
  reachable or deletable through a project's URL.
- **CSV export** neutralises spreadsheet formula injection and redacts secrets.
- Partial settings updates can no longer silently disable TLS verification.
- SQLite runs with WAL and busy timeouts; single-writer connection.

## Reporting a vulnerability

Open a **private security advisory** on GitHub — https://github.com/SanwalBhatti2904/api-fortress/security/advisories/new — (or, if that is unavailable, an issue at https://github.com/SanwalBhatti2904/api-fortress/issues that contains no exploit details and asks for a private channel) with:

1. Affected component and version/commit.
2. Steps or proof-of-concept.
3. Impact assessment.

Please do not test against systems you do not own, including public demo
instances of anything.

## Disclosure of scan findings

Findings describe *defensive* observations with remediation guidance. Reports
explicitly disclaim OWASP certification and any guarantee of security.

## Local test mode (v1.2): security model

`sys.config.json` can enable a **local test mode** for team testing (USAGE.md §0). Because it removes workflow
prompts, its limits are enforced in code and covered by tests (`internal/sysconfig`, `internal/server/directscan_test.go`,
`scripts/smoke_local.sh`, `e2e/local_test_mode.js`):

- **Startup-only, file-only.** No API, dashboard control or web page can turn it on or off. The default file in the
  repository has it **off** (a unit test fails otherwise). Invalid or misspelled files stop the app from starting.
- **Loopback only.** Targets must be the literal `localhost`, an IPv4 address in `127.0.0.0/8`, or `::1`. DNS names
  (even ones that resolve to loopback), `userinfo@` tricks, decimal/hex/octal IPv4 forms, `0.0.0.0`, link-local,
  private ranges and metadata addresses are rejected with 403 (a 29-case matrix is tested on the server, 29 in the browser logic, 18 more in the curl smoke test).
- **Loopback bind required.** With the mode on, `-addr` must be a loopback address; otherwise the app refuses to start.
  This prevents a networked user from making the server probe *its own* localhost services (SSRF relay).
- **No relaxation of the HTTP rules.** Still GET/HEAD/OPTIONS only; the scan policy authorizes only the validated
  host:port, so redirects to other hosts or ports are refused; cloud-metadata addresses stay blocked.
- **Normal flow untouched.** `/api/projects/...` keeps requiring authorization and `confirm:true`.
- **Browser attacks.** `/api/direct-scan` sits behind the same Origin/Host guard as every other write endpoint.
- **Auditability.** Each direct scan is recorded with `local_test: true`.

Residual risk, stated plainly: anyone who can edit `sys.config.json` and restart the app on a machine can enable the
mode — which is the intended trust boundary (the operator). Do not enable it on shared or exposed machines.

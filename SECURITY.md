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

Open a private security advisory / issue in the repository tracker with:

1. Affected component and version/commit.
2. Steps or proof-of-concept.
3. Impact assessment.

Please do not test against systems you do not own, including public demo
instances of anything.

## Disclosure of scan findings

Findings describe *defensive* observations with remediation guidance. Reports
explicitly disclaim OWASP certification and any guarantee of security.

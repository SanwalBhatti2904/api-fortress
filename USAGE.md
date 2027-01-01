# Usage Guide

> **Authorized testing only.** Use active assessments only against systems you own or have explicit permission to test. Review scope and settings before every run.

## 0. Local test mode

Local test mode is intended for trying API Fortress against a service running on the same machine. It adds a **Direct Scan** page and removes the normal project/target setup and active-scan confirmation steps for that Direct Scan flow only.

It accepts literal loopback targets only:

- `localhost`
- IPv4 addresses in `127.0.0.0/8`
- IPv6 loopback `::1`

It does not permit scanning other devices on your LAN.

### Enable

From the repository root:

```bash
cp config/sys.config.local-test.example.json sys.config.json
```

Restart the application. The configuration is read at startup; editing it while the app is running does not change the active mode.

The normal shipped/default configuration must keep `local_test_mode` false. Do not commit your local `sys.config.json`.

### Configuration keys

| Key | Default | Description |
|---|---:|---|
| `local_test_mode` | `false` | Enables Direct Scan local test mode |
| `direct_scan_only_ui` | `true` | When local test mode is on, limits the visible UI to the local testing workflow and key result views |
| `_readme` | — | Human-readable note in the example file |

### Use Direct Scan

1. Start a local service or the bundled mock API.
2. Open the Direct Scan page.
3. Enter a loopback URL such as `http://127.0.0.1:9319`.
4. Choose Passive or Active mode.
5. Add paths or optionally paste an OpenAPI JSON document.
6. Start the scan and inspect findings/history/reports.

Active mode still sends only `GET`, `HEAD` and `OPTIONS`. Mutating operations in an imported specification are inventoried but not executed.

### What remains restricted

- Non-loopback targets are rejected.
- The application must bind to a loopback address.
- Cloud metadata addresses remain blocked.
- Redirects are revalidated; redirects outside the validated target scope are refused.
- Origin/Host protections remain active.
- Normal project assessment routes retain their normal authorization requirements.
- The local test configuration is startup-only.

### Disable

Set `local_test_mode` to `false` or remove the local config file, then restart the application. Keep the local test configuration out of version control.

## 1. Initial setup

Build and start the app using [INSTALLATION.md](INSTALLATION.md). Optionally start the bundled mock API as a safe local target.

Open <http://127.0.0.1:8421>.

## 2. Create a project

Create a project and select an environment label appropriate to your workflow. Projects scope targets, endpoints, credentials and assessment history.

## 3. Authorize targets

Add the exact hosts/ports you own or have permission to assess. Do not add broad or unrelated ranges. Private and loopback addresses may require the relevant private-network setting in the normal workflow. Cloud metadata endpoints remain blocked.

## 4. Import an API specification

Use the OpenAPI import view to paste an OpenAPI 3.x or Swagger 2.0 JSON document. YAML is not supported by the documented import path. If the document does not identify a server, provide the appropriate base URL. Ensure the resolved host is already authorized.

## 5. Add endpoints manually

Add a scheme, authorized host, method and path. Use HTTPS by default; use HTTP only for an intentionally configured local/lab target.

## 6. Passive assessment

Passive analysis sends no requests to the target. It evaluates stored specifications and configuration.

## 7. Active assessment

Before starting, confirm that the targets are authorized. Active assessment is bounded by configured request budgets, concurrency, pacing and timeouts.

Only `GET`, `HEAD` and `OPTIONS` requests are sent. If an imported operation is documented as `POST`, `PUT`, `PATCH` or `DELETE`, API Fortress does not execute that method; it may perform an OPTIONS probe and record an informational scope finding.

## 8. Findings

Findings provide an identifier, severity, confidence, category, affected endpoint, evidence, explanation and remediation guidance. Treat findings as leads for human review, not as automatic proof.

The OWASP API Security Top 10 mapping is for triage and education. It is not an OWASP certification.

## 9. Reports and exports

Assessment results can be exported as HTML, PDF, JSON and CSV. Review reports before sharing them: even with redaction, reports may reveal endpoint names, hostnames, configuration details or other sensitive assessment context.

## 10. Credentials and vault

Credentials are project-scoped. Set/unlock the vault with a passphrase, then add supported credential types through the Credentials view. Values are encrypted at rest and should not be pasted into issues, screenshots or logs.

A credential configured for a project may be used across authorized hosts in that project. Keep project scope narrow and avoid mixing unrelated environments.

## 11. Troubleshooting

| Problem | Checks |
|---|---|
| Target is not authorized | Add the exact target under the project's authorized targets |
| Private/loopback target blocked in normal mode | Review the private-network setting; use only systems you control |
| Direct Scan rejects the target | Use a literal `localhost`, `127.x.x.x` or `::1` address |
| Local test mode does not appear | Confirm `local_test_mode` is true in the config actually loaded, then restart |
| App refuses to start in local test mode | Bind only to a loopback address and validate the JSON file |
| Rust analyzer unavailable | Build the Rust analyzer or use the Go fallback |
| Import fails | Use JSON (OpenAPI 3.x or Swagger 2.0), check the base URL and target authorization |
| No response / connection refused | Confirm the target service is running and the scheme/port are correct |
| Port already in use | Select another loopback port with the app's `-addr` option |
| Mutating endpoint shows OPTIONS status | Expected: mutating HTTP methods are not executed |

## 12. Test scripts

Run scripts from the repository root. Inspect each script before running it if your environment differs from the documented assumptions.

| Command | Purpose |
|---|---|
| `go test ./...` | Go unit/integration tests |
| `go vet ./...` | Go static analysis |
| `cd rust-analyzer && cargo test` | Rust tests |
| `node --test web/tests/*.test.js` | Frontend logic/contrast tests |
| `bash scripts/smoke.sh` | Local end-to-end API smoke checks |
| `bash scripts/smoke_local.sh` | Local test mode smoke checks |
| `bash scripts/perf_smoke.sh` | Performance smoke test |
| `bash scripts/e2e.sh` | Browser E2E flow; requires Node/Playwright/browser setup |
| `bash scripts/e2e_local.sh` | Browser E2E for Direct Scan; requires E2E setup |

Some checks require optional tools and may not run on every platform. See [TESTING.md](TESTING.md).

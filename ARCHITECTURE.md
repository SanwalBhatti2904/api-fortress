# Architecture

API Fortress is a local-first application with a Go server and assessment engine, an optional Rust response analyzer, a browser dashboard, and local persistence.

## High-level components

```mermaid
flowchart TB
    Browser["Browser UI<br/>web/ — vanilla JavaScript, CSS, bundled Chart.js"]
    Server["cmd/apifortress<br/>Go HTTP server"]
    Policy["internal/authz<br/>Authorization policy"]
    Engine["internal/engine<br/>Assessment orchestration"]
    Checks["internal/checks<br/>Pure security checks"]
    Client["internal/httpclient<br/>Hardened HTTP client"]
    OpenAPI["internal/openapi<br/>OpenAPI / Swagger JSON parsing"]
    AnalyzerBridge["internal/analyzer<br/>Analyzer bridge"]
    Rust["rust-analyzer<br/>Rust response analysis"]
    Storage["internal/storage<br/>SQLite"]
    Secrets["internal/secrets<br/>Encrypted credential vault"]
    Reports["internal/reports<br/>HTML / PDF / JSON / CSV"]

    Browser -->|"same-origin REST"| Server
    Server --> Policy
    Server --> Engine
    Engine --> Client
    Engine --> Checks
    Engine --> OpenAPI
    Engine --> AnalyzerBridge
    AnalyzerBridge -->|"JSON stdin/stdout"| Rust
    Engine --> Storage
    Server --> Secrets
    Engine --> Reports
```

## Main directories

| Path | Responsibility |
|---|---|
| `cmd/apifortress/` | Main application entry point |
| `cmd/mockapi/` | Deliberately vulnerable local API fixture |
| `internal/authz/` | Target authorization and URL policy |
| `internal/httpclient/` | Restricted HTTP client and redirect enforcement |
| `internal/checks/` | Evidence-based API security checks |
| `internal/engine/` | Assessment orchestration, budgets and cancellation |
| `internal/openapi/` | OpenAPI 3.x and Swagger 2.0 JSON parsing |
| `internal/analyzer/` | Go-side bridge to optional Rust analyzer |
| `internal/sysconfig/` | Startup configuration parsing and validation |
| `internal/storage/` | SQLite persistence and schema migrations |
| `internal/secrets/` | Credential encryption and vault operations |
| `internal/reports/` | Report generation |
| `rust-analyzer/` | Rust response analysis process |
| `web/` | Static dashboard; no frontend build step |
| `scripts/` | Build, smoke, performance and E2E scripts |
| `config/` | Shareable configuration examples |

## Assessment flow

### Normal assessment

1. The operator creates a project and explicitly authorizes target host/port entries.
2. The operator imports an OpenAPI/Swagger JSON document or adds endpoints manually.
3. Passive mode validates stored data and specifications without sending target requests.
4. Active mode requires the normal authorization confirmation.
5. The engine creates a policy from the project's authorized targets and settings.
6. Requests pass through the hardened HTTP client, which applies method, URL, redirect, timeout and response-size restrictions.
7. Go checks evaluate normalized response data. The optional Rust analyzer can contribute additional observations.
8. Findings are persisted and can be exported.

### Local Direct Scan flow

Local test mode is an opt-in startup configuration. When enabled, the Direct Scan route accepts loopback targets only. It creates or reuses the `Local Test` project and records the assessment as a local test.

The local mode does not make the service a network scanner. The server must bind to loopback, target validation is repeated server-side, and redirects are revalidated.

## Security boundaries

### Authorization and request policy

- Normal active assessments require an authorized target.
- Every redirect hop is revalidated.
- Cloud metadata endpoints are blocked.
- Only HTTP and HTTPS are accepted.
- Active traffic is restricted to `GET`, `HEAD` and `OPTIONS`.
- Mutating operations are inventoried but are not executed.
- Request budgets, pacing, concurrency, timeouts and response-size limits constrain work.

The authorization policy and HTTP transport are separate enforcement points. Checks are intended to be pure evaluators; network requests belong to the engine/client path.

### Local server protections

The application binds to loopback by default. Host and Origin checks help protect the local API from browser-originated requests and DNS-rebinding/CSRF-style abuse. Responses include security headers and a restrictive Content Security Policy.

### Local test mode

- Read at startup from a JSON file.
- No dashboard/API control can toggle it.
- Strictly validates known keys and types.
- Requires a loopback bind address.
- Accepts literal loopback addresses only.
- Does not change the global private-network setting.
- Preserves safe HTTP methods and redirect validation.

### Data

- SQLite stores projects, targets, endpoints, findings and assessment history.
- Credentials are encrypted at rest in the local vault using scrypt-derived key material and AES-256-GCM.
- The Rust analyzer is a local child process communicating over standard input/output; it is not a remote service.

## Rust analyzer fallback

The Rust analyzer handles response-analysis tasks such as header analysis, disclosure detection and JSON schema comparison. The Go bridge invokes it locally. If it is absent or unavailable, the application uses its Go fallback. A successful `cargo check` confirms Rust code type-checks; it does not by itself prove the analyzer is built, launched or integrated successfully.

## Storage and reports

SQLite uses a local database and schema migrations. Reports are generated locally in HTML, PDF, JSON and CSV formats. CSV export must neutralize spreadsheet formula injection and redact secrets.

## Operational assumptions

- API Fortress is intended for local operation, not direct exposure as a public internet service.
- Users are responsible for securing their OS account, local data directory and passphrase.
- A local process with sufficient permissions may be able to inspect or modify local files; application-level encryption does not protect against a fully compromised host.
- Scan results are observations, not proof that an API is secure or vulnerable in every context.

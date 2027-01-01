# Changelog

Notable changes to API Fortress are documented here. The project uses semantic versioning and a Keep a Changelog-inspired structure.

## [1.2.0] — 2026-12-30

### Added

- Startup configuration through `sys.config.json`, including optional local test mode.
- Direct Scan workflow for loopback-only local testing.
- `POST /api/direct-scan` and `GET /api/direct-scan/status` routes when local test mode is enabled.
- `config/sys.config.local-test.example.json` as a shareable example configuration.
- Local-mode smoke and browser E2E scripts.

### Security properties

- Local test mode requires a loopback bind address.
- Direct Scan accepts literal loopback targets only.
- Active traffic remains limited to GET, HEAD and OPTIONS.
- Cloud metadata blocking and redirect validation remain in force.
- Normal project assessment routes retain their normal authorization requirements.
- Local mode is enabled only through startup configuration and is not toggled through the web UI/API.

### Changed

- Go module path aligned with `github.com/SanwalBhatti2904/api-fortress`.
- Shared helpers support both normal and Direct Scan assessment workflows.
- Documentation updated for local testing and configuration.

### Fixes

- Assessment start responses use a snapshot rather than racing with an assessment goroutine.
- Direct Scan form state and project-list refresh behavior were corrected.

### Verification status

The maintainer reports the following checks completed in a Kali Linux x86_64 environment:

- `go test ./...` — passed.
- `go vet ./...` — passed.
- `go build -o /tmp/api-fortress-v1.2 ./cmd/apifortress` — passed.
- `cargo check` in `rust-analyzer/` — passed.

These results do not by themselves establish full release verification. Frontend tests, `cargo test`, smoke tests, browser E2E, and native Windows/macOS runtime checks should be run and reported separately. Cross-compiled Windows/macOS artifacts must not be treated as native runtime verification.

## [1.1.0] — 2026-12-29

### Security and correctness

- Active assessment requests were restricted to GET, HEAD and OPTIONS; mutating methods are not executed.
- Added/strengthened Origin and Host protections for the local API.
- Added Content Security Policy and browser security headers.
- Scoped project resources to their owning project.
- Improved settings update validation and CSV formula-injection handling.

### Added

- Rust analyzer observations are merged into findings when the analyzer is available.
- Project-scoped credential management.
- HTTP status-code distribution and endpoint status display.
- Server-side endpoint search, sorting, filtering and pagination.
- CSV findings export.
- Mock API fixtures and smoke/performance/browser test scripts.
- Dashboard accessibility and responsive improvements.

### Known limitations

- Windows and macOS binaries were cross-compiled but not natively executed.
- Rust analyzer support outside Linux x86_64 was not verified.
- Active mode does not execute mutating operations.
- OpenAPI import uses JSON, not YAML.

## [1.0.0] — 2026-12-25

Initial project release. See repository history for the complete original feature set and implementation details.

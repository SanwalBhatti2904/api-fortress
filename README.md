# API Fortress — API Security Auditor

**A local-first API security auditing tool built with Go, Rust and a browser-based dashboard.**  
**Project version:** `1.2.0` · **License:** Apache-2.0

Repository: <https://github.com/SanwalBhatti2904/api-fortress>

API Fortress helps developers and security researchers inventory APIs, inspect their security configuration, and identify common weaknesses. It is designed to run locally, with project-scoped authorization, bounded active checks, local storage and locally bundled frontend assets.

> [!WARNING]
> **Authorized testing only.** Assess only systems you own or have explicit permission to test. You are responsible for obtaining permission and complying with applicable laws, contracts and target-owner rules. API Fortress is not a substitute for a professional security assessment.

## Project status and platform verification

API Fortress includes build scripts for Linux, Windows and macOS targets. A cross-compiled binary is **not the same as a verified native application**.

| Platform / component | Build status | Runtime verification |
|---|---|---|
| Linux x86_64 — Go application | Native build completed | Go tests, `go vet` and Go build passed in a Kali Linux environment |
| Linux x86_64 — Rust analyzer | `cargo check` passed | Analyzer runtime and full Rust test suite should be run before release |
| Windows x86_64 — Go application | Cross-compiled build artifacts are available from the build workflow | **Not yet verified on Windows** |
| macOS Intel — Go application | Cross-compiled build artifacts are available from the build workflow | **Not yet verified on macOS Intel** |
| macOS Apple Silicon — Go application | Cross-compiled build artifacts are available from the build workflow | **Not yet verified on Apple Silicon** |
| Windows/macOS — Rust analyzer | Not included in the current cross-platform verification | Go analysis fallback is intended when the Rust analyzer is unavailable |

The current Linux checks reported by the project maintainer are:

- `go test ./...` — passed.
- `go vet ./...` — passed.
- `go build -o /tmp/api-fortress-v1.2 ./cmd/apifortress` — passed.
- `cargo check` in `rust-analyzer/` — passed.
- Frontend, full Rust test, smoke and browser E2E checks are separate and should be run before describing the entire release as fully verified.

**Community testing is welcome.** If you run API Fortress on Windows, macOS Intel or Apple Silicon, please report the OS version, architecture, application version/commit, exact commands, results and any logs that do not contain secrets. See [Testing and platform reports](TESTING.md).

## What it does

- **API inventory:** manually add endpoints or import OpenAPI 3.x / Swagger 2.0 JSON specifications.
- **Security checks:** evaluates TLS/HTTPS, security headers, cookies, CORS, content types, authentication behavior, JWT claims (local decode), method exposure, rate-limit signals, schema conformance and information disclosure.
- **Passive and active modes:** passive analysis sends no target requests; active checks require explicit authorization and confirmation in the normal workflow.
- **Safe HTTP methods:** active assessment traffic is limited to `GET`, `HEAD` and `OPTIONS`. Mutating operations such as `POST`, `PUT`, `PATCH` and `DELETE` are not executed.
- **Go and Rust analysis:** Go coordinates assessments and checks; the optional Rust analyzer performs response analysis. If the analyzer is unavailable, the Go fallback remains available.
- **Evidence-based findings:** findings include severity, confidence, evidence, explanation and remediation guidance.
- **Reports:** HTML, PDF, JSON and CSV exports.
- **Local-first design:** SQLite storage, encrypted credential vault, no telemetry, no analytics and no external AI service.

## Version 1.2 — Direct Scan local test mode

Version 1.2 adds an optional local test mode for trying API Fortress against services on the same machine.

When enabled in `sys.config.json`, the Direct Scan page accepts loopback targets only:

- `localhost`
- IPv4 loopback addresses in `127.0.0.0/8`
- IPv6 loopback `::1`

The mode removes the usual project/target setup and active-scan confirmation steps **for Direct Scan only**. It does not expand the network scope or permitted HTTP methods. The application must bind to a loopback address while this mode is enabled.

The shipped configuration must keep `local_test_mode` set to `false`. To enable it for a local experiment:

```bash
cp config/sys.config.local-test.example.json sys.config.json
```

Restart the application after changing the file. Do not enable local test mode on a shared or exposed machine, and do not commit the generated `sys.config.json`.

See [USAGE.md — Local test mode](USAGE.md#0-local-test-mode) and [SECURITY.md](SECURITY.md).

## Quick start — Linux

### Requirements

- Go `1.24.4` or newer, matching the `go` directive in `go.mod`.
- Rust/Cargo is optional for the Go fallback, but needed to build the Rust analyzer.
- A modern browser.

### Build and run

```bash
git clone https://github.com/SanwalBhatti2904/api-fortress.git
cd api-fortress

# Build the native Linux binaries (script may also run checks).
./scripts/build-linux.sh

# Optional safe local test target, in terminal 1.
./build/linux-amd64/mockapi

# Start API Fortress, in terminal 2.
./build/linux-amd64/apifortress
```

Open <http://127.0.0.1:8421>.

If the script's output directory differs for your host architecture, use the directory it reports. See [INSTALLATION.md](INSTALLATION.md) for manual builds and other platforms.

## Architecture overview

```mermaid
flowchart TB
    Browser["Browser dashboard<br/>Vanilla JS + bundled Chart.js"] -->|"same-origin REST API"| Server["Go application server"]
    Server --> API["Authorization and request policy"]
    Server --> Engine["Assessment engine and checks"]
    Engine --> Store["Local SQLite database"]
    Engine --> Vault["Encrypted credential vault"]
    Engine --> Rust["Optional Rust response analyzer<br/>JSON over stdin/stdout"]
    Engine --> Reports["HTML / PDF / JSON / CSV reports"]
```

## Safety model

- Targets must be explicitly authorized in the normal assessment workflow.
- Cloud metadata endpoints are blocked.
- Redirect destinations are revalidated against authorization policy.
- Request budgets, pacing, concurrency and timeouts constrain active assessments.
- Only `GET`, `HEAD` and `OPTIONS` are sent.
- Local test mode accepts loopback addresses only and requires a loopback bind.
- The local web API applies Origin/Host protections and security response headers.

These controls reduce risk; they do not make all testing risk-free. Review the target scope and configuration before every assessment.

## Documentation

| File | Purpose |
|---|---|
| [INSTALLATION.md](INSTALLATION.md) | Requirements, builds, platform status, configuration and first run |
| [USAGE.md](USAGE.md) | Direct Scan, projects, authorization, imports, assessments, findings and reports |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Components, data flow and security boundaries |
| [SECURITY.md](SECURITY.md) | Threat model, safeguards and vulnerability reporting |
| [PRIVACY.md](PRIVACY.md) | Local data handling and network activity |
| [TESTING.md](TESTING.md) | Test commands, verification scope and platform-report template |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Contribution workflow and code standards |
| [CHANGELOG.md](CHANGELOG.md) | Release history |
| [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) | Dependency and asset notices |

## Testing

Run the relevant checks from the repository root:

```bash
go test ./...
go vet ./...

cd rust-analyzer
cargo test
cd ..

node --test web/tests/*.test.js

bash scripts/smoke.sh
bash scripts/smoke_local.sh
bash scripts/perf_smoke.sh
bash scripts/e2e.sh
bash scripts/e2e_local.sh
```

Some scripts require additional tools or a running local environment. Consult [TESTING.md](TESTING.md) and [USAGE.md](USAGE.md) before running them. Do not interpret a successful cross-compilation as native platform verification.

## Contributing and security

Bug reports, documentation improvements and defensive security improvements are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first. For vulnerabilities, use a private GitHub Security Advisory rather than publishing exploit details in a public issue: <https://github.com/SanwalBhatti2904/api-fortress/security/advisories/new>.

## License

API Fortress is licensed under the Apache License 2.0. See [LICENSE](LICENSE).

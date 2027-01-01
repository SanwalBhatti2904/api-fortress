# API Fortress — API Security Auditor

<p align="center">
  <strong>A local-first API security auditing tool built with Go and Rust.</strong><br>
  Inventory APIs, inspect security configurations, identify common weaknesses, and review evidence-backed findings through a browser-based dashboard.
</p>

<p align="center">
  <img src="docs/img/dashboard-dark.png" alt="API Fortress dashboard in dark theme" width="900">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-1.2.0-blue" alt="Version 1.2.0">
  <img src="https://img.shields.io/badge/Go-1.24.4%2B-00ADD8" alt="Go 1.24.4 or newer">
  <img src="https://img.shields.io/badge/Rust-analyzer-orange" alt="Rust analyzer">
  <img src="https://img.shields.io/badge/License-Apache--2.0-green" alt="Apache 2.0">
  <img src="https://img.shields.io/badge/Privacy-local--first-success" alt="Local first">
</p>

<p align="center">
  <a href="#features">Features</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#version-12--direct-scan">Direct Scan</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#testing-and-platform-verification">Testing</a> ·
  <a href="#documentation">Documentation</a>
</p>

> **Authorized testing only.** Use API Fortress only against APIs and systems you own or have explicit permission to assess. You are responsible for defining an authorized scope and complying with applicable laws, contracts, and target-owner policies.

---

## Overview

API Fortress helps developers, API engineers, and security practitioners inventory API endpoints, inspect API security configuration, and evaluate selected API behaviors from a locally operated application.

The project combines a Go application and assessment engine, an optional Rust response analyzer, and a browser-based dashboard built with HTML, CSS, and JavaScript.

Its design priorities are:

- **Local-first operation:** project data, assessment history, and reports are stored locally.
- **Controlled assessment:** active checks are bounded and restricted to safe HTTP methods.
- **Explicit authorization:** normal assessments require a project and an authorized target.
- **Useful evidence:** findings include context, confidence, and remediation guidance.
- **Practical portability:** build workflows target Linux, Windows, and macOS, with native runtime verification still in progress on some platforms.

## Features

### API inventory and specifications

- Add API endpoints manually.
- Import OpenAPI 3.x and Swagger 2.0 JSON specifications.
- Organize endpoints into projects.
- Search, sort, filter, and paginate endpoint inventories.
- Manage endpoints in bulk.
- Inspect methods, response codes, authentication information, and endpoint details.

### Security checks

The project includes 16 security checks covering areas such as:

- HTTPS enforcement.
- TLS certificate validity and protocol versions.
- Redirect safety.
- HTTP security headers.
- Content-type handling.
- Cookie security attributes.
- Server and error information disclosure.
- CORS configuration.
- Authentication enforcement and configuration.
- JWT claim inspection (local decoding only).
- HTTP method exposure.
- Conservative rate-limit verification.
- Documented response-schema conformance.
- Unexpected response content.

Checks produce findings with severity, confidence, evidence, explanations, and remediation advice. OWASP API Security Top 10 (2023) references are provided for triage; they are not a certification or guarantee of coverage.

### Passive and active assessment

**Passive assessment**
- Performs analysis using locally available project and specification information.
- Does not send assessment requests to the target.

**Active assessment**
- Sends controlled requests to authorized targets.
- Uses request budgets, pacing, concurrency limits, and timeouts.
- Sends only `GET`, `HEAD`, and `OPTIONS` requests.

Mutating methods such as `POST`, `PUT`, `PATCH`, and `DELETE` are not sent by the active assessment engine. Documented mutating operations can be inventoried and flagged for review rather than executed.

### Go and Rust analysis

- **Go** provides the application server, authorization boundary, assessment orchestration, security checks, storage, and report generation.
- **Rust** provides an optional response-analysis component.
- Rust analyzer observations can be merged into the assessment findings.
- The Go analysis path remains available when the optional Rust analyzer binary is absent.

### Findings and reports

- Severity and confidence classifications.
- Evidence and explanatory context.
- Reproduction details where applicable.
- Remediation recommendations.
- Assessment history.
- HTML, PDF, JSON, and CSV exports.

### Local-first privacy

- Local SQLite storage.
- Encrypted credential storage using scrypt and AES-256-GCM.
- Sensitive-data redaction.
- No built-in telemetry or analytics.
- No cloud service or external AI service required for the core workflow.
- Locally bundled dashboard assets, including Chart.js.

---

## Screenshots

The screenshots below are stored in the repository's `docs/img/` directory.

### Dashboard

<p align="center">
  <img src="docs/img/dashboard-dark.png" alt="API Fortress dark dashboard" width="900">
</p>

<p align="center">
  <img src="docs/img/dashboard-light.png" alt="API Fortress light dashboard" width="900">
</p>

### Endpoint inventory and finding details

| Endpoint inventory | Finding details |
|---|---|
| ![Endpoint inventory](docs/img/endpoints.png) | ![Finding details](docs/img/finding-detail.png) |

### Responsive dashboard and command palette

| Mobile dashboard | Command palette |
|---|---|
| ![Mobile dashboard](docs/img/mobile-dashboard.png) | ![Command palette](docs/img/command-palette.png) |

### Credentials and Direct Scan

| Project credentials | Direct Scan |
|---|---|
| ![Credentials interface](docs/img/credentials.png) | ![Direct Scan interface](docs/img/direct-scan.png) |

<p align="center">
  <img src="docs/img/direct-scan-mobile.png" alt="Direct Scan mobile interface" width="420">
</p>

---

## Version 1.2 — Direct Scan

Version 1.2 adds an optional **local test mode** for trying API Fortress against services running on the same machine.

In this mode, the dashboard provides a Direct Scan workflow. A user can enter a loopback address and run an assessment without first creating a regular project, authorizing a target through the normal workflow, or confirming each active scan.

<p align="center">
  <img src="docs/img/direct-scan.png" alt="API Fortress Direct Scan page" width="900">
</p>

### Enable local test mode

The repository includes an example configuration file. From the repository root, copy it to the startup configuration filename:

```bash
cp config/sys.config.local-test.example.json sys.config.json
```

Review the copied file and confirm that the local test mode setting is enabled as intended. Restart the application after changing the configuration; the setting is read at startup.

To return to normal operation, set `local_test_mode` to `false` in `sys.config.json` and restart the application.

**Do not commit your local `sys.config.json`.** It is intentionally ignored by Git. Keep the example configuration in `config/` as the shareable template.

### Local test mode restrictions

Local test mode is deliberately limited:

| Area | Behavior |
|---|---|
| Accepted targets | Loopback only: `localhost`, `127.0.0.0/8`, and `::1` |
| Other network addresses | Rejected |
| HTTP methods | `GET`, `HEAD`, and `OPTIONS` only |
| Cloud metadata addresses | Blocked |
| Redirects | Destinations are revalidated; redirects outside the permitted local scope are refused |
| Application bind address | The application refuses to start in this mode unless it binds to a loopback address |
| Configuration | Read at startup; restart required after changes |

The local test mode does not make remote or private-network targets eligible for scanning. It does not relax the active HTTP-method restrictions.

See [USAGE.md](USAGE.md) for the complete Direct Scan workflow and configuration details.

---

## How it works

### Normal assessment workflow

Every target must be authorized in the normal workflow before active assessment.

```mermaid
flowchart TD
    A["Create project"] --> B["Authorize target"]
    B --> C["Import OpenAPI / Swagger spec or add endpoints"]
    C --> D{"Choose assessment mode"}
    D -->|"Passive"| E["Analyze local project and specification data"]
    D -->|"Active"| F["Confirm authorized assessment"]
    F --> G["Bounded GET / HEAD / OPTIONS requests"]
    E --> H["Review findings"]
    G --> H
    H --> I["View history and export reports"]
```

### Local test workflow

```mermaid
flowchart TD
    A["Configure sys.config.json"] --> B["Enable local_test_mode"]
    B --> C["Restart application on loopback bind"]
    C --> D["Open Direct Scan"]
    D --> E{"Is target loopback?"}
    E -->|"No"| F["Reject target"]
    E -->|"Yes"| G["Create or use Local Test project"]
    G --> H["Run passive or bounded active assessment"]
    H --> I["Review findings, history, and reports"]
```

---

## Quick start

### Requirements

| Component | Requirement |
|---|---|
| Go | 1.24.4 or newer |
| Rust / Cargo | Optional; required to build and test the Rust analyzer |
| Browser | Modern Chromium- or Firefox-based browser |
| Node.js | Optional; used for frontend and browser end-to-end tests |
| Playwright | Optional; required for browser end-to-end tests |

### Clone the repository

```bash
git clone https://github.com/SanwalBhatti2904/api-fortress.git
cd api-fortress
```

### Build on Linux

```bash
./scripts/build-linux.sh
```

The build script builds the native Go application and mock API. It can also build the Rust analyzer when the required Rust toolchain is available. Check the script output for the exact artifact paths produced on your machine.

### Run the application

In one terminal, start the local mock API:

```bash
./build/linux-amd64/mockapi
```

In another terminal, start API Fortress:

```bash
./build/linux-amd64/apifortress
```

Open the dashboard:

```text
http://127.0.0.1:8421
```

The mock API is a deliberately vulnerable local test service intended for safe practice. It is optional and is not required for normal application operation.

For the mock API workflow, authorize `127.0.0.1:9319` in the application and import `samples/mock-retail-openapi.json`. Because loopback targets may be treated as private-network targets by the normal workflow, follow the application's target settings and authorization prompts.

### Try Direct Scan

To use the local test workflow, copy the example configuration:

```bash
cp config/sys.config.local-test.example.json sys.config.json
```

Check the configuration, restart API Fortress, and use the Direct Scan page. See the restrictions above and the detailed instructions in [USAGE.md](USAGE.md).

For platform-specific installation and manual build instructions, see [INSTALLATION.md](INSTALLATION.md).

---

## Architecture

API Fortress is organized around a Go application with an optional Rust analyzer.

```mermaid
flowchart TB
    Browser["Browser dashboard<br/>HTML, CSS, JavaScript, Chart.js"]
    Server["Go application server"]
    Auth["Authorization and request policy"]
    Engine["Assessment engine"]
    Checks["Security checks"]
    Storage["SQLite storage"]
    Vault["Encrypted credential storage"]
    Rust["Optional Rust response analyzer"]
    Reports["Report generation"]

    Browser -->|"Same-origin API"| Server
    Server --> Auth
    Auth --> Engine
    Engine --> Checks
    Engine --> Storage
    Engine --> Vault
    Engine --> Rust
    Engine --> Reports
    Reports --> Server
    Server --> Browser
```

### Main components

| Component | Responsibility |
|---|---|
| `cmd/apifortress/` | Main Go application and server entry point |
| `cmd/mockapi/` | Deliberately vulnerable local mock API for testing |
| `internal/authz/` | Target authorization boundary |
| `internal/checks/` | API security checks |
| `internal/engine/` | Assessment orchestration and finding aggregation |
| `internal/httpclient/` | Controlled HTTP client |
| `internal/openapi/` | OpenAPI and Swagger specification parsing |
| `internal/reports/` | HTML, PDF, JSON, and CSV report generation |
| `internal/secrets/` | Encrypted credential handling |
| `internal/storage/` | SQLite persistence |
| `internal/sysconfig/` | Startup configuration |
| `rust-analyzer/` | Optional Rust response analyzer |
| `web/` | Browser dashboard and frontend tests |
| `scripts/` | Build, smoke, performance, and end-to-end scripts |
| `docs/img/` | README screenshots |

For more detail, see [ARCHITECTURE.md](ARCHITECTURE.md).

---

## Cross-platform builds and verification

The project includes build workflows intended for Linux, Windows, and macOS. A successful cross-compilation confirms that a target binary can be produced; it does **not** prove that the binary starts or works correctly on the target operating system.

| Platform | Build status | Native runtime status |
|---|---|---|
| Linux x86_64 | Native Go build completed in the maintainer's Kali Linux environment | Go tests, `go vet`, and Go build passed in that environment |
| Windows x64 | Cross-platform build target provided; target build should be checked against the current release artifacts | Not yet independently verified on native Windows |
| macOS Intel | Cross-platform build target provided; target build should be checked against the current release artifacts | Not yet independently verified on native macOS |
| macOS Apple Silicon | Cross-platform build target provided; target build should be checked against the current release artifacts | Not yet independently verified on native Apple Silicon |

**Community testing is welcome.** If you test API Fortress on Windows, macOS, or another Linux distribution, please share your results through GitHub Issues.

Useful reports include:

- Operating system and version.
- CPU architecture.
- API Fortress version or commit.
- Whether the application starts successfully.
- Whether the dashboard and main workflows operate correctly.
- Relevant error messages and reproducible steps.

Do not include credentials, private keys, personal information, or sensitive target data in public reports.

---

## Testing and platform verification

The maintainer has reported the following checks in a Kali Linux x86_64 environment:

| Check | Reported result |
|---|---|
| `go test ./...` | Passed |
| `go vet ./...` | Passed |
| Native Go application build | Passed |
| `cargo check` for Rust analyzer | Passed |
| Frontend tests | Not included in the reported verification |
| Full Rust test suite | Not included in the reported verification |
| Smoke and browser E2E tests | Not included in the reported verification |
| Native Windows runtime | Not yet verified |
| Native macOS runtime | Not yet verified |

These results are limited to the checks listed. They should not be interpreted as proof that every component, workflow, or operating system has passed complete release testing.

### Run tests locally

Go tests and static analysis:

```bash
go test ./...
go vet ./...
```

Rust analyzer tests:

```bash
cd rust-analyzer
cargo test
cd ..
```

Frontend tests:

```bash
node --test web/tests/*.test.js
```

Smoke and performance checks:

```bash
bash scripts/smoke.sh
bash scripts/smoke_local.sh
bash scripts/perf_smoke.sh
```

Browser end-to-end tests:

```bash
bash scripts/e2e.sh
bash scripts/e2e_local.sh
```

Some scripts require a running application, additional tools, or a configured local environment. Review [TESTING.md](TESTING.md) before running them and before interpreting their results.

---

## Safety model

API Fortress is designed for controlled, authorized assessment.

Important safeguards include:

- Explicit target authorization in the normal workflow.
- Active request restrictions to `GET`, `HEAD`, and `OPTIONS`.
- Request budgets, pacing, concurrency limits, and timeouts.
- Cloud metadata address blocking.
- Redirect destination revalidation.
- Local application Origin and Host protections.
- Content Security Policy and security response headers.
- Project-scoped resources and credential handling.

API Fortress is a defensive auditing tool, not an exploitation framework. It does not perform credential guessing, brute-force attacks, or destructive HTTP operations.

These safeguards reduce risk but do not guarantee that every assessment is harmless. Review the target scope and configuration before testing.

Read [SECURITY.md](SECURITY.md) before using API Fortress for security assessments.

---

## Documentation

| Document | Description |
|---|---|
| [INSTALLATION.md](INSTALLATION.md) | Requirements, installation, builds, and platform notes |
| [USAGE.md](USAGE.md) | Projects, target authorization, assessments, Direct Scan, findings, and reports |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Components, architecture, and data flow |
| [SECURITY.md](SECURITY.md) | Security model, safeguards, and vulnerability reporting |
| [PRIVACY.md](PRIVACY.md) | Privacy principles and local data handling |
| [TESTING.md](TESTING.md) | Test commands and platform verification |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development workflow and contribution guidelines |
| [CHANGELOG.md](CHANGELOG.md) | Version history |
| [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) | Third-party dependency and asset notices |
| [LICENSE](LICENSE) | Apache License 2.0 |

---

## Contributing

Contributions, bug reports, documentation improvements, and defensive security enhancements are welcome.

1. Read [CONTRIBUTING.md](CONTRIBUTING.md).
2. Review the architecture and existing security boundaries.
3. Create a separate branch for your changes.
4. Add or update tests for changed behavior.
5. Submit a pull request with a clear description and verification details.

Changes affecting authorization, request policy, or target validation should include tests demonstrating that the security restrictions remain enforced.

- **Issues:** [GitHub Issues](https://github.com/SanwalBhatti2904/api-fortress/issues)
- **Pull requests:** [GitHub Pull Requests](https://github.com/SanwalBhatti2904/api-fortress/pulls)

### Platform testing and feedback

If you can test API Fortress on a platform that has not yet received native runtime verification, please share your results. Real-world testing helps identify compatibility issues and improve future releases.

---

## Security reporting

If you discover a potential vulnerability in API Fortress itself, please report it privately through [GitHub Security Advisories](https://github.com/SanwalBhatti2904/api-fortress/security/advisories/new).

Please do not publish sensitive vulnerability details, credentials, or private target information in public issues.

See [SECURITY.md](SECURITY.md) for the project's reporting policy.

---

## License

API Fortress is licensed under the **Apache License 2.0**. See [LICENSE](LICENSE) for the complete license text.

---

<p align="center">
  <strong>API Fortress</strong><br>
  Local-first API security auditing with Go and Rust.<br><br>
  <a href="https://github.com/SanwalBhatti2904/api-fortress">Repository</a> ·
  <a href="https://github.com/SanwalBhatti2904/api-fortress/issues">Issues</a> ·
  <a href="https://github.com/SanwalBhatti2904/api-fortress/pulls">Contribute</a>
</p>

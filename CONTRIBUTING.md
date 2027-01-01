# Contributing

Thank you for considering a contribution to API Fortress.

Repository: <https://github.com/SanwalBhatti2904/api-fortress>

API Fortress is a defensive security project. Contributions that add exploitation, destructive testing, credential attacks, brute force or authorization bypass functionality are outside the project's scope.

## Ground rules

1. **Preserve authorization boundaries.** Changes to `internal/authz`, `internal/httpclient`, redirect handling or Direct Scan must include tests for scope enforcement.
2. **Preserve safe methods.** Do not add active `POST`, `PUT`, `PATCH` or `DELETE` probes.
3. **Protect privacy.** Do not add telemetry, analytics, remote AI calls or unexpected data transmission.
4. **Add tests.** Bug fixes should include regression tests. New checks should include fixture-based tests.
5. **Document limitations honestly.** A cross-compiled binary must not be described as natively verified until it has been run on the target OS.

## Development setup

Install Go 1.24.4 or newer. Rust/Cargo is required to build and test the optional analyzer. Node.js and Playwright are optional development tools for frontend and browser E2E tests.

## Suggested workflow

1. Fork the repository.
2. Create a focused branch from `main`.
3. Make a small, reviewable change.
4. Add or update tests and documentation.
5. Run relevant checks:

```bash
go test ./...
go vet ./...

cd rust-analyzer
cargo test
cd ..

node --test web/tests/*.test.js
```

For broader verification, run the relevant smoke and E2E scripts described in [TESTING.md](TESTING.md). Some scripts require additional tools.

6. Review `git diff` for accidental files, secrets, generated artifacts and unrelated changes.
7. Open a pull request describing the motivation, implementation, limitations and exact test evidence.

## Code standards

### Go

- Prefer the standard library where practical.
- Keep exported symbols documented.
- Use table-driven tests for policy and validation logic.
- Keep network access behind the engine and hardened HTTP client.

### Rust

- Use Rust edition 2021 as declared in `Cargo.toml`.
- Run `cargo fmt --check` and `cargo test`.
- Avoid `unsafe` unless a compelling, reviewed requirement exists.

### Frontend

- Keep the dashboard dependency-light and locally served.
- Do not introduce remote CDN dependencies.
- Preserve keyboard accessibility, focus handling, responsive layouts and both themes.
- Add tests for UI logic and input validation.

## Adding a security check

1. Implement the check in `internal/checks/` using the existing check interface.
2. Keep the check pure: it should evaluate supplied input and must not issue network requests.
3. Register the check through the existing registry.
4. Add fixture-based unit tests.
5. Update the frontend rule catalog and relevant documentation.

## Local test mode changes

Never commit a root `sys.config.json` with local test mode enabled. Keep the shipped/default configuration disabled.

Any Direct Scan change must preserve loopback-only validation, loopback bind enforcement, safe HTTP methods, redirect validation and the normal project's authorization behavior. Add regression coverage for both accepted loopback forms and rejected non-loopback forms.

## Reporting vulnerabilities

Use the private process in [SECURITY.md](SECURITY.md). Do not publish exploit details in a public issue.

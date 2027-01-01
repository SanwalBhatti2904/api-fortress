# Contributing

Thanks for improving API Fortress — a defensive security tool. Repository: https://github.com/SanwalBhatti2904/api-fortress Contributions
that add offensive capability (exploitation, brute-force, credential
attacks, scope bypasses) will be rejected.

## Ground rules

1. **Authorization boundary is sacred.** Any change touching
   `internal/authz` or `internal/httpclient` must include tests proving
   scope, SSRF and redirect invariants still hold.
2. **Privacy is a feature.** No telemetry, remote calls, or new data leaves
   the machine without an explicit user action.
3. **Tests required** for bug fixes (regression test first) and new checks
   (unit test with a fixture response).

## Workflow

1. Fork https://github.com/SanwalBhatti2904/api-fortress, then branch from `main` (`git clone <your fork>`; `git checkout -b my-change`).
2. `go test ./...`, `cd rust-analyzer && cargo test`,
   `node --test web/tests/*.test.js` — all green. Also run `go test -race ./...` (needs a C compiler);
   it caught a real data race in v1.2. (`TestRealRustAnalyzerInfluencesAssessment`
   skips unless the analyzer is built; run `cargo build --release` first or set
   `APIFORTRESS_ANALYZER_BIN`.) Also run `scripts/smoke.sh`
   and, for UI changes, `scripts/e2e.sh` (needs Node + Playwright).
3. `go vet ./...` clean; keep the frontend dependency-free (no CDNs).
4. Open a PR describing the change, motivation and test evidence.

## Code standards

- Go: standard library first; document exported symbols; table-driven tests.
- Rust: edition 2021, `rustfmt` clean, no unsafe.
- Frontend: vanilla JS/ES2020, no build step, responsive (see existing CSS),
  dark + light themes.

## Adding a security check

1. Add the check in `internal/checks/` implementing the `Check` interface
   (ID, Title, Category, OWASP mapping, Run — pure, no requests).
2. Register it in `init()`.
3. Add unit tests with fixture responses (see checks_test.go).
4. Add a row to the frontend `RULES` catalog in web/views3.js.

## Reporting vulnerabilities

See SECURITY.md — use private channels, never test systems you don't own.

## Local test mode

Never commit a `sys.config.json` with `"local_test_mode": true` (`TestShippedConfigs` enforces the default). Changes to the
direct-scan path must keep every non-loopback target rejected — extend the rejection matrices in
`internal/server/directscan_test.go`, `web/tests/ui_logic.test.js` and `scripts/smoke_local.sh`.

## Opening issues and pull requests

Issues: https://github.com/SanwalBhatti2904/api-fortress/issues · Pull requests: https://github.com/SanwalBhatti2904/api-fortress/pulls. Describe the problem, include the test evidence
(commands and output), and for UI changes attach a screenshot.

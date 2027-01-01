# Third-Party Notices

API Fortress is licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).

This file records the third-party components identified by the current project documentation and dependency manifests. Verify the exact license texts and transitive dependency notices before redistributing a binary package.

## Go dependencies

- `github.com/go-chi/chi/v5` — MIT License. HTTP routing.
- `golang.org/x/crypto` — BSD-3-Clause. Cryptographic utilities including scrypt.
- `modernc.org/sqlite` — BSD-3-Clause. Pure-Go SQLite implementation.
- Transitive modules may have their own licenses; consult module metadata and the relevant upstream projects.

## Rust dependencies

- `serde` — MIT OR Apache-2.0.
- `serde_json` — MIT OR Apache-2.0.

## Frontend

- Chart.js 4.4.7 — MIT License. Bundled locally under `web/assets/` for offline dashboard use.

## Development tools

Development-only tools such as Node.js, Playwright, Chromium and PowerShell are not application runtime dependencies. Their licenses remain those of their respective projects.

## Notices and redistribution

Keep required upstream copyright and license notices when redistributing dependencies or compiled assets. For a release, verify the exact versions and licenses in `go.mod`, `go.sum`, `rust-analyzer/Cargo.toml`, `rust-analyzer/Cargo.lock` and the bundled frontend asset notices.

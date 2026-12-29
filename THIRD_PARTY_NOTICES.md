# Third-Party Notices

API Fortress is licensed under the Apache License, Version 2.0 (see LICENSE).
It uses the following third-party components:

## Go dependencies

- **modernc.org/sqlite** (and its transitive modernc.org/* deps) — BSD-3-Clause.
  Pure-Go SQLite implementation used for local storage.
- **github.com/go-chi/chi/v5** — MIT License. HTTP router.
- **golang.org/x/crypto** — BSD-3-Clause. scrypt KDF for the vault.

## Rust dependencies

- **serde / serde_json** — MIT OR Apache-2.0. JSON serialization.

## Frontend

- **Chart.js 4.4.7** — MIT License. Bundled locally at
  `web/assets/chart.umd.min.js` so the dashboard works fully offline.

All icons in the dashboard are original inline SVGs drawn for this project.
No third-party logos or branding are included.

## Development-time tools (not bundled, not required to run the app)

- **Playwright** (Apache-2.0) — drives headless Chromium in `e2e/happy_path.js` / `scripts/e2e.sh`.
- **pypdf** (BSD-3-Clause) — optional, used by `scripts/smoke.sh` to check that PDF pages carry text.
- **PowerShell** (MIT) — to run `scripts/smoke.ps1`.

None of these are shipped inside the release ZIP or contacted by the application at runtime.

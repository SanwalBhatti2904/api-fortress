# Privacy Policy (local application)

API Fortress is a **local-first** application. This document describes exactly
what happens to your data.

## What we never do

- No telemetry, analytics or crash reporting — no data leaves your machine.
- No advertisements.
- No external AI services.
- No cloud uploads or synchronization.
- No automatic reporting to third parties.
- No hidden background scanning — network requests happen only when you
  explicitly start an assessment.
- No secret collection: credentials are stored only when you enter them,
  encrypted with a key derived from your passphrase.

## Where your data lives

Everything is stored locally:

- **SQLite database** — projects, targets, endpoints, findings, assessment
  history. Default location: `~/.local/share/apifortress/apifortress.db`
  (Linux), `~/Library/Application Support/APIFortress/` (macOS),
  `%LOCALAPPDATA%\APIFortress\` (Windows).
- **Encrypted vault** — `vault.bin` next to the database. Values are sealed
  with AES-256-GCM; the key is derived from your passphrase via scrypt
  (N=32768) and never written to disk.
- **Reports** — generated on demand and saved by your browser.

## Sensitive data handling

- Tokens, passwords, cookies and authorization headers are redacted in every
  log line, finding, evidence field, dashboard screen and report.
- Secret *references* (never values) are stored in the database; the UI shows
  only a masked hint like `eyJh****`.
- The JWT inspector decodes tokens locally in-process; nothing is transmitted.

## Data lifecycle

- Configurable retention (`Settings → Data retention`) deletes findings and
  assessments older than the window when applied.
- "Delete ALL history & data" purges every project, endpoint, finding,
  assessment and credential reference, and wipes the vault file.
- Deleting a project removes all of its data (cascading delete).

## Network activity (complete list)

The application process contacts the network **only** when:

1. You run an active assessment (requests to your authorized targets only,
   bounded by budget, delay and concurrency settings).
2. Nothing else. The dashboard, reports, CSV export, spec validation, the Rust
   analyzer (a local child process talking over stdin/stdout) and passive
   analysis are fully offline.

The local API additionally refuses browser requests from other origins and
foreign `Host` headers (see SECURITY.md), so a web page you visit cannot use
your browser to read or change API Fortress data. A Content-Security-Policy
restricts the dashboard to its own origin; the browser end-to-end test asserts
that the dashboard makes **zero** non-local requests.

## Third-party code

Chart.js is bundled locally in `web/assets/` so the dashboard works offline.
No CDN, font or script requests are made from the dashboard. Credentials you
add in the UI are written to the encrypted vault only; the form field is cleared
after saving and the value is never shown, logged, exported (CSV/HTML/PDF/JSON)
or returned by the API.

## Contact

This is a self-hosted tool; there is no vendor server to contact. Questions
about the source: see CONTRIBUTING.md.

## Local test mode

`sys.config.json` is a local file that is never uploaded. In local test mode the only network traffic API Fortress
generates is to the loopback address you typed (your own machine); nothing leaves the computer, and the dashboard still
makes zero non-local requests.

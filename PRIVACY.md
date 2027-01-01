# Privacy and Data Handling

API Fortress is designed as a local-first application. This document describes the intended data flow and the responsibilities that remain with the operator.

## Application behavior

The application is designed not to use telemetry, analytics, advertisements, external AI services, cloud synchronization or automatic third-party reporting. Its dashboard assets are bundled locally rather than loaded from a CDN.

Network requests to assessed targets occur when the operator starts an active assessment or Direct Scan. Passive analysis is designed to send no target requests. The local Rust analyzer communicates with the Go application over standard input/output.

## Local data

The application stores data on the local machine. Depending on platform, the default data directory is:

- Linux: `~/.local/share/apifortress/`
- macOS: `~/Library/Application Support/APIFortress/`
- Windows: `%LOCALAPPDATA%\APIFortress\`

The data directory may contain the SQLite database, assessment history, findings and encrypted vault material. Use the `-data` option to choose a different directory.

## Credentials

Credential values are intended to be encrypted at rest using AES-256-GCM with key material derived from a user passphrase using scrypt. The derived key is not intended to be stored as plaintext.

Credential values should not be exposed in logs, findings or reports. The UI is designed to show masked hints rather than reveal saved values. Users should still avoid sharing screenshots, database files, reports or diagnostic logs without reviewing them.

## Reports and exports

Reports are generated locally and saved by the user's browser. They may contain hostnames, endpoint paths, findings and remediation context. Treat them as sensitive security documents and share them only with authorized recipients.

## Local test mode

The `sys.config.json` file is a local startup configuration. In local test mode, Direct Scan is restricted to loopback targets and the application must bind to loopback. This mode is not intended to send requests to other machines.

Do not commit local configuration files or local data. The example configuration under `config/` is safe to share as documentation; the generated root `sys.config.json` is ignored by Git.

## User responsibilities and limitations

- Secure your OS account and local data directory.
- Choose a strong vault passphrase and keep a secure backup if appropriate.
- Do not expose the local server to untrusted networks.
- Review scan scope before running active assessments.
- Review reports before sharing them.
- Local-first design does not protect data from malware, a compromised operating system, a user with sufficient local privileges or insecure backups.

For security concerns, see [SECURITY.md](SECURITY.md).

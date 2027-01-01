# Security Policy

## Scope

API Fortress is a defensive API auditing tool. This policy covers the security of API Fortress itself and safe use of its assessment features.

**Authorized testing only:** assess systems you own or have explicit permission to test. Do not use API Fortress against unrelated public systems or targets without permission.

## Core safety boundaries

### Target authorization

- Normal active assessments require targets to be explicitly authorized in the project.
- Cloud metadata endpoints are blocked.
- Private, loopback, link-local and other restricted address classes are subject to policy checks and user settings.
- Redirect destinations are revalidated; an authorized starting URL does not automatically authorize a different host or port.
- Only HTTP and HTTPS schemes are supported for target requests.

### HTTP methods and request limits

- Active assessment traffic is restricted to `GET`, `HEAD` and `OPTIONS`.
- Mutating methods such as `POST`, `PUT`, `PATCH` and `DELETE` are not sent.
- Request budgets, per-host pacing, bounded concurrency, timeouts and response-size limits constrain assessment activity.
- Rate-limit checks are conservative and stop when protective responses are observed.

API Fortress is not a penetration-testing exploit framework and does not perform credential guessing, brute force or destructive tests.

## Local application protections

The local server is intended to bind to loopback by default. Host and Origin checks help protect the local API against DNS-rebinding and cross-origin browser request abuse. The application also sets browser security headers and a restrictive Content Security Policy.

These protections are not a reason to expose the application publicly. Do not run it as an internet-facing service without a separate security review.

## Local test mode (v1.2)

Local test mode removes some normal workflow prompts for Direct Scan, so it has strict restrictions:

- Enabled only through startup configuration; no API or dashboard control can toggle it.
- Requires the application to bind to a loopback address.
- Accepts literal `localhost`, `127.0.0.0/8` IPv4 and `::1` targets only.
- Rejects non-loopback targets.
- Does not relax the `GET` / `HEAD` / `OPTIONS` method restriction.
- Keeps metadata blocking and redirect revalidation.
- Keeps the normal project assessment authorization flow unchanged.
- Should not be enabled on shared or exposed machines.

The operator who can edit the configuration and restart the application is trusted to make this choice. Protect local configuration and machine access accordingly.

## Credential and data security

Credentials are designed to be encrypted at rest in the local vault. Do not commit credentials, local databases, vault files, private keys, `.env` files or a local `sys.config.json`.

Security reports and exported findings may contain sensitive environment details. Review them before sharing.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through a GitHub Security Advisory:

<https://github.com/SanwalBhatti2904/api-fortress/security/advisories/new>

If private advisories are unavailable, open a public issue asking for a private reporting channel. Do not include exploit details, secrets, personal data or target information in the public issue.

Include, where possible:

1. Affected version and commit.
2. Component and environment.
3. Reproduction steps using a system you own or a controlled local fixture.
4. Expected and actual behavior.
5. Security impact and any mitigation.

Please allow maintainers reasonable time to investigate and coordinate a fix before public disclosure.

## Security limitations

- API Fortress findings are indicators for human review, not a guarantee that an API is secure or vulnerable.
- OWASP category mapping is informational and is not a certification.
- The application cannot protect local data from a fully compromised host or an attacker with sufficient local privileges.
- Windows and macOS cross-compiled builds have not yet been verified through native runtime testing. See [TESTING.md](TESTING.md).

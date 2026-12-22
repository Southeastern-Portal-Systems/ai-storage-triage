# Security Policy

## Supported versions

Security fixes target the current `main` branch and the latest public release (`v0.1.0`).

## Reporting a vulnerability

Please do **not** open a public issue containing exploit details, real credentials, or
personal file data.

Use GitHub's private vulnerability reporting / security advisory feature for this
repository when available. If it is not available, open a minimal public issue asking for
a private reporting channel without technical details, affected payloads, or sensitive
paths.

A useful report includes:

- A concise description of the issue and affected component.
- The impact and the preconditions required to trigger it.
- A minimal reproduction using synthetic fixtures or temporary directories.
- Any relevant version/commit identifier and environment details.

Never attach real `.env` files, API keys, personal documents, live-drive dumps, or
quarantine databases from a real system. Replace sensitive values with clearly synthetic
placeholders.

## In scope

- Guardrail or deny-list bypasses in scanning, hashing, dossier building, override
  handling, execute, rollback, or purge.
- Path containment, reparse-point, cloud-placeholder, or volume-identity validation
  failures.
- Loopback server issues: DNS rebinding, `Host`/`Origin` checks, CSP/XSS/rendering,
  CSRF, approval bypass, stale preview/selection binding, or unintended network exposure.
- Secret leakage into logs, dossiers, SQLite rows, API responses, CLI output, or error
  messages.
- LLM response validation, prompt/data egress, budget, or retry/circuit-breaker issues.
- Quarantine journal, rollback, purge, or reconciliation behavior that could overwrite
  or delete the wrong data.

## Out of scope

- Misconfiguration that deliberately exposes the console beyond `127.0.0.1` (reverse
  proxy, tunnel, port forwarding, or a modified bind address).
- Attacks that already require control of the same Windows user account or an
  administrator-level compromised machine.
- Running mutations on a drive without backups or concurrently modifying the same tree
  from other tools.
- Security properties of third-party or hosted LLM endpoints outside the engine's own
  request/response and redaction boundaries.
- Reports that rely on real user data rather than a synthetic reproduction.

## Safe testing

Use `tests/helpers.py` or temporary directories to build synthetic fixtures. Do not scan
a live system drive, point tests at personal archives, or send requests to a live model
endpoint while investigating a security issue. Keep any proof-of-concept mutations inside
a temporary synthetic directory and clean up afterward.

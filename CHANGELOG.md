# Changelog

All notable changes to this project are documented here.

## [0.1.0] - 2026-12-22

Initial public release.

### Added

- Read-only multi-drive inventory with protected-root pruning, hardlink-aware byte
  accounting, volume identity, incremental rescans, and SQLite persistence.
- Deterministic size/partial/full SHA-256 dedupe, canonical archive priority, and
  ephemeral-cache rules.
- Redacted folder/file dossier builder with bounded snippets and token-bounded batches.
- Optional OpenAI-compatible LLM triage with strict verdict validation, fail-closed
  behavior, request/token budgets, retry/backoff, and circuit breaker.
- Dry-run-first quarantine executor with durable SQLite journal, verified cross-volume
  fallback, auditable quarantine actions, no-overwrite rollback, replacement-preserving
  approval-gated purge, and reconciliation.
- Loopback-only review console with queue filtering, duplicate comparison, operator
  overrides, batch management, and preview-by-default rollback.
- Synthetic-only 277-test suite using temporary fixtures, injected LLM transports, and
  ephemeral loopback servers.

### Security

- Immutable hard deny-list, component-wise guardrail gate, reparse/cloud placeholder
  refusal, secret-path skipping, redaction across dossiers/logs/API/SQLite, and strict
  loopback `Host`/`Origin`/CSP controls.
- Confidence-floor, mounted-volume, content-identity, hashing, provenance, and journal
  hardening around every filesystem mutation.

### Documentation

- Public README with quick verification, architecture overview, and review console
  screenshot.
- Engineering notes, acceptance/onboarding guide, limitations and residual-risk notes,
  security policy, and MIT license.

*This release was published from a clean, single-commit public snapshot; internal
development planning notes and handoff artifacts are intentionally not part of the public
repository.*

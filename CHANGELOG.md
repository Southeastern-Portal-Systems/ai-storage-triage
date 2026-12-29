# Changelog

All notable changes to this project are documented here.

## [Unreleased]

## [0.2.0] - 2026-12-29

### Added

- Read-only lookup contract: `triage_lookup.py`, the `find` CLI command, and the loopback
  `GET /api/find` endpoint. Queries use a read-only SQLite connection, never open file
  contents, exclude protected/secret/missing rows, and report inventory freshness
  (`no-scan` / `empty` / `stale` / `current`).
- Derived-artifact export: the `export-sidecar` CLI command plus the create-only
  `triage_sidecar_output.py` writer for `triage-sidecar/1` JSON, with explicit nulls,
  redaction, and deterministic ordering.
- `scripts/harness_preflight.py`: read-only preflight that checks the git baseline,
  compiles `triage_*.py` without writing bytecode into the repository, optionally asserts
  an inventory digest, and optionally checks Infisical key presence without emitting
  values. The project id comes from `--infisical-project-id` or `INFISICAL_PROJECT_ID`.
- Release-stress suite (`tests/test_stress_release.py`) covering first-download flows,
  volume-serial resume refusal, stale preview/bulk selections, fail-closed LLM schema
  handling, and interrupted move/rollback/purge reconciliation.
- Bounded-memory resumable scan checkpointing: directory entries stream from `os.scandir`
  in checkpoint-sized chunks, `scan_seen_paths` tracks the durable frontier, resume
  revalidates every mounted volume serial before mutating checkpoint state, and `scan`
  reports throttled progress/ETA with `--resume-run` / `--fresh` controls.
- Read-only grouped cleanup previews via `triage_preview.py`, the `preview` CLI command,
  `GET /api/preview`, and the console **Cleanup preview** panel, including deterministic
  `preview_id` fingerprints enforced by `execute --apply --preview-id`.
- Content-bound bulk pending overrides via `POST /api/decisions/bulk-override` and the
  review console. `/api/queue` returns a `review_binding` per item, stale or missing
  selections return `409 stale_selection` before any write, and legacy ID-only payloads
  are refused.
- Consolidated Phase 7C.4 adversarial regression suite (`tests/test_adversarial.py`) with
  27 deterministic synthetic tests covering malicious batch IDs and quarantine roots,
  ancestor junctions, Windows path forms, dry-run zero writes, last-copy/offline guards,
  AI-only approval gates, crash/failure injection and reconciliation conflicts, hash and
  identity replacement, writer locking, volume serial mismatches, replacement-preserving
  purge, redaction/secret paths, LLM egress/redirect/oversize/prompt-injection controls,
  skipped-root reconciliation, internal directory exclusions, safe scanner/dedupe/dossier
  reads, policy extras at all boundaries, scan resume/streaming, and stale preview/bulk
  selection bindings.

### Fixed

- Scan resume fails closed when the mounted volume serial is missing or differs from the
  checkpoint, preventing inventory mixing after a drive swap under the same root.
- Bulk approval refuses selections after file replacement/rescan or concurrent decision
  changes instead of authorizing replacement content.
- Directory traversal no longer materializes or sorts an entire directory before
  checkpointing begins.
- Preview documentation uses matching `--limit` / `--min-confidence` values across
  preview, dry-run, and bound apply examples because both participate in the fingerprint.

### Changed

- Synthetic-only suite expanded to 407 tests across 14 modules, adding the read-only
  lookup and CLI lookup/export suites, release-stress coverage, and consolidated
  adversarial regressions; README, engineering notes, acceptance guide, changelog, and
  limitations updated.

## [0.1.1] - 2026-12-28

### Added

- Optional read-only `triage-sidecar/1` derived-artifact export (`triage_sidecar.py`).

*Follow-up documentation correction on `main` after the tag: the README test count was
aligned to the shipped 338-test suite.*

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

# Engineering Notes

This document explains how AI Storage Triage is structured, the failure modes it is
designed around, and the tradeoffs behind the implementation. It is intended for
engineers evaluating the project, operators preparing a live run, and anyone extending
the codebase.

## Problem and constraints

Cleaning up large local or external drives is a destructive, privacy-sensitive operation
with several awkward constraints:

- Filesystem names and contents are untrusted input.
- Duplicate detection must be exact without reading every byte of every file.
- LLM output is useful for ambiguous judgments but cannot be trusted as a mutation
  authority.
- Any move, restore, or delete must survive crashes, partial copies, and stale approvals.
- Real drives contain junctions, symlinks, cloud placeholders, secret-bearing files, and
  hardlinks that naive walkers get wrong.

The project responds to those constraints with a small standard-library Python runtime,
SQLite as the local evidence store, explicit safety gates around every side effect, and a
loopback-only review surface. Windows 10/11 and Python 3.11+ are the supported runtime.

## Design principles

1. **Fail closed.** Missing or invalid evidence becomes `review`, never an automatic
   quarantine or delete.
2. **Defense in depth.** Deny-list, reparse-point, cloud-placeholder, and secret-path
   checks are reapplied at each boundary that reads, hashes, moves, or restores a path.
3. **Evidence before mutation.** Decisions are bound to content identity and durable
   journal intent is written before touching the filesystem.
4. **Quarantine first.** Automated code moves approved items into `_QUARANTINE` and keeps
   a reversible manifest. Permanent deletion is a separate, explicit, aged, confirmed CLI
   action.
5. **Deterministic core, optional AI.** Hashing, duplicate groups, canonical priority, and
   ephemeral-cache rules are deterministic. The LLM is an optional advisory input for the
   remaining ambiguous units.
6. **Safe tests by construction.** Tests use synthetic temporary trees, injected LLM
   transports, and ephemeral loopback servers. No automatic test scans a live volume or
   contacts a model endpoint.

## Pipeline and module responsibilities

| Stage | Modules | Responsibility |
|---|---|---|
| Guardrails | `triage_guardrails.py` | Path normalization, immutable deny-list, component-wise gates, reparse/cloud detection, secret-path classification, redaction. |
| Identity | `triage_identity.py` | Content-identity snapshots and binding of decisions to file state. |
| Schema/store | `triage_schema.py` | Local SQLite schema (WAL, foreign keys), migrations, durability, single-writer lock. |
| Inventory | `triage_scanner.py` | Read-only streaming root scan, checkpointed resume with mounted-volume validation, protected-root pruning, volume identity, hardlink-aware byte counts, incremental rescans. |
| Dedupe | `triage_dedupe.py` | Size grouping, partial SHA-256 stage, full SHA-256 stage, duplicate groups. |
| Rules | `triage_rules.py` | Canonical archive priority, ephemeral-cache rules, ambiguity handling. |
| Dossier | `triage_dossier.py` | Folder rollups, bounded redacted snippets, dossiers, token-bounded batches. |
| LLM triage | `triage_llm.py` | OpenAI-compatible client, strict verdict validation, budgets, retries, circuit breaker, secret hygiene. |
| Execution | `triage_executor*.py` | Confidence gate, live guardrail/identity revalidation, durable journal, quarantine move/copy fallback, rollback, purge, reconciliation. |
| Preview | `triage_preview.py` | Strictly read-only grouped cleanup previews, bucket/group summaries, and deterministic `preview_id` fingerprints. |
| Review console | `triage_server.py`, `frontend/` | Loopback-only API/UI, filters, duplicate comparison, grouped previews, content-bound bulk pending overrides, operator overrides, preview-by-default rollback, batch management. |
| CLI | `triage_cli.py` | Operator entry points for `scan`, `analyze`, `triage`, `preview`, `execute`, `rollback`, `batches`, `verify-quarantine-hashes`, `verify-quarantine-roots`, `reconcile`, and `purge-quarantine`. |

## Threat model and controls

| Threat or failure mode | Control | Primary implementation |
|---|---|---|
| Forged or mistaken LLM verdict targets a protected path | Immutable hard deny-list and shared guardrail gate at every boundary; protected decisions become `blocked_by_guardrail`. | `triage_guardrails.py`, `triage_executor*.py`, `triage_server.py` |
| Junction, symlink, mount point, or ancestor reparse escapes the scan root | Reparse points are reported but never followed; component-wise gate blocks leaf/ancestor reparse and cloud placeholders. | `triage_guardrails.py`, `triage_scanner.py`, executor |
| File content changes or original path is replaced after approval | Decisions are bound to content identity; volume serials, identity, and guardrails are revalidated immediately before mutation. | `triage_identity.py`, executor modules |
| Interrupted scan resumes after a different drive is mounted under the same root | Resume re-resolves every root and fails closed if the mounted volume serial is missing or changed before any checkpoint mutation; entries stream in checkpoint-sized chunks. | `triage_scanner.py`, `triage_schema.py` |
| Previewed apply or bulk approval authorizes replacement content | Preview fingerprints bind row state and dry-run outcomes; bulk selections carry the reviewed content generation, decision binding digest, and decision timestamp. Stale previews and selections are refused before any write. | `triage_preview.py`, `triage_server.py`, `frontend/app.js`, executor |
| Crash or power loss with a partially completed move | Durable journal intent is committed before filesystem changes; reconciliation recovers or flags ambiguous states. | `triage_schema.py`, `triage_executor_journal*.py` |
| Cross-volume copy is truncated or corrupted | Copy to a sibling, verify size and SHA-256, rename into place, and only then remove the source. | `triage_executor_fs.py`, `triage_executor_verify.py` |
| Accidental destructive operation | Dry-run default, confidence floor, explicit `--apply`, no-overwrite rollback, and confirmation plus cooling-off/provenance checks for purge. | `triage_cli.py`, executor modules |
| Secret or personal content leaves the process | `.env*` and secret paths are never opened; snippets are bounded/redacted; logs, dossiers, API responses, and SQLite never store plaintext credentials. | `triage_guardrails.py`, `triage_dossier.py`, `triage_llm.py`, scanner |
| Malicious model response forges a quarantine decision | Strict JSON/schema/enum/range validation with fail-closed `review` at `0.0` confidence; group-level quarantine downgraded to review. | `triage_llm.py` |
| Malicious local web page drives console writes or drives traffic to LAN | Hard-coded `127.0.0.1` bind, loopback `Host` check, required loopback `Origin` and JSON content type on writes, no CORS wildcard, strict CSP/nosniff, text-only DOM rendering. | `triage_server.py`, `frontend/app.js` |
| UI preview accidentally restores files | Rollback endpoints default to preview; real restore requires both `dry_run=false` and `confirm=true`; no purge endpoint in the UI. | `triage_server.py`, `frontend/app.js` |

## Key design decisions and tradeoffs

### Standard library only

The runtime and test suite use only the Python standard library. That keeps installation
simple, avoids dependency supply-chain drift, and makes offline verification practical.
The tradeoff is that HTTP serving, JSON validation, and filesystem handling are explicit
project code rather than framework conveniences, so the tests carry more responsibility.

### SQLite with WAL and durable journals

SQLite gives one local evidence store for inventory, decisions, LLM batches, quarantine
actions, and recovery intent without an external service. WAL mode and foreign keys are
enabled, and mutating commands take a single-writer lock. Journal rows record intent
before filesystem mutations so recovery does not have to guess what happened.

### Staged hashing and deterministic rules first

Only size collisions are opened for partial hashing; only partial-hash collisions receive
full SHA-256 hashing. This avoids unnecessary disk reads on large volumes. Deterministic
rules resolve obvious canonical/ephemeral cases before any LLM tokens are spent, and
ambiguous or stale rows remain `unassigned` rather than being guessed.

### Bounded-memory scanning and reviewable approvals

Large scans cannot keep the whole traversal in memory or trust a drive letter across an
interruption. The scanner streams each directory directly from `os.scandir` in
checkpoint-sized chunks, commits pending directories and seen paths as a durable frontier,
and only resumes after re-resolving every root and matching the checkpoint's mounted volume
serial. Review has the same evidence-first property: cleanup previews are strictly
read-only and return a deterministic `preview_id` binding the previewed rows and dry-run
outcomes, while bulk pending overrides carry each reviewed item's content generation,
decision binding digest, and timestamp. If a file or decision changes after review, the
stale preview or selection is refused before any mutation or write.

### LLM as a constrained advisor

The LLM phase is optional and works with any OpenAI-compatible chat-completions endpoint,
including local servers. It receives compact, redacted dossiers rather than raw drives,
has bounded request/token budgets, and cannot directly delete or move files. Verdicts are
persisted as evidence; the executor still enforces its own guardrails and confidence
threshold.

### Per-drive quarantine instead of immediate deletion

Moves stay on the source drive under `<drive>:\_QUARANTINE\<batch_id>\...`, preserving
relative paths. Same-volume moves use atomic `os.replace`; cross-volume moves use a
verified copy/rename/remove sequence. Rollback restores exact paths without overwriting
existing files. Purge is deliberately narrow, CLI-only in the UI, and requires explicit
confirmation, an aged cooling-off period, verified hashes/provenance, and a `_QUARANTINE`
containment check.

### Loopback-only console without authentication

The console is a single-user local tool, not a network service. It binds only to
`127.0.0.1` and validates `Host` and `Origin` headers rather than adding an account system.
That is an intentional trust boundary: any process running as the same Windows user can
reach the local API. Do not expose it through a proxy, tunnel, or alternate bind address.

### Synthetic-only automated verification

Because filesystem mutation and secret handling are central to the project, tests never
use real user data. Temporary multi-drive fixtures simulate drives, junctions, hardlinks,
cloud placeholders, duplicate groups, and quarantine moves. In-process HTTP transports
replay LLM responses, and server tests bind ephemeral loopback ports. Live-drive operation
remains an operator-run acceptance activity documented in `docs/ACCEPTANCE.md`.

## Verification strategy

The synthetic suite covers:

- Guardrails, deny-list precedence, reparse-point detection, cloud placeholders, secret
  paths, and redaction.
- SQLite WAL/foreign keys, protected-root pruning, bounded streaming checkpoints,
  drive-swap resume refusal, incremental rescans, hardlink byte accounting, zero-byte
  hash semantics, and schema migrations.
- Size/partial/full duplicate staging, drive priority, canonical paths, ephemeral caches,
  and ambiguity handling.
- Folder dossiers, bounded/redacted snippets, token-bounded batches, and `.env` refusal.
- LLM request validation, fail-closed verdicts, budgets, retries/backoff, circuit breaker,
  egress limits, and credential exclusion from logs/SQLite.
- Executor dry-run defaults, confidence gates, guardrail re-checks, durable journals,
  grouped previews, stale-preview refusal, cross-volume verification, rollback,
  replacement-preserving purge, and recovery.
- Loopback binding, Host/Origin/CSRF rules, CSP, text-only rendering, queue/filter math,
  operator overrides, content-bound bulk pending selections and stale-selection refusal,
  rollback previews/restores, and an end-to-end fixture workflow.
- A dedicated consolidated adversarial regression suite (`tests/test_adversarial.py`)
  covering malicious batch IDs and quarantine roots, ancestor junctions, Windows path
  forms, dry-run zero writes, last-copy/offline guards, AI-only approval gates, crash and
  failure injection across move/rollback/purge, reconciliation conflicts, hash and identity
  replacement, writer locking, mounted-volume mismatches, replacement-preserving purge,
  redaction and expanded secret paths, LLM egress/redirect/oversize/prompt-injection
  controls, skipped-root reconciliation, internal directory exclusions, safe
  scanner/dedupe/dossier reads, policy extras at all boundaries, scan resume/streaming, and
  stale preview/bulk selection bindings.

Each slice ends with focused tests, the full synthetic suite, `git diff --check`, and a
review of unintended file changes. Major milestones receive an independent read-only
review before publication or live operation. See `docs/LIMITATIONS.md` for residual risks
and scope boundaries.

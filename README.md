# AI Storage Hygiene & Semantic Triage Engine

**Quarantine-first, Windows-first storage cleanup with no automated permanent deletion.**
This engine inventories local and external volumes read-only, finds duplicate and stale
clutter, asks a local or OpenAI-compatible LLM for schema-validated verdicts, moves
approved items into a per-drive `_QUARANTINE\<batch_id>\` folder with a reversible SQLite
journal, and provides a loopback-only web review console with operator overrides and
one-click restores.

**At a glance:** Python 3.11+ standard library only · 319 synthetic tests · local
loopback console · dry-run defaults · durable quarantine journal · MIT license

**Status:** `v0.1.0` is the initial public release. `main` also includes Phase 7C.1
bounded-memory resumable scan checkpointing, Phase 7C.2 read-only grouped cleanup
previews with content-bound bulk approval, and the Phase 7C.4 consolidated deterministic
adversarial regression suite. The core pipeline, quarantine executor, rollback/purge
gates, and review console are complete with the mandatory safety-hardening work included;
all planned Phase 7 slices are complete. See `docs/LIMITATIONS.md` for scope and residual
risks. Live-drive onboarding is operator-run; automated tests never scan a real volume or
call a live model endpoint.

![AI Storage Triage review console showing synthetic fixture data](docs/images/console.png)

*The loopback review console rendered with synthetic fixture data. No live drive data is
used in tests, demos, or documentation.*

## What it does

- **Read-only inventory** of explicit roots across drives, with a hard deny-list, reparse
  point and cloud-placeholder refusal, hardlink-aware byte accounting, and bounded-memory
  streaming scan checkpoints that resume only against the original mounted volume.
- **Deterministic first pass:** size grouping, partial/full SHA-256 duplicate detection,
  canonical archive priority, and ephemeral-cache rules.
- **Optional semantic triage:** secret-safe folder/file dossiers, bounded batches, and a
  schema-enforced OpenAI-compatible client that fails closed to `review`.
- **Reversible execution:** dry-run by default, confidence gating, durable journaling,
  verified cross-volume fallback, auditable quarantine actions, no-overwrite rollback, and
  an explicitly confirmed cooling-off purge.
- **Local review console:** loopback-only API and static UI for queue filtering, duplicate
  comparison, grouped read-only cleanup previews, content-bound bulk pending overrides,
  operator overrides, and quarantine batch management.

## Engineering highlights

- **Safety at every boundary:** the same shared guardrail contract is called by the
  scanner, dossier builder, executor, and review API — not only the UI.
- **Evidence before mutation:** mount-volume serials, content identity, stored hashes, and
  quarantine-root provenance are revalidated immediately before filesystem changes.
  Preview snapshots and bulk selections are content-bound so changed files require fresh
  review.
- **Crash-aware execution:** durable SQLite journal intent is written before mutations,
  with reconciliation for interrupted work and replacement-preserving purge.
- **Bounded resumable scanning:** directory entries stream from `os.scandir` in
  checkpoint-sized chunks, and resume revalidates every mounted volume serial before
  touching saved state.
- **Fail-closed AI:** malformed JSON, unknown fields, invalid enums, and out-of-range
  confidences become `review` at `0.0`, never `quarantine`.
- **Zero third-party dependencies:** runtime and tests use only the Python standard
  library; frontend assets are local and CSP-restricted.
- **Synthetic-only automated verification:** every test uses temporary trees, injected
  transports, and ephemeral loopback servers — never a live drive or live network call.
  A dedicated consolidated adversarial suite exercises guardrail bypass, crash recovery,
  identity replacement, redaction/egress, and stale-review boundaries.

## Verify in 60 seconds

Requires Windows 10/11 and Python 3.11+ (`py` launcher). Run from the repository root; no
install step is needed.

```powershell
py -m compileall -q .
py -m unittest discover -s tests -q
```

Expected tail: `Ran 319 tests in ...s` followed by `OK`. For the full operator checklist,
console API, live-drive onboarding, and rollback/purge procedure, see
`docs/ACCEPTANCE.md`.

## Architecture at a glance

```text
                    +------------------------------------------+
                    | Shared guardrails and redaction          |
                    | deny-list | reparse/cloud gate | secrets |
                    +--------------------+---------------------+
                                         |
  scan -> dedupe/rules -> dossier/batches -> LLM triage -> review console
    |          |                  |              |              |
    +----------+------------------+--------------+-------> SQLite inventory
                                                              + durable journal
                                                                     |
                                              dry-run / apply quarantine
                                                    rollback / gated purge
```

Read `docs/ENGINEERING.md` for the threat model, module responsibilities, key design
decisions, tradeoffs, and verification approach.

## Documentation map

- `docs/ENGINEERING.md` — architecture, threat model, design decisions, verification.
- `docs/ACCEPTANCE.md` — operator checklist, console API, live-drive onboarding.
- `docs/LIMITATIONS.md` — scope boundaries and known security notes.
- `SECURITY.md` — vulnerability reporting and safe testing expectations.
- `CHANGELOG.md` — release history.

## Safety invariants

- No permanent deletion in automated code; quarantine-only moves with rollback. Quarantine
  purge is the sole deletion path and requires `--confirm`, an aged cooling-off period, a
  verified stored SHA-256, recorded quarantine-root provenance, and a `_QUARANTINE` path
  re-check.
- Dry-run is the default; `--apply` is required for any move, restore, or purge.
- Every mutation writes a durable SQLite journal before touching the filesystem; a
  single-writer lock prevents concurrent mutate runs, and interrupted operations are
  reconciled without overwriting or duplicating inventory.
- Hard deny-list for OS directories, `.git`, `.ssh`, `AppData`, browser profiles,
  cloud-sync roots, and secret-bearing files.
- A shared component-wise guardrail walk rejects protected paths, ancestor or leaf reparse
  points (junctions/symlinks), and cloud placeholders before scanning, hashing, reading, or
  moving anything.
- Approval decisions are bound to content-identity metadata, invalidated on rescan, and
  revalidated immediately before mutation. Mounted-volume serials must match before move,
  rollback, or purge, and the 0.90 quarantine confidence floor is immutable.
- Scan checkpoints stream directory entries in bounded chunks and refuse to resume when a
  root's mounted volume serial is missing or changed. Preview fingerprints and bulk
  override selections bind reviewed content; stale previews and selections are refused
  before any write.
- No plaintext secrets in config. `.env` files are never read or logged. Dossiers, logs,
  API responses, and CLI errors are redacted. The review console binds only to
  `127.0.0.1`.
- Tests use only synthetic tempfile trees under `.runtime/test-tmp/` with injected
  transports and loopback-only ephemeral servers — never live drives or live network calls.

## Quick start (operator workflow)

Requires Windows 10/11 and Python 3.11+ (`py` launcher). No third-party packages are
required; the runtime and tests use only the Python standard library. Run from the
repository root.

```powershell
# 1. Synthetic test suite (temp fixtures only)
py -m unittest discover -s tests -q

# 2. Inventory one explicit non-system root (config scan.roots is empty by default)
py triage_cli.py scan --roots "D:\Archive"

# 3. Deterministic dedupe and canonical/ephemeral rules
py triage_cli.py analyze

# 4. Optional LLM triage (API key injected by Infisical; never use a .env file)
infisical run --path=/ai-storage-triage -- py triage_cli.py triage

# 5. Review the queue and duplicate comparison cards in the local console
py triage_server.py --db .runtime/triage.sqlite3

# 6. Preview first (read-only, zero writes); apply only after reviewing planned paths
py triage_cli.py preview --group-by folder --limit 25
py triage_cli.py execute --limit 25
py triage_cli.py execute --apply --limit 25
# optional snapshot binding: use the preview_id from preview/dry-run with the
# same --limit and --min-confidence values (both are part of the fingerprint)
py triage_cli.py execute --apply --preview-id <preview_id> --limit 25
```

`scan.roots` is intentionally empty so no volume is scanned implicitly. Start with one
backed-up, non-system volume and keep it quiescent during mutations. An interrupted scan
resumes from its last committed checkpoint for the same roots after verifying mounted
volume identity; pass `--fresh` to discard it. See `docs/ACCEPTANCE.md` for the full
onboarding checklist, rollback flow, and cooling-off purge procedure.

## Layout

```text
AGENTS.md                        operational and safety rules
triage_guardrails.py             deny-list, component gate, reparse/cloud detection, redaction
triage_identity.py               content-identity snapshots and decision binding
triage_schema.py                 idempotent SQLite DDL, migrations, writer lock, durability
triage_scanner.py                streaming read-only inventory, resumable checkpoints, incremental rescans
triage_dedupe.py                 size/partial/full SHA-256 staging and duplicate_groups
triage_rules.py                  canonical archive priority and ephemeral-cache rules
triage_dossier.py                folder rollups, safe 512-byte snippets, bounded batches
triage_llm.py                    OpenAI-compatible client, strict verdict schema, budgets
triage_preview.py                read-only grouped cleanup previews and preview fingerprints
triage_executor.py               execute facade, confidence gate, quarantine move planning
triage_executor_fs.py            guarded move/copy/delete primitives and identity revalidation
triage_executor_paths.py         quarantine-root and mounted-volume provenance validation
triage_executor_journal.py       durable journal facade and reconciliation entry point
triage_executor_journal_*.py     journal records, purge scoping, reconciliation helpers
triage_executor_rollback.py      no-overwrite rollback engine
triage_executor_purge.py         approval-gated purge engine
triage_executor_verify.py        legacy hash and quarantine-provenance upgrade helpers
triage_sidecar.py                read-only triage-sidecar/1 derived-artifact JSON export
triage_sidecar_output.py         create-only, link-safe sidecar output writer
triage_server.py                 loopback-only review API and static frontend host
triage_cli.py                    scan, analyze, triage, preview, execute, rollback, verify/reconcile, purge, batches
frontend/                        index.html, app.js, style.css (safe DOM rendering only)
config/triage.config.json        thresholds, drive priority, deny-list, Infisical references
tests/helpers.py                 synthetic C_mock / D_mock / E_mock fixture builder
tests/test_guardrails.py         guardrail, deny-list, reparse, and redaction tests
tests/test_scanner.py            schema, inventory, checkpoint/resume, rescan, and ancestor-gate tests
tests/test_dedupe.py             multi-stage hashing and duplicate-group tests
tests/test_rules.py              canonical/ephemeral/ambiguity rule tests
tests/test_dossier.py            rollup, redaction, and batching tests
tests/test_llm.py                verdict schema, budget, retry, egress, and secret tests
tests/test_executor.py           confidence, guardrail, journal, move, preview, rollback, purge tests
tests/test_server.py             loopback, XSS, override, preview, bulk selection, rollback, and E2E tests
tests/test_sidecar.py            sidecar schema, explicit nulls, redaction, determinism, read-only
tests/test_sidecar_output.py     sidecar output-path safety, create-only writer, WAL snapshot
tests/test_adversarial.py        consolidated Phase 7 adversarial and crash-regression suite
docs/ENGINEERING.md              architecture, threat model, design decisions, verification
docs/ACCEPTANCE.md               console API, acceptance checklist, live-drive onboarding
docs/LIMITATIONS.md              scope boundaries, known security notes
docs/images/console.png          review console screenshot with synthetic fixture data
SECURITY.md                      vulnerability reporting and safe testing guidance
CHANGELOG.md                     release history
```

## Inventory store

`triage_schema.py` keeps runtime state in `.runtime/triage.sqlite3` (gitignored):
`scan_runs` records each pass, `files` records one row per observed path, and
`duplicate_groups` / `triage_decisions` hold dedupe and triage output. `triage_scanner.py`
walks only configured roots, prunes the hard deny-list and ancestor/leaf reparse points,
counts hardlinked bytes once via `(st_dev, st_ino)`, identifies volumes by Windows serial
number, and skips unchanged rows on rescan. `scan_configured()` refuses to run while
`scan.roots` is empty.

Scan traversal is checkpointed to SQLite in bounded batches (`scan.checkpoint_batch_size`,
default 500 entries): each directory is streamed directly from `os.scandir` in bounded
chunks (never sorted/materialized whole), while pending directories, seen paths, and inode
state live in checkpoint tables instead of unbounded in-memory sets; unchanged files are
still not rewritten. An interrupted or failed scan resumes from its last committed
checkpoint on the next run for the same roots (or with `--resume-run`), but only after
re-resolving every root and refusing if the mounted volume serial is missing or no longer
matches the checkpoint's drive identity. Missing-file reconciliation runs only after a
complete pass. `--fresh` supersedes an interrupted checkpoint, and `scan` prints throttled
progress/ETA lines (files, bytes, skipped, errors) to stderr; `--no-progress` disables them.

`triage_dedupe.py` hashes only size-collision candidates, then full-hashes only
partial-hash collisions. `triage_rules.py` keeps canonical archive copies, quarantines
known caches and lower-ranked clones, and leaves ambiguous or standalone stale items
`unassigned` for LLM triage. Hardlinked paths are never treated as reclaimable duplicates.

## Dossier builder

`triage_dossier.py` consumes the inventory only (it never scans a live drive) and emits
compact JSON units for the LLM triage phase:

- artifact folders (`node_modules`, `venv`, `dist`, `build`, ...) and stale directory
  islands collapse into **one** folder dossier with recursive file/byte/mtime stats, top
  extensions, local markers, and sibling context such as `package.json`;
- ambiguous duplicate groups become one dossier listing their unresolved copies;
- other unresolved files become individual dossiers.

Snippets are read only for `dossier.safe_extensions`, at most 512 bytes through a binary
head read. `.env*`, keys, binaries, protected paths, reparse points, and cloud placeholders
are never opened. Text is control-stripped and passed through
`triage_guardrails.redact_text()` before it reaches a dossier. `plan_batches()` packs
dossiers into batches capped at 15 items and ~4,000 estimated tokens; a single oversized
dossier is isolated and flagged instead of being split.

## LLM triage

`triage_llm.py` posts those batches to any OpenAI-compatible `/v1/chat/completions`
endpoint (local Ollama, LM Studio, llama.cpp server, or a hosted API). Responses are
parsed as `{"verdicts": [...]}` and validated against a strict contract: `target_id`,
`verdict` (`keep|quarantine|review`), `confidence` (0.0–1.0), `category`, and a concise
`reason`. Malformed JSON, missing or extra fields, unknown enums, and non-finite or
out-of-range confidence **fail closed** to `review` with `0.0` confidence instead of being
trusted.

Every accepted item is written to `triage_decisions` with `decision_source = 'llm'`;
operator decisions and concrete rule decisions are never overwritten. A group-level
`quarantine` is downgraded to `review` because a group dossier does not identify which copy
is canonical. Folder verdicts apply to the folder's member files.

`llm_batches` records a prompt fingerprint, endpoint, item count, token usage, latency,
attempts, and status. Request/token caps halt the run cleanly, and completed fingerprints
are skipped on the next run. HTTP 429/5xx responses use exponential backoff, and a
consecutive-failure circuit breaker stops a dead endpoint. Remote HTTP is refused unless
explicitly opted into, redirects are disabled, response bodies are bounded, and the API key
is read from an Infisical-injected environment variable, held in a redactor, and never
written to SQLite or logs; `llm_batches.endpoint` stores only `scheme://host[:port]`.

## Quarantine executor

`triage_executor.py` and its helper modules are the only code that moves user files.
`execute_quarantine()` defaults to `dry_run=True`, selects only pending `quarantine`
decisions with `confidence >= 0.90`, and re-checks the deny-list, component gate, reparse
points, cloud placeholders, mounted-volume serial, decision binding, and source file
identity immediately before touching a path. A durable journal row is committed before
each mutation. Same-volume moves use `os.replace` (no copy); cross-volume moves copy to a
sibling, verify size and SHA-256, rename into place, and only then remove the source.
Relative paths are preserved under `<drive>:\_QUARANTINE\<batch_id>\...`, and every move
is recorded in `quarantine_actions` with verified quarantine-root provenance.

`rollback_batch()` and `rollback_path()` restore exact original paths, recreate parent
directories, refuse to overwrite an existing file, and mark both the action and file row as
restored. Legacy rows without stored hashes or provenance must be explicitly verified and
upgraded first. `purge_quarantine()` is the only deletion path: it requires `confirm=True`
**and** `dry_run=False`, an aged cooling-off period, verified stored hashes and provenance,
and preserves replacement inventory when a same-path file has changed since quarantine.

`triage_preview.py` adds a strictly read-only grouped dry-run view (`preview` CLI command,
`GET /api/preview`, and the console **Cleanup preview** panel). It groups by folder,
category, decision source, and duplicate group, showing move/stay/stale/already-applied/
blocked counts, bytes, and items while reusing the executor's dry-run guards (zero files
moved, zero database/journal writes). The returned `preview_id` can be passed to
`execute --apply --preview-id`; if any previewed item changed, execution refuses before
mutation and asks for a re-preview, in addition to the per-item freshness, identity, and
guardrail checks.

```powershell
py triage_cli.py preview --group-by folder --limit 25   # read-only, zero writes
py triage_cli.py execute                                # dry run, zero moves
py triage_cli.py execute --apply --limit 25
py triage_cli.py execute --apply --preview-id <preview_id> --limit 25
py triage_cli.py rollback --batch <id> --apply
py triage_cli.py purge-quarantine --batch <id> --older-than-days 30 --confirm --apply
```

## Review console

`triage_server.py` is a stdlib-only local dashboard. It binds **only** to `127.0.0.1`
(`create_server()` rejects every other host), validates the `Host` header against DNS
rebinding, requires a loopback `Origin` header and JSON content type on writes, and serves
only an allow-listed `frontend/` (`index.html`, `app.js`, `style.css`) with a strict CSP
and `nosniff`.

```powershell
py triage_server.py --db .runtime/triage.sqlite3 --port 8765
# or: py triage_server.py --port 0 --open
```

The UI shows inventory/duplicate/quarantine totals, a filtered decision queue (verdict,
drive, category, confidence range, filename/path search), side-by-side duplicate
comparison cards with the kept copy and reason, a read-only grouped cleanup preview, and
quarantine batches with dry-run or confirmed restores. Operator overrides
(`keep` / `quarantine` / `review`) are written with `decision_source='operator'`; a request
to quarantine a protected or reparse path is refused by the same guardrails the executor
uses, and applied decisions are immutable. Pending queue items can be selected for an
all-or-nothing bulk override (`POST /api/decisions/bulk-override`). Each selection carries
the reviewed `content_generation`, decision binding digest, and decision timestamp from the
queue item; replacement/rescan or concurrent decision changes return `409 stale_selection`
instead of approving replacement content. The server validates every pending selection and
re-checks every quarantine target before writing anything, and never moves files. Optional
bulk `save_rule` logging appends non-executing operator choices to `operator_rules.jsonl`;
it never edits config or policy.

`frontend/app.js` uses `createElement` and `textContent` only. Filenames and LLM reasons can
contain HTML/script characters without becoming markup. Rollback endpoints default to a
preview; a real restore needs `{"dry_run": false, "confirm": true}`. There is no purge
endpoint in the UI.

API reference and the operator-run live-drive onboarding checklist live in
`docs/ACCEPTANCE.md`.

## Derived-artifact sidecar export

`triage_sidecar.py` exports a small, stable JSON contract (`schema_version:
"triage-sidecar/1"`) for external consumers such as discovery-dossier tools. It
projects clean triage metadata from the existing inventory and never asks those
consumers to parse raw snapshots or reimplement triage logic.

```powershell
py triage_cli.py export-sidecar --output .runtime\triage-sidecar.json
py triage_cli.py export-sidecar --root "D:\Archive" --output .runtime\archive-sidecar.json
py triage_cli.py export-sidecar --path-prefix "D:\Archive\docs" --batch <batch_id>
```

The export opens the database through a read-only SQLite connection, issues only
`SELECT`/`PRAGMA` reads, and never opens, moves, or deletes a scanned file. Every
read happens inside one explicit SQLite read transaction, so artifacts,
timestamps, and provenance describe a single snapshot even while a writer is
active. SQLite may create its standard `-shm`/`-wal` scaffolding next to a
WAL-mode database while that transaction is open; inventory rows and the
database file are never modified. Rows for protected, denied, secret-bearing
(including `.env*`), and `missing` paths are omitted using a string-only
deny-list (`triage_guardrails.is_protected_path_name`), so the export never
calls `os.lstat` or otherwise reads live filesystem state. Every emitted text
field passes through `triage_guardrails.redact_text()`.

A decision is exported only while it is authoritative: its status is `pending`
or `applied` and its content-identity binding still matches the current inventory
row. Stale, dismissed, blocked-by-guardrail, and legacy-unbound decisions are
downgraded to `unassigned`; `decision_status` and `decision_suppressed_reason`
say why, and `decision_source`, `confidence`, `category`, and
`triage_binding_digest` stay `null` so they cannot look approved.

Top-level fields are `schema_version`, `generated_at` (RFC 3339 UTC),
`source_tool`, `triage_db_sha256`, a `snapshot` provenance block (`snapshot_id`,
database schema version, latest completed scan, artifact count, projection
digest, filters), a `provenance` block (`is_derived`, `derivation`,
`input_snapshot_ids`), and an `artifacts` array. Each artifact carries
`raw_path`, `volume_serial`, `size_bytes`, `sha256`, `content_generation`,
`decision`, `decision_status`, `decision_authoritative`,
`decision_suppressed_reason`, `decision_source`, `confidence`, `category`,
`quarantined_path`, `is_derived: true`, `derivation`,
`triage_binding_digest`, and `input_snapshot_ids`. The snapshot ids reference
the logical database snapshot (`triage-database:<sha256>`), the inventory scan
(`inventory-scan:<run_id>`), the decision (`triage-decision:<decision_id>`), and
the quarantine action (`quarantine-action:<action_id>`), matching the NEO
derived-value provenance convention. Unknown values stay explicit JSON `null`;
a missing decision is reported as `unassigned`, never as an empty string or `0`.

`triage_db_sha256` is a digest of the logical snapshot read in the transaction
(the `scan_runs`, `files`, `triage_decisions`, and `quarantine_actions` rows),
not a hash of the live database or WAL files, so a concurrent checkpoint cannot
make the digest and the artifacts disagree.

Output is deterministic: keys are sorted, artifacts are ordered by path, and
`generated_at` is derived from the newest inventory/decision/quarantine timestamp
(or the Unix epoch for an empty database) instead of the wall clock. Identical
database state therefore renders byte-identical JSON. `--output` (implemented by
`triage_sidecar_output.py`) creates a new file exclusively (`O_CREAT|O_EXCL`
plus the shared guardrail ancestry check): it refuses an existing file,
hardlink, symlink or junction parent, the triage database (and WAL/SHM/journal/
lock companions), a `.env` name, or a protected/secret location.

## Verification details

```powershell
py -m unittest discover -s tests -q
py -m unittest tests.test_adversarial -v
py -m unittest tests.test_executor tests.test_server -q
git diff --check
```

The full synthetic suite is 338 tests across guardrails, redaction, scanner/schema,
streaming checkpoint/resume, dedupe/rules, dossier batching, LLM schema/budgets/egress,
executor journaling and previews, rollback, purge, bulk pending selection binding, the
read-only sidecar export, the loopback console, and a dedicated 27-test adversarial
regression suite covering guardrail bypasses, crash/reconciliation states, identity/hash
replacement, volume mismatches, redaction/egress controls, safe read boundaries, and
stale preview/selection bindings. It uses temporary trees, injected LLM transports, and
ephemeral loopback-only server bindings. It never scans a live volume or makes a live
network request. See `docs/ENGINEERING.md` for the verification strategy and
`docs/LIMITATIONS.md` for residual risks and scope boundaries.

## Configuration

`config/triage.config.json` contains references only. The LLM API key is fetched from
Infisical (`secrets.provider = "infisical"`, `api_key_secret_ref`); the base URL is read
from the environment variable named by `llm.base_url_env`. `llm.max_retries`,
`llm.backoff_seconds`, and `llm.max_consecutive_failures` tune retry/circuit behaviour.
`scan.roots` is empty so no live volume is scanned by default, and
`scan.checkpoint_batch_size` (default 500) bounds how many directory entries are committed
per scan checkpoint. `load_config()` rejects plaintext secret fields.

## License

MIT License. See `LICENSE`.

# AI Storage Hygiene & Semantic Triage Engine

Windows-first, multi-drive storage triage project. **Phase 6 complete**: safety
guardrails, an Infisical-first config schema, synthetic multi-drive fixtures, the
WAL-mode SQLite inventory store, a read-only multi-drive scanner, deterministic
duplicate grouping plus canonical/ephemeral rules, a secret-safe dossier builder with
folder rollups and bounded redacted snippets, a schema-enforced OpenAI-compatible LLM
triage client with fail-closed verdicts, budgets, and resumable batches, an atomic
`_QUARANTINE` executor with auditable rollback and an approval-gated purge, and a
loopback-only web review console with operator overrides and one-click restores.

Canonical roadmap: `docs/handoffs/ai-storage-triage-phased-roadmap-2026-11-25.md`
(parent `C:\AI-Portals` docs tree). Live-drive onboarding: `docs/ACCEPTANCE.md`.

## Safety invariants

- No permanent deletion in automated code; quarantine-only moves with rollback.
- Dry-run is the default; `--apply` is required for any move, restore, or purge.
- Quarantine purge is the sole deletion path and also requires `--confirm`, an aged
  cooling-off period, and a `_QUARANTINE` path re-check.
- Hard deny-list for OS directories, `.git`, `.ssh`, `AppData`, browser profiles,
  cloud-sync roots, and secret-bearing files.
- Reparse points (junctions/symlinks) are detected with `os.lstat` and never followed.
- No plaintext secrets in config. `.env` files are never read. Logs/dossiers are redacted.
- Tests use only synthetic tempfile trees under `.runtime/test-tmp/` (never live drives).

## Layout

```text
AGENTS.md                  operational and safety rules
triage_guardrails.py       deny-list, reparse/cloud detection, safe walk, redaction
triage_schema.py           idempotent SQLite DDL (WAL, foreign keys, indexes)
triage_scanner.py          read-only multi-drive inventory and incremental rescans
triage_dedupe.py           size/partial/full SHA-256 staging and duplicate_groups
triage_rules.py            canonical archive priority and ephemeral-cache rules
triage_dossier.py          folder rollups, safe 512-byte snippets, bounded batches
triage_llm.py              OpenAI-compatible client, strict verdict schema, budgets
triage_executor.py         confidence gate, atomic quarantine move, rollback, purge
triage_server.py           loopback-only review API and static frontend host
triage_cli.py              scan, analyze, triage, execute, rollback, purge, batches
frontend/                  index.html, app.js, style.css (safe DOM rendering)
config/triage.config.json  thresholds, drive priority, deny-list, Infisical refs
tests/helpers.py           synthetic C_mock / D_mock / E_mock fixture builder
tests/test_guardrails.py   Phase 0 guardrail tests
tests/test_scanner.py      Phase 1 schema and scanner tests
tests/test_dedupe.py       Phase 2 hashing and duplicate-group tests
tests/test_rules.py        Phase 2 canonical/ephemeral/ambiguity rule tests
tests/test_dossier.py      Phase 3 rollup, redaction, and batching tests
tests/test_llm.py          Phase 4 verdict schema, budget, retry, and secret tests
tests/test_executor.py     Phase 5 confidence, guardrail, move, rollback, purge tests
tests/test_server.py       Phase 6 loopback, XSS, override, rollback, and E2E tests
docs/ACCEPTANCE.md         console API, acceptance checklist, live-drive onboarding
```

## Inventory store

`triage_schema.py` keeps runtime state in `.runtime/triage.sqlite3` (gitignored):
`scan_runs` records each pass, `files` records one row per observed path, and
`duplicate_groups` / `triage_decisions` hold Phase 2 output. `triage_scanner.py`
walks only configured roots, prunes the hard deny-list and reparse points, counts
hardlinked bytes once via `(st_dev, st_ino)`, identifies volumes by Windows serial
number, and skips unchanged rows on rescan. `scan_configured()` refuses to run while
`scan.roots` is empty.

`triage_dedupe.py` hashes only size-collision candidates, then full-hashes only
partial-hash collisions. `triage_rules.py` keeps canonical archive copies, quarantines
known caches and lower-ranked clones, and leaves ambiguous or standalone stale items
`unassigned` for the future LLM queue. Hardlinked paths are never treated as
reclaimable duplicates.

## Dossier builder

`triage_dossier.py` consumes the inventory only (it never scans a live drive) and
emits compact JSON units for the future LLM phase:

- artifact folders (`node_modules`, `venv`, `dist`, `build`, ...) and stale directory
  islands collapse into **one** folder dossier with recursive file/byte/mtime stats,
  top extensions, local markers, and sibling context such as `package.json`;
- ambiguous duplicate groups become one dossier listing their unresolved copies;
- other unresolved files become individual dossiers.

Snippets are read only for `dossier.safe_extensions`, at most 512 bytes through a
binary head read. `.env*`, keys, binaries, protected paths, reparse points, and cloud
placeholders are never opened. Text is control-stripped and passed through
`triage_guardrails.redact_text()` before it reaches a dossier. `plan_batches()` packs
dossiers into batches capped at 15 items and ~4,000 estimated tokens; a single
oversized dossier is isolated and flagged instead of being split.

## LLM triage

`triage_llm.py` posts those batches to any OpenAI-compatible
`/v1/chat/completions` endpoint (local Ollama, LM Studio, llama.cpp server, or a
hosted API). Responses are parsed as `{"verdicts": [...]}` and validated against a
strict contract: `target_id`, `verdict` (`keep|quarantine|review`), `confidence`
(0.0–1.0), `category`, and a concise `reason`. Malformed JSON, missing or extra
fields, unknown enums, and non-finite/out-of-range confidence **fail closed** to
`review` with `0.0` confidence instead of being trusted.

Every accepted item is written to `triage_decisions` with
`decision_source = 'llm'`; operator decisions and concrete rule decisions are never
overwritten. A group-level `quarantine` is downgraded to `review` because a group
dossier does not identify which copy is canonical. Folder verdicts apply to the
folder's member files.

`llm_batches` records a prompt fingerprint, endpoint, item count, token usage,
latency, attempts, and status. Request/token caps halt the run cleanly, and completed
fingerprints are skipped on the next run. HTTP 429/5xx use exponential backoff, and a
consecutive-failure circuit breaker stops a dead endpoint. The API key is read from
an Infisical-injected environment variable, held in a redactor, and never written to
SQLite or logs; `llm_batches.endpoint` stores only `scheme://host[:port]`.

## Quarantine executor

`triage_executor.py` is the only module that moves user files. `execute_quarantine()`
defaults to `dry_run=True`, selects only pending `quarantine` decisions with
`confidence >= 0.90`, and re-checks the deny-list, reparse points, and cloud
placeholders immediately before touching a path. Same-volume moves use `os.replace`
(no copy); cross-volume moves copy to a sibling, verify size and SHA-256, rename into
place, and only then remove the source. Relative paths are preserved under
`<drive>:\_QUARANTINE\<batch_id>\...`, and every move is recorded in
`quarantine_actions`.

`rollback_batch()` and `rollback_path()` restore exact original paths, recreate parent
directories, refuse to overwrite an existing file, and mark both the action and file
row as restored. `purge_quarantine()` is the only deletion path: it requires
`confirm=True` **and** `dry_run=False`, an aged cooling-off period, and a
`_QUARANTINE` path re-check.

```powershell
py triage_cli.py execute                       # dry run, zero writes
py triage_cli.py execute --apply
py triage_cli.py rollback --batch <id> --apply
py triage_cli.py purge-quarantine --batch <id> --older-than-days 30 --confirm --apply
```

## Review console

`triage_server.py` is a stdlib-only local dashboard. It binds **only** to
`127.0.0.1` (`create_server()` rejects every other host), checks the `Host` header
against DNS rebinding, requires JSON plus a loopback `Origin` for writes, and serves
only an allow-listed `frontend/` (`index.html`, `app.js`, `style.css`) with a strict
CSP and `nosniff`.

```powershell
py triage_server.py --db .runtime/triage.sqlite3 --port 8765
# or: py triage_server.py --port 0 --open
```

The UI shows inventory/duplicate/quarantine totals, a filtered decision queue
(verdict, drive, category, confidence range, filename/path search), side-by-side
duplicate comparison cards with the kept copy and reason, and quarantine batches with
dry-run or confirmed restores. Operator overrides (`keep` / `quarantine` / `review`)
are written with `decision_source='operator'`; a request to quarantine a protected or
reparse path is refused by the same guardrails the executor uses.

`frontend/app.js` uses `createElement` and `textContent` only. Filenames and LLM
reasons can contain HTML/script characters without becoming markup. Rollback endpoints
default to a preview; a real restore needs `{"dry_run": false, "confirm": true}`.
There is no purge endpoint in the UI.

API reference and the operator-run live-drive onboarding checklist live in
`docs/ACCEPTANCE.md`.

## Verify

```powershell
py -m unittest discover -s tests -q
py -m unittest tests.test_server -v
git diff --check
```

## Configuration

`config/triage.config.json` contains references only. The LLM API key is fetched from
Infisical (`secrets.provider = "infisical"`, `api_key_secret_ref`); the base URL is read
from the environment variable named by `llm.base_url_env`. `llm.max_retries`,
`llm.backoff_seconds`, and `llm.max_consecutive_failures` tune retry/circuit behaviour.
`scan.roots` is empty so no live volume is scanned by default. `load_config()` rejects
plaintext secret fields.

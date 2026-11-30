# AGENTS.md

## Project Overview

This repository is a standalone, Windows-first **AI Storage Hygiene & Semantic Triage Engine**.
It inventories local and external volumes, finds duplicates and stale clutter, asks a
local/API LLM for schema-validated verdicts, and can move approved items into a
per-drive `_QUARANTINE\<batch_id>\` folder with a reversible SQLite manifest.

Status: **Phase 5 complete** (scaffold, guardrails, config, fixtures, SQLite inventory
schema, read-only multi-drive scanner, deterministic size/partial/full duplicate
grouping, canonical archive and ephemeral-cache rules, secret-safe folder/file dossier
builder with bounded redacted snippets and token-bounded batches, a schema-enforced
OpenAI-compatible LLM triage client with fail-closed verdicts, request/token budgets,
and resumable `llm_batches`, plus an atomic `_QUARANTINE` executor with same-volume
renames, verified cross-volume fallback, auditable `quarantine_actions`, one-command
rollback, and an approval-gated purge. No review console exists yet.

Canonical roadmap: `docs/handoffs/ai-storage-triage-phased-roadmap-2026-11-25.md`
(in the parent `C:\AI-Portals` docs tree).

## Non-Negotiable Safety Rules

- **No permanent deletion in automated code.** `os.remove`, `os.unlink`, and
  `shutil.rmtree` are forbidden in pipeline modules. The only deletion path allowed is
  the explicit, human-approved `purge-quarantine --confirm` command added in Phase 5.
- **Dry-run is the default.** Any move/execute command requires `--apply`; `--dry-run`
  moves zero files.
- **Hard deny-list is enforced at every boundary.** Scanners and the executor must call
  `triage_guardrails.is_protected_path()` even if an LLM or database row says otherwise.
  Deny-list matches are immutable and cannot be overridden by config or LLM output.
- **Never traverse reparse points.** Junctions, symlinks, and mount points
  (`FILE_ATTRIBUTE_REPARSE_POINT`) are reported but never followed.
  `is_reparse_point()` uses `os.lstat` and never resolves the target.
- **Never double-count hardlinks.** Track `(st_dev, st_ino)` and `st_nlink > 1`.
- **NULL contract.** `NULL` means "not computed/unknown" (`partial_hash`, `full_hash`,
  `llm_verdict`); `0` means a verified zero-byte value. Never coerce unknown values to 0.
- **No live-drive scans in tests.** All tests use synthetic trees under
  `tempfile.TemporaryDirectory()` or temp/in-memory SQLite. Never scan `C:\`, `D:\`, or
  any real volume during `unittest`.

## Secrets, Config, and Logging

- **Infisical-first.** Runtime secrets come from Infisical (or an explicitly injected
  process environment), never from a checked-in `.env` file.
- **Never read, open, print, or modify `.env` or `.env.*` files.** They are classified as
  secret-bearing paths by `is_secret_path()` and must be skipped without opening them.
- `config/triage.config.json` contains **references only** (`api_key_secret_ref` with an
  Infisical path/key, `base_url_env` with an environment variable name). It must never
  contain plaintext API keys, tokens, passwords, or private keys. `load_config()` rejects
  plaintext secret fields.
- **No plaintext secret defaults** in code, fixtures, docs, or examples. Synthetic
  fixtures use obvious placeholders such as `placeholder-not-a-secret`.
- Every dossier, log line, report, and exception message passes through
  `redact_text()` or `SecretRedactor` before leaving the process. Redact `api_key=`,
  `Bearer <token>`, private-key blocks, URL userinfo, and `.env` paths.
- Treat all filesystem names, file contents, API payloads, and LLM output as untrusted.

## Architecture (target)

- `triage_schema.py` — idempotent SQLite DDL (WAL, foreign keys)
- `triage_scanner.py` — read-only multi-drive inventory (`os.scandir`, no link following)
- `triage_dedupe.py` — size grouping, partial/full SHA-256
- `triage_rules.py` — deterministic archive-priority and ephemeral-cache rules
- `triage_dossier.py` — folder rollups and redacted 512-byte snippets
- `triage_llm.py` — OpenAI-compatible client, strict JSON validation, budget caps
- `triage_executor.py` — confidence gate, guardrail re-check, atomic quarantine move
- `triage_cli.py` — `scan`, `analyze`, `triage`, `execute`, `rollback`, `purge-quarantine`
- `triage_guardrails.py` — path normalization, deny-list, reparse detection, redaction
- `tests/helpers.py` — synthetic multi-drive fixture builder (tempfile only)

Runtime SQLite databases, logs, and manifests belong in `.runtime/` (gitignored).
No `.bak`, `.orig`, or scratch files in the repo.

## Testing and Phase Discipline

- Execute one roadmap phase per session. Keep read+write context under ~100k tokens.
- Every phase ends with a focused green test run, `git diff --check`, a clean
  `git status --short`, and one conventional commit.
- Run guardrail tests with:

  ```powershell
  py -m unittest tests.test_guardrails -v
  py -m unittest tests.test_scanner -v
  py -m unittest tests.test_dedupe tests.test_rules -v
  py -m unittest tests.test_dossier -v
  py -m unittest tests.test_llm -v
  py -m unittest tests.test_executor -v
  git diff --check
  ```

- Phase 0 verification must prove protected paths, secret paths, junctions, and
  redaction behave correctly; only then commit
  `chore(init): scaffold storage triage repo and safety fixtures`.
- Phase 1 verification must prove WAL/foreign keys, protected-path pruning,
  zero-byte NULL hashes, hardlink inode sharing/single byte counting, and
  zero-write incremental rescans; only then commit
  `feat(scanner): add read-only multi-drive inventory and SQLite store`.
- Phase 2 verification must prove unique-size files are never opened, partial hashes
  gate full hashes, cross-drive duplicates follow `drive_priority`, every inode is
  counted once, and ambiguous or stale items stay `unassigned`; only then commit
  `feat(dedupe): add multi-stage hashing and canonical path rules`.
- Phase 3 verification must prove a large `node_modules` tree collapses to one folder
  dossier with sibling markers, snippets stay within 512 bytes and are redacted,
  `.env` files are never opened, and batches stay within item/token bounds; only then
  commit `feat(dossier): build redacted metadata and context bundles for LLM`.
- Phase 4 verification must prove malformed JSON and invalid/out-of-range verdicts fail
  closed to `review`/`0.0`, request and token budgets halt cleanly and resume by prompt
  hash, 429/5xx use exponential backoff, and credentials never appear in logs or
  SQLite rows; only then commit
  `feat(llm): add schema-enforced semantic file triage engine`.
- Phase 5 verification must prove `execute_quarantine` defaults to `dry_run=True`,
  confidence `< 0.90` stays untouched, forged protected-path decisions become
  `blocked_by_guardrail` before any metadata call, same-volume moves use
  `os.replace`, cross-volume fallback verifies size and SHA-256 before removing the
  source, rollback restores exact paths without overwriting, and purge deletes
  nothing without both `confirm=True` and `dry_run=False`; only then commit
  `feat(quarantine): add atomic quarantine mover and rollback engine`.
- Do not push, tag, or create remotes without explicit operator approval.

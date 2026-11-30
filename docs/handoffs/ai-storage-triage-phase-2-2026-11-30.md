# AI Storage Triage — Phase 2 Handoff

**Date:** 2026-11-30
**Scope:** Phase 2 — deterministic duplicate grouper and hard-rule pre-filter
**Status:** complete; no LLM, dossier, executor, or live-drive scan added
**Roadmap:** `C:\AI-Portals\Future\ai-storage-triage-phased-roadmap-2026-11-25.md`

## What was created

| Path | Purpose |
|---|---|
| `triage_dedupe.py` | Size grouping, merged-range partial SHA-256, streaming full SHA-256, `duplicate_groups` materialization, per-inode hash reuse |
| `triage_rules.py` | Canonical archive/drive-priority rule, ephemeral cache rule, ambiguity and stale `unassigned` handling, guardrail re-check |
| `triage_schema.py` | Additive `duplicate_groups` and `triage_decisions` tables, indexes, `parse_utc_iso()` helper |
| `config/triage.config.json` | Additive `dedupe.partial_chunk_bytes` / `full_chunk_bytes` (defaults match code) |
| `tests/test_dedupe.py` | 11 tests: staging, spies, hardlinks, zero-byte, rescan reuse, schema constraints |
| `tests/test_rules.py` | 14 tests: cross-drive priority, ambiguity, hardlinks, ephemeral, stale, LLM/operator safety, idempotency |
| `tests/helpers.py` | Additive `insert_scan_run()`, `insert_file_row()`, `utc_days_ago()` fixture helpers |

## Dedupe pipeline

1. Select active files with `size_bytes > 0` whose size is shared by at least two
   **distinct physical files** (`inode_id`, falling back to `abs_path`). Unique-size
   files are never opened.
2. Compute a partial fingerprint over the first, middle, and last 64 KiB; overlapping
   ranges are merged so no byte is hashed twice. Files at or below one chunk are
   hashed whole.
3. Compute streaming full SHA-256 only for partial-hash collisions.
4. Upsert `duplicate_groups(full_hash, size_bytes, file_count, reclaimable_bytes)`.
   `file_count` counts distinct inodes, so `reclaimable_bytes = size * (copies - 1)`
   never charges hardlinked paths twice. Hashes are reused on later runs.

## Rule outcomes

| Condition | Verdict | Confidence | Source |
|---|---|---|---|
| `__pycache__`, `.pytest_cache`, `.mypy_cache`, `Thumbs.db`, `.DS_Store` | `quarantine` | 0.99 | `rule` |
| Exact duplicate, strictly better drive rank / filename score | best `keep`, rest `quarantine` | 1.0 | `rule` |
| Exact duplicate with tied drive rank and filename score | all `unassigned` | 0.0 | `rule` |
| Duplicate group containing a hardlinked alias | all `unassigned` | 0.0 | `rule` |
| Standalone file older than `scan.stale_days` | `unassigned` | 0.0 | `rule` |
| Protected path forged into SQLite | `unassigned` | 0.0 | `rule` |

`llm` and `operator` decisions are never overwritten. Pending `rule` decisions that
no longer apply after a rescan are cleared. Rule application is idempotent through
`UNIQUE(file_id)` plus upsert.

## Schema notes

- `duplicate_groups.full_hash` is unique; `triage_decisions.file_id` is unique.
- `triage_decisions` supports `keep | quarantine | review | unassigned`,
  `decision_source` `rule | llm | operator`, and
  `status` `pending | applied | blocked_by_guardrail | dismissed`.
- Tables are created with `CREATE TABLE IF NOT EXISTS` on every connection, so an
  existing Phase 1 database upgrades in place. `SCHEMA_VERSION` stays `1` because
  no existing table or column changed.

## Verification

```text
> py -m unittest tests.test_dedupe tests.test_rules -v
Ran 25 tests ... OK

> py -m unittest discover -s tests -q
Ran 62 tests ... OK

> git diff --check
(clean; only Git LF/CRLF notices)
```

Proven by tests: unique-size files are never hashed, same-size/different-content files
stop after the partial hash, hardlinks are one physical copy, cross-drive duplicates
keep the configured archive copy and quarantine clones, and ambiguous/stale items stay
`unassigned`.

## Notes / next phase

- `apply_rules()` calls `is_protected_path()` for every active row, which performs an
  `lstat` per file. This is intentional defense in depth but adds I/O on very large
  inventories; Phase 3 may batch or cache it.
- A duplicate group containing an ephemeral or guardrail-decided file excludes that
  file from canonical ranking; remaining copies stay unassigned unless another rule
  applies.
- No live volume was scanned; no file was moved, renamed, or deleted.
- No push, tag, or remote change was made.
- Commit subject: `feat(dedupe): add multi-stage hashing and canonical path rules`

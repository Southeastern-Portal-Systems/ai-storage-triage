# AI Storage Triage — Phase 1 Handoff

**Date:** 2026-11-30
**Scope:** Phase 1 — SQLite schema + read-only multi-drive inventory scanner
**Status:** complete; no dedupe, LLM, executor, or live-drive scan added
**Roadmap:** `C:\AI-Portals\Future\ai-storage-triage-phased-roadmap-2026-11-25.md`

## What was created

| Path | Purpose |
|---|---|
| `triage_schema.py` | Idempotent SQLite DDL: WAL connection helper, `PRAGMA foreign_keys=ON`, `schema_meta`, `scan_runs`, `files`, required indexes, schema verification |
| `triage_scanner.py` | Read-only `os.scandir` walker, volume serial/label resolver, reparse/deny-list pruning, hardlink tracking, incremental rescan/upsert, config-driven entry point |
| `tests/test_scanner.py` | 18 tests covering schema, inventory, zero-byte files, protected-path pruning, hardlinks, rescans, volume rename, and config safety |
| `AGENTS.md`, `README.md` | Status/layout/testing updated for Phase 1 |

## Schema

- `scan_runs`: `run_id`, `started_at`, `finished_at`, `roots_json`, `files_scanned`,
  `bytes_scanned`, `status` (`running|completed|failed|aborted`).
- `files`: volume identity (`drive_serial`, `drive_label`), `rel_path`, `abs_path`
  (`UNIQUE NOCASE`), `parent_dir`, `filename`, `ext`, `size_bytes`, `mtime_utc`,
  `ctime_utc`, `inode_id`, `nlink`, `is_reparse`, `partial_hash`, `full_hash`,
  `scan_run_id` (FK), `status` (`active|quarantined|restored|missing`).
- Indexes: `size_bytes`, `partial_hash`, `full_hash`, `parent_dir`, `status`,
  `inode_id`, `scan_run_id`, plus a partial unique index on
  `(drive_serial, rel_path)` for identity across drive-letter changes.
- Hashes remain `NULL` in Phase 1. Zero-byte files store `size_bytes=0` and
  `full_hash IS NULL`; no unknown value is coerced to zero.

## Scanner behavior

- Roots come from `scan.roots` / explicit arguments; `scan_configured()` refuses to
  run with an empty root list rather than guessing a volume.
- Config is loaded through `guardrails.load_config()`, which enforces
  `secrets.provider=infisical`, `forbid_dotenv`, and no plaintext secret fields.
  The scanner never reads `.env` files or environment variables for inventory.
- Every entry passes `is_protected_path()`; reparse points are skipped before any
  traversal. Skipped counters are reported in `ScanStats`.
- Volume serials come from `GetVolumeInformationW` (drive root), with a safe
  `serial=None` fallback. `rel_path` is relative to the volume root, so a renamed
  mount updates `abs_path` in place instead of inserting duplicate rows.
- Hardlinks use `os.stat(..., follow_symlinks=False)` for accurate `st_nlink`
  (Windows `DirEntry.stat` reports `nlink=0`) and share `inode_id`
  (`"<st_dev>:<st_ino>"`). Bytes are counted once per inode.
- Incremental rescan matches by `(drive_serial, rel_path)` first, then `abs_path`.
  Unchanged rows are not written at all. Changed size/mtime nulls stale hashes;
  vanished files become `missing` only when the run had no filesystem errors; a
  reappearing file returns to `active`.
- All filesystem access is read-only. No `os.remove`, `os.unlink`, `shutil.rmtree`,
  rename, or content open exists in the scanner.

## Verification

```text
> py -m unittest tests.test_scanner -v
Ran 18 tests ... OK

> py -m unittest discover -s tests -q
Ran 37 tests ... OK

> git diff --check
(clean, no whitespace errors)
```

Fixtures use `.runtime/test-tmp/` only. `resolve_volume()` is invoked on the repo
drive to validate the Windows API, but no live volume is walked.

## Notes / next phase

- Real-drive scale was not exercised; `_mark_missing()` currently scans active rows
  in Python and may deserve a SQL prefix query in Phase 2 if inventories grow large.
- `scan.exclude_drive_letters` is honored per root drive letter. Tests inject fake
  volume serials, so fixture roots on `C:` are not excluded by the default config.
- Phase 2 next: deterministic size grouping, partial/full SHA-256, and
  archive-priority/ephemeral-cache rules using `files.inode_id` and the hash columns.
- No push, tag, or remote change was made.
- Commit subject: `feat(scanner): add read-only multi-drive inventory and SQLite store`

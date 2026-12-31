# Linux preview — existing-DB read-only/copy-first guard (2026-12-31)

**Status:** uncommitted work on `fix/phase7-hardening` @ `4541ba7`. No commit,
push, tag, or release. Existing Windows assets (`ai-storage-triage-v0.1.1.zip`)
and `SHA256SUMS.txt` were not touched. No M3 executor/rollback work.

## 1. Audit summary (read/export and console paths)

| Surface | Path into SQLite | POSIX existing-DB behavior |
| --- | --- | --- |
| `scan` / `analyze` / `triage` | `triage_schema.connect_database` (via scanner/dedupe/CLI) | Existing DB inspected read-only first. Complete v5: no `journal_mode=WAL` upgrade and no `initialize_schema`; needs migration/repair: refused before rw open. Fresh path: still creates v5+WAL. |
| `preview` / `find` / `export-sidecar` | `triage_schema.connect_readonly_database` (`mode=ro`) | Existing DB inspected read-only first; needs migration/repair: refused with copy-first error before queries. Complete v5: no WAL upgrade or schema write. |
| `batches` | `triage_schema.connect_database` | Same guard as scan/analyze; existing v5 opened without WAL/migration write. |
| Loopback console startup | `triage_server.create_server` -> `connect_database(initialize=False)` + `verify_schema` | Needs migration/repair: refused before any journal-mode or backup write. |
| Console GET reads | `open_database` (`connect_database(initialize=False)`) or `connect_readonly_database` | Same guard; complete v5 non-WAL DB stays non-WAL. |
| `execute` / `rollback` / `purge-quarantine` / `verify-quarantine-*` / `reconcile` | CLI and executor guards (existing slice) | Still refused for every form, including dry-run, before config/DB. |

### Failure mode prevented

Before this slice, `connect_database` unconditionally issued
`PRAGMA journal_mode = WAL` and `initialize_schema(connection)` on existing
databases. On POSIX that could upgrade journal mode or run
`migrate_v4_to_v5`, which can write a pre-v5 backup through `os.replace`.
Now `_inspect_existing_database` runs on a separate `mode=ro` connection before
any read-write open, checks both version stamps against newer-than-v5, and
requires `structure_problems(include_quarantine=True)` to be empty.

## 2. Guards / changes added

- `triage_linux_preview.py`
  - Added `is_read_only_preview_host()`: true for POSIX and unsupported hosts
    (fail closed); false for Windows.
- `triage_schema.py`
  - Added `ExistingDatabaseMigrationRefused(SchemaMigrationError)` and
    `EXISTING_DATABASE_MIGRATION_REFUSED_MESSAGE` telling the operator to back
    up the database and use a copy or a fresh `.runtime/` DB, never migrate in
    place on Linux.
  - Added `_database_version_stamp` and `_inspect_existing_database` (read-only
    connection; newer-than-build message preserved; schema problems raise the
    copy-first refusal; corrupt/non-SQLite raises `SchemaMigrationError`).
  - `connect_database`: on POSIX/unsupported host with an existing file, inspect
    read-only before opening read-write; if complete v5, skip the WAL pragma,
    `initialize_schema`, and migration. Windows behavior unchanged.
  - `connect_readonly_database`: on POSIX/unsupported host, inspect complete v5
    before returning a connection, so `find`/console reads also fail closed with
    the clear error.
- `triage_sidecar.py`
  - Replaced legacy `file_id IS NULL` NOCASE join/batch predicate with v5 key
    matching (`qa.original_path_key = f.path_key`) plus a platform-gated Windows
    `lower()` fallback for legacy un-folded Windows keys. POSIX case variants
    are never folded together.
  - Kept a v4 compatibility fallback (`_has_v5_path_keys`) so direct v4
    `export_sidecar` callers still work on Windows.
- `triage_server.py`
  - `main()` catches `schema.SchemaMigrationError` so a refused pre-v5 DB exits
    cleanly with code 1 and a redacted message instead of a traceback.
- Docs aligned:
  - `README.md`, `docs/LIMITATIONS.md`, `docs/LINUX_PREVIEW_RELEASE_NOTES.md`
    now state: back up existing DBs first; no in-place migration or mutations on
    Linux; non-v5 existing DBs fail closed with clear error/exit 1; existing v5
    DBs open without WAL upgrade/migration.

## 3. Tests added

- `tests/test_linux_existing_db_guard.py` (7 tests)
  - Refuses existing v4 on POSIX in `connect_database` before migration,
    backup, or `os.replace` (mocked to fail if called); verifies DB bytes,
    directory contents, no `.pre-v5-*`, no `-wal`/`-shm`.
  - Refuses existing v4 in `connect_readonly_database` with the same error and
    zero writes.
  - Existing v5 in DELETE mode: `connect_database`, `connect_database
    (initialize=False)`, and `connect_readonly_database` all leave
    `journal_mode=delete`, bytes, and directory unchanged; `initialize_schema`
    is not called.
  - Fresh DB on POSIX still initializes v5 in WAL mode.
  - CLI `scan`, `analyze`, `preview`, `find`, `export-sidecar`, `batches` each
    exit 1 with the read-only-preview/backup message, no stdout, no DB change,
    no backup.
  - Console startup refuses v4 before writes; existing non-WAL v5 console reads
    (`/api/health`, `/api/summary`, `/api/queue`, `/api/find`, `/api/preview`,
    `/api/quarantine/batches`) all return 200 without changing bytes, journal
    mode, or files.
- `tests/test_sidecar.py` — `PosixLegacyActionJoinTests` (3 tests)
  - POSIX `/mnt/x/Report.txt` vs `/mnt/x/report.txt` with a `file_id IS NULL`
    quarantine action: only exact-case file gets `quarantined_path` and action
    snapshot id; `--batch` exports only that file.
  - Copied POSIX fixture DB (DELETE mode): `export_from_path` under a mocked
    POSIX host exports both artifacts, attaches the action only to the exact
    path, and leaves hash, `journal_mode`, `-wal`/`-shm` untouched.
  - Windows legacy un-folded key still matches case-insensitively (regression
    guard for Windows fallback).

## 4. Pass / fail verification

| Check | Result |
| --- | --- |
| `py -m compileall -q .` | PASS |
| `py -m unittest tests.test_linux_existing_db_guard tests.test_linux_preview_guard tests.test_sidecar -q` | **32 tests OK** |
| `py -m unittest tests.test_path_kind tests.test_sidecar tests.test_linux_existing_db_guard -q` | **52 tests OK** |
| `py -m unittest discover -s tests -t . -q` | **884 tests OK, 14 skipped** |
| `git diff --check` | clean (only normal LF→CRLF notices) |

Initial focused run found one regression: direct v4 sidecar export used the new
v5 key SQL and failed with `no such column: qa.original_path_key`. Fixed with the
`_has_v5_path_keys` v4 fallback; rerun green.

## 5. Commit / push readiness (no push performed)

- Branch/HEAD: `fix/phase7-hardening` @ `4541ba7` (47 commits ahead of
  `origin/fix/phase7-hardening` per prior handoff; not pushed).
- Release base caveat remains: `v0.2.0` @ `8c35496` is on `main` and is not an
  ancestor of this HEAD; operator must reconcile release commit/tag base before
  publishing. Do not push or tag from this working tree until that decision.
- Working tree is intentionally uncommitted: tracked edits from the Linux
  preview slice plus this guard slice:
  `README.md`, `docs/LIMITATIONS.md`, `tests/test_sidecar.py`, `triage_cli.py`,
  `triage_executor*.py`, `triage_schema.py`, `triage_server.py`,
  `triage_sidecar.py`; new files: `triage_linux_preview.py`,
  `tests/test_linux_preview_guard.py`, `tests/test_linux_existing_db_guard.py`,
  `config/triage.config.linux.example.json`,
  `docs/LINUX_PREVIEW_RELEASE_NOTES.md`, plus these handoff docs.
- Untracked Windows release artifacts (`ai-storage-triage-v0.1.1.zip`,
  `SHA256SUMS.txt`) and pre-existing handoff docs remain untouched.
- Exact pre-commit/pre-push check (run before any commit authorization):

```powershell
cd C:\AI-Portals\ai-storage-triage
git status --short
git diff --check
py -m compileall -q .
py -m unittest tests.test_linux_existing_db_guard tests.test_linux_preview_guard tests.test_sidecar tests.test_path_kind -q
py -m unittest discover -s tests -t . -q
```

## 6. Remaining decisions / next slice

- Operator decisions still open: release base/tag reconciliation with
  `v0.2.0`/`main`; pre-v5/Windows schema-migration approval; whether POSIX
  filename validation becomes platform-aware or stays documented fail-closed.
- Native Linux smoke run (synthetic read-only workflow + mutation refusal) and
  building the separate Linux archive/checksum line still pending; existing
  Windows checksum lines must remain unchanged.
- No M3 executor/rollback, no `verify-quarantine-*` enablement on Linux.

# AI Storage Triage — Phase 0 Handoff

**Date:** 2026-11-30
**Scope:** Phase 0 — repo scaffold, `AGENTS.md`, deny-list, config schema, fixture harness
**Status:** complete; no scanner, LLM, or executor code added
**Roadmap:** `C:\AI-Portals\Future\ai-storage-triage-phased-roadmap-2026-11-25.md`

## What was created

| Path | Purpose |
|---|---|
| `AGENTS.md` | Project safety contract: no automated deletion, dry-run default, deny-list enforcement, reparse/hardlink rules, Infisical-only secrets, redaction, test isolation |
| `triage_guardrails.py` | Path normalization without link resolution; hard deny-list; secret-path classification; `os.lstat` reparse/cloud-placeholder detection; safe `scandir`/walk; config validation; text/secret redaction |
| `config/triage.config.json` | Schema v1 thresholds, empty `scan.roots`, drive priority, immutable deny-list, quarantine settings, Infisical secret references only |
| `tests/helpers.py` | Deterministic `tempfile` fixture builder for `C_mock`, `D_mock`, `E_mock`, duplicates, `venv`, `node_modules`, `.env`, `.git`, `.ssh`, `AppData`, stale/zero-byte files, and a real Windows junction |
| `tests/test_guardrails.py` | 19 tests covering protected paths, false positives, junctions, cloud placeholders, redaction, config rejection, and fixture cleanup |
| `.gitignore`, `README.md`, `tests/fixtures/README.md` | Runtime/secret exclusions and scaffold documentation |

## Safety behavior verified

- Protected: `C:\Windows\...`, `Program Files`, `ProgramData`, `$Recycle.Bin`,
  `System Volume Information`, `.git`, `.ssh`, `AppData`, browser profiles,
  OneDrive/cloud-sync roots, `.env*`, private keys, and extra deny prefixes.
- Ordinary user data and lookalike names (`Windows notes.txt`, `git-tools`,
  `AppData-export`, `Windows.old`) are not falsely blocked.
- Real junction is detected without following it; safe walk yields the active project
  once and never descends the junction.
- Cloud placeholder attributes (`FILE_ATTRIBUTE_OFFLINE` / recall-on-data-access) are
  blocked without recalling content.
- `api_key=...`, `Bearer ...`, private-key blocks, URL userinfo, and `.env` paths are
  redacted; registered secret values never appear in `repr`.
- Config rejects plaintext secret fields and unsafe toggles without echoing values.
- No `.env` content is read; tests patch `builtins.open` to fail if a secret file is opened.

## Verification

```text
> py -m unittest tests.test_guardrails -v
Ran 19 tests ... OK

> git diff --check
(clean, no whitespace errors)
```

Fixture roots use `.runtime/test-tmp/` instead of the OS temp directory because the
default Windows temp path is inside `AppData`, which the hard deny-list blocks. The
parent is gitignored and each fixture root is removed after the test.

## Notes / next phase

- No live drive was scanned, no `init_db.py` was touched, and no remote was pushed/tagged.
- Phase 1 next: idempotent SQLite schema (WAL) plus read-only multi-drive scanner using
  `scandir`, `(st_dev, st_ino)`, and `st_nlink`, pruning with
  `is_protected_path()` / `is_reparse_point()`.
- Commit subject: `chore(init): scaffold storage triage repo and safety fixtures`

# AI Storage Triage — Phase 5 Handoff

**Date:** 2026-11-30
**Scope:** Phase 5 — atomic `_QUARANTINE` executor and one-command rollback
**Status:** complete; no live-drive scan, `.env` read, remote push, or tag
**Roadmap:** `C:\AI-Portals\Future\ai-storage-triage-phased-roadmap-2026-11-25.md`

## What was created

| Path | Purpose |
|---|---|
| `triage_executor.py` | Confidence gate, pre-move guardrail/reparse/cloud re-check, same-volume rename, verified cross-volume fallback, `quarantine_actions` audit, `rollback_batch`, `rollback_path`, approval-gated `purge_quarantine` |
| `triage_schema.py` | Additive `quarantine_actions` table, live-path unique index, batch/status/file indexes; `verify_schema()` now requires it |
| `triage_cli.py` | `scan`, `analyze`, `triage`, `execute`, `rollback`, `purge-quarantine`, `batches`; dry-run defaults and Infisical-injected environment only |
| `tests/test_executor.py` | 12 tests covering defaults, confidence, forged protected paths, rollback, purge gating, cross-device fallback, CLI dry run, schema |
| `README.md`, `AGENTS.md` | Phase 5 status, layout, CLI usage, verification command |

## Executor contract

`execute_quarantine(db, *, min_confidence=0.90, dry_run=True, ...)`

1. Selects only `triage_decisions` rows with `verdict='quarantine'`,
   `confidence >= min_confidence`, `status='pending'`, and an `active` file row.
2. Re-checks `is_protected_path()`, `is_reparse_point()`, and
   `is_cloud_placeholder()` **before any `lstat`**. A forged `C:\Windows\win.ini`
   decision is marked `blocked_by_guardrail` and never inspected.
3. Preserves relative paths under `<drive>:\_QUARANTINE\<batch_id>\...`.
4. Same volume: `os.replace()` (atomic, no copy). `EXDEV` falls back to the verified
   copy path.
5. Cross-volume: copy to `.triage-part-*`, verify size and SHA-256, rename into
   place, then remove the source. A failed removal deletes the verified copy and
   leaves the source intact.
6. Writes `quarantine_actions`, sets `files.status='quarantined'`, and marks the
   decision `applied`. A database failure after the move attempts a reverse move.

`rollback_batch()` / `rollback_path()` restore the exact stored `original_path`,
recreate parent directories, refuse to overwrite an existing file, prune empty
quarantine directories, and set action/file status to `restored`. Both default to
`dry_run=True`.

`purge_quarantine()` is the only deletion path. It requires `confirm=True` **and**
`dry_run=False`, an aged `moved_at` cutoff, a `_QUARANTINE` component, and a deny-list
re-check. Actions become `purged`; file rows become `missing`.

## Verification

```text
> py -m unittest tests.test_executor -v
Ran 12 tests ... OK

> py -m unittest discover -s tests -q
Ran 106 tests ... OK

> git diff --check
(clean; only Git LF/CRLF notices)
```

Proven by tests: the API default is `dry_run=True`; a dry run creates no
`_QUARANTINE` folder and no audit rows; `0.95` moves while `0.85` stays untouched;
forged protected paths become `blocked_by_guardrail`; rollback restores exact paths
and contents; an existing operator replacement is never overwritten; the
cross-device path verifies, moves, and leaves no partial file; purge deletes nothing
without both approval flags and respects the cooling-off period.

## Safety notes

- No `init_db.py` change, no `.env` read, no live-drive scan, no push/tag/remote.
- `triage_cli.py` refuses a `.env` path as `--config`; secrets come from the process
  environment injected by `infisical run` (or explicit injection). Config holds
  references only.
- `os.remove` is confined to `triage_executor._delete_file`: quarantine purge and
  cleanup of the executor's own verified temporary copy. No `shutil.rmtree`.
- The CLI requires both `--confirm` and `--apply` for purge; `--confirm` alone only
  previews.
- Commit subject: `feat(quarantine): add atomic quarantine mover and rollback engine`.

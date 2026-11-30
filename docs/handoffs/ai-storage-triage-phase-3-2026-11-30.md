# AI Storage Triage — Phase 3 Handoff

**Date:** 2026-11-30
**Scope:** Phase 3 — secret-safe dossier builder and folder/file context bundler
**Status:** complete; no LLM call, file move, live-drive scan, or `.env` read
**Roadmap:** `C:\AI-Portals\Future\ai-storage-triage-phased-roadmap-2026-11-25.md`

## What was created

| Path | Purpose |
|---|---|
| `triage_dossier.py` | Artifact/stale folder rollups, duplicate-group and file dossiers, safe snippet extraction, regex redaction, token/item-bounded batches |
| `tests/test_dossier.py` | 13 tests: 500-file `node_modules` rollup, sibling markers, stale islands, redaction, `.env` isolation, binary refusal, 512-byte bound, group dossiers, batch caps, protected forged rows |
| `config/triage.config.json` | Additive `dossier.max_items_per_batch`, `max_tokens_per_batch`, `max_snippets_per_folder`, `max_group_copies`, `max_top_extensions` |
| `README.md`, `AGENTS.md` | Phase 3 status, layout, dossier behaviour, verification command |

## Dossier behaviour

1. Reads only existing `files`/`duplicate_groups`/`triage_decisions` rows. No live
   drive walk and no new scanner.
2. Artifact directories (`node_modules`, `venv`, `.venv`, `build`, `dist`, `target`,
   `out`, caches, ...) collapse to one folder dossier. Nested artifacts belong to the
   outer boundary, so a nested `node_modules` cannot create a second rollup.
3. Stale directory islands are detected from recursive newest mtime against
   `scan.stale_days`; only the root of each stale island is reported, and artifact
   folders cannot also become stale rollups.
4. Folder dossiers include `total_files` (distinct physical files), `total_paths`,
   `total_bytes` (hardlink-aware), newest/oldest mtime, top extensions, local markers,
   sibling markers (for example `package.json` beside `node_modules`), and up to two
   bounded snippets.
5. Ambiguous duplicate groups left `unassigned`/`review` become one group dossier with
   copy paths, sizes, mtimes, and reclaimable bytes. A file appears in exactly one
   dossier: folder rollup, group, or standalone file.
6. `plan_batches()` caps batches at 15 dossiers and ~4,000 estimated tokens. A single
   oversized dossier is isolated and flagged `oversized` rather than split or dropped.

## Secret and filesystem isolation

- `.env`, `.env.*`, key material, and every `is_secret_path()` match are rejected
  before any extension or open call. Tests wrap `builtins.open` and fail if a dossier
  build touches `.env`.
- Snippets are read only for `dossier.safe_extensions`, through a binary `open` for
  exactly `min(config, 512)` bytes. `.png`, `.bin`, `.db`, `.csv`, and other non-text
  files are never opened.
- Reads are limited to 512 bytes, control characters are stripped, and
  `triage_guardrails.redact_text()` removes API keys, bearer tokens, passwords,
  private-key blocks, and URL userinfo before serialization.
- Protected paths, reparse points, and cloud placeholders are skipped even if a forged
  SQLite row exists. Config is loaded through `load_config()` (Infisical-first,
  plaintext-secret rejection); no environment variable or `.env` value is read.

## Verification

```text
> py -m unittest tests.test_dossier -v
Ran 13 tests ... OK

> py -m unittest discover -s tests -q
Ran 75 tests ... OK

> git diff --check
(clean)
```

Proven by tests: a 500-file `node_modules` tree plus a nested `node_modules` becomes
one folder dossier noting sibling `package.json`; secret strings are replaced with
`[REDACTED]`; `.env` is never opened; binary and non-allow-listed extensions are never
opened; snippets stay at or below 512 bytes; batch item/token caps hold.

## Notes / next phase

- Stale-island detection is inventory-wide. On a very large database it visits every
  ancestor node; Phase 4 may cache directory recursion if this becomes hot.
- Folder dossier paths are absolute; file dossiers use `rel_path`. Both are redacted
  and control-stripped, but Phase 4/6 may want a configurable path-display policy.
- No live volume was scanned; no file was moved, renamed, or deleted.
- No push, tag, or remote change was made.
- Commit subject: `feat(dossier): build redacted metadata and context bundles for LLM`

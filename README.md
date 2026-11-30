# AI Storage Hygiene & Semantic Triage Engine

Windows-first, multi-drive storage triage project. **Phase 3 complete**: safety
guardrails, an Infisical-first config schema, synthetic multi-drive fixtures, the
WAL-mode SQLite inventory store, a read-only multi-drive scanner, deterministic
duplicate grouping plus canonical/ephemeral rules, and a secret-safe dossier builder
with folder rollups and bounded redacted snippets. There is no LLM client or file
mover yet.

Canonical roadmap: `docs/handoffs/ai-storage-triage-phased-roadmap-2026-11-25.md`
(parent `C:\AI-Portals` docs tree).

## Safety invariants

- No permanent deletion in automated code; quarantine-only moves with rollback.
- Dry-run is the default; `--apply` is required for any future move.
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
config/triage.config.json  thresholds, drive priority, deny-list, Infisical refs
tests/helpers.py           synthetic C_mock / D_mock / E_mock fixture builder
tests/test_guardrails.py   Phase 0 guardrail tests
tests/test_scanner.py      Phase 1 schema and scanner tests
tests/test_dedupe.py       Phase 2 hashing and duplicate-group tests
tests/test_rules.py        Phase 2 canonical/ephemeral/ambiguity rule tests
tests/test_dossier.py      Phase 3 rollup, redaction, and batching tests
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

## Verify

```powershell
py -m unittest tests.test_guardrails tests.test_scanner tests.test_dedupe tests.test_rules tests.test_dossier -v
git diff --check
```

## Configuration

`config/triage.config.json` contains references only. The LLM API key is fetched from
Infisical (`secrets.provider = "infisical"`, `api_key_secret_ref`); the base URL is read
from the environment variable named by `llm.base_url_env`. `scan.roots` is empty so no
live volume is scanned by default. `load_config()` rejects plaintext secret fields.

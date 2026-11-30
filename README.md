# AI Storage Hygiene & Semantic Triage Engine

Windows-first, multi-drive storage triage project. **Phase 1 complete**: safety
guardrails, an Infisical-first config schema, synthetic multi-drive fixtures, the
WAL-mode SQLite inventory store, and a read-only multi-drive scanner. There is no
dedupe, LLM client, or file mover yet.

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
config/triage.config.json  thresholds, drive priority, deny-list, Infisical refs
tests/helpers.py           synthetic C_mock / D_mock / E_mock fixture builder
tests/test_guardrails.py   Phase 0 guardrail tests
tests/test_scanner.py      Phase 1 schema and scanner tests
```

## Inventory store

`triage_schema.py` keeps runtime state in `.runtime/triage.sqlite3` (gitignored):
`scan_runs` records each pass, `files` records one row per observed path, and hashes
stay `NULL` until Phase 2 computes them. `triage_scanner.py` walks only configured
roots, prunes the hard deny-list and reparse points, counts hardlinked bytes once via
`(st_dev, st_ino)`, identifies volumes by Windows serial number, and skips unchanged
rows on rescan. `scan_configured()` refuses to run while `scan.roots` is empty.

## Verify

```powershell
py -m unittest tests.test_guardrails tests.test_scanner -v
git diff --check
```

## Configuration

`config/triage.config.json` contains references only. The LLM API key is fetched from
Infisical (`secrets.provider = "infisical"`, `api_key_secret_ref`); the base URL is read
from the environment variable named by `llm.base_url_env`. `scan.roots` is empty so no
live volume is scanned by default. `load_config()` rejects plaintext secret fields.

# AI Storage Hygiene & Semantic Triage Engine

Windows-first, multi-drive storage triage scaffold. **Phase 0 only**: this repository
currently contains safety guardrails, an Infisical-first config schema, and synthetic
multi-drive fixtures. There is no scanner, LLM client, or file mover yet.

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
config/triage.config.json  thresholds, drive priority, deny-list, Infisical refs
tests/helpers.py           synthetic C_mock / D_mock / E_mock fixture builder
tests/test_guardrails.py   Phase 0 guardrail tests
```

## Verify

```powershell
py -m unittest tests.test_guardrails -v
git diff --check
```

## Configuration

`config/triage.config.json` contains references only. The LLM API key is fetched from
Infisical (`secrets.provider = "infisical"`, `api_key_secret_ref`); the base URL is read
from the environment variable named by `llm.base_url_env`. `scan.roots` is empty so no
live volume is scanned by default. `load_config()` rejects plaintext secret fields.

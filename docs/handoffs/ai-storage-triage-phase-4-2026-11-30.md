# AI Storage Triage — Phase 4 Handoff

**Date:** 2026-11-30
**Scope:** Phase 4 — LLM triage client, strict verdict schema, budget/retry guard
**Status:** complete; no file move, deletion, live-drive scan, `.env` read, push, or tag
**Roadmap:** `C:\AI-Portals\Future\ai-storage-triage-phased-roadmap-2026-11-25.md`

## What was created

| Path | Purpose |
|---|---|
| `triage_llm.py` | OpenAI-compatible `/v1/chat/completions` client, strict `TriageVerdict` validation with fail-closed downgrade, request/token budgets, exponential backoff, circuit breaker, `triage_decisions` and `llm_batches` persistence |
| `triage_schema.py` | Additive `llm_batches` table + status index; `verify_schema()` now requires it |
| `triage_dossier.py` | Public `folder_target_id()` and `folder_target_members()` so folder verdicts map to their most-specific member files |
| `config/triage.config.json` | Additive `llm.max_retries`, `llm.backoff_seconds`, `llm.max_consecutive_failures` |
| `tests/test_llm.py` | 19 recorded-response tests: config/secret resolution, fail-closed schema, budgets/resume, retries/circuit breaker, group/folder mapping, secret hygiene |
| `README.md`, `AGENTS.md` | Phase 4 status, layout, behaviour, verification command |

## Verdict contract

Each dossier produces exactly one verdict:

| Field | Rule | Failure behaviour |
|---|---|---|
| `target_id` | Non-empty string matching a dossier target | Fail closed to the dossier target |
| `verdict` | `keep` \| `quarantine` \| `review` | `review` |
| `confidence` | Finite number in `[0.0, 1.0]` | `0.0` |
| `category` | One of six roadmap categories | `ambiguous_data` |
| `reason` | 1–500 chars, control-stripped | Static guard message |

The whole item fails closed on malformed JSON, a non-object item, missing/extra keys,
or missing verdicts for a target. Unknown target ids are discarded, never applied to a
different file. Envelope errors mark the batch `invalid` and still persist fail-closed
`review` decisions.

## Persistence and resume

- Accepted verdicts upsert `triage_decisions` with `decision_source='llm'`,
  `status='pending'`.
- Existing `operator` decisions and concrete `rule` decisions are never overwritten;
  `applied` rows are skipped.
- `group:<id>` resolves to the group's pending `unassigned`/`review` member files. A
  group-level `quarantine` is downgraded to `review` because the dossier does not name
  the canonical copy; per-file quarantine remains a Phase 5/operator decision.
- `folder:<hash>` resolves to member files via the most-specific rollup, so nested
  artifacts are not counted in two folder units.
- `llm_batches` stores a SHA-256 prompt fingerprint (endpoint + model + prompt version
  + messages), sanitized `scheme://host[:port]` endpoint, token counts, latency,
  attempts, status, and redacted error. Completed fingerprints are skipped; failed,
  invalid, and budget-skipped batches retry on the next run.

## Budgets, retry, and secrets

- `max_requests_per_run` counts every HTTP attempt, including retries.
- `max_tokens_per_run` is checked against the estimated full prompt before dispatch and
  charged with actual `usage` (or a local estimate) after a response.
- 429 and 5xx retry with exponential backoff (`backoff_seconds × 2^attempt`, capped at
  30s). Other 4xx fail immediately.
- `max_consecutive_failures` opens the circuit and stops the run cleanly.
- Base URL and API key come from an injected environment (`infisical run`); config
  holds references only and plaintext secret fields are rejected. Credentialed URLs
  are rejected. The key is held in `SecretRedactor`, never logged or stored, and LLM
  reasons are redacted before persistence.

## Verification

```text
> py -m unittest tests.test_llm -v
Ran 19 tests ... OK

> py -m unittest discover -s tests -q
Ran 94 tests ... OK

> git diff --check
(clean; only Git LF/CRLF notices)
```

Proven by tests: malformed/invalid verdicts become `review`/`0.0`; request and token
caps halt without extra transport calls; a later run resumes at the next prompt hash;
429/5xx back off 0.5s then 1.0s and succeed; 400 does not retry; the circuit opens;
operator decisions survive; group quarantine downgrades; folder verdicts reach member
files; and a fake API key never appears in logs, exception text, `llm_batches`, or
`triage_decisions`.

## Notes / next phase

- No live network call, live drive scan, file move, rename, or deletion was performed.
- Phase 5 should gate on `verdict='quarantine'` + `confidence >= 0.90`, re-check
  guardrails immediately before moving, and use the same `dossier_settings` when
  resolving folder targets.
- `max_tokens_per_run` may overshoot by one response because completion size is known
  only after the call; the next batch is blocked.
- No push, tag, remote, or database-destructive command was run.
- Commit subject: `feat(llm): add schema-enforced semantic file triage engine`

# AI Storage Triage — Phase 6 Handoff

**Date:** 2026-11-30
**Scope:** Phase 6 — lightweight review console and live multi-drive acceptance
**Status:** complete; no live-drive scan, `.env` read, `init_db.py` change, remote push, or tag
**Roadmap:** `C:\AI-Portals\Future\ai-storage-triage-phased-roadmap-2026-11-25.md`

## What was created

| Path | Purpose |
|---|---|
| `triage_server.py` | Loopback-only stdlib HTTP console: summary, filtered queue, operator override, quarantine batches, batch/per-file rollback |
| `frontend/index.html` | Single-page dashboard shell; no inline script or style |
| `frontend/app.js` | Fetch client and renderers using `createElement`/`textContent` only |
| `frontend/style.css` | Responsive light/dark review UI |
| `tests/test_server.py` | 12 tests: binding, rebinding, static traversal, XSS round-trip, filters, overrides, rollback, full fixture workflow |
| `docs/ACCEPTANCE.md` | API reference, acceptance checklist, operator-run live-drive onboarding |

`README.md` and `AGENTS.md` were updated for the Phase 6 status, layout, console
safety rules, and verification command. No existing pipeline module was modified.

## API surface

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/health` | bound host + database name |
| `GET` | `/api/summary` | active/scanned/reclaimable/quarantined bytes, verdict/category/status counts, latest scan |
| `GET` | `/api/queue` | verdict/drive/category/confidence/source/status/search filters, pagination, duplicate copies |
| `POST` | `/api/decisions/<id>/override` | keep/quarantine/review; guardrail re-check; optional JSONL rule log |
| `GET` | `/api/quarantine/batches` | live batch counts/bytes |
| `GET` | `/api/quarantine/batches/<id>` | action detail |
| `POST` | `/api/quarantine/batches/<id>/rollback` | preview by default |
| `POST` | `/api/quarantine/actions/<id>/rollback` | single-file preview/restore |

## Safety decisions

1. **Hard loopback.** There is no host option. `create_server(host=...)` raises for
   anything except `127.0.0.1`; the bound address is asserted after `bind()`.
2. **DNS rebinding + CSRF.** `Host` must resolve to loopback. POST requires
   `application/json`; a present `Origin` must be loopback. Cross-origin writes are
   refused before the body is parsed.
3. **Static allow-list only.** `index.html`, `app.js`, `style.css`; traversal and
   unknown paths return 404. CSP is `default-src 'none'`, `script-src 'self'`, no
   inline script; responses carry `nosniff`, `DENY`, and `no-referrer`.
4. **Text-only rendering.** The test inserts the roadmap's
   `<img src=x onerror=alert(1)>.txt` and a script-like LLM reason, verifies exact
   JSON round-trip, and asserts `app.js` contains no `innerHTML`, `outerHTML`,
   `insertAdjacentHTML`, `document.write`, or `eval`.
5. **Override is not execution.** It writes a pending `operator` decision and
   re-runs the deny-list/reparse/cloud guards before accepting `quarantine`. Applied
   decisions and already-quarantined files return 409. No move happens here.
6. **Rollback is opt-in.** Empty body = preview. A real restore requires
   `{"dry_run": false, "confirm": true}`; the executor still refuses to overwrite an
   existing original path. Purge is not exposed in the UI.
7. **Rule logging is explicit.** `save_rule: true` appends
   `<db dir>/operator_rules.jsonl`; it does not rewrite config or replay history.

## Verification

```text
> py -m unittest discover -s tests -q
Ran 118 tests ... OK

> py -m unittest tests.test_server -v
Ran 12 tests ... OK

> git diff --check
clean (only Git LF/CRLF notices, if any)
```

The end-to-end test runs `scan → dedupe → dossier → llm → execute → review override
→ rollback` against the synthetic `C_mock`/`D_mock`/`E_mock` trees. The LLM step uses
an in-process replay transport, so no socket or model endpoint is contacted. The
executor is scoped to the mock drive, and rollback restores the exact original path.

## Live-drive acceptance

`docs/ACCEPTANCE.md` contains the operator checklist: scan one non-system root,
analyze, optionally triage under `infisical run`, review/override in the console,
preview `execute`, apply with an optional limit, verify batches, and roll back on
demand. It also documents the 30-day cooling-off purge and the prohibition on
binding the console to a LAN interface or proxying it.

## Safety notes

- No `init_db.py` change; no schema version change; no scanner/dedupe/dossier/LLM/
  executor edits.
- No `.env` read. The CLI resolves the database from the validated Infisical-first
  config or an explicit `--db` path; secrets remain in the Infisical-injected process
  environment.
- Tests use only `.runtime/test-tmp` fixtures and temporary SQLite databases.
- Commit subject: `feat(ui): add human review queue and quarantine management console`.

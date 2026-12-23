# Acceptance Guide — Review Console & Live Multi-Drive Onboarding

**Project:** AI Storage Hygiene & Semantic Triage Engine
**Phase:** 6 — lightweight review console and live multi-drive acceptance (updated through
Phase 7 hardening and Phase 7C.4 adversarial regression suite)
**Date:** 2026-12-22
**Audience:** operator running the console locally

> Read `AGENTS.md` first. The console is a local control surface for a pipeline
> whose only irreversible path is the approval-gated `purge-quarantine` command.
> Nothing in this guide authorizes deleting files.

---

## 1. What is accepted in this phase

| Roadmap criterion | Evidence |
|---|---|
| Server binds strictly to `127.0.0.1` | `create_server()` rejects any other host; `TriageHTTPServer` address is asserted in `tests/test_server.py` |
| Summary, filtered queue, override, batches, rollback APIs | `triage_server.py`; endpoint tests |
| Read-only grouped preview and bulk pending override | `triage_preview.py`, `GET /api/preview`, `POST /api/decisions/bulk-override`; endpoint and CLI tests |
| Filenames and LLM text render as plain text | registry test keeps `<img src=x onerror=...>.txt` and `<script>...` intact as JSON data; `frontend/app.js` contains no markup sinks and uses `textContent`/`createElement` |
| Duplicate comparison cards | queue response carries every group copy, kept flag, size, drive, and reason; frontend renders one card per copy |
| Filters by drive, category, confidence, verdict, search | query builder + `test_queue_filters_pagination_and_duplicate_comparison` |
| One-command rollback from the console | batch and single-file rollback endpoints; preview by default, real restore requires `confirm` |
| Full fixture workflow | `scan → dedupe → dossier → llm → execute → review override → rollback` in `test_end_to_end_fixture_workflow` with an in-process LLM transport |
| No live-drive scan, `.env` read, or destructive test | every test uses `.runtime/test-tmp` trees and temporary SQLite; no socket leaves loopback |

**Automated tests never scan a live volume and never call a model endpoint.**
Live-drive acceptance in Sections 6–7 is operator-run by design.

---

## 2. Safety model of the console

- **Loopback only.** The bind address is hard-coded to `127.0.0.1`. There is no
  `--host` flag, and `create_server(host=...)` raises for `0.0.0.0`, `localhost`,
  LAN addresses, or hostnames.
- **Rebinding and CSRF checks.** Requests whose `Host` header is not loopback are
  rejected with `403`. POST requests must include a loopback `Origin` header and a JSON
  content type; missing or non-loopback `Origin` headers and non-JSON bodies are rejected.
  Non-browser API clients must send `Origin: http://127.0.0.1:<port>`.
- **Read-only static surface.** Only `index.html`, `app.js`, and `style.css` are
  served. Directory traversal and unknown filenames return `404`.
- **Safe rendering.** `app.js` uses `createElement` and `textContent` exclusively.
  Filenames, paths, LLM reasons, and batch ids are never interpreted as markup.
  A strict CSP (`default-src 'none'`, `script-src 'self'`, no inline script) and
  `X-Content-Type-Options: nosniff` are sent on every response.
- **Guardrails on overrides.** An operator may not queue a protected path
  (`C:\Windows`, `AppData`, `.git`, `.ssh`, cloud placeholders, reparse points,
  etc.) for quarantine through the API. The executor re-checks again before any
  move, so the API check is defense in depth, not the only gate.
- **Applied decisions are immutable.** Once a decision has been executed or its
  file is already quarantined, the override endpoint returns `409`.
- **Previews are read-only.** `GET /api/preview`, `preview`, and dry-run `execute`
  perform zero database, filesystem, or journal writes. Preview groups move/stay/
  stale/already-applied/blocked items by folder, category, decision source, and
  duplicate group with counts and bytes.
- **Bulk overrides never move files.** `POST /api/decisions/bulk-override` accepts
  only pending decision selections bound to the reviewed content generation,
  decision content-identity digest, and decision timestamp returned by
  `/api/queue`. Replacement plus rescan or a concurrent decision change returns
  `409 stale_selection` before any write. It validates every ID and
  guardrail-rechecks every quarantine target before writing anything, and is
  all-or-nothing. It is audited like single overrides and still requires a
  separate CLI `execute --apply`.
- **Stale previews require re-preview.** `preview_id` fingerprints the previewed
  rows and dry-run outcomes. Passing a stale ID to `execute --apply --preview-id`
  refuses before any journal or filesystem mutation; per-item freshness and
  content-identity checks still run on every apply.
- **Dry-run rollback default.** `POST /api/.../rollback` with an empty body only
  previews. A real restore requires both `{"dry_run": false, "confirm": true}`.
- **No purge in the UI.** Permanent deletion remains a CLI-only, approval-gated
  operation (`purge-quarantine --confirm --apply`) with a cooling-off period.

---

## 3. Prerequisites

- Windows 10/11, Python 3.11+ (`py` launcher available).
- No third-party Python packages; the runtime and tests use only the standard library.
- Run commands from the `ai-storage-triage` repository root.
- Secrets, when the LLM phase is used, are injected by Infisical:

  ```powershell
  infisical run --path=/ai-storage-triage -- py triage_cli.py triage
  ```

  Never create or read a `.env` file. `config/triage.config.json` contains
  references only.

---

## 4. Console API

All endpoints are relative to `http://127.0.0.1:<port>`.

| Method | Path | Purpose | Write? |
|---|---|---|---|
| `GET` | `/api/health` | Liveness plus bound host and database name | no |
| `GET` | `/api/summary` | Active/scanned bytes, reclaimable bytes, quarantined bytes, verdict/category/status counts, latest scan | no |
| `GET` | `/api/queue` | Paginated decisions joined with file metadata and duplicate-group copies | no |
| `GET` | `/api/preview` | Read-only grouped cleanup preview (`dry_run` by definition) | no |
| `GET` | `/api/find` | Read-only filtered/paginated inventory metadata lookup with freshness metadata (`triage_lookup.find_files`) | no |
| `POST` | `/api/decisions/<id>/override` | Operator verdict (`keep`, `quarantine`, `review`), optional rule log | yes |
| `POST` | `/api/decisions/bulk-override` | All-or-nothing pending-decision bulk override; never moves files | yes |
| `GET` | `/api/quarantine/batches` | Batch live counts/bytes and status totals | no |
| `GET` | `/api/quarantine/batches/<id>` | Every action in one batch | no |
| `POST` | `/api/quarantine/batches/<id>/rollback` | Preview (default) or restore a batch | yes, gated |
| `POST` | `/api/quarantine/actions/<id>/rollback` | Preview or restore one file | yes, gated |

### Queue query parameters

`verdict`, `drive`, `category`, `min_confidence`, `max_confidence`, `source`,
`status`, `q` (filename/path search), `page`, `page_size` (max 200), `sort`
(`confidence|size|age|path|decision`), `order` (`asc|desc`).

### Find query parameters

`GET /api/find` is a read-only, loopback-only metadata lookup that uses the same
contract as `py triage_cli.py find` (`triage_lookup.parse_find_query` /
`triage_lookup.find_files`). It accepts `q`, `extension`, `min_size`, `max_size`,
`min_age_days`, `max_age_days`, `stale_days`, `drive`, `status` (default `active`),
`verdict`, `category`, `decision_status`, `min_confidence`, `max_confidence`,
`duplicate_only`, `canonical_only`, `sort` (`path|name|size|mtime|confidence`),
`order` (`asc|desc`), `page`, `page_size` (1-200, default 50), and
`stale_after_days` (default 7.0). Unknown keys, malformed values, or
out-of-range values return HTTP 400 with `error: "invalid_query"`, `detail`, and
`param`. `blocked_by_guardrail` is a valid `decision_status` filter value, never
a `status` value. The HTTP 200 response is the JSON envelope `query`, `freshness`
(`state` is `no-scan|empty|stale|current`), `items`, `total`, `page`, `page_size`,
`total_pages`. Each item contains metadata only (`file_id`, `path`, `name`,
`extension`, `size_bytes`, `mtime_utc`, `drive`, `status`, `hashes`, duplicate
flags, and optional decision); protected/denied/secret paths and `missing` rows
are never returned, `NULL` hashes stay `null`, and no file is opened or written.
POST to `/api/find` is not routed.

### Override body

```json
{
  "verdict": "quarantine",
  "reason": "operator verified this is a stale installer",
  "save_rule": false
}
```

`save_rule: true` appends a JSON line to `<db directory>/operator_rules.jsonl`
with the target's parent path prefix, verdict, timestamp, and source decision id.
It records operator intent; it does not silently rewrite config or replay past
decisions.

### Preview query parameters

`/api/preview` accepts optional `min_confidence` (cannot be below `0.90`; default
`0.90`), `limit`, and `group_by` (`folder`, `category`, `decision_source`,
`duplicate_group`, or `all`). The response includes `preview_id`, bucket counts/bytes
(`move`, `stay`, `stale`, `already_applied`, `blocked`), exact items, and group views.
Nothing is moved or written.

### Bulk override body

Each `/api/queue` item includes a `review_binding` object. Submit that binding with
the decision ID exactly as reviewed; the console does this automatically:

```json
{
  "selections": [
    {
      "decision_id": 12,
      "content_generation": 3,
      "source_content_generation": 3,
      "source_content_identity_sha256": "<sha256 of the reviewed source_content_identity>",
      "decision_updated_at": "2026-11-30T12:00:00.000000Z"
    }
  ],
  "verdict": "quarantine",
  "reason": "operator verified these stale downloads",
  "save_rule": false
}
```

Every ID must exist, be `pending`, and not already be applied/quarantined. Every
selection must still match the current file `content_generation`, decision content
binding, and `updated_at`; replacement + rescan or any concurrent decision edit
returns `409 stale_selection` and leaves every row untouched. Refresh the queue,
re-review the changed content, and select it again. When the verdict is `quarantine`,
every target is re-checked against the shared guardrail contract before any decision
is written. Any failure returns an error and leaves all decision rows untouched.
Optional `save_rule: true` appends one non-executing operator rule line per decision;
it never edits config. Bulk approval never moves files; run `execute --preview-id <id>`
/ `execute --apply --limit <n>` separately.

### Preview-to-apply binding

`preview` and dry-run `execute` print a `preview_id`. Passing it to
`execute --apply --preview-id <id>` makes the entire apply refuse before any journal
or filesystem mutation if any previewed row or dry-run outcome changed; run `preview`
again and review the new snapshot. Per-item freshness and content-identity checks
(7A.5/7A.14/7A.15) still apply even without `--preview-id`.

### Rollback body

```json
{ "dry_run": false, "confirm": true }
```

Omitting the body is a preview. `dry_run: false` without `confirm: true` returns
`400 approval_required` and moves nothing.

---

## 5. Start the console

```powershell
# Database path defaults to artifacts.database in config/triage.config.json
py triage_server.py

# Explicit path, fixed port
py triage_server.py --db .runtime/triage.sqlite3 --port 8765

# Choose a free port and open the browser
py triage_server.py --port 0 --open
```

The CLI prints the loopback URL. The database must already exist; the console
will not silently create an empty inventory. Startup runs `verify_schema()` and
fails loudly if the database is from an incompatible install.

### UI walkthrough

1. **Overview** — active files/bytes, reclaimable duplicate bytes, quarantined
   files/bytes, pending review count, and per-verdict/category/drive rolls.
2. **Filters** — verdict, drive, category, confidence range, and filename/path
   search. The queue refreshes on submit; search is debounced.
3. **Decision card** — filename, full path, size, age, confidence, category,
   decision source/status, and the exact reason. Buttons: Keep, Queue
   quarantine, Back to review.
4. **Duplicate comparison** — for a group decision, expand “Compare N copies” to
   see every copy, its drive/size, its verdict and reason, and a `canonical` badge
   on the kept copy. If no copy is kept, the card says so instead of guessing.
5. **Cleanup preview** — a read-only dry run grouped by folder, category, decision
   source, or duplicate group. Buckets show move/stay/stale/already-applied/blocked
   counts and bytes; expanding a group lists exact paths and reasons. Previewing
   writes nothing and moves nothing.
6. **Bulk pending choices** — select pending decision checkboxes and use Keep
   selected, Queue selected for quarantine, or Send selected to review. Each
   selection is bound to the reviewed content generation and decision binding; if
   a file is replaced and rescanned, the server refuses the stale selection with
   `409 stale_selection` until the queue is refreshed and reviewed again. The
   server validates all selections and guardrail-checks every quarantine target
   before writing; no files move from the console.
7. **Quarantine batches** — live count/bytes and move timestamps. “Show
   quarantined files” lists each action. “Dry-run restore” previews; “Restore
   batch” asks for confirmation and never overwrites an existing original file.
   A single action can be restored from its row.

### Read-only lookup walkthrough (CLI and loopback API)

Operators and local agents can inspect inventory metadata with the read-only
`find` lookup without touching the console queue or any mutation path. It uses
a read-only SQLite connection, never opens user file contents, and never moves
or writes files.

```powershell
py triage_cli.py find --db .runtime/triage.sqlite3 --q report --extension pdf --sort size --order desc --page-size 25
py triage_cli.py find --min-size 1000000 --min-age-days 30 --status active --page 2
```

With the console running, the loopback equivalent is:

```powershell
Invoke-RestMethod "http://127.0.0.1:8765/api/find?q=report&page_size=25"
```

### Local-agent boundary (Slice B5)

Local agents use only the read-only CLI `find` command and the loopback-only
console GET endpoints; there is no stdio MCP wrapper in B5 and no LAN, tunnel, or
cloud exposure. The documented agent command is:

```powershell
py triage_cli.py find --config config/triage.config.json --extension log --min-age-days 30 --sort size --order desc --page-size 25
```

Loopback-only equivalents (while the operator-run console is active):

```powershell
Invoke-RestMethod "http://127.0.0.1:8765/api/find?extension=log&min_age_days=30&sort=size&order=desc&page_size=25"
Invoke-RestMethod "http://127.0.0.1:8765/api/summary"
```

`find` and `/api/find` have no write/apply flag or route. Agents must not use
mutation commands or flags (`scan`, `analyze`, `triage`, `execute --apply`,
`rollback` restore, `purge-quarantine`) or write endpoints.

Representative JSON output (synthetic inventory):

```json
{
  "query": {
    "q": "report",
    "extension": ".pdf",
    "min_size": null,
    "max_size": null,
    "min_age_days": null,
    "max_age_days": null,
    "stale_days": null,
    "drive": null,
    "status": "active",
    "verdict": null,
    "category": null,
    "decision_status": null,
    "min_confidence": null,
    "max_confidence": null,
    "duplicate_only": false,
    "canonical_only": false,
    "sort": "size",
    "order": "desc",
    "page": 1,
    "page_size": 25
  },
  "freshness": {
    "state": "current",
    "is_current": true,
    "is_stale": false,
    "stale_after_days": 7.0,
    "latest_completed_scan": {
      "run_id": 1,
      "started_at": "2026-12-23T12:48:19.769898Z",
      "finished_at": "2026-12-23T12:48:19.769898Z",
      "status": "completed"
    },
    "latest_completed_scan_at": "2026-12-23T12:48:19.769898Z",
    "active_file_count": 1,
    "active_bytes": 1000
  },
  "items": [
    {
      "file_id": 1,
      "path": "E:\\Archive\\docs\\report.pdf",
      "name": "report.pdf",
      "extension": ".pdf",
      "size_bytes": 1000,
      "mtime_utc": "2026-12-21T12:48:19.769898Z",
      "drive": "E",
      "status": "active",
      "hashes": {
        "partial": null,
        "full": null
      },
      "duplicate_group_id": null,
      "is_duplicate": false,
      "is_canonical": false,
      "decision": null
    }
  ],
  "total": 1,
  "page": 1,
  "page_size": 25,
  "total_pages": 1
}
```

Limits and error behavior:

- `page_size` is 1-200 (default 50); `page` is 1-based up to 1,000,000; sizes
  are limited to signed 64-bit SQLite integers; age and freshness thresholds are
  0-365,000 days. Oversized integers, date-overflowing ages, and malformed values
  fail cleanly with HTTP 400 `invalid_query` or CLI exit 1 (never HTTP 500).
  Defaults are `status=active`, `sort=path`, `order=asc`. `blocked_by_guardrail`
  is valid only as `decision_status`, never `status`.
- `freshness.state` is `no-scan` (no completed scan run), `empty` (completed scan
  with zero active files), `stale` (latest completed scan older than
  `stale_after_days`, default 7.0, unparseable, or implausibly in the future
  beyond 5 minutes of clock skew), or `current`. `active_file_count` and
  `active_bytes` are visible row counts; `active_physical_file_count` and
  `active_physical_bytes` deduplicate shared `inode_id` values.
- A blank `stale_after_days` is treated as absent/default by both CLI and HTTP
  (`find --stale-after-days ""` matches `GET /api/find?stale_after_days=`).
  Validated non-credential custom batch IDs are preserved across quarantine batch
  listing and detail retrieval; credential-shaped batch IDs are redacted in responses
  and are display-only, so never reuse a redacted batch ID in a follow-up lookup or
  rollback request. (B4.3 baseline: 0e6df3d.) CLI/HTTP errors and access logs redact
  credential-shaped values, including dotted and URL-encoded forms.
- Invalid CLI parameters exit 1 with `error: <param>: <message>`, for example:
  `error: status: must be one of: active, quarantined, restored, missing (blocked_by_guardrail is a decision status; use decision_status)`.
- Invalid HTTP parameters return HTTP 400 with the failing parameter:

  ```json
  {
    "error": "invalid_query",
    "detail": "must be one of: active, quarantined, restored, missing (blocked_by_guardrail is a decision status; use decision_status)",
    "param": "status"
  }
  ```

- A missing inventory database is never created: the CLI exits 1 and
  `GET /api/find` returns HTTP 404 `database_not_found`. Protected/secret paths
  and `missing` rows are never returned; `NULL` hashes remain `null`. `POST
  /api/find` is not routed, and the console remains loopback-only (`127.0.0.1`).

---

## 6. Recommended live-drive onboarding

Do this one volume at a time, starting with a non-system drive that holds copies,
not the only copy of anything.

1. **Inventory a single explicit root.** `scan.roots` is empty by default and the
   scanner refuses to guess a volume. Prefer an external or archive drive:

   ```powershell
   py triage_cli.py scan --roots "D:\Archive"
   ```

   Progress/ETA lines (files, bytes, skipped, errors) are written to stderr; the final
   JSON summary goes to stdout. Confirm the summary shows the expected drive and file
   count. `C:` is excluded by `scan.exclude_drive_letters`. If a scan is interrupted, run
   the same command again to resume from its last committed SQLite checkpoint (or pass
   `--resume-run <id>` / `--fresh` to select or discard an interrupted run explicitly).

2. **Analyze deterministically.** Dedupe and hard rules only:

   ```powershell
   py triage_cli.py analyze
   ```

   Review the duplicate groups and ephemeral-cache decisions before spending LLM
   tokens.

3. **Triage with the LLM under Infisical** (optional):

   ```powershell
   infisical run --path=/ai-storage-triage -- py triage_cli.py triage
   ```

   Malformed or low-confidence verdicts land in `review` (fail closed) rather
   than `quarantine`.

4. **Start the console and review the queue.**

   ```powershell
   py triage_server.py --db .runtime/triage.sqlite3
   ```

   Filter to `review`, inspect evidence, use duplicate comparison cards, and
   override only what you have verified. Overrides never move files.

5. **Preview execution.** The default is a dry run; `preview` is the read-only
   grouped view:

   ```powershell
   py triage_cli.py preview --group-by folder --limit 25
   py triage_cli.py execute --limit 25
   ```

   Confirm every planned path is inside the intended drive and above the
   confidence gate, and review stale/already-applied/blocked buckets. Then apply,
   optionally binding to the preview snapshot. `--limit` and `--min-confidence`
   are part of the preview fingerprint, so use matching values:

   ```powershell
   py triage_cli.py execute --apply --limit 25
   py triage_cli.py execute --apply --preview-id <preview_id> --limit 25
   ```

   If `--preview-id` reports a stale preview, re-run `preview` (or dry-run
   `execute`) and review the changed items before applying again.

6. **Verify and roll back if needed.** In the console, open **Quarantine
   batches**, dry-run the restore, then restore the batch if anything looks
   wrong. The CLI equivalent is:

   ```powershell
   py triage_cli.py rollback --batch <id>          # preview
   py triage_cli.py rollback --batch <id> --apply  # restore
   ```

7. **Cooling-off.** Leave quarantined files in place for at least
   `quarantine.purge_after_days` (default 30). Purging remains an explicit,
   separate CLI decision:

   ```powershell
   py triage_cli.py purge-quarantine --batch <id> --older-than-days 30 --confirm
   py triage_cli.py purge-quarantine --batch <id> --older-than-days 30 --confirm --apply
   ```

   The first command previews; only the second deletes, and only for aged,
   `_QUARANTINE`-contained, deny-list-clean paths.

### Do not

- Bind the console to `0.0.0.0`, a LAN IP, or a hostname.
- Put it behind a reverse proxy or Cloudflare tunnel.
- Scan `C:\Windows`, `Program Files`, `ProgramData`, `AppData`, `.git`, `.ssh`,
  cloud-sync placeholders, or any volume you have not backed up.
- Drop tables or delete files by hand from `_QUARANTINE`.

---

## 7. Acceptance test run

```powershell
py -m unittest discover -s tests -q
py -m unittest tests.test_server -v
git diff --check
```

Expected: the full discovery suite is green (319 tests at time of writing; the count may
grow). The suite covers the console contract, including:

- loopback binding and rejection of `0.0.0.0` / `localhost` / LAN hosts;
- `Host` header rebinding rejection;
- missing and non-loopback `Origin` write rejection plus non-JSON POST refusal;
- static allow-list and traversal rejection;
- safe round-trip of `<img src=x onerror=alert(1)>.txt` and script-like reasons;
- summary math, queue pagination/filters, duplicate comparison payloads;
- read-only grouped preview buckets/groups and zero-write assertions;
- bulk pending-decision all-or-nothing validation, guardrail re-checks, audit
  fields, optional rule logging, and no file movement;
- stale bulk selection refusal after replacement and rescan, requiring fresh
  queue review and content-bound selection;
- stale preview fingerprint refusal and re-preview requirement;
- operator override persistence and `operator_rules.jsonl` logging;
- protected-path and already-applied override refusal;
- quarantine batch listing, dry-run, approval gate, batch restore;
- single-file restore;
- the full fixture workflow with an in-process LLM transport.

Phase 7 hardening regressions additionally cover durable journal ordering, stored-hash
and provenance validation, mounted-volume serial checks (including interrupted-scan
resume refusal after a drive swap under the same root), adjacent identity revalidation,
replacement-preserving purge, immutable confidence floors, ancestor-junction protection,
bounded per-directory streaming checkpoints, and scanner log redaction. The dedicated
`tests/test_adversarial.py` suite consolidates those deterministic synthetic checks:
malicious batch IDs/roots, source/destination/quarantine junctions, Windows short names,
ADS/reserved/device path forms, dry-run zero writes, last-copy and offline guards, AI-only
approval gates, crash/failure injection for move/rollback/purge, reconciliation conflicts,
rollback/purge hash mismatches, writer locking, rescan identity invalidation, volume serial
mismatches, verify-to-mutate replacement refusal, replacement-preserving purge, JSON/YAML/
token redaction and secret paths, LLM egress/redirect/oversize/prompt-injection controls,
skipped-root reconciliation, internal directory exclusions, safe scanner/dedupe/dossier
reads, policy extras at all boundaries, scan resume/streaming, and stale preview/bulk
selection bindings.

`git diff --check` is expected to report only Git's normal LF→CRLF notices, if
any; no whitespace errors.

---

## 8. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `database not found` | no scan yet, or wrong `--db` | run `py triage_cli.py scan --roots ...`; pass the correct path |
| `frontend index not found` | running from outside the repo or wrong `--frontend` | run from the repository root or point `--frontend` at `frontend/` |
| Port already in use | another process owns 8765 | `--port 0` or choose another port |
| `403 forbidden_host` | browsing via machine name or a proxy | use `http://127.0.0.1:<port>/` |
| `403 forbidden_origin` | a cross-origin page is posting | use the console page itself |
| `415 unsupported_media_type` | POST without JSON content type | send `Content-Type: application/json` |
| `400 approval_required` | rollback with `dry_run: false` but no `confirm` | add `"confirm": true` after reviewing the preview |
| Restore reports `blocked` | original path already exists | inspect the path; the engine never overwrites |
| Empty queue | no decisions for the selected filter | switch verdict to All or run `scan → analyze → triage` |
| Summary shows zero bytes | scan roots empty or all files protected | confirm `--roots` and the deny-list |
| Override returns `blocked_by_guardrail` | target is a protected/reparse/cloud path | leave it; the deny-list is immutable |
| Bulk override returns `not_pending` / `already_applied` | one selected ID is no longer pending | refresh the queue; bulk choices only apply to pending IDs |
| Bulk override returns `stale_selection` | file replaced/rescanned or decision changed since selection | refresh the queue, review the new content, and select it again |
| Scan resume refuses with mounted volume identity changed | drive letter now points at a different volume serial | verify the correct drive mounted, then start a fresh scan with `--fresh` / `resume=False` |
| `--preview-id` reports a stale preview | a previewed row or file changed after preview | re-run `preview`, review the changed items, and retry with the new ID |

---

## 9. Operational notes

- Phase 6 adds `triage_server.py`, `frontend/`, `tests/test_server.py`, and this guide.
- The console has no authentication because it is a single-user loopback tool.
  Any local process running as the same user can call the API. That trust boundary
  is intentional; do not expose the port.
- Runtime artifacts (`operator_rules.jsonl`, SQLite/WAL files, logs) live beside
  the database under `.runtime/` and remain gitignored.

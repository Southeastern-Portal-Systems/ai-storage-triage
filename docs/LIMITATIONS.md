# Scope and Limitations

This document records where the engine's guarantees intentionally stop. Read it
together with `README.md` (safety invariants) and `docs/ACCEPTANCE.md`
(operator-run onboarding) before a first live-drive session.

## Platform scope

- **Windows-first.** Windows 10/11 with the `py` launcher and Python 3.11+ is the
  supported target. Volume identity comes from `GetVolumeInformationW` (the
  mounted volume serial and label).
- **Linux read-only preview.** On Linux (Python 3.11+, `python3`, standard
  library only), only the read-only surface is supported: `scan`, `analyze`,
  `triage`, `preview`, `find`, `export-sidecar`, and the loopback review
  console. Mutation commands and console rollback endpoints refuse on POSIX; no
  quarantine moves, restores, or purges run on Linux in this release.
  `verify-quarantine-hashes` and `verify-quarantine-roots` also refuse on POSIX
  (including `--dry-run`), so the preview offers no quarantine audit or upgrade
  flow. Back up existing databases first; do not perform in-place migration or
  mutations on Linux. An existing database that is not already complete schema
  v5 is refused before any write with a clear error and exit code 1; existing
  schema-v5 databases are opened without a WAL upgrade or schema migration and
  can be inspected read-only with `preview`, `find`, `export-sidecar`, `batches`,
  or the console read routes. Use a fresh database under `.runtime/` for new
  `scan`/`analyze`/`triage` work. Run unprivileged with `umask 077`, and copy
  `config/triage.config.linux.example.json` to `config/triage.config.local.json`
  for POSIX roots and drive priority. `/`, tmpfs, and network mounts are not
  supported quarantine targets.
- **POSIX filename policy.** The current guardrail validator applies
  Windows-safe filename rules on every platform (fail closed). On Linux,
  otherwise valid names containing `:`, `\`, a trailing `.` or space, or a
  Windows reserved stem are rejected or skipped as invalid path form. This is a
  known preview limitation to be resolved in later Linux platform work.
- On non-Windows hosts, an unmounted drive, or any volume-info failure, the
  serial is reported as `NULL` ("unknown"). Scan resume, quarantine moves,
  rollback, and purge **fail closed** when they cannot prove the volume identity;
  they do not guess. See "start a fresh scan with `resume=False` after verifying
  the drive".
- Reparse points (junctions, symlinks, mount points) are detected with `lstat`
  and never followed. They are reported, not traversed, and cannot be moved or
  restored. Short names, alternate data streams, reserved/device names, and
  case-insensitive path variants are normalized and deny-listed rather than
  trusted.
- Hardlinks are counted once by `(st_dev, st_ino)` and are never treated as
  reclaimable duplicate copies.
- Network shares, cloud-sync roots, and filesystems that misreport serials,
  reparse attributes, or mtimes are outside the tested envelope. Cloud
  placeholders are treated as protected and are never dehydrated or moved.

## Test and CI scope

- **Synthetic-only CI.** The GitHub Actions workflow runs on `windows-latest`
  and executes `py -m compileall -q .` plus
  `py -m unittest discover -s tests -q`. Every test builds temporary fixture
  trees under the gitignored `.runtime/test-tmp/` and temporary or in-memory
  SQLite databases. No test scans `C:\`, `D:\`, or any real volume.
- **No live LLM calls in tests.** Triage tests use an in-process HTTP transport
  with recorded responses. No test contacts Ollama, LM Studio, llama.cpp, a
  hosted API, or any other network endpoint, and no test needs an Infisical
  session or a real API key.
- **No live-drive onboarding in automation.** Real-volume onboarding is
  operator-run and documented in `docs/ACCEPTANCE.md`. A green suite proves the
  safety logic, not that a particular drive is a good cleanup candidate.
- **Linux preview verification is a focused native-Linux smoke run.** CI remains
  `windows-latest`. The Linux preview is checked with `python3 -m compileall`,
  focused hermetic suites, and a synthetic read-only workflow; the full Linux
  suite and Windows+Ubuntu CI matrix are deferred.
- The loopback console is started on an ephemeral `127.0.0.1` port in tests; all
  requests stay on loopback.

## LLM scope

- The client speaks the OpenAI-compatible `/v1/chat/completions` shape.
  Malformed JSON, missing or unknown fields, unknown enums, and non-finite or
  out-of-range confidence fail closed to `review` at `0.0`; they are never
  trusted. A valid-looking verdict is still untrusted input.
- Remote HTTP is refused unless explicitly opted into; redirects are disabled
  and response bodies are bounded. A local model's factual accuracy, prompt
  injection resistance, and language quality are not guaranteed.
- Request and token budgets, a consecutive-failure circuit breaker, and prompt
  fingerprints are guardrails, not a promise that a model will finish a run.
- Dossiers read at most 512 bytes from `dossier.safe_extensions` only. There is
  no OCR, binary inspection, embedding index, or full-content analysis. `.env*`,
  keys, binaries, protected paths, reparse points, and cloud placeholders are
  never opened.

## Console scope

- The review console binds **only** to `127.0.0.1`; there is no `--host` option,
  no LAN binding, and no reverse-proxy or tunnel support. Do not expose it.
- There is no user authentication. Any local process or local user that can
  reach loopback can read the review queue. Run it on a single-operator machine.
- The console never moves, rolls back, purges, or deletes files. Overrides write
  pending operator decisions only; restores require a separate confirmed CLI or
  API call, and purge is CLI-only.

## Data and storage scope

- The inventory is a single-writer SQLite database (WAL mode). Concurrent
  mutating runs are refused by a writer lock. Hashing and moves are I/O-bound;
  very large trees take time and disk space.
- Quarantine is **not a backup**. Same-volume moves consume the same space;
  cross-volume fallback copies to a verified sibling before removing the source.
  Keep an independent backup before any first live run.
- Permanent deletion exists only in `purge-quarantine` and requires the aged
  cooling-off period, verified stored hashes and quarantine-root provenance,
  `--confirm`, and `--apply`. Automated code never deletes files.
- Runtime databases, logs, journals, and quarantine manifests belong in
  `.runtime/` (gitignored) or under `<drive>:\_QUARANTINE\`. Treat them as
  operational data, not source.

## Verifying the claims

```powershell
py -m compileall -q .
py -m unittest discover -s tests -q
py -m unittest tests.test_adversarial tests.test_stress_release -v
git diff --check
```

If a documented guarantee does not hold, report it per `SECURITY.md` rather
than weakening a guardrail to make a test pass.

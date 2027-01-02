# Release Notes - Linux Read-Only Preview v0.2.1

> **Release:** `v0.2.1`
> **Linux archive:** `ai-storage-triage-v0.2.1-linux.tar.gz`
> **SHA-256:** recorded in `SHA256SUMS.txt` and on the published release page
>
> Existing Windows and preview assets, including `ai-storage-triage-v0.1.1.zip`
> and their `SHA256SUMS.txt` lines, are unchanged.

## Release summary

This preview adds a **read-only Linux** surface for the AI Storage Hygiene &
Semantic Triage Engine. Operators can inventory POSIX roots, run deterministic
dedupe and rules, optionally run LLM triage, review grouped cleanup previews,
search metadata, export the `triage-sidecar/1` JSON artifact, and use the
loopback-only review console.

Filesystem mutation and quarantine maintenance are intentionally disabled on
Linux in this release. Quarantine moves, rollback, purge, hash/root verification
and upgrades (`verify-quarantine-hashes`, `verify-quarantine-roots`), and journal
reconciliation require later executor/placement/mount-safety work and are not
part of this preview. There is no quarantine audit flow on Linux.

## Included commands

- `python3 triage_cli.py scan`
- `python3 triage_cli.py analyze`
- `python3 triage_cli.py triage` (Infisical- or environment-injected secrets only)
- `python3 triage_cli.py preview`
- `python3 triage_cli.py find`
- `python3 triage_cli.py export-sidecar`
- `python3 triage_cli.py batches`
- `python3 triage_server.py` (loopback `127.0.0.1` console; read/preview routes
  and pending-decision overrides)

## Refused on Linux

The following CLI commands refuse before reading config or opening the database:

- `execute` (both dry-run and `--apply`)
- `rollback` (both preview and `--apply`)
- `purge-quarantine`
- `verify-quarantine-hashes` (including dry-run)
- `verify-quarantine-roots` (including dry-run)
- `reconcile`

On Windows those two verification commands are quarantine-maintenance checks:
dry-run inspects metadata and hashes, while `--apply` can write baseline hashes
or root provenance. Neither command runs in this Linux preview, even as a
read-only dry-run, so do not expect a full quarantine audit or upgrade flow.

The console rollback endpoints
(`POST /api/quarantine/batches/<id>/rollback` and
`POST /api/quarantine/actions/<id>/rollback`) return HTTP `403` with
`{"error": "mutation_disabled"}` on POSIX. Direct mutation calls into the
executor API also fail closed on POSIX.

## Requirements and quickstart

- Linux, Python 3.11+, standard library only, unprivileged user.
- Entrypoints are plain scripts; invoke them with `python3` (no executable bit
  or shebang is required).
- Run from the extracted archive root with a private umask:

```bash
umask 077
python3 -m compileall -q .
cp config/triage.config.linux.example.json config/triage.config.local.json
# Edit config/triage.config.local.json for POSIX roots and drive_priority.
# The base config auto-loads its sibling .local.json overlay; pass the base
# config to --config, not the overlay itself.
python3 triage_cli.py scan --config config/triage.config.json \
  --roots /srv/archive --fresh --no-progress
python3 triage_cli.py analyze --config config/triage.config.json
python3 triage_cli.py preview --config config/triage.config.json \
  --group-by folder --limit 25
python3 triage_cli.py find --config config/triage.config.json \
  --q report --page-size 25
python3 triage_cli.py export-sidecar --config config/triage.config.json \
  --output .runtime/triage-sidecar.json
python3 triage_server.py --config config/triage.config.json \
  --db .runtime/triage.sqlite3 --port 8765
```

Back up existing databases first; do not perform in-place migration or
mutations on Linux. Existing complete schema-v5 databases are opened without a
WAL upgrade or schema initialization: back up the database, then inspect the
copy read-only with `preview`, `find`, `export-sidecar`, `batches`, or the
loopback console read routes. `scan` is not refused by the Linux preview guard
on an existing complete v5 database, but it writes inventory to that database;
use a fresh database under `.runtime/` for new `scan`/`analyze`/`triage` work.
Any existing database that is not already complete schema v5 is refused before
any write with a clear error and exit code 1; pre-v5 and Windows schema
migration approval remains a separate decision. Secret values come from
Infisical or an explicitly injected process environment; `.env*` files are
never read or opened. The sidecar writer creates a new output file only, with
mode `0600` and LF newlines.

## Known limitations

- **Read-only only.** No Linux quarantine, rollback, purge, or journal
  reconciliation. `/`, tmpfs, and network mounts are not supported quarantine
  targets.
- **POSIX filename policy.** The current guardrail validator applies
  Windows-safe filename rules on Linux: names containing `:`, `\`, a trailing
  `.` or space, or Windows reserved stems are rejected/skipped as invalid path
  form (fail closed).
- **Config defaults.** `config/triage.config.json` keeps Windows drive-priority
  patterns and `exclude_drive_letters: ["C"]`; copy the POSIX overlay shown
  above to `config/triage.config.local.json`. It is auto-loaded as the sibling
  overlay when the base config is passed to `--config`, not passed as `--config`
  itself.
- **Existing databases and schema v5.** The preview expects the v5 inventory
  schema. Back up existing databases first; do not perform in-place migration
  or mutations on Linux. Opening an existing database that is not already
  complete schema v5 fails closed before any WAL upgrade, migration write, or
  pre-v5 backup rewrite. Existing complete schema-v5 databases are opened
  without a WAL upgrade or schema initialization; inspect a backed-up copy with
  `preview`, `find`, `export-sidecar`, `batches`, or the loopback console read
  routes. `scan`, `analyze`, and `triage` are not refused on an existing v5
  database by the preview guard, but they write to it; use a fresh database
  under `.runtime/` for that work. Pre-v5 or Windows databases require separate
  migration/backup approval before any in-place upgrade.
- **CI.** The GitHub Actions workflow remains `windows-latest`; Linux preview
  checks are a native-Linux operator smoke run, not full-suite promotion.
- **Loopback console.** No authentication and no `--host` option; do not expose
  it through a reverse proxy or tunnel.

## Asset naming

The Linux build is published as a separate release asset:

```text
ai-storage-triage-v0.2.1-linux.tar.gz
```

Download link:

```text
https://github.com/Southeastern-Portal-Systems/ai-storage-triage/releases/download/v0.2.1/ai-storage-triage-v0.2.1-linux.tar.gz
```

The archive should contain the runtime `triage_*.py` modules, `frontend/`,
`config/triage.config.json`, `config/triage.config.linux.example.json`, `docs/`,
`README.md`, and `LICENSE`. Do not bundle `.runtime/`, `data/`, `keys/`,
databases, logs, or `.env*` files.

## SHA256SUMS entry

The manifest records one lowercase 64-character SHA-256 digest, two spaces,
then the asset filename (the same format `sha256sum -c` expects). The exact
digest for `ai-storage-triage-v0.2.1-linux.tar.gz` is published in
`SHA256SUMS.txt` and on the release page; it is not embedded in the archive
because that would change the archive's own hash.

The existing Windows asset line (`ai-storage-triage-v0.1.1.zip`) and the
existing preview line (`ai-storage-triage-v0.2.0-linux-preview.1-linux.tar.gz`)
are preserved unchanged. Verify the downloaded archive before extracting:

```bash
grep ' ai-storage-triage-v0.2.1-linux.tar.gz$' SHA256SUMS.txt | sha256sum -c -
tar -xzf ai-storage-triage-v0.2.1-linux.tar.gz
```

## Verification checklist before publishing

- [ ] Asset built from a deliberate release commit/tag, not a mid-remediation
      branch.
- [ ] Native Linux smoke: `python3 -m compileall -q .`, focused hermetic
      suites, and synthetic read-only workflow under `.runtime/`.
- [ ] Linux mutation refusal confirmed for every listed CLI command and both
      console rollback endpoints.
- [ ] POSIX overlay example loads and `export-sidecar` output is mode `0600`.
- [ ] `SHA256SUMS.txt` line matches the published Linux archive and existing
      Windows lines are unchanged.

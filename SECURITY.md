# Security Policy

## Supported versions

Security fixes land on `main` and in the latest `0.1.x` release line. Older
snapshots are not maintained.

## Reporting a vulnerability

**Do not open a public issue for a security problem.** Use GitHub's private
vulnerability reporting for this repository:

<https://github.com/Southeastern-Portal-Systems/ai-storage-triage/security/advisories/new>

Include, when possible:

- the affected version, commit, or release archive plus its verified SHA-256;
- Windows version/build and `py -V` output;
- a minimal reproduction built from synthetic files (temporary directories,
  placeholder names such as `placeholder-not-a-secret`, and temp SQLite);
- the exact command or console request, and the observed versus expected result;
- redacted logs or JSON. Never include API keys, `.env` contents, private keys,
  or full personal paths.

We aim to acknowledge a report within a few business days and to coordinate a
fix and disclosure timeline with the reporter. This is a volunteer project with
no paid SLA.

## In scope

- Hard deny-list, reparse-point, or cloud-placeholder bypasses that let the
  scanner, dossier builder, executor, rollback, or purge read or move a
  protected path.
- Quarantine move, rollback, or purge integrity failures: wrong source or
  destination, overwrite of an existing file, duplicate inventory rows,
  unverified cross-volume copies, deletion without `confirm` and apply, or
  confidence-gate bypass below `0.90`.
- Journal, writer-lock, mounted-volume-serial, or content-identity checks that
  can be bypassed to approve stale or substituted content.
- Review-console boundary failures: non-loopback binding, `Host`/`Origin`
  rebinding, CSRF-style writes, CSP or static-file allow-list bypass, markup
  injection through filenames or LLM text, or console endpoints that move,
  purge, or delete files.
- Secret disclosure into dossiers, prompts, request logs, SQLite rows, API
  responses, CLI errors, or the frontend — including reading `.env*` files.
- Config or local-overlay validation flaws that allow plaintext secrets or
  override security-sensitive policy.

## Out of scope

- The documented platform and test boundaries in `docs/LIMITATIONS.md`
  (Windows-first behavior, synthetic-only CI, no live LLM calls in tests).
- LLM verdict quality, hallucination, or a model that returns a bad but
  schema-valid verdict. Such verdicts stay below or behind the human approval
  gate; report product issues instead.
- Anything that requires the operator to have already run `--apply`,
  `--confirm`, or `--fresh`, physical access, or direct tampering with the SQLite
  database or the quarantine folder outside the tool.
- Denial of service from scanning an intentionally enormous local tree on a
  machine you control.

## Safety baseline

The invariants that reports are measured against are summarized in `README.md`
(**Safety invariants**) and `AGENTS.md` (**Non-Negotiable Safety Rules**).
`docs/LIMITATIONS.md` lists where those guarantees intentionally stop.

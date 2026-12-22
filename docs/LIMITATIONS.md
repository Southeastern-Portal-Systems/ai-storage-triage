# Scope and Known Limitations

This page states what the project does not claim to do, what to keep in mind before a
live run, and which improvements are intentionally left for later.

## Platform and deployment

- **Windows 10/11 only.** Filesystem behavior, volume identity, reparse-point handling,
  and the operator workflow target Windows. Other platforms are not supported.
- **Python 3.11+ standard library only.** There is no packaged installer, service,
  tray application, or dependency bundle. Run commands from the repository root with the
  `py` launcher.
- **Operator-run CLI plus local browser console.** This is not a background daemon or a
  multi-user server. The console binds only to `127.0.0.1` and has no authentication;
  its trust boundary is the local Windows user account. Never expose it through a proxy,
  tunnel, or non-loopback bind.
- **Backups are still required.** Quarantine and rollback reduce risk; they are not a
  backup strategy. Start with a backed-up, non-system volume and keep it quiescent during
  mutation runs.
- **No live-drive automation in tests.** The automated suite uses synthetic fixtures
  only. Live-drive acceptance and onboarding remain manual operator activities documented
  in `docs/ACCEPTANCE.md`.

## Operational scope

- Semantic triage is optional. When enabled it requires an OpenAI-compatible
  `/v1/chat/completions` endpoint and credentials injected through Infisical (or an
  explicitly injected process environment); `.env` files are neither read nor supported.
- Local models can be slow, inconsistent, or unavailable. Model output is treated as
  advisory and fails closed to `review`; the deterministic dedupe/rules pass still works
  without any model.
- The engine does not classify file contents beyond bounded, redacted dossier snippets and
  deterministic metadata rules. It is not an OCR, media-analysis, or malware-scanning
  system.
- Automated code never permanently deletes files. Quarantine purge is the sole deletion
  path and is intentionally narrow, CLI-only in the UI, aged, confirmed, and hash/provenance
  verified.
- Volume serial matching assumes stable Windows volume identity. Keep the source drive
  mounted and avoid changing files through other tools while scan, execute, rollback, or
  purge operations are running. An interrupted scan resumes only when every root's mounted
  volume serial still matches its checkpoint; otherwise the scanner refuses to resume and
  requires a fresh scan after verifying the drive.
- Previews and bulk approval are snapshots of reviewed content. If files or decisions
  change after review, refresh the preview or queue and review again; stale previews and
  selections are intentionally refused.

## Known security notes and residual risks

- **Metadata-only binding when a full hash is unavailable.** Approval decisions bind to
  content identity and are revalidated before mutation. For inventory rows whose
  `full_hash` is `NULL`, the available content-identity metadata is used rather than a
  verified full-content hash. Review the dry-run plan and keep backups before applying
  quarantine to such candidates.
- **Narrow path-call race window.** Filesystem operations are path-based. The executor
  revalidates guardrails, identity, and mounted-volume serial immediately before each
  operation and records durable journal intent, but a separate process changing the same
  tree in the tiny interval between final validation and the OS call cannot be eliminated
  by a user-space path check. Do not mutate the same directory tree concurrently, and use
  the journal reconciliation path if an operation is interrupted.
- **Legacy quarantine rows need explicit verification.** Rows created before stored
  hashes/provenance existed must be explicitly verified and upgraded before rollback or
  purge; the engine refuses to guess missing evidence.
- **Single-user local console.** There are no accounts, roles, or remote-access controls.
  Any local process running as your Windows user can call the loopback API. That is
  intentional for a local tool, not a defense against a compromised local account.
- **Synthetic fixture strings can trigger secret scanners.** The test suite deliberately
  contains clearly synthetic credential-shaped strings to verify redaction. Review any
  scanner findings against the test files before treating them as real credentials.

## Planned improvements

Bounded-memory resumable scanning, grouped cleanup previews, and content-bound bulk pending
approval shipped after `v0.1.0`. The remaining planned improvement is not a missing safety
control:

- A consolidated adversarial regression suite alongside the existing focused tests.

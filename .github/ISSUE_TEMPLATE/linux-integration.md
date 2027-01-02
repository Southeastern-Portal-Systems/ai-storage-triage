---
name: Linux integration contribution
about: Propose or claim read-only Linux integration work on fix/phase7-hardening
title: "[linux-integration] "
---

## Track
- [ ] Native Linux smoke run (Python 3.11+, `umask 077`, fresh `.runtime/` DB)
- [ ] POSIX filename-validation policy review
- [ ] Other read-only Linux integration:

## Proposal
What will you test or change, and what evidence will you attach?

## Environment
- Linux distro / kernel:
- `python3 --version`:
- Filesystem:
- Branch/commit based on `fix/phase7-hardening`:

## Guardrail checklist
- [ ] I will branch new work from `fix/phase7-hardening`; `v0.2.1` (pre-release) remains frozen and `main` is untouched.
- [ ] I will preserve the read-only Linux contract: `execute`, `rollback`, `purge-quarantine`, `verify-quarantine-hashes`, `verify-quarantine-roots`, and `reconcile` remain refused; console rollback endpoints remain HTTP `403` with `{"error": "mutation_disabled"}` until M3 executor/mount-safety work is approved.
- [ ] I will preserve the existing-DB guard: non-v5 or incomplete v5 DBs refuse before writes; existing complete v5 DBs open without WAL upgrade or schema initialization; fresh DBs go under `.runtime/`.
- [ ] I will use a fresh DB for `scan`/`analyze`/`triage`; running them on an existing v5 DB is not refused by the preview guard, but it writes to that DB.
- [ ] I will pass the base config explicitly (`--config config/triage.config.json`); `config/triage.config.local.json` is its auto-loaded sibling overlay, not a standalone config.
- [ ] I will not modify `SHA256SUMS.txt` entries for existing published releases (`v0.1.1`, `v0.2.0-linux-preview.1`, `v0.2.1`).
- [ ] I will use synthetic or non-sensitive data and will not commit secrets, `.env*` files, databases, or `.runtime/` artifacts.

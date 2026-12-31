"""Command-line entry point for the AI storage triage engine.

Commands:

* ``scan`` — read-only multi-drive inventory into SQLite.
* ``analyze`` — deterministic duplicate grouping and canonical/ephemeral rules.
* ``triage`` — semantic LLM verdicts (requires Infisical-injected environment).
* ``execute`` — move high-confidence quarantine decisions (dry run by default).
* ``rollback`` — restore one batch or one original path.
* ``purge-quarantine`` — approval-gated permanent deletion of aged quarantine files.
* ``verify-quarantine-hashes`` — baseline-hash legacy quarantined rows under lock.
* ``verify-quarantine-roots`` — verify or upgrade legacy quarantine root provenance.
* ``reconcile`` — classify interrupted quarantine journal intents.
* ``batches`` — read-only quarantine batch summary.
* ``find`` — read-only metadata search over the inventory (zero writes).
* ``export-sidecar`` — read-only derived-artifact JSON export. SQLite may create
  transient ``-wal``/``-shm`` read scaffolding, and ``--output`` optionally
  creates a new file, but no inventory, decision, or quarantine row is written.

On Linux this release is a read-only preview: mutation commands refuse before
reading config or opening the database.

Secrets are never read from files.  Run the LLM commands under
``infisical run --path=/ai-storage-triage -- py triage_cli.py triage`` (or inject
the same variables explicitly) so ``llm.base_url_env`` and the referenced API key
are present in the process environment.  ``.env`` files are never opened; paths
must be passed as arguments and are never guessed.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import triage_dedupe as dedupe
import triage_executor as executor
import triage_guardrails as guardrails
import triage_linux_preview as linux_preview
import triage_lookup as lookup
import triage_preview as preview
import triage_rules as rules
import triage_scanner as scanner
import triage_schema as schema
import triage_sidecar as sidecar
import triage_sidecar_output as sidecar_output

REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_CONFIG = REPO_ROOT / "config" / "triage.config.json"

_FIND_QUERY_PARAMS: tuple[str, ...] = (
    "q",
    "extension",
    "min_size",
    "max_size",
    "min_age_days",
    "max_age_days",
    "stale_days",
    "drive",
    "status",
    "verdict",
    "category",
    "decision_status",
    "min_confidence",
    "max_confidence",
    "duplicate_only",
    "canonical_only",
    "sort",
    "order",
    "page",
    "page_size",
)


class _RedactingArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that redacts credential-shaped diagnostics."""

    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        safe = lookup.redact_text(str(message))
        self.exit(2, f"{self.prog}: error: {safe}\n")


def _common_parser() -> argparse.ArgumentParser:
    parser = _RedactingArgumentParser(add_help=False)
    parser.add_argument(
        "--config",
        default=str(DEFAULT_CONFIG),
        help="path to triage.config.json (references only; never a .env file)",
    )
    parser.add_argument(
        "--db",
        default=None,
        help="SQLite database path (default: artifacts.database from config)",
    )
    return parser


def _load_config(args: argparse.Namespace) -> dict[str, Any]:
    name = Path(args.config).name.casefold()
    if name == ".env" or name.startswith(".env."):
        raise ValueError(
            "refusing to read a .env file; pass config/triage.config.json and "
            "inject secrets with Infisical"
        )
    return guardrails.load_config(args.config)


def _resolve_db(args: argparse.Namespace, config: dict[str, Any]) -> str:
    if args.db:
        return str(Path(args.db).expanduser())
    artifacts = config.get("artifacts")
    if not isinstance(artifacts, dict) or not isinstance(artifacts.get("database"), str):
        raise ValueError("config.artifacts.database is required when --db is omitted")
    database = Path(artifacts["database"]).expanduser()
    return str(database if database.is_absolute() else REPO_ROOT / database)


def _move_flags(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--dry-run",
        dest="dry_run",
        action="store_true",
        help="report what would happen without moving files (default)",
    )
    group.add_argument(
        "--apply",
        dest="dry_run",
        action="store_false",
        help="perform filesystem changes",
    )
    parser.set_defaults(dry_run=True)


def _print(payload: Any) -> None:
    print(
        json.dumps(
            lookup.redact_payload(payload), indent=2, ensure_ascii=True
        )
    )


class _ScanProgressPrinter:
    """Throttled one-line scan progress/ETA reporter for stderr."""

    def __init__(self, stream: Any, *, min_interval: float = 1.0) -> None:
        self.stream = stream
        self.min_interval = min_interval
        self._last_emit: float | None = None

    def __call__(self, progress: scanner.ScanProgress) -> None:
        now = time.monotonic()
        is_final = progress.status == "completed"
        if (
            not is_final
            and self._last_emit is not None
            and now - self._last_emit < self.min_interval
        ):
            return
        self._last_emit = now
        skipped = (
            progress.skipped_protected
            + progress.skipped_reparse
            + progress.skipped_roots
        )
        eta = (
            "unknown"
            if progress.eta_seconds is None
            else f"{progress.eta_seconds:.1f}s"
        )
        print(
            f"scan progress: status={progress.status} files={progress.files_scanned} "
            f"bytes={progress.bytes_scanned} skipped={skipped} "
            f"errors={progress.errors} elapsed={progress.elapsed_seconds:.1f}s "
            f"eta={eta}",
            file=self.stream,
        )


def _infisical_hint() -> None:
    print(
        "hint: LLM commands require Infisical-injected environment variables; "
        "run under 'infisical run --path=/ai-storage-triage -- ...'. "
        "No .env file is read.",
        file=sys.stderr,
    )


def build_parser() -> argparse.ArgumentParser:
    common = _common_parser()
    parser = _RedactingArgumentParser(
        prog="triage",
        description="AI storage hygiene & semantic triage engine",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", parents=[common], help="inventory drives")
    scan.add_argument(
        "--roots",
        nargs="*",
        default=None,
        help="explicit roots to scan (default: config scan.roots; empty refuses to run)",
    )
    scan_mode = scan.add_mutually_exclusive_group()
    scan_mode.add_argument(
        "--resume-run",
        type=int,
        default=None,
        help="resume a specific interrupted scan run from its last checkpoint",
    )
    scan_mode.add_argument(
        "--fresh",
        action="store_true",
        help="ignore interrupted checkpoints for these roots and start a new run",
    )
    scan.add_argument(
        "--no-progress",
        action="store_true",
        help="disable progress/ETA lines on stderr",
    )

    subparsers.add_parser(
        "analyze", parents=[common], help="dedupe and deterministic rules"
    )

    subparsers.add_parser(
        "triage", parents=[common], help="semantic LLM verdicts (Infisical env)"
    )

    execute = subparsers.add_parser(
        "execute", parents=[common], help="move high-confidence quarantine items"
    )
    _move_flags(execute)
    execute.add_argument(
        "--min-confidence",
        type=float,
        default=None,
        help=(
            "confidence gate (default: llm.quarantine_min_confidence; "
            "cannot be below 0.90)"
        ),
    )
    execute.add_argument("--batch-id", default=None, help="override batch id")
    execute.add_argument(
        "--drive-root",
        default=None,
        help="base for relative-path preservation (tests use a synthetic drive)",
    )
    execute.add_argument(
        "--quarantine-root",
        default=None,
        help="must equal <drive-root>/_QUARANTINE (requires --drive-root)",
    )
    execute.add_argument("--limit", type=int, default=None, help="maximum items")
    execute.add_argument(
        "--preview-id",
        default=None,
        help=(
            "require this preview fingerprint before --apply mutates anything; "
            "if previewed items changed, re-run preview and retry"
        ),
    )

    preview_parser = subparsers.add_parser(
        "preview",
        parents=[common],
        help="read-only grouped dry-run cleanup preview (zero writes)",
    )
    preview_parser.add_argument(
        "--min-confidence",
        type=float,
        default=None,
        help=(
            "confidence gate (default: llm.quarantine_min_confidence; "
            "cannot be below 0.90)"
        ),
    )
    preview_parser.add_argument(
        "--drive-root",
        default=None,
        help="base for relative-path preservation (tests use a synthetic drive)",
    )
    preview_parser.add_argument(
        "--quarantine-root",
        default=None,
        help="must equal <drive-root>/_QUARANTINE (requires --drive-root)",
    )
    preview_parser.add_argument("--limit", type=int, default=None, help="maximum items")
    preview_parser.add_argument(
        "--group-by",
        choices=("all",) + preview.GROUP_DIMENSIONS,
        default="all",
        help="grouping view to include (default: all)",
    )

    rollback = subparsers.add_parser(
        "rollback", parents=[common], help="restore quarantined files"
    )
    _move_flags(rollback)
    target = rollback.add_mutually_exclusive_group(required=True)
    target.add_argument("--batch", default=None, help="quarantine batch id")
    target.add_argument("--path", default=None, help="exact original path")

    purge = subparsers.add_parser(
        "purge-quarantine",
        parents=[common],
        help="approval-gated permanent deletion of aged quarantine files",
    )
    _move_flags(purge)
    purge.add_argument("--batch", default=None, help="limit to one batch id")
    purge.add_argument(
        "--older-than-days",
        type=float,
        default=None,
        help="cooling-off period (default: quarantine.purge_after_days)",
    )
    purge.add_argument(
        "--confirm",
        action="store_true",
        help="operator approval; permanent deletion also requires --apply",
    )

    verify_hashes = subparsers.add_parser(
        "verify-quarantine-hashes",
        parents=[common],
        help="verify quarantined files and baseline-hash legacy NULL rows",
    )
    _move_flags(verify_hashes)
    verify_hashes.add_argument(
        "--batch", default=None, help="limit to one batch id"
    )

    verify_roots = subparsers.add_parser(
        "verify-quarantine-roots",
        parents=[common],
        help="verify trusted quarantine root provenance and upgrade legacy rows",
    )
    _move_flags(verify_roots)
    verify_roots.add_argument(
        "--batch", default=None, help="limit to one batch id"
    )
    verify_roots.add_argument(
        "--drive-root",
        default=None,
        help="trusted canonical drive root for upgrading legacy rows",
    )

    subparsers.add_parser(
        "reconcile",
        parents=[common],
        help="classify and finalize interrupted quarantine journal intents",
    )

    subparsers.add_parser(
        "batches", parents=[common], help="list quarantine batches (read-only)"
    )

    find = subparsers.add_parser(
        "find",
        parents=[common],
        help="read-only metadata search over the inventory (zero writes)",
    )
    find.add_argument("--q", default=None, help="filename/path substring")
    find.add_argument(
        "--extension",
        default=None,
        help="file extension such as pdf or .pdf",
    )
    find.add_argument("--min-size", default=None, help="minimum size in bytes")
    find.add_argument("--max-size", default=None, help="maximum size in bytes")
    find.add_argument("--min-age-days", default=None, help="minimum age in days")
    find.add_argument("--max-age-days", default=None, help="maximum age in days")
    find.add_argument(
        "--stale-days",
        default=None,
        help="additional minimum age in days",
    )
    find.add_argument(
        "--drive",
        default=None,
        help="drive letter or volume label",
    )
    find.add_argument(
        "--status",
        default=None,
        help="active|quarantined|restored|missing (default: active)",
    )
    find.add_argument(
        "--verdict",
        default=None,
        help="keep|quarantine|review|unassigned",
    )
    find.add_argument(
        "--category",
        default=None,
        help="decision category or 'uncategorized'",
    )
    find.add_argument(
        "--decision-status",
        default=None,
        help="pending|applied|blocked_by_guardrail|dismissed",
    )
    find.add_argument(
        "--min-confidence",
        default=None,
        help="minimum decision confidence (0.0-1.0)",
    )
    find.add_argument(
        "--max-confidence",
        default=None,
        help="maximum decision confidence (0.0-1.0)",
    )
    find.add_argument(
        "--duplicate-only",
        action="store_true",
        default=None,
        help="only files in a duplicate group",
    )
    find.add_argument(
        "--canonical-only",
        action="store_true",
        default=None,
        help="only canonical keep files in a duplicate group",
    )
    find.add_argument(
        "--sort",
        default=None,
        help="path|name|size|mtime|confidence (default: path)",
    )
    find.add_argument(
        "--order",
        default=None,
        help="asc|desc (default: asc)",
    )
    find.add_argument(
        "--page",
        default=None,
        help="1-based page number (default: 1)",
    )
    find.add_argument(
        "--page-size",
        default=None,
        help="items per page 1-200 (default: 50)",
    )
    find.add_argument(
        "--stale-after-days",
        default=None,
        help="freshness threshold in days (default: 7.0)",
    )

    sidecar.add_cli_arguments(subparsers, common)
    return parser


def _run_scan(args: argparse.Namespace, config: dict[str, Any]) -> int:
    progress = None if args.no_progress else _ScanProgressPrinter(sys.stderr)
    stats = scanner.scan_configured(
        args.config,
        roots=args.roots if args.roots else None,
        database_path=_resolve_db(args, config),
        resume=not bool(args.fresh),
        resume_run_id=args.resume_run,
        progress_callback=progress,
    )
    _print(stats.as_dict())
    return 0


def _run_analyze(args: argparse.Namespace, config: dict[str, Any]) -> int:
    database = _resolve_db(args, config)
    dedupe_stats = dedupe.dedupe_configured(database, args.config)
    connection = schema.connect_database(database)
    try:
        rule_stats = rules.apply_rules(
            connection, settings=rules.load_rule_settings(args.config)
        )
    finally:
        connection.close()
    _print(
        {
            "dedupe": dedupe_stats.as_dict(),
            "rules": rule_stats.as_dict(),
        }
    )
    return 0


def _run_triage(args: argparse.Namespace, config: dict[str, Any]) -> int:
    import triage_llm as llm

    try:
        settings = llm.load_llm_settings(config=config)
    except llm.LlmConfigError:
        _infisical_hint()
        raise
    print(
        json.dumps({"llm_egress": settings.egress_preview()}, sort_keys=True),
        file=sys.stderr,
    )
    connection = schema.connect_database(_resolve_db(args, config))
    try:
        result = llm.triage_from_config(
            connection, config=config, settings=settings
        )
    finally:
        connection.close()
    _print(
        {
            "batches_total": result.batches_total,
            "batches_completed": result.batches_completed,
            "batches_skipped": result.batches_skipped,
            "batches_failed": result.batches_failed,
            "decisions_written": result.decisions_written,
            "decisions_skipped": result.decisions_skipped,
            "unresolved_targets": result.unresolved_targets,
            "requests_used": result.requests_used,
            "tokens_used": result.tokens_used,
            "stopped_reason": result.stopped_reason,
            "egress": result.egress,
        }
    )
    return 0


def _resolve_min_confidence(args: argparse.Namespace, config: dict[str, Any]) -> float:
    minimum = args.min_confidence
    if minimum is None:
        llm_config = config.get("llm")
        minimum = (
            llm_config.get("quarantine_min_confidence", executor.DEFAULT_MIN_CONFIDENCE)
            if isinstance(llm_config, dict)
            else executor.DEFAULT_MIN_CONFIDENCE
        )
    return guardrails.validate_quarantine_min_confidence(
        minimum, label="min_confidence"
    )


def _run_execute(args: argparse.Namespace, config: dict[str, Any]) -> int:
    minimum = _resolve_min_confidence(args, config)
    if args.batch_id is not None:
        executor.validate_batch_id(args.batch_id)
    executor.validate_quarantine_root(args.drive_root, args.quarantine_root)
    if args.preview_id is not None and not isinstance(args.preview_id, str):
        raise ValueError("preview id must be text")
    if args.preview_id is not None and bool(args.dry_run):
        raise ValueError("--preview-id is only used with --apply")
    policy = guardrails.policy_from_config(config)
    connection = schema.connect_database(_resolve_db(args, config))
    try:
        result = executor.execute_quarantine(
            connection,
            min_confidence=minimum,
            dry_run=bool(args.dry_run),
            batch_id=args.batch_id,
            drive_root=args.drive_root,
            quarantine_root=args.quarantine_root,
            policy=policy,
            limit=args.limit,
            expected_preview_id=args.preview_id,
        )
        payload = result.as_dict()
        if result.dry_run:
            grouped = preview.build_cleanup_preview(
                connection,
                min_confidence=minimum,
                drive_root=args.drive_root,
                quarantine_root=args.quarantine_root,
                policy=policy,
                limit=args.limit,
                dry_result=result,
            )
            payload["preview_id"] = grouped["preview_id"]
            payload["buckets"] = grouped["buckets"]
            payload["groups"] = grouped["groups"]
    finally:
        connection.close()
    _print(payload)
    if not result.dry_run and (result.blocked or result.failed):
        print(
            "one or more execute items were blocked or failed; re-preview and "
            "review before retrying",
            file=sys.stderr,
        )
        return 1
    return 0


def _run_preview(args: argparse.Namespace, config: dict[str, Any]) -> int:
    minimum = _resolve_min_confidence(args, config)
    executor.validate_quarantine_root(args.drive_root, args.quarantine_root)
    policy = guardrails.policy_from_config(config)
    connection = schema.connect_readonly_database(_resolve_db(args, config))
    try:
        schema.verify_schema(connection)
        payload = preview.build_cleanup_preview(
            connection,
            min_confidence=minimum,
            drive_root=args.drive_root,
            quarantine_root=args.quarantine_root,
            policy=policy,
            limit=args.limit,
            group_by=args.group_by,
        )
    finally:
        connection.close()
    _print(payload)
    return 0


def _run_rollback(args: argparse.Namespace, config: dict[str, Any]) -> int:
    if args.batch is not None:
        executor.validate_batch_id(args.batch)
    policy = guardrails.policy_from_config(config)
    connection = schema.connect_database(_resolve_db(args, config))
    try:
        if args.batch is not None:
            result = executor.rollback_batch(
                connection, args.batch, dry_run=bool(args.dry_run), policy=policy
            )
        else:
            result = executor.rollback_path(
                connection, args.path, dry_run=bool(args.dry_run), policy=policy
            )
    finally:
        connection.close()
    _print(result.as_dict())
    if result.blocked or result.failed:
        print(
            "one or more rollback items were blocked or failed; review before retrying",
            file=sys.stderr,
        )
        return 1
    return 0


def _run_purge(args: argparse.Namespace, config: dict[str, Any]) -> int:
    days = args.older_than_days
    if days is None:
        quarantine = config.get("quarantine")
        days = (
            quarantine.get("purge_after_days", executor.DEFAULT_PURGE_AFTER_DAYS)
            if isinstance(quarantine, dict)
            else executor.DEFAULT_PURGE_AFTER_DAYS
        )
    if args.batch is not None:
        executor.validate_batch_id(args.batch)
    policy = guardrails.policy_from_config(config)
    connection = schema.connect_database(_resolve_db(args, config))
    try:
        result = executor.purge_quarantine(
            connection,
            batch_id=args.batch,
            older_than_days=float(days),
            confirm=bool(args.confirm),
            dry_run=bool(args.dry_run),
            policy=policy,
        )
    finally:
        connection.close()
    _print(result.as_dict())
    if result.approval_required:
        print(
            "purge was not executed: pass both --confirm and --apply after reviewing "
            "the preview",
            file=sys.stderr,
        )
        return 3
    if result.blocked or result.failed:
        print(
            "one or more purge items were blocked or failed; review before retrying",
            file=sys.stderr,
        )
        return 1
    return 0


def _run_verify_quarantine_hashes(
    args: argparse.Namespace, config: dict[str, Any]
) -> int:
    if args.batch is not None:
        executor.validate_batch_id(args.batch)
    policy = guardrails.policy_from_config(config)
    connection = schema.connect_database(_resolve_db(args, config))
    try:
        result = executor.verify_quarantine_hashes(
            connection,
            batch_id=args.batch,
            dry_run=bool(args.dry_run),
            policy=policy,
        )
    finally:
        connection.close()
    _print(result.as_dict())
    if result.blocked or result.failed or result.skipped:
        print(
            "one or more quarantined rows remain unverified or unreadable; "
            "review the listed items before rollback or purge",
            file=sys.stderr,
        )
        return 1
    return 0


def _run_verify_quarantine_roots(
    args: argparse.Namespace, config: dict[str, Any]
) -> int:
    if args.batch is not None:
        executor.validate_batch_id(args.batch)
    executor.validate_quarantine_root(args.drive_root, None)
    policy = guardrails.policy_from_config(config)
    connection = schema.connect_database(_resolve_db(args, config))
    try:
        result = executor.verify_quarantine_provenance(
            connection,
            batch_id=args.batch,
            drive_root=args.drive_root,
            dry_run=bool(args.dry_run),
            policy=policy,
        )
    finally:
        connection.close()
    _print(result.as_dict())
    if result.blocked or result.failed or result.skipped:
        print(
            "one or more quarantined rows lack verified trusted root provenance; "
            "review the listed items before rollback or purge",
            file=sys.stderr,
        )
        return 1
    return 0


def _run_reconcile(args: argparse.Namespace, config: dict[str, Any]) -> int:
    policy = guardrails.policy_from_config(config)
    connection = schema.connect_database(_resolve_db(args, config))
    try:
        result = executor.reconcile_quarantine_journal(
            connection, policy=policy
        )
    finally:
        connection.close()
    _print(result.as_dict())
    exit_code = 0
    if result.unwritten:
        held = ", ".join(
            f"journal_id {item.journal_id} ({item.conflict_state or 'held'})"
            for item in result.unwritten_items
        )
        noun = "entry" if result.unwritten == 1 else "entries"
        print(
            lookup.redact_text(
                f"reconciliation left {result.unwritten} journal {noun} unwritten: "
                f"{held}; review the reported conflict_state before retrying "
                "affected paths"
            ),
            file=sys.stderr,
        )
        exit_code = 1
    if result.needs_operator:
        print(
            "reconciliation left conflict(s) in needs_operator; review the journal "
            "before retrying affected paths",
            file=sys.stderr,
        )
        exit_code = 1
    return exit_code


def _run_batches(args: argparse.Namespace, config: dict[str, Any]) -> int:
    connection = schema.connect_database(_resolve_db(args, config))
    try:
        _print({"batches": executor.list_batches(connection)})
    finally:
        connection.close()
    return 0


def _run_find(args: argparse.Namespace, config: dict[str, Any]) -> int:
    params = {
        name: getattr(args, name)
        for name in _FIND_QUERY_PARAMS
        if getattr(args, name) is not None
    }
    stale_after_days = args.stale_after_days
    if stale_after_days is None or (
        isinstance(stale_after_days, str) and not stale_after_days.strip()
    ):
        stale_after_days = lookup.DEFAULT_STALE_AFTER_DAYS
    policy = guardrails.policy_from_config(config)
    connection = schema.connect_readonly_database(_resolve_db(args, config))
    try:
        payload = lookup.find_files(
            connection,
            params,
            stale_after_days=stale_after_days,
            policy=policy,
        )
    finally:
        connection.close()
    _print(payload)
    return 0


def _run_export_sidecar(args: argparse.Namespace, config: dict[str, Any]) -> int:
    database = _resolve_db(args, config)
    policy = guardrails.policy_from_config(config)
    payload = sidecar.export_from_path(
        database,
        path_prefix=args.path_prefix,
        root=args.root,
        batch=args.batch,
        policy=policy,
    )

    rendered = sidecar.render_sidecar(payload)
    if args.output is None:
        sys.stdout.write(rendered)
        return 0
    sidecar_output.write_sidecar_output(
        args.output,
        rendered,
        database_path=database,
        policy=policy,
    )
    return 0


_HANDLERS = {
    "scan": _run_scan,
    "analyze": _run_analyze,
    "triage": _run_triage,
    "preview": _run_preview,
    "execute": _run_execute,
    "rollback": _run_rollback,
    "purge-quarantine": _run_purge,
    "verify-quarantine-hashes": _run_verify_quarantine_hashes,
    "verify-quarantine-roots": _run_verify_quarantine_roots,
    "reconcile": _run_reconcile,
    "batches": _run_batches,
    "find": _run_find,
    "export-sidecar": _run_export_sidecar,
}


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.command in linux_preview.MUTATION_COMMANDS:
            linux_preview.require_mutation_allowed(args.command)
        config = _load_config(args)
        handler = _HANDLERS[args.command]
        return handler(args, config)
    except (
        schema.WriterLockBusy,
        guardrails.ConfigError,
        FileNotFoundError,
        ValueError,
    ) as error:
        print(f"error: {lookup.redact_text(str(error))}", file=sys.stderr)
        return 1
    except Exception as error:  # noqa: BLE001 - CLI boundary must never leak secrets
        print(f"error: {lookup.redact_text(str(error))}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

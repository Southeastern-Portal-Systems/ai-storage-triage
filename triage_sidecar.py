"""Read-only derived-artifact sidecar export (``triage-sidecar/1``).

The sidecar is a small, stable JSON contract for external consumers that need
clean triage metadata (for example discovery dossiers) without parsing the raw
inventory or duplicating triage logic.  It is a *derived artifact*: every item
is projected from the existing SQLite inventory and decision tables, and every
item carries ``is_derived: true``, a human-readable derivation string, and the
``input_snapshot_ids`` it was derived from.

Safety contract:

* the caller supplies an existing :func:`triage_schema.connect_readonly_database`
  connection; this module only issues ``SELECT``/``PRAGMA`` reads and never
  writes schema, journal, decision, or inventory rows.  A WAL-mode database may
  gain SQLite's transient ``-wal``/``-shm`` read scaffolding while the read
  transaction is open; the database file and inventory rows are untouched;
* every read happens inside one explicit read transaction, so artifacts,
  timestamps, and provenance all describe a single SQLite snapshot even while a
  writer is active;
* scanned files are never opened, moved, or deleted, and ``.env``-shaped rows
  are filtered out before projection (they are never read);
* protected, denied, secret-bearing, and ``missing`` rows are omitted.  The
  deny-list check is deliberately string-only
  (:func:`triage_guardrails.is_protected_path_name`): it never calls
  ``os.lstat`` or reads live filesystem state, so identical database snapshots
  always render identical output.  Cloud-placeholder and short-name checks stay
  at the scan/execute boundaries where the real path exists;
* a decision is exported only while it is authoritative: a ``pending`` or
  ``applied`` status whose content-identity binding still matches the current
  inventory row.  Stale, dismissed, blocked, and legacy-unbound decisions are
  downgraded to ``unassigned`` and carry an explicit suppression reason;
* every emitted text field passes through
  :func:`triage_guardrails.redact_text`;
* the JSON payload uses sorted keys and the same array ordering on every run,
  so identical database state renders byte-identical output;
* the only optional write is ``--output``, which is handed to
  :mod:`triage_sidecar_output` to create a brand-new, link-safe file.

``triage_db_sha256`` is a digest of the logical snapshot read inside that
transaction (the ``scan_runs``, ``files``, ``triage_decisions``, and
``quarantine_actions`` rows), not a hash of the live database or WAL files.  A
concurrent writer therefore cannot make the digest and the exported artifacts
describe different states.

``generated_at`` is deliberately derived from the newest inventory/decision/
quarantine timestamp (or the Unix epoch for an empty database) instead of the
wall clock.  That keeps the export reproducible for byte-for-byte comparison;
callers may pass an explicit ``generated_at`` when they need a different label.
No network or LLM call is made anywhere in this module.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

import triage_guardrails as guardrails
import triage_identity as identity
import triage_path_kind as path_kind
import triage_platform as platform
import triage_schema as schema
from triage_executor_paths import validate_batch_id

SCHEMA_VERSION = "triage-sidecar/1"
SOURCE_TOOL = "ai-storage-triage"
DERIVATION = (
    "read-only projection of files, triage_decisions, and quarantine_actions "
    "(triage-sidecar/1)"
)
EPOCH_UTC = "1970-01-01T00:00:00.000000Z"
DATABASE_SNAPSHOT_PREFIX = "triage-database:"
INVENTORY_SNAPSHOT_PREFIX = "inventory-scan:"
DECISION_SNAPSHOT_PREFIX = "triage-decision:"
QUARANTINE_SNAPSHOT_PREFIX = "quarantine-action:"

_UTC_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
_DRIVE_ABSOLUTE_RE = re.compile(r"^[A-Za-z]:")

# A decision may only be surfaced as an authoritative verdict while it is still
# current.  ``blocked_by_guardrail`` and ``dismissed`` are audit history, never
# approval, and any unknown status fails closed.
_AUTHORITATIVE_DECISION_STATUSES: frozenset[str] = frozenset(
    {"pending", "applied"}
)

# Legacy quarantine rows without ``file_id`` match by the v5 identity key:
# BINARY-exact on POSIX and ASCII-folded on Windows.  The platform-gated
# ``lower()`` fallback preserves Windows case-insensitive matches for a legacy
# action whose key was stored un-folded; on POSIX it never folds distinct paths.
_LEGACY_ACTION_MATCH = (
    "qa.original_path_key = f.path_key "
    "OR (COALESCE((SELECT r.platform FROM scan_runs r "
    "WHERE r.run_id = f.scan_run_id), 'windows') = 'windows' "
    "AND lower(qa.original_path_key) COLLATE BINARY = f.path_key)"
)

_LEGACY_V4_ACTION_MATCH = "qa.original_path = f.abs_path COLLATE NOCASE"


def _has_v5_path_keys(connection: sqlite3.Connection) -> bool:
    file_columns = {
        str(row[1]) for row in connection.execute("PRAGMA table_info(files)")
    }
    action_columns = {
        str(row[1])
        for row in connection.execute("PRAGMA table_info(quarantine_actions)")
    }
    return (
        {"path_key", "rel_path_key"} <= file_columns
        and "original_path_key" in action_columns
    )


def _select_sql(*, use_v5_keys: bool) -> str:
    action_match = (
        _LEGACY_ACTION_MATCH if use_v5_keys else _LEGACY_V4_ACTION_MATCH
    )
    return (
        "SELECT f.file_id, f.scan_run_id, f.drive_serial, f.rel_path, f.abs_path, "
        "       f.size_bytes, f.mtime_utc, f.ctime_utc, f.inode_id, f.nlink, "
        "       f.full_hash, f.content_generation, "
        "       d.decision_id, d.verdict, d.confidence, d.category, "
        "       d.decision_source, d.status AS decision_status, "
        "       d.source_content_generation, d.source_content_identity, "
        "       q.action_id AS quarantine_action_id, "
        "       q.status AS quarantine_status, "
        "       q.quarantine_path AS quarantined_path "
        "FROM files f "
        "LEFT JOIN triage_decisions d ON d.file_id = f.file_id "
        "LEFT JOIN quarantine_actions q ON q.action_id = ("
        "    SELECT qa.action_id FROM quarantine_actions qa "
        "    WHERE qa.file_id = f.file_id "
        "       OR (qa.file_id IS NULL AND (" + action_match + ")) "
        "    ORDER BY qa.action_id DESC LIMIT 1"
        ") "
        "WHERE f.status <> 'missing'"
    )

_ORDER_BY = " ORDER BY f.abs_path COLLATE NOCASE ASC, f.file_id ASC"

# Tables that make up the logical database snapshot.  ``user_version`` and the
# schema metadata are represented separately by ``database_schema_version``.
_SNAPSHOT_TABLES: tuple[tuple[str, str], ...] = (
    ("scan_runs", "run_id"),
    ("files", "file_id"),
    ("triage_decisions", "decision_id"),
    ("quarantine_actions", "action_id"),
)


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )


def _redact(value: Any) -> Any:
    """Redact one scalar text field, preserving explicit nulls."""

    if isinstance(value, str):
        return guardrails.redact_text(value)
    return value


def _as_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _require_run_id(value: Any) -> int:
    """One exact run id: a fractional or non-numeric value must not be guessed."""
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str) and value.isascii() and value.isdigit():
        return int(value)
    raise path_kind.PlatformEvidenceError(
        f"file row scan_run_id is not a run id: {value!r}"
    )


def _as_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _normalize_utc(value: Any) -> str | None:
    if isinstance(value, datetime):
        moment = value
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment.astimezone(timezone.utc).strftime(_UTC_FORMAT)
    if isinstance(value, str):
        parsed = schema.parse_utc_iso(value)
        if parsed is not None:
            return parsed.strftime(_UTC_FORMAT)
    return None


@contextmanager
def _read_snapshot(connection: sqlite3.Connection) -> Iterator[None]:
    """Hold one explicit SQLite read transaction for the whole projection."""

    started = False
    if not connection.in_transaction:
        connection.execute("BEGIN DEFERRED")
        started = True
    try:
        yield
    except BaseException:
        if started and connection.in_transaction:
            connection.execute("ROLLBACK")
        raise
    else:
        if started:
            connection.execute("COMMIT")


def _snapshot_timestamp(connection: sqlite3.Connection) -> str:
    """Return the newest inventory/decision/quarantine timestamp or the epoch."""

    row = connection.execute(
        "SELECT MAX(ts) FROM ("
        "  SELECT finished_at AS ts FROM scan_runs "
        "   WHERE finished_at IS NOT NULL"
        "  UNION ALL "
        "  SELECT started_at AS ts FROM scan_runs WHERE started_at IS NOT NULL"
        "  UNION ALL "
        "  SELECT updated_at AS ts FROM triage_decisions"
        "  UNION ALL "
        "  SELECT moved_at AS ts FROM quarantine_actions"
        ")"
    ).fetchone()
    normalized = _normalize_utc(row[0] if row is not None else None)
    return normalized or EPOCH_UTC


def _logical_snapshot_digest(connection: sqlite3.Connection) -> str:
    """Hash the logical inventory snapshot read in the current transaction.

    The digest covers the rows that can influence an export (scan runs, files,
    decisions, and quarantine actions) rather than the live database/WAL files.
    Hashing files separately while a writer is active could otherwise associate
    a payload with a different on-disk state.
    """

    digest = hashlib.sha256()
    schema_version_value = _as_int(schema.schema_version(connection))
    digest.update(f"schema_version:{schema_version_value}\0".encode("ascii"))
    for table, order_column in _SNAPSHOT_TABLES:
        digest.update(f"table:{table}\0".encode("ascii"))
        for row in connection.execute(
            f"SELECT * FROM {table} ORDER BY {order_column} ASC"
        ):
            digest.update(
                _canonical_json(dict(row)).encode("utf-8", "surrogatepass")
            )
            digest.update(b"\0")
    return digest.hexdigest()


def _is_exportable(
    path: Any, *, policy: guardrails.GuardrailPolicy | None
) -> bool:
    """Fail closed for protected, denied, secret-bearing, or invalid paths.

    The check is deliberately string-only (``is_protected_path_name``): it must
    not call ``os.lstat`` or otherwise read live filesystem state, so identical
    SQLite snapshots always render identical output.  Cloud-placeholder and
    short-name detection stay at the scan/execute boundaries where the real path
    is present.
    """

    if not isinstance(path, str) or not path:
        return False
    try:
        blocked, _reason = guardrails.is_protected_path_name(
            path, policy=policy
        )
        return not blocked
    except Exception:
        return False


def _normalized_anchor(value: str) -> str:
    expanded = os.path.expanduser(value)
    return os.path.normcase(expanded).replace("/", os.sep).rstrip("\\/")


def _matches_anchor(value: Any, anchor: str | None) -> bool:
    if anchor is None:
        return True
    if not isinstance(value, str) or not value:
        return False
    candidate = _normalized_anchor(value)
    prefix = _normalized_anchor(anchor)
    return candidate == prefix or candidate.startswith(prefix + os.sep)


def _is_relative_path(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    if os.path.isabs(value):
        return False
    if _DRIVE_ABSOLUTE_RE.match(value):
        return False
    if value.startswith(("\\\\", "//")):
        return False
    if any(
        part in {".", ".."} for part in re.split(r"[\\/]+", value) if part
    ):
        return False
    return True


def _relative_to_root(path: str, root: str) -> str | None:
    """Return a ``..``-free relative path without touching the filesystem."""

    try:
        relative = os.path.relpath(
            os.path.abspath(path), os.path.abspath(root)
        )
    except (TypeError, ValueError):
        return None
    if os.path.isabs(relative):
        return None
    if relative == os.pardir or relative.startswith(os.pardir + os.sep):
        return None
    return relative


def _display_path(row: sqlite3.Row, root: str | None) -> str:
    abs_path = str(row["abs_path"])
    if root is not None:
        relative = _relative_to_root(abs_path, root)
        if relative is not None:
            return relative
    rel_path = row["rel_path"]
    if _is_relative_path(rel_path):
        return str(rel_path)
    return abs_path


def _binding_digest(row: sqlite3.Row) -> str | None:
    """Return a digest of the decision's stored content binding, or None."""

    decision_id = row["decision_id"]
    raw_generation = row["source_content_generation"]
    raw_identity = row["source_content_identity"]
    if decision_id is None or raw_generation is None:
        return None
    if not isinstance(raw_identity, str) or not raw_identity:
        return None
    if isinstance(raw_generation, bool):
        return None
    generation = _as_int(raw_generation)
    if generation is None or generation < 1:
        return None
    payload = {
        "decision_id": int(decision_id),
        "file_id": int(row["file_id"]),
        "source_content_generation": generation,
        "source_content_identity_sha256": hashlib.sha256(
            raw_identity.encode("utf-8", "surrogatepass")
        ).hexdigest(),
    }
    return hashlib.sha256(
        _canonical_json(payload).encode("utf-8", "surrogatepass")
    ).hexdigest()


def _decision_view(row: sqlite3.Row) -> dict[str, Any]:
    """Return authoritative decision data or an explicit suppression record.

    A decision with a dismissed/blocked status, a stale content binding, or a
    legacy NULL binding never appears as an authoritative verdict.  The raw
    status and a redacted suppression reason remain visible so a consumer can
    tell the difference between "no decision" and "a decision that must not be
    acted on".
    """

    decision_id = row["decision_id"]
    if decision_id is None:
        return {
            "verdict": "unassigned",
            "status": None,
            "authoritative": False,
            "suppressed_reason": None,
            "source": None,
            "confidence": None,
            "category": None,
            "binding_digest": None,
            "decision_id": None,
        }

    raw_status = row["decision_status"]
    status = raw_status if isinstance(raw_status, str) else None
    suppressed_reason: str | None = None
    if status not in _AUTHORITATIVE_DECISION_STATUSES:
        suppressed_reason = (
            f"decision status is {status or 'unknown'}; not authoritative"
        )
    else:
        binding_reason = identity.validate_decision_binding(row, row)
        if binding_reason:
            suppressed_reason = binding_reason

    if suppressed_reason is not None:
        return {
            "verdict": "unassigned",
            "status": status,
            "authoritative": False,
            "suppressed_reason": guardrails.redact_text(suppressed_reason),
            "source": None,
            "confidence": None,
            "category": None,
            "binding_digest": None,
            "decision_id": None,
        }

    verdict = row["verdict"]
    return {
        "verdict": (
            guardrails.redact_text(str(verdict))
            if verdict is not None
            else "unassigned"
        ),
        "status": status,
        "authoritative": True,
        "suppressed_reason": None,
        "source": (
            guardrails.redact_text(row["decision_source"])
            if isinstance(row["decision_source"], str)
            else None
        ),
        "confidence": _as_float(row["confidence"]),
        "category": (
            guardrails.redact_text(row["category"])
            if isinstance(row["category"], str)
            else None
        ),
        "binding_digest": _binding_digest(row),
        "decision_id": int(decision_id),
    }


def _artifact_snapshot_ids(
    row: sqlite3.Row,
    *,
    db_snapshot_id: str,
    decision_id: int | None,
) -> list[str]:
    """Return the ordered input snapshot ids for one derived artifact."""

    ids = [db_snapshot_id]
    scan_run_id = _as_int(row["scan_run_id"])
    if scan_run_id is not None:
        ids.append(f"{INVENTORY_SNAPSHOT_PREFIX}{scan_run_id}")
    if decision_id is not None:
        ids.append(f"{DECISION_SNAPSHOT_PREFIX}{decision_id}")
    action_id = _as_int(row["quarantine_action_id"])
    if action_id is not None:
        ids.append(f"{QUARANTINE_SNAPSHOT_PREFIX}{action_id}")
    return ids


def _volume_serial_kind(value: Any, platform_kind: str) -> str | None:
    """Return the §2.4 discriminator for one artifact entry's volume serial."""

    if not isinstance(value, str) or not value:
        return None
    if platform_kind == platform.PLATFORM_WINDOWS:
        return "volume-serial"
    return "fs-uuid"


def _artifact(
    row: sqlite3.Row,
    *,
    root: str | None,
    db_snapshot_id: str,
    platform_kind: str,
) -> dict[str, Any]:
    decision = _decision_view(row)
    quarantine_status = row["quarantine_status"]
    quarantined_path: str | None = None
    if quarantine_status == "quarantined" and isinstance(
        row["quarantined_path"], str
    ) and row["quarantined_path"]:
        quarantined_path = guardrails.redact_text(row["quarantined_path"])

    raw_hash = row["full_hash"]
    if not isinstance(raw_hash, str) or not raw_hash:
        raw_hash = None

    raw_serial = row["drive_serial"]
    volume_serial = (
        guardrails.redact_text(raw_serial) if isinstance(raw_serial, str) else None
    )

    return {
        "raw_path": guardrails.redact_text(_display_path(row, root)),
        "volume_serial": volume_serial,
        "volume_serial_kind": _volume_serial_kind(raw_serial, platform_kind),
        "size_bytes": _as_int(row["size_bytes"]),
        "sha256": (
            guardrails.redact_text(raw_hash) if raw_hash is not None else None
        ),
        "content_generation": _as_int(row["content_generation"]),
        "decision": decision["verdict"],
        "decision_status": _redact(decision["status"]),
        "decision_authoritative": decision["authoritative"],
        "decision_suppressed_reason": decision["suppressed_reason"],
        "decision_source": decision["source"],
        "confidence": decision["confidence"],
        "category": decision["category"],
        "quarantined_path": quarantined_path,
        "is_derived": True,
        "derivation": guardrails.redact_text(DERIVATION),
        "triage_binding_digest": decision["binding_digest"],
        "input_snapshot_ids": _artifact_snapshot_ids(
            row,
            db_snapshot_id=db_snapshot_id,
            decision_id=decision["decision_id"],
        ),
    }


def _validate_path_filter(value: str | None, label: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a non-empty path string")
    return guardrails.validate_path_form(value)


def _batch_clause(batch: str, *, use_v5_keys: bool) -> tuple[str, list[Any]]:
    action_match = (
        _LEGACY_ACTION_MATCH if use_v5_keys else _LEGACY_V4_ACTION_MATCH
    )
    return (
        "EXISTS ("
        "SELECT 1 FROM quarantine_actions qa "
        "WHERE qa.batch_id = ? AND ("
        "qa.file_id = f.file_id OR ("
        "qa.file_id IS NULL AND (" + action_match + "))))",
        [validate_batch_id(batch)],
    )


def _collect_artifacts(
    connection: sqlite3.Connection,
    *,
    anchors: tuple[str, ...],
    batch: str | None,
    policy: guardrails.GuardrailPolicy | None,
    root: str | None,
    db_snapshot_id: str,
) -> list[dict[str, Any]]:
    use_v5_keys = _has_v5_path_keys(connection)
    sql = _select_sql(use_v5_keys=use_v5_keys)
    params: list[Any] = []
    if batch is not None:
        clause, batch_params = _batch_clause(
            batch, use_v5_keys=use_v5_keys
        )
        sql = f"{sql} AND {clause}"
        params.extend(batch_params)
    sql = f"{sql}{_ORDER_BY}"

    artifacts: list[dict[str, Any]] = []
    kinds: dict[int, str] = {}
    cursor = connection.execute(sql, params)
    try:
        for row in cursor:
            abs_path = row["abs_path"]
            if not _is_exportable(abs_path, policy=policy):
                continue
            rel_path = row["rel_path"]
            if (
                isinstance(rel_path, str)
                and rel_path
                and not _is_exportable(rel_path, policy=policy)
            ):
                # Defense in depth: the displayed relative path is checked too.
                continue
            if anchors and not all(
                _matches_anchor(abs_path, anchor)
                or _matches_anchor(rel_path, anchor)
                for anchor in anchors
            ):
                continue
            run_id = _require_run_id(row["scan_run_id"])
            platform_kind = kinds.get(run_id)
            if platform_kind is None:
                platform_kind = path_kind.resolve_run_platform(
                    connection, run_id
                ).kind
                kinds[run_id] = platform_kind
            artifacts.append(
                _artifact(
                    row,
                    root=root,
                    db_snapshot_id=db_snapshot_id,
                    platform_kind=platform_kind,
                )
            )
    finally:
        cursor.close()
    return artifacts


def _latest_scan(
    connection: sqlite3.Connection,
) -> tuple[int | None, str | None]:
    latest_scan = connection.execute(
        "SELECT run_id, started_at, finished_at FROM scan_runs "
        "WHERE status = 'completed' "
        "ORDER BY COALESCE(finished_at, started_at) DESC, run_id DESC LIMIT 1"
    ).fetchone()
    if latest_scan is None:
        return None, None
    return (
        _as_int(latest_scan["run_id"]),
        _normalize_utc(latest_scan["finished_at"] or latest_scan["started_at"]),
    )


def export_sidecar(
    connection: sqlite3.Connection,
    *,
    path_prefix: str | None = None,
    root: str | None = None,
    batch: str | None = None,
    policy: guardrails.GuardrailPolicy | None = None,
    generated_at: str | datetime | None = None,
) -> dict[str, Any]:
    """Return the ``triage-sidecar/1`` payload for one read-only inventory view.

    ``root`` filters rows under that root and makes ``raw_path`` relative to it;
    ``path_prefix`` filters rows by path prefix without changing the display
    form.  ``batch`` limits rows to files that have a quarantine action in that
    batch (the action itself is only surfaced as ``quarantined_path`` while it
    is live).  No schema, inventory, decision, or quarantine row is written;
    SQLite may create its transient ``-wal``/``-shm`` read scaffolding, and an
    optional ``--output`` file is created separately by
    :mod:`triage_sidecar_output`.
    """

    normalized_prefix = _validate_path_filter(path_prefix, "path_prefix")
    normalized_root = _validate_path_filter(root, "root")
    if batch is not None:
        validate_batch_id(batch)

    if generated_at is not None:
        resolved_generated_at = _normalize_utc(generated_at)
        if resolved_generated_at is None:
            raise ValueError("generated_at must be an RFC 3339 UTC timestamp")

    # Filtering combines every supplied path anchor; ``root`` additionally
    # controls the relative display form.
    anchors = tuple(
        anchor
        for anchor in (normalized_prefix, normalized_root)
        if anchor is not None
    )

    if connection.row_factory is None:
        connection.row_factory = sqlite3.Row

    with _read_snapshot(connection):
        db_digest = _logical_snapshot_digest(connection)
        db_snapshot_id = f"{DATABASE_SNAPSHOT_PREFIX}{db_digest}"
        if generated_at is None:
            resolved_generated_at = _snapshot_timestamp(connection)

        artifacts = _collect_artifacts(
            connection,
            anchors=anchors,
            batch=batch,
            policy=policy,
            root=normalized_root,
            db_snapshot_id=db_snapshot_id,
        )
        latest_scan_run_id, latest_scan_completed_at = _latest_scan(connection)
        database_schema_version = _as_int(schema.schema_version(connection))

        projection_sha256 = hashlib.sha256(
            _canonical_json(artifacts).encode("utf-8", "surrogatepass")
        ).hexdigest()

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": resolved_generated_at,
        "source_tool": SOURCE_TOOL,
        "triage_db_sha256": db_digest,
        "snapshot": {
            "snapshot_id": db_snapshot_id,
            "database_schema_version": database_schema_version,
            "latest_scan_run_id": latest_scan_run_id,
            "latest_scan_completed_at": latest_scan_completed_at,
            "artifact_count": len(artifacts),
            "projection_sha256": projection_sha256,
            "filters": {
                "path_prefix": _redact(normalized_prefix),
                "root": _redact(normalized_root),
                "batch": _redact(batch),
            },
        },
        "provenance": {
            "is_derived": True,
            "derivation": guardrails.redact_text(DERIVATION),
            "input_snapshot_ids": [db_snapshot_id],
        },
        "artifacts": artifacts,
    }


def export_from_path(
    database_path: str | Path,
    *,
    path_prefix: str | None = None,
    root: str | None = None,
    batch: str | None = None,
    policy: guardrails.GuardrailPolicy | None = None,
    generated_at: str | datetime | None = None,
) -> dict[str, Any]:
    """Open ``database_path`` read-only, verify its schema, and export."""

    connection = schema.connect_readonly_database(database_path)
    try:
        schema.verify_schema(connection)
        return export_sidecar(
            connection,
            path_prefix=path_prefix,
            root=root,
            batch=batch,
            policy=policy,
            generated_at=generated_at,
        )
    finally:
        connection.close()


def render_sidecar(payload: dict[str, Any]) -> str:
    """Serialize a sidecar payload deterministically (sorted keys, final newline)."""

    return (
        json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
    )


def add_cli_arguments(subparsers: Any, common: Any) -> None:
    """Register the ``export-sidecar`` subcommand and its flags."""

    export = subparsers.add_parser(
        "export-sidecar",
        parents=[common],
        help=(
            "export a read-only derived-artifact JSON sidecar "
            "(SQLite may create transient -wal/-shm read scaffolding; "
            "--output creates a new file)"
        ),
        description=(
            "Export a read-only triage-sidecar/1 derived-artifact JSON payload. "
            "Only SELECT/PRAGMA reads are issued, but SQLite may create its "
            "transient -wal/-shm read scaffolding next to a WAL-mode database. "
            "No inventory, decision, or quarantine row is written. --output "
            "creates a new file (create-only; an existing path is refused)."
        ),
    )
    export_filter = export.add_mutually_exclusive_group()
    export_filter.add_argument(
        "--path-prefix",
        default=None,
        help="only export rows whose absolute/relative path starts with this prefix",
    )
    export_filter.add_argument(
        "--root",
        default=None,
        help="only export rows under this root and make raw_path relative to it",
    )
    export.add_argument(
        "--batch",
        default=None,
        help="only export files that have a quarantine action in this batch",
    )
    export.add_argument(
        "--output",
        default=None,
        help=(
            "create a new sidecar JSON file instead of writing to stdout "
            "(create-only; refuses an existing path)"
        ),
    )


__all__ = [
    "DATABASE_SNAPSHOT_PREFIX",
    "DECISION_SNAPSHOT_PREFIX",
    "DERIVATION",
    "EPOCH_UTC",
    "INVENTORY_SNAPSHOT_PREFIX",
    "QUARANTINE_SNAPSHOT_PREFIX",
    "SCHEMA_VERSION",
    "SOURCE_TOOL",
    "add_cli_arguments",
    "export_from_path",
    "export_sidecar",
    "render_sidecar",
]

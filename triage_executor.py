"""Phase 5 quarantine executor: confidence gate, guardrail re-check, rollback.

The executor is the only module that moves user files.  It is deliberately
conservative:

* ``dry_run=True`` is the default; a dry run performs zero filesystem writes and
  zero database writes.
* Only ``triage_decisions`` rows with ``verdict='quarantine'``,
  ``confidence >= min_confidence`` (default ``0.90``), and ``status='pending'`` are
  eligible.
* Every candidate is re-checked against the hard deny-list, reparse points, and
  cloud placeholders immediately before the move, even when the database row and
  LLM verdict disagree.
* Sources must still match the analyzed inventory size/mtime (and stored full
  hash when present); stale decisions are returned to ``review``.  Duplicate
  group moves require a verified surviving active copy, and offline drives are
  blocked rather than treated as empty.
* Same-volume moves use :func:`os.replace` (no copy).  Cross-volume moves copy to a
  temporary sibling, verify size and SHA-256, rename into place, and only then
  remove the source.
* Every successful move is recorded in ``quarantine_actions``; rollback restores
  the exact original path and never overwrites an existing file.
* Permanent deletion exists only in :func:`purge_quarantine`, which requires both
  ``confirm=True`` and ``dry_run=False`` and only touches files inside a
  ``_QUARANTINE`` folder that are older than the cooling-off period.

Untrusted values (paths, LLM reasons) are treated as data and redacted before
they are written to SQLite.  Nothing in this module reads ``.env`` files or
environment variables.
"""

from __future__ import annotations

import os
import sqlite3
import stat
from collections.abc import Iterable, Sequence
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import triage_guardrails as guardrails
import triage_identity as content_identity
import triage_linux_preview as linux_preview
import triage_platform as platform
import triage_scanner as scanner
import triage_schema as schema

import triage_executor_fs as _fs
import triage_executor_paths as _paths
from triage_executor_fs import (
    _copy_verify_then_remove,
    _discard_partial,
    _new_partial_path,
    _prune_empty_parents,
)
from triage_executor_journal import (
    _JOURNAL_ACTIVE_PHASES,
    _JournalPathState,
    _action_matches_journal,
    _finalize_move_audit,
    _finalize_purge_audit,
    _finalize_rollback_audit,
    _has_journal_conflict,
    _journal_conflict_index,
    _journal_item_from_row,
    _journal_path_key,
    _journal_sha,
    _mark_journal_needs_operator,
    _mark_journal_terminal,
    _observe_journal_path,
    _reconcile_action_hash,
    _reconcile_journal_entry,
    _reconcile_move_entry,
    _reconcile_purge_entry,
    _reconcile_quarantine_journal_locked,
    _reconcile_rollback_entry,
    _stored_action_hash,
    _validated_journal_paths,
    _verify_journal_file,
    _verify_stored_quarantine_source,
    reconcile_quarantine_journal,
)
from triage_executor_journal_records import (
    _quarantine_original_path_key,
    _quarantine_platform_kind,
)
from triage_executor_models import (
    COPY_CHUNK_BYTES,
    DEFAULT_MIN_CONFIDENCE,
    DEFAULT_PURGE_AFTER_DAYS,
    ITEM_STATUSES,
    MIN_CONFIDENCE_FLOOR,
    FileIdentity,
    JournalReconciliationItem,
    JournalReconciliationResult,
    MutationVerificationError,
    QuarantineItem,
    QuarantineResult,
    _PARTIAL_PREFIX,
    _SHA256_RE,
    _clean_reason,
    _require_bool,
    _utc_iso_for,
)
from triage_executor_numeric import size_or_none as _size_or_none
from triage_executor_paths import (
    QUARANTINE_FOLDER_NAME,
    _BATCH_ID_RE,
    _WINDOWS_RESERVED_NAMES,
    _absolute,
    _is_within,
    _normalized_drive_identity,
    _relative_to_root,
    _validate_mounted_volume_identity,
    _validate_relative_path,
    _validated_action_provenance,
    _validated_provenance,
    new_batch_id,
    validate_batch_id,
    validate_quarantine_root,
)
from triage_executor_purge import _purge_quarantine_locked, purge_quarantine
from triage_executor_rollback import (
    _rollback_batch_locked,
    _rollback_path_locked,
    _rollback_rows,
    rollback_batch,
    rollback_path,
)
from triage_executor_verify import (
    _verify_quarantine_hashes_locked,
    _verify_quarantine_provenance_locked,
    verify_quarantine_hashes,
    verify_quarantine_provenance,
)

_MALFORMED_SIZE = "inventory size is malformed; operator review required"


# --------------------------------------------------------------------------- #
# Patchable filesystem facade
# --------------------------------------------------------------------------- #


def _volume_root(path: str | os.PathLike[str]) -> Path:
    return _paths._volume_root(path)


def _drive_available(path: str | os.PathLike[str]) -> bool:
    return _paths._drive_available(path)


def _resolve_volume(path: str | os.PathLike[str]) -> scanner.VolumeIdentity:
    return scanner.resolve_volume(path)


def _same_device(first: str, second: str) -> bool:
    return _fs._same_device(first, second)


def _atomic_move(
    source: str,
    destination: str,
    *,
    temp_path: str | None = None,
    expected_identity: FileIdentity | None = None,
) -> str:
    return _fs._atomic_move(
        source,
        destination,
        temp_path=temp_path,
        expected_identity=expected_identity,
    )


def _delete_file(
    path: str,
    *,
    expected_identity: FileIdentity | None = None,
) -> None:
    return _fs._delete_file(path, expected_identity=expected_identity)


def _sha256(path: str) -> str:
    return _fs._sha256(path)


def _capture_file_identity(
    path: str,
    *,
    expected_size: int | None = None,
    expected_sha256: str | None = None,
) -> FileIdentity:
    return _fs._capture_file_identity(
        path,
        expected_size=expected_size,
        expected_sha256=expected_sha256,
    )


def _verify_destination_identity(
    destination: str,
    expected_identity: FileIdentity,
    *,
    require_same_location: bool,
    label: str = "destination",
) -> FileIdentity:
    return _fs._verify_destination_identity(
        destination,
        expected_identity,
        require_same_location=require_same_location,
        label=label,
    )


# --------------------------------------------------------------------------- #
# Execute (quarantine)
# --------------------------------------------------------------------------- #

def _block_decision(
    connection: sqlite3.Connection, decision_id: int, now_iso: str
) -> None:
    with connection:
        connection.execute(
            "UPDATE triage_decisions SET status = 'blocked_by_guardrail', "
            "updated_at = ? WHERE decision_id = ?",
            (now_iso, decision_id),
        )

def _return_decision_to_review(
    connection: sqlite3.Connection,
    decision_id: int,
    now_iso: str,
    reason: str = "",
) -> None:
    reason_text = guardrails.redact_text(str(reason or "")).strip()
    with connection:
        if reason_text:
            connection.execute(
                "UPDATE triage_decisions SET verdict = 'review', "
                "confidence = 0.0, status = 'pending', "
                "reason = CASE "
                "WHEN reason IS NULL OR reason = '' THEN ? "
                "WHEN instr(reason, ?) > 0 THEN reason "
                "ELSE reason || ' | ' || ? END, "
                "updated_at = ? WHERE decision_id = ?",
                (reason_text, reason_text, reason_text, now_iso, decision_id),
            )
        else:
            connection.execute(
                "UPDATE triage_decisions SET verdict = 'review', "
                "confidence = 0.0, status = 'pending', updated_at = ? "
                "WHERE decision_id = ?",
                (now_iso, decision_id),
            )

def _check_source_freshness(
    path: str,
    *,
    expected_size: int,
    expected_mtime: Any,
    expected_hash: Any,
    expected_inode: Any = None,
) -> tuple[str, str, os.stat_result | None]:
    """Verify the source still matches the analyzed inventory row."""

    try:
        info = os.lstat(path)
    except FileNotFoundError:
        if not _drive_available(path):
            return "offline", "source drive is offline or unavailable", None
        return "missing", "source file is missing", None
    except OSError:
        return "blocked", "source file became unavailable", None
    if not stat.S_ISREG(info.st_mode):
        return "skipped", "source is not a regular file", info
    if int(info.st_size) != int(expected_size):
        return (
            "stale",
            f"source changed since analysis: size {int(info.st_size)} "
            f"!= inventory {int(expected_size)}",
            info,
        )
    expected_mtime_text = str(expected_mtime or "")
    actual_mtime_text = schema.to_utc_iso(info.st_mtime) or ""
    if not expected_mtime_text or actual_mtime_text != expected_mtime_text:
        return (
            "stale",
            "source changed since analysis: mtime differs from inventory",
            info,
        )
    expected_inode_text = str(expected_inode) if expected_inode else ""
    if expected_inode_text:
        actual_inode = content_identity.inode_identifier(info)
        if actual_inode is None or actual_inode != expected_inode_text:
            return (
                "stale",
                "source changed since analysis: file identity differs from inventory",
                info,
            )
    stored_hash = str(expected_hash) if expected_hash else ""
    if stored_hash:
        try:
            actual_hash = _sha256(path)
        except OSError:
            return "stale", "source changed since analysis: full hash unreadable", info
        if actual_hash != stored_hash:
            return (
                "stale",
                "source changed since analysis: full hash differs from inventory",
                info,
            )
    return "ok", "", info


def _source_snapshot_stale_reason(
    snapshot: FileIdentity,
    *,
    expected_size: int,
    expected_mtime: Any,
    expected_hash: Any,
    expected_inode: Any,
) -> str:
    if int(snapshot.size) != int(expected_size):
        return (
            f"source changed since analysis: size {int(snapshot.size)} "
            f"!= inventory {int(expected_size)}"
        )
    expected_mtime_text = str(expected_mtime or "")
    actual_mtime_text = schema.to_utc_iso(snapshot.mtime) or ""
    if not expected_mtime_text or actual_mtime_text != expected_mtime_text:
        return "source changed since analysis: mtime differs from inventory"
    expected_inode_text = str(expected_inode) if expected_inode else ""
    if expected_inode_text:
        actual_inode = f"{int(snapshot.device)}:{int(snapshot.inode)}"
        if actual_inode != expected_inode_text:
            return (
                "source changed since analysis: file identity differs from inventory"
            )
    stored_hash = str(expected_hash or "")
    if stored_hash and snapshot.sha256.lower() != stored_hash.lower():
        return "source changed since analysis: full hash differs from inventory"
    return ""


def _survivor_unavailable_reason(
    path: str,
    *,
    expected_size: int,
    expected_hash: Any,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
) -> str:
    """Return an explicit reason when a keeper copy cannot be verified."""

    if not _drive_available(path):
        return "drive offline or unavailable"
    result = guardrails.check_guarded_path(
        path,
        extra_deny=extra_deny,
        policy=policy,
        allow_missing=False,
    )
    if not result.safe:
        if result.reason in ("path does not exist", "anchor path does not exist"):
            if not _drive_available(path):
                return "drive offline or unavailable"
            return "missing"
        return guardrails.redact_text(result.reason)
    info = result.info
    if info is None or not stat.S_ISREG(info.st_mode):
        return "not a regular file"
    if int(info.st_size) != int(expected_size):
        return "size mismatch"
    if expected_hash:
        try:
            actual_hash = _sha256(path)
        except OSError:
            return "unreadable"
        if actual_hash != str(expected_hash):
            return "hash mismatch"
    return ""

def _check_group_survivor(
    connection: sqlite3.Connection,
    *,
    group_id: Any,
    candidate_file_id: int,
    planned_paths: frozenset[str],
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
) -> tuple[str, str]:
    """Ensure a duplicate-group decision never removes the last live copy."""

    group = connection.execute(
        "SELECT full_hash FROM duplicate_groups WHERE group_id = ?",
        (int(group_id),),
    ).fetchone()
    if group is None:
        return "blocked", "duplicate group metadata is unavailable"
    members = connection.execute(
        "SELECT file_id, abs_path, size_bytes, full_hash, status "
        "FROM files WHERE full_hash = ? ORDER BY file_id",
        (str(group["full_hash"]),),
    ).fetchall()
    failures: list[str] = []
    for member in members:
        if int(member["file_id"]) == int(candidate_file_id):
            continue
        if str(member["status"]) != "active":
            continue
        member_path = _absolute(str(member["abs_path"] or ""))
        if guardrails.normalize_path(member_path) in planned_paths:
            continue
        if connection.execute(
            "SELECT 1 FROM quarantine_actions "
            "WHERE original_path_key = ? AND status = 'quarantined' LIMIT 1",
            (
                _quarantine_original_path_key(
                    connection, int(member["file_id"]), member_path
                ),
            ),
        ).fetchone():
            continue
        member_size = _size_or_none(member["size_bytes"])
        if member_size is None:
            # An uncomparable sibling size cannot prove the copy survives.
            failures.append(_MALFORMED_SIZE)
            continue
        unavailable = _survivor_unavailable_reason(
            member_path,
            expected_size=member_size,
            expected_hash=member["full_hash"],
            extra_deny=extra_deny,
            policy=policy,
        )
        if not unavailable:
            return "ok", ""
        failures.append(unavailable)
    if failures:
        return "blocked", (
            f"surviving duplicate copy unavailable: {failures[0]}"
        )
    return (
        "blocked",
        "no surviving active duplicate copy remains; refusing to move the last copy",
    )

def _candidate_rows(
    connection: sqlite3.Connection,
    min_confidence: float,
    limit: int | None,
) -> Sequence[sqlite3.Row]:
    threshold = guardrails.validate_quarantine_min_confidence(
        min_confidence, label="min_confidence"
    )
    sql = (
        "SELECT d.decision_id, d.file_id, d.group_id, d.decision_source, "
        "       d.verdict, d.target_type, d.category, d.confidence, d.reason, "
        "       d.updated_at AS decision_updated_at, "
        "       d.source_content_generation, d.source_content_identity, "
        "       f.drive_serial, f.rel_path, f.abs_path, f.size_bytes, "
        "       f.mtime_utc, f.ctime_utc, f.inode_id, f.nlink, f.full_hash, "
        "       f.content_generation, f.status AS file_status "
        "FROM triage_decisions d "
        "JOIN files f ON f.file_id = d.file_id "
        "WHERE d.verdict = 'quarantine' "
        "  AND d.confidence >= ? "
        "  AND d.status = 'pending' "
        "  AND f.status = 'active' "
        "ORDER BY d.confidence DESC, d.decision_id ASC"
    )
    params: list[Any] = [threshold]
    if limit is not None:
        sql += " LIMIT ?"
        params.append(int(limit))
    return connection.execute(sql, params).fetchall()

def _decision_changed_reason(
    connection: sqlite3.Connection, row: sqlite3.Row
) -> str:
    """Return a reason when the selected decision changed before mutation."""

    current = connection.execute(
        "SELECT verdict, status, decision_source, target_type, category, "
        "       confidence, reason, updated_at, "
        "       source_content_generation, source_content_identity "
        "FROM triage_decisions WHERE decision_id = ?",
        (int(row["decision_id"]),),
    ).fetchone()
    if current is None:
        return "decision no longer exists; re-run execute"
    expected = (
        str(row["verdict"]),
        "pending",
        str(row["decision_source"]),
        row["target_type"],
        row["category"],
        float(row["confidence"]) if row["confidence"] is not None else None,
        str(row["reason"] or ""),
        str(row["decision_updated_at"]),
        row["source_content_generation"],
        row["source_content_identity"],
    )
    actual = (
        str(current["verdict"]),
        str(current["status"]),
        str(current["decision_source"]),
        current["target_type"],
        current["category"],
        float(current["confidence"]) if current["confidence"] is not None else None,
        str(current["reason"] or ""),
        str(current["updated_at"]),
        current["source_content_generation"],
        current["source_content_identity"],
    )
    if actual != expected:
        return "decision changed after selection; refusing stale quarantine"
    file_row = connection.execute(
        "SELECT file_id, drive_serial, rel_path, abs_path, size_bytes, mtime_utc, "
        "       ctime_utc, inode_id, nlink, full_hash, content_generation, status "
        "FROM files WHERE file_id = ?",
        (int(row["file_id"]),),
    ).fetchone()
    if file_row is None:
        return "source inventory row no longer exists; refusing stale quarantine"
    if str(file_row["status"]) != "active":
        return "source inventory row is no longer active; refusing stale quarantine"
    binding_reason = content_identity.validate_decision_binding(current, file_row)
    if binding_reason:
        return binding_reason
    return ""


def _evaluate_source(
    original: str,
    *,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
) -> tuple[str, str]:
    """Return ``(status, reason)`` for the pre-move shared guardrail check."""

    result = guardrails.check_guarded_path(
        original,
        extra_deny=extra_deny,
        policy=policy,
        allow_missing=False,
    )
    if not result.safe:
        if result.reason in ("path does not exist", "anchor path does not exist"):
            if not _drive_available(original):
                return "offline", "source drive is offline or unavailable"
            return "skipped", "source file is missing"
        if result.reason in (
            "path ancestor is not a directory",
            "anchor is not a directory",
        ):
            return "skipped", result.reason
        return "blocked", result.reason
    if result.info is None or not stat.S_ISREG(result.info.st_mode):
        return "skipped", "source is not a regular file"
    return "ok", ""

def _recorded_platform_mismatch(
    connection: sqlite3.Connection, file_id: int | None
) -> str:
    """Refuse a file whose inventory was recorded under a different platform.

    Mutating code derives keys with this host's kind, so a Windows inventory may not
    be executed on Linux (or the reverse).  ``scan_runs.platform`` of ``NULL`` resolves
    to ``windows`` exactly as the quarantine key trigger does; an unrecognised value
    fails closed instead of guessing (§2.3.4).  The caller reports the string as a
    blocked item without touching the file or the decision, so the same inventory can
    be executed on the matching host later.
    """

    try:
        recorded = _quarantine_platform_kind(connection, file_id)
    except platform.PlatformError as error:
        return guardrails.redact_text(str(error))
    if recorded != platform.platform_kind():
        return "recorded platform does not match this host"
    return ""

def execute_quarantine(
    connection: sqlite3.Connection,
    *,
    min_confidence: float = DEFAULT_MIN_CONFIDENCE,
    dry_run: bool = True,
    batch_id: str | None = None,
    drive_root: str | os.PathLike[str] | None = None,
    quarantine_root: str | os.PathLike[str] | None = None,
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
    policy: guardrails.GuardrailPolicy | None = None,
    limit: int | None = None,
    now: datetime | None = None,
    expected_preview_id: str | None = None,
) -> QuarantineResult:
    """Move high-confidence, pending quarantine decisions into ``_QUARANTINE``.

    ``drive_root`` changes the base used to preserve relative paths and defaults
    to each file's volume root.  Tests pass a synthetic drive root so nothing can
    ever touch a real volume.  ``quarantine_root`` is accepted only with an explicit
    ``drive_root`` and must equal ``<drive_root>/_QUARANTINE``.  ``min_confidence``
    cannot be lowered below the immutable 0.90 floor; calls below it raise
    :class:`ValueError` before any lock, database, or filesystem mutation.  Mutating
    calls acquire the database single-writer lock; dry runs stay read-only.

    ``expected_preview_id`` optionally binds a mutating run to a read-only
    preview fingerprint.  When supplied, the fingerprint is recomputed under the
    writer lock before reconciliation or any filesystem mutation; any change
    raises :class:`ValueError` and requires a fresh preview.  Per-item content
    identity and freshness checks remain in force even without this binding.
    """

    dry_run = _require_bool(dry_run, "dry_run")
    if not dry_run:
        linux_preview.require_mutation_allowed("execute")
    min_confidence = guardrails.validate_quarantine_min_confidence(
        min_confidence, label="min_confidence"
    )
    if limit is not None and int(limit) < 0:
        raise ValueError("limit must be non-negative")
    validate_quarantine_root(drive_root, quarantine_root)
    if batch_id is not None:
        validate_batch_id(batch_id)
    if expected_preview_id is not None:
        if (
            not isinstance(expected_preview_id, str)
            or not expected_preview_id.strip()
        ):
            raise ValueError("expected_preview_id must be a non-empty string")
        expected_preview_id = expected_preview_id.strip()

    guard = schema.writer_lock(connection) if not dry_run else nullcontext()
    with guard:
        return _execute_quarantine_locked(
            connection,
            min_confidence=min_confidence,
            dry_run=dry_run,
            batch_id=batch_id,
            drive_root=drive_root,
            quarantine_root=quarantine_root,
            extra_deny=extra_deny,
            policy=policy,
            limit=limit,
            now=now,
            expected_preview_id=expected_preview_id,
        )

def _execute_quarantine_locked(
    connection: sqlite3.Connection,
    *,
    min_confidence: float,
    dry_run: bool,
    batch_id: str | None,
    drive_root: str | os.PathLike[str] | None,
    quarantine_root: str | os.PathLike[str] | None,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
    limit: int | None,
    now: datetime | None,
    expected_preview_id: str | None = None,
) -> QuarantineResult:
    if connection.row_factory is None:
        connection.row_factory = sqlite3.Row
    min_confidence = guardrails.validate_quarantine_min_confidence(
        min_confidence, label="min_confidence"
    )
    if limit is not None and int(limit) < 0:
        raise ValueError("limit must be non-negative")

    explicit_qroot = validate_quarantine_root(drive_root, quarantine_root)
    explicit_root = explicit_qroot.parent if explicit_qroot is not None else None
    current = now or datetime.now(timezone.utc)
    now_iso = schema.to_utc_iso(current.timestamp()) or schema.utc_now_iso()
    if not dry_run and expected_preview_id is not None:
        import triage_preview as preview

        current_preview_id = preview.preview_fingerprint(
            connection,
            min_confidence=min_confidence,
            drive_root=drive_root,
            quarantine_root=quarantine_root,
            extra_deny=extra_deny,
            policy=policy,
            limit=limit,
            now=now,
        )
        if current_preview_id != expected_preview_id:
            raise preview.StalePreviewError(
                "preview is stale: one or more previewed items changed since "
                "preview; re-run preview and retry with the new --preview-id"
            )
    if not dry_run:
        _reconcile_quarantine_journal_locked(
            connection,
            now_iso=now_iso,
            extra_deny=extra_deny,
            policy=policy,
        )
    conflict_index = _journal_conflict_index(connection)
    if batch_id is not None:
        batch = validate_batch_id(batch_id)
    else:
        batch = new_batch_id(connection, now=current)
    rows = _candidate_rows(connection, float(min_confidence), limit)
    planned_paths = frozenset(
        guardrails.normalize_path(_absolute(str(row["abs_path"] or "")))
        for row in rows
        if row["abs_path"]
    )

    items: list[QuarantineItem] = []
    for row in rows:
        file_id = int(row["file_id"])
        db_size = _size_or_none(row["size_bytes"])
        size = db_size
        if db_size is None:
            # A stored size that is not exact and in range cannot be compared
            # with the live file, so block it before this row's path validation
            # or any filesystem access (inventory path normalization precedes
            # this loop).
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=str(row["abs_path"] or ""),
                    quarantine_path="",
                    size_bytes=None,
                    status="blocked",
                    reason=_MALFORMED_SIZE,
                )
            )
            if not dry_run:
                _block_decision(connection, int(row["decision_id"]), now_iso)
            continue
        raw_original = row["abs_path"]
        try:
            guardrails.validate_path_form(raw_original)
        except ValueError as error:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=str(raw_original or ""),
                    quarantine_path="",
                    size_bytes=size,
                    status="blocked",
                    reason=guardrails.redact_text(f"invalid source path: {error}"),
                )
            )
            if not dry_run:
                _block_decision(connection, int(row["decision_id"]), now_iso)
            continue
        original = _absolute(raw_original)
        approval_reason = guardrails.ai_quarantine_requires_operator_approval(
            decision_source=row["decision_source"],
            target_type=row["target_type"],
            category=row["category"],
            filename=raw_original,
        )
        if approval_reason is not None:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path="",
                    size_bytes=size,
                    status="blocked",
                    reason=approval_reason,
                )
            )
            if not dry_run:
                _block_decision(connection, int(row["decision_id"]), now_iso)
            continue
        if _has_journal_conflict(
            conflict_index,
            decision_id=int(row["decision_id"]),
            file_id=file_id,
            paths=(original,),
        ):
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path="",
                    size_bytes=size,
                    status="blocked",
                    reason=(
                        "unresolved quarantine journal conflict blocks this path; "
                        "operator review required"
                    ),
                )
            )
            continue

        platform_reason = _recorded_platform_mismatch(connection, file_id)
        if platform_reason:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path="",
                    size_bytes=size,
                    status="blocked",
                    reason=platform_reason,
                )
            )
            continue

        # Guardrails run before *any* filesystem metadata call so a forged
        # protected-path row is rejected without even stat-ing the path.
        state, reason = _evaluate_source(
            original, extra_deny=extra_deny, policy=policy
        )
        if state != "ok":
            if state == "blocked" and not dry_run:
                _block_decision(connection, int(row["decision_id"]), now_iso)
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path="",
                    size_bytes=size,
                    status="blocked" if state == "offline" else state,
                    reason=reason,
                )
            )
            continue

        mount_root = (
            explicit_root if explicit_root is not None else _volume_root(original)
        )
        mount_reason = _validate_mounted_volume_identity(
            (
                str(mount_root),
                original,
                str(mount_root / QUARANTINE_FOLDER_NAME),
            ),
            row["drive_serial"],
            label="quarantine source",
        )
        if mount_reason:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path="",
                    size_bytes=size,
                    status="blocked",
                    reason=guardrails.redact_text(mount_reason),
                )
            )
            continue

        binding_reason = content_identity.validate_decision_binding(row, row)
        if binding_reason:
            if not dry_run:
                _return_decision_to_review(
                    connection,
                    int(row["decision_id"]),
                    now_iso,
                    reason=binding_reason,
                )
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path="",
                    size_bytes=size,
                    status="blocked",
                    reason=binding_reason,
                )
            )
            continue

        freshness, freshness_reason, source_info = _check_source_freshness(
            original,
            expected_size=db_size,
            expected_mtime=row["mtime_utc"],
            expected_hash=row["full_hash"],
            expected_inode=row["inode_id"],
        )
        if freshness != "ok":
            if freshness == "stale" and not dry_run:
                _return_decision_to_review(
                    connection,
                    int(row["decision_id"]),
                    now_iso,
                    reason=freshness_reason,
                )
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path="",
                    size_bytes=size,
                    status=(
                        "blocked"
                        if freshness in ("stale", "offline", "blocked")
                        else "skipped"
                    ),
                    reason=freshness_reason,
                )
            )
            continue
        if source_info is not None:
            size = int(source_info.st_size)

        if row["group_id"] is not None:
            survivor_state, survivor_reason = _check_group_survivor(
                connection,
                group_id=row["group_id"],
                candidate_file_id=file_id,
                planned_paths=planned_paths,
                extra_deny=extra_deny,
                policy=policy,
            )
            if survivor_state != "ok":
                items.append(
                    QuarantineItem(
                        file_id=file_id,
                        original_path=original,
                        quarantine_path="",
                        size_bytes=size,
                        status="blocked",
                        reason=survivor_reason,
                    )
                )
                continue

        if explicit_root is not None and not _is_within(original, explicit_root):
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path="",
                    size_bytes=size,
                    status="skipped",
                    reason="outside configured drive root",
                )
            )
            continue

        root = explicit_root if explicit_root is not None else _volume_root(original)
        relative = _relative_to_root(original, str(root))
        if relative is None or not relative.parts:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path="",
                    size_bytes=size,
                    status="skipped",
                    reason="could not derive a safe relative path",
                )
            )
            continue
        try:
            relative = _validate_relative_path(relative)
        except ValueError as error:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path="",
                    size_bytes=size,
                    status="blocked",
                    reason=guardrails.redact_text(
                        f"unsafe relative source path: {error}"
                    ),
                )
            )
            if not dry_run:
                _block_decision(connection, int(row["decision_id"]), now_iso)
            continue

        expected_qroot = root / QUARANTINE_FOLDER_NAME
        qroot = explicit_qroot if explicit_qroot is not None else expected_qroot
        batch_root = qroot / batch
        destination_path = batch_root / relative
        destination = str(destination_path)
        canonical_expected_qroot = guardrails.normalize_path(expected_qroot)
        canonical_qroot = guardrails.normalize_path(qroot)
        canonical_batch_root = guardrails.normalize_path(batch_root)
        canonical_expected_batch_root = guardrails.normalize_path(
            expected_qroot / batch
        )
        canonical_destination = guardrails.normalize_path(destination_path)
        if (
            canonical_qroot != canonical_expected_qroot
            or canonical_batch_root != canonical_expected_batch_root
            or not _is_within(canonical_destination, canonical_batch_root)
            or canonical_destination == canonical_batch_root
            or canonical_destination == guardrails.normalize_path(original)
            or not _is_within(canonical_destination, canonical_qroot)
        ):
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=destination,
                    size_bytes=size,
                    status="blocked",
                    reason="destination escapes the quarantine batch folder",
                )
            )
            if not dry_run:
                _block_decision(connection, int(row["decision_id"]), now_iso)
            continue

        dest_result = guardrails.check_guarded_path(
            destination,
            anchor=root,
            extra_deny=extra_deny,
            policy=policy,
            allow_missing=True,
        )
        if not dest_result.safe:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=destination,
                    size_bytes=size,
                    status="blocked",
                    reason=(
                        "quarantine destination blocked: " + dest_result.reason
                    ),
                )
            )
            if not dry_run:
                _block_decision(connection, int(row["decision_id"]), now_iso)
            continue

        if connection.execute(
            "SELECT 1 FROM quarantine_actions "
            "WHERE original_path_key = ? AND status = 'quarantined' LIMIT 1",
            (_quarantine_original_path_key(connection, file_id, original),),
        ).fetchone():
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=destination,
                    size_bytes=size,
                    status="skipped",
                    reason="a live quarantine action already exists for this path",
                )
            )
            continue

        if os.path.lexists(destination):
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=destination,
                    size_bytes=size,
                    status="blocked",
                    reason="quarantine destination already exists",
                )
            )
            if not dry_run:
                _block_decision(connection, int(row["decision_id"]), now_iso)
            continue

        changed_reason = _decision_changed_reason(connection, row)
        if changed_reason:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=destination,
                    size_bytes=size,
                    status="skipped",
                    reason=changed_reason,
                )
            )
            continue

        if dry_run:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=destination,
                    size_bytes=size,
                    status="planned",
                    reason="dry run; no files were moved",
                )
            )
            continue

        created = guardrails.create_guarded_directory(
            os.path.dirname(destination),
            anchor=root,
            extra_deny=extra_deny,
            policy=policy,
        )
        if not created.safe:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=destination,
                    size_bytes=size,
                    status="blocked",
                    reason=f"quarantine destination blocked: {created.reason}",
                )
            )
            if not dry_run:
                _block_decision(connection, int(row["decision_id"]), now_iso)
            continue
        post_create = guardrails.check_guarded_path(
            destination,
            anchor=root,
            extra_deny=extra_deny,
            policy=policy,
            allow_missing=True,
        )
        if not post_create.safe or post_create.exists:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=destination,
                    size_bytes=size,
                    status="blocked",
                    reason=(
                        "quarantine destination already exists"
                        if post_create.safe
                        else "quarantine destination blocked: " + post_create.reason
                    ),
                )
            )
            if not dry_run:
                _block_decision(connection, int(row["decision_id"]), now_iso)
            continue

        try:
            source_identity = _capture_file_identity(original)
        except (OSError, ValueError):
            _return_decision_to_review(connection, int(row["decision_id"]), now_iso)
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=destination,
                    size_bytes=size,
                    status="blocked",
                    reason="source changed since analysis: full hash unreadable",
                )
            )
            continue
        stale_reason = _source_snapshot_stale_reason(
            source_identity,
            expected_size=db_size,
            expected_mtime=row["mtime_utc"],
            expected_hash=row["full_hash"],
            expected_inode=row["inode_id"],
        )
        if stale_reason:
            _return_decision_to_review(
                connection,
                int(row["decision_id"]),
                now_iso,
                reason=stale_reason,
            )
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=destination,
                    size_bytes=size,
                    status="blocked",
                    reason=stale_reason,
                )
            )
            continue
        expected_sha256 = source_identity.sha256

        temp_path = (
            _new_partial_path(destination)
            if not _same_device(original, os.path.dirname(destination))
            else None
        )
        root_text = _absolute(root)
        qroot_text = _absolute(qroot)
        batch_rel_path = relative.as_posix()
        journal_id: int | None = None
        try:
            with schema.durable_write(connection):
                with connection:
                    cursor = connection.execute(
                        "INSERT INTO quarantine_journal ("
                        "batch_id, decision_id, file_id, operation, phase, "
                        "drive_root, drive_serial, quarantine_root, batch_rel_path, "
                        "original_path, quarantine_path, temp_path, size_bytes, "
                        "expected_sha256, created_at, updated_at"
                        ") VALUES (?, ?, ?, 'move', 'prepared', ?, ?, ?, ?, "
                        "?, ?, ?, ?, ?, ?, ?)",
                        (
                            batch,
                            int(row["decision_id"]),
                            file_id,
                            root_text,
                            row["drive_serial"],
                            qroot_text,
                            batch_rel_path,
                            original,
                            destination,
                            temp_path,
                            size,
                            expected_sha256,
                            now_iso,
                            now_iso,
                        ),
                    )
                    if cursor.lastrowid is None:
                        raise sqlite3.IntegrityError(
                            "could not allocate quarantine journal id"
                        )
                    journal_id = int(cursor.lastrowid)
                if temp_path is not None:
                    move_mode = _atomic_move(
                        original,
                        destination,
                        temp_path=temp_path,
                        expected_identity=source_identity,
                    )
                else:
                    move_mode = _atomic_move(
                        original,
                        destination,
                        expected_identity=source_identity,
                    )
                _verify_destination_identity(
                    destination,
                    source_identity,
                    require_same_location=(move_mode == "rename"),
                    label="quarantine destination",
                )
                _finalize_move_audit(
                    connection,
                    journal_id=journal_id,
                    batch_id=batch,
                    file_id=file_id,
                    decision_id=int(row["decision_id"]),
                    original_path=original,
                    quarantine_path=destination,
                    size_bytes=size,
                    decision_source=str(row["decision_source"]),
                    confidence=float(row["confidence"]),
                    reason=str(row["reason"]),
                    sha256=expected_sha256,
                    drive_root=root_text,
                    drive_serial=row["drive_serial"],
                    quarantine_root=qroot_text,
                    batch_rel_path=batch_rel_path,
                    now_iso=now_iso,
                )
        except (OSError, sqlite3.Error) as error:
            if journal_id is not None:
                try:
                    journal_row = connection.execute(
                        "SELECT * FROM quarantine_journal WHERE journal_id = ?",
                        (journal_id,),
                    ).fetchone()
                    if journal_row is not None:
                        conflict_state = getattr(error, "conflict_state", None)
                        if conflict_state:
                            _mark_journal_needs_operator(
                                connection,
                                journal_row,
                                conflict_state=str(conflict_state),
                                detail=guardrails.redact_text(str(error)),
                                now_iso=now_iso,
                            )
                        else:
                            _reconcile_journal_entry(
                                connection,
                                journal_row,
                                now_iso=now_iso,
                                extra_deny=extra_deny,
                                policy=policy,
                            )
                except (OSError, sqlite3.Error, ValueError):
                    pass
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=destination,
                    size_bytes=size,
                    status=(
                        "blocked"
                        if isinstance(error, MutationVerificationError)
                        else "failed"
                    ),
                    reason=guardrails.redact_text(str(error)),
                )
            )
            continue

        items.append(
            QuarantineItem(
                file_id=file_id,
                original_path=original,
                quarantine_path=destination,
                size_bytes=size,
                status="moved",
                reason="",
            )
        )

    return QuarantineResult(batch_id=batch, dry_run=dry_run, items=tuple(items))

def list_batches(connection: sqlite3.Connection) -> list[dict[str, Any]]:
    """Return quarantine batches with live counts and bytes (read-only)."""

    rows = connection.execute(
        "SELECT batch_id, "
        "       SUM(CASE WHEN status = 'quarantined' THEN 1 ELSE 0 END) AS live_count, "
        "       SUM(CASE WHEN status = 'quarantined' THEN size_bytes ELSE 0 END) "
        "           AS live_bytes, "
        "       MIN(moved_at) AS first_moved_at, MAX(moved_at) AS last_moved_at "
        "FROM quarantine_actions GROUP BY batch_id ORDER BY batch_id DESC"
    ).fetchall()
    return [
        {
            "batch_id": str(row["batch_id"]),
            "live_count": int(row["live_count"] or 0),
            "live_bytes": int(row["live_bytes"] or 0),
            "first_moved_at": row["first_moved_at"],
            "last_moved_at": row["last_moved_at"],
        }
        for row in rows
    ]

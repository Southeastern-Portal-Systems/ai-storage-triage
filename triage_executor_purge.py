"""Approval-gated permanent deletion of aged, verified quarantine files."""

from __future__ import annotations

import os
import sqlite3
import stat
from collections.abc import Iterable
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from typing import Any

import triage_guardrails as guardrails
import triage_schema as schema

from triage_executor_fs import _prune_empty_parents
from triage_executor_journal import (
    _mark_journal_needs_operator,
    _purge_file_inventory_scope,
    _reconcile_journal_entry,
    _reconcile_quarantine_journal_locked,
    _stored_action_hash,
)
from triage_executor_models import (
    DEFAULT_PURGE_AFTER_DAYS,
    MutationVerificationError,
    QuarantineItem,
    QuarantineResult,
    _require_bool,
    executor_facade,
)
from triage_executor_paths import (
    _validate_mounted_volume_identity,
    _validated_action_provenance,
    validate_batch_id,
)
from triage_executor_platform import (
    action_footprint,
    action_history_reason,
    action_platform_reason,
    blocking_journal_index,
    footprint_blocked,
)

def purge_quarantine(
    connection: sqlite3.Connection,
    *,
    batch_id: str | None = None,
    older_than_days: float = DEFAULT_PURGE_AFTER_DAYS,
    confirm: bool = False,
    dry_run: bool = True,
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
    policy: guardrails.GuardrailPolicy | None = None,
    now: datetime | None = None,
) -> QuarantineResult:
    """Permanently delete aged quarantine files after explicit operator approval.

    Nothing is deleted unless ``confirm is True`` **and** ``dry_run is False``.
    Every candidate must still be inside a ``_QUARANTINE`` folder and must pass the
    deny-list gate.  This is the only function in the repository allowed to call
    ``os.remove`` on user data.  Non-dry-run calls acquire the database
    single-writer lock for the whole operation.
    """

    confirm = _require_bool(confirm, "confirm")
    dry_run = _require_bool(dry_run, "dry_run")
    if float(older_than_days) < 0:
        raise ValueError("older_than_days must be non-negative")
    if batch_id is not None:
        validate_batch_id(batch_id)
    guard = schema.writer_lock(connection) if not dry_run else nullcontext()
    with guard:
        return _purge_quarantine_locked(
            connection,
            batch_id=batch_id,
            older_than_days=older_than_days,
            confirm=confirm,
            dry_run=dry_run,
            extra_deny=extra_deny,
            policy=policy,
            now=now,
        )

def _purge_quarantine_locked(
    connection: sqlite3.Connection,
    *,
    batch_id: str | None,
    older_than_days: float,
    confirm: bool,
    dry_run: bool,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
    now: datetime | None,
) -> QuarantineResult:
    confirm = _require_bool(confirm, "confirm")
    dry_run = _require_bool(dry_run, "dry_run")
    if float(older_than_days) < 0:
        raise ValueError("older_than_days must be non-negative")
    validated_filter = (
        validate_batch_id(batch_id) if batch_id is not None else None
    )
    if connection.row_factory is None:
        connection.row_factory = sqlite3.Row

    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    now_iso = schema.to_utc_iso(current.timestamp()) or schema.utc_now_iso()
    cutoff = schema.to_utc_iso(
        (current.astimezone(timezone.utc) - timedelta(days=float(older_than_days))).timestamp()
    )
    if cutoff is None:
        raise ValueError("could not compute purge cutoff")

    if not dry_run:
        _reconcile_quarantine_journal_locked(
            connection,
            now_iso=now_iso,
            extra_deny=extra_deny,
            policy=policy,
        )
    conflict_index = blocking_journal_index(
        connection, include_active=not dry_run
    )

    sql = (
        "SELECT * FROM quarantine_actions "
        "WHERE status = 'quarantined' AND moved_at <= ?"
    )
    params: list[Any] = [cutoff]
    if validated_filter is not None:
        sql += " AND batch_id = ?"
        params.append(validated_filter)
    sql += " ORDER BY moved_at, action_id"
    rows = connection.execute(sql, params).fetchall()

    approved = confirm is True and dry_run is False
    items: list[QuarantineItem] = []

    for row in rows:
        action_id = int(row["action_id"])
        size = int(row["size_bytes"] or 0)
        file_id = int(row["file_id"]) if row["file_id"] is not None else None
        raw_source = row["quarantine_path"]
        raw_original = row["original_path"]
        platform_reason = action_platform_reason(connection, row)
        if platform_reason:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=str(raw_original or ""),
                    quarantine_path=str(raw_source or ""),
                    size_bytes=size,
                    status="blocked",
                    reason=guardrails.redact_text(platform_reason),
                )
            )
            continue
        try:
            validated = _validated_action_provenance(connection, row)
        except (TypeError, ValueError) as error:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=str(raw_original or ""),
                    quarantine_path=str(raw_source or ""),
                    size_bytes=size,
                    status="blocked",
                    reason=guardrails.redact_text(
                        f"quarantine path failed containment check: {error}"
                    ),
                )
            )
            continue
        history_reason = action_history_reason(connection, row)
        if history_reason:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=str(raw_original or ""),
                    quarantine_path=str(raw_source or ""),
                    size_bytes=size,
                    status="blocked",
                    reason=guardrails.redact_text(history_reason),
                )
            )
            continue
        structure_root = validated["drive_root"]
        qroot = validated["quarantine_root"]
        original = validated["original"]
        source = validated["quarantine"]
        mount_reason = _validate_mounted_volume_identity(
            (structure_root, original, source, qroot),
            validated.get("drive_serial"),
            label="purge action",
        )
        if mount_reason:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=guardrails.redact_text(mount_reason),
                )
            )
            continue
        if footprint_blocked(
            conflict_index, action_footprint(connection, row)
        ):
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=(
                        "unresolved quarantine journal conflict blocks this path; "
                        "operator review required"
                    ),
                )
            )
            continue
        stored_sha, hash_error = _stored_action_hash(row)
        if stored_sha is None:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=hash_error,
                )
            )
            continue

        source_result = guardrails.check_guarded_path(
            source,
            anchor=structure_root,
            extra_deny=extra_deny,
            policy=policy,
            allow_missing=False,
        )
        if not source_result.safe:
            if source_result.reason == "path does not exist":
                items.append(
                    QuarantineItem(
                        file_id=file_id,
                        original_path=original,
                        quarantine_path=source,
                        size_bytes=size,
                        status="missing",
                        reason="quarantined file is no longer present",
                    )
                )
                if approved:
                    with schema.durable_write(connection):
                        with connection:
                            connection.execute(
                                "UPDATE quarantine_actions SET status = 'missing' "
                                "WHERE action_id = ?",
                                (action_id,),
                            )
                continue
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=(
                        "quarantined path blocked: " + source_result.reason
                    ),
                )
            )
            continue

        try:
            source_info = os.lstat(source)
        except FileNotFoundError:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="missing",
                    reason="quarantined file is no longer present",
                )
            )
            if approved:
                with schema.durable_write(connection):
                    with connection:
                        connection.execute(
                            "UPDATE quarantine_actions SET status = 'missing' "
                            "WHERE action_id = ?",
                            (action_id,),
                        )
            continue
        except OSError:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason="quarantined path is not readable",
                )
            )
            continue
        if not stat.S_ISREG(source_info.st_mode):
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason="quarantined path is not a regular file",
                )
            )
            continue

        verify_state, verify_reason = executor_facade()._verify_stored_quarantine_source(
            source, expected_size=size, stored_sha256=stored_sha
        )
        if verify_state != "ok":
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status=verify_state,
                    reason=verify_reason,
                )
            )
            continue
        expected_sha256 = stored_sha

        inventory_scope, inventory_detail, _inventory_file_id = (
            _purge_file_inventory_scope(connection, row)
        )
        if inventory_scope == "ambiguous":
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=guardrails.redact_text(
                        f"{inventory_detail}; operator review required"
                    ),
                )
            )
            continue

        if not approved:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="planned",
                    reason=(
                        "dry run; purge not executed"
                        if dry_run
                        else "approval required; purge not executed"
                    ),
                )
            )
            continue

        try:
            source_identity = executor_facade()._capture_file_identity(
                source,
                expected_size=size,
                expected_sha256=stored_sha,
            )
        except (OSError, ValueError) as error:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=guardrails.redact_text(
                        f"quarantined file failed verification: {error}"
                    ),
                )
            )
            continue

        batch_rel_path = validated["batch_rel_path"]
        root_text = validated["drive_root"]
        qroot_text = validated["quarantine_root"]
        decision_row = (
            connection.execute(
                "SELECT decision_id FROM triage_decisions WHERE file_id = ? "
                "ORDER BY decision_id DESC LIMIT 1",
                (file_id,),
            ).fetchone()
            if file_id is not None
            else None
        )
        decision_id = (
            int(decision_row["decision_id"]) if decision_row is not None else None
        )
        journal_id: int | None = None
        try:
            with schema.durable_write(connection):
                with connection:
                    cursor = connection.execute(
                        "INSERT INTO quarantine_journal ("
                        "action_id, batch_id, decision_id, file_id, operation, phase, "
                        "drive_root, drive_serial, quarantine_root, batch_rel_path, "
                        "original_path, quarantine_path, temp_path, size_bytes, "
                        "expected_sha256, created_at, updated_at"
                        ") VALUES (?, ?, ?, ?, 'purge', 'purge_prepared', "
                        "?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?)",
                        (
                            action_id,
                            str(row["batch_id"]),
                            decision_id,
                            file_id,
                            root_text,
                            validated["drive_serial"],
                            qroot_text,
                            batch_rel_path,
                            original,
                            source,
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
                executor_facade()._delete_file(
                    source, expected_identity=source_identity
                )
                executor_facade()._finalize_purge_audit(
                    connection,
                    journal_id=journal_id,
                    action_id=action_id,
                    file_id=file_id,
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
                    quarantine_path=source,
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

        _prune_empty_parents(os.path.dirname(source), str(qroot))
        items.append(
            QuarantineItem(
                file_id=file_id,
                original_path=original,
                quarantine_path=source,
                size_bytes=size,
                status="purged",
                reason="",
            )
        )

    return QuarantineResult(
        batch_id=validated_filter,
        dry_run=dry_run,
        items=tuple(items),
        approval_required=not approved,
    )

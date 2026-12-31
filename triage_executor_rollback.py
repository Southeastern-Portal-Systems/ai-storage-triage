"""Quarantine rollback: verified restore to exact original paths without overwrite."""

from __future__ import annotations

import os
import sqlite3
import stat
from collections.abc import Iterable, Sequence
from contextlib import nullcontext
from datetime import datetime, timezone
from typing import Any

import triage_guardrails as guardrails
import triage_linux_preview as linux_preview
import triage_platform as platform
import triage_schema as schema

from triage_executor_fs import _new_partial_path, _prune_empty_parents
from triage_executor_journal import (
    _has_journal_conflict,
    _journal_conflict_index,
    _mark_journal_needs_operator,
    _reconcile_journal_entry,
    _reconcile_quarantine_journal_locked,
    _stored_action_hash,
)
from triage_executor_journal_records import _quarantine_platform_kind
from triage_executor_models import (
    MutationVerificationError,
    QuarantineItem,
    QuarantineResult,
    _require_bool,
    executor_facade,
)
from triage_executor_paths import (
    _absolute,
    _validate_mounted_volume_identity,
    _validated_action_provenance,
    validate_batch_id,
)

def _recorded_platform_mismatch(
    connection: sqlite3.Connection, file_id: int | None
) -> str:
    """Refuse a rollback whose inventory was recorded under a different platform.

    Restore derives its lookup key with this host's kind, so a Windows inventory may
    not be rolled back on Linux (or the reverse).  ``NULL`` resolves to ``windows``
    exactly as the key trigger does; an unknown platform fails closed (§2.3.4).
    """

    try:
        recorded = _quarantine_platform_kind(connection, file_id)
    except platform.PlatformError as error:
        return guardrails.redact_text(str(error))
    if recorded != platform.platform_kind():
        return "recorded platform does not match this host"
    return ""

def _rollback_rows(
    connection: sqlite3.Connection,
    rows: Sequence[sqlite3.Row],
    *,
    dry_run: bool,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
    now_iso: str,
) -> QuarantineResult:
    items: list[QuarantineItem] = []
    batch_id = str(rows[0]["batch_id"]) if rows else None
    conflict_index = _journal_conflict_index(connection)

    for row in rows:
        action_id = int(row["action_id"])
        file_id = int(row["file_id"]) if row["file_id"] is not None else None
        size = int(row["size_bytes"] or 0)
        raw_source = row["quarantine_path"]
        raw_destination = row["original_path"]
        platform_reason = _recorded_platform_mismatch(connection, file_id)
        if platform_reason:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=str(raw_destination or ""),
                    quarantine_path=str(raw_source or ""),
                    size_bytes=size,
                    status="blocked",
                    reason=platform_reason,
                )
            )
            continue
        try:
            validated = _validated_action_provenance(connection, row)
        except (TypeError, ValueError) as error:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=str(raw_destination or ""),
                    quarantine_path=str(raw_source or ""),
                    size_bytes=size,
                    status="blocked",
                    reason=guardrails.redact_text(
                        f"quarantine path failed containment check: {error}"
                    ),
                )
            )
            continue
        structure_root = validated["drive_root"]
        qroot = validated["quarantine_root"]
        batch_root = validated["batch_root"]
        source = validated["quarantine"]
        destination = validated["original"]
        mount_reason = _validate_mounted_volume_identity(
            (structure_root, destination, source, qroot),
            validated.get("drive_serial"),
            label="rollback action",
        )
        if mount_reason:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=destination,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=guardrails.redact_text(mount_reason),
                )
            )
            continue
        if _has_journal_conflict(
            conflict_index,
            action_id=action_id,
            file_id=file_id,
            paths=(destination, source),
        ):
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=destination,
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
                    original_path=destination,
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
                        original_path=destination,
                        quarantine_path=source,
                        size_bytes=int(row["size_bytes"] or 0),
                        status="missing",
                        reason="quarantined file is no longer present",
                    )
                )
                if not dry_run:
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
                    original_path=destination,
                    quarantine_path=source,
                    size_bytes=int(row["size_bytes"] or 0),
                    status="blocked",
                    reason=f"quarantined path blocked: {source_result.reason}",
                )
            )
            continue

        dest_result = guardrails.check_guarded_path(
            destination,
            extra_deny=extra_deny,
            policy=policy,
            allow_missing=True,
        )
        if not dest_result.safe:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=destination,
                    quarantine_path=source,
                    size_bytes=int(row["size_bytes"] or 0),
                    status="blocked",
                    reason=f"original location now blocked: {dest_result.reason}",
                )
            )
            continue

        try:
            source_info = os.lstat(source)
        except FileNotFoundError:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=destination,
                    quarantine_path=source,
                    size_bytes=int(row["size_bytes"] or 0),
                    status="missing",
                    reason="quarantined file is no longer present",
                )
            )
            if not dry_run:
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
                    original_path=destination,
                    quarantine_path=source,
                    size_bytes=int(row["size_bytes"] or 0),
                    status="blocked",
                    reason="quarantined path is not readable",
                )
            )
            continue
        if not stat.S_ISREG(source_info.st_mode):
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=destination,
                    quarantine_path=source,
                    size_bytes=int(row["size_bytes"] or 0),
                    status="blocked",
                    reason="quarantined path is not a regular file",
                )
            )
            continue

        if os.path.lexists(destination):
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=destination,
                    quarantine_path=source,
                    size_bytes=int(row["size_bytes"] or 0),
                    status="blocked",
                    reason="original path already exists; refusing to overwrite",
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
                    original_path=destination,
                    quarantine_path=source,
                    size_bytes=size,
                    status=verify_state,
                    reason=verify_reason,
                )
            )
            continue

        if dry_run:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=destination,
                    quarantine_path=source,
                    size_bytes=int(row["size_bytes"] or 0),
                    status="planned",
                    reason="dry run; no files were restored",
                )
            )
            continue

        created = guardrails.create_guarded_directory(
            os.path.dirname(destination),
            extra_deny=extra_deny,
            policy=policy,
        )
        if not created.safe:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=destination,
                    quarantine_path=source,
                    size_bytes=int(row["size_bytes"] or 0),
                    status="blocked",
                    reason=f"original location blocked: {created.reason}",
                )
            )
            continue
        post_create = guardrails.check_guarded_path(
            destination,
            extra_deny=extra_deny,
            policy=policy,
            allow_missing=True,
        )
        if not post_create.safe or post_create.exists:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=destination,
                    quarantine_path=source,
                    size_bytes=int(row["size_bytes"] or 0),
                    status="blocked",
                    reason=(
                        "original path already exists; refusing to overwrite"
                        if post_create.safe
                        else f"original location now blocked: {post_create.reason}"
                    ),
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
                    original_path=destination,
                    quarantine_path=source,
                    size_bytes=size,
                    status=verify_state,
                    reason=verify_reason,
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
                    original_path=destination,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=guardrails.redact_text(
                        f"quarantined file failed verification: {error}"
                    ),
                )
            )
            continue
        expected_sha256 = stored_sha

        temp_path = (
            _new_partial_path(destination)
            if not executor_facade()._same_device(source, os.path.dirname(destination))
            else None
        )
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
                        ") VALUES (?, ?, ?, ?, 'rollback', 'rollback_prepared', "
                        "?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            action_id,
                            str(row["batch_id"]),
                            decision_id,
                            file_id,
                            root_text,
                            validated["drive_serial"],
                            qroot_text,
                            batch_rel_path,
                            destination,
                            source,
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
                    move_mode = executor_facade()._atomic_move(
                        source,
                        destination,
                        temp_path=temp_path,
                        expected_identity=source_identity,
                    )
                else:
                    move_mode = executor_facade()._atomic_move(
                        source,
                        destination,
                        expected_identity=source_identity,
                    )
                executor_facade()._verify_destination_identity(
                    destination,
                    source_identity,
                    require_same_location=(move_mode == "rename"),
                    label="restored destination",
                )
                executor_facade()._finalize_rollback_audit(
                    connection,
                    journal_id=journal_id,
                    action_id=action_id,
                    file_id=file_id,
                    now_iso=now_iso,
                )
                _prune_empty_parents(os.path.dirname(source), str(qroot))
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
                    original_path=destination,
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

        items.append(
            QuarantineItem(
                file_id=file_id,
                original_path=destination,
                quarantine_path=source,
                size_bytes=size,
                status="restored",
                reason="",
            )
        )

    return QuarantineResult(batch_id=batch_id, dry_run=dry_run, items=tuple(items))

def rollback_batch(
    connection: sqlite3.Connection,
    batch_id: str,
    *,
    dry_run: bool = True,
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
    policy: guardrails.GuardrailPolicy | None = None,
    now: datetime | None = None,
) -> QuarantineResult:
    """Restore every live quarantined action in ``batch_id`` to its original path."""

    dry_run = _require_bool(dry_run, "dry_run")
    if not dry_run:
        linux_preview.require_mutation_allowed("rollback-batch")
    validated_batch = validate_batch_id(batch_id)
    if connection.row_factory is None:
        connection.row_factory = sqlite3.Row
    current = now or datetime.now(timezone.utc)
    now_iso = schema.to_utc_iso(current.timestamp()) or schema.utc_now_iso()
    guard = schema.writer_lock(connection) if not dry_run else nullcontext()
    with guard:
        return _rollback_batch_locked(
            connection,
            validated_batch,
            dry_run=dry_run,
            extra_deny=extra_deny,
            policy=policy,
            now_iso=now_iso,
        )

def _rollback_batch_locked(
    connection: sqlite3.Connection,
    validated_batch: str,
    *,
    dry_run: bool,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
    now_iso: str,
) -> QuarantineResult:
    if not dry_run:
        _reconcile_quarantine_journal_locked(
            connection,
            now_iso=now_iso,
            extra_deny=extra_deny,
            policy=policy,
        )
    rows = connection.execute(
        "SELECT * FROM quarantine_actions "
        "WHERE batch_id = ? AND status = 'quarantined' ORDER BY action_id",
        (validated_batch,),
    ).fetchall()
    return _rollback_rows(
        connection,
        rows,
        dry_run=dry_run,
        extra_deny=extra_deny,
        policy=policy,
        now_iso=now_iso,
    )

def rollback_path(
    connection: sqlite3.Connection,
    original_path: str | os.PathLike[str],
    *,
    dry_run: bool = True,
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
    policy: guardrails.GuardrailPolicy | None = None,
    now: datetime | None = None,
) -> QuarantineResult:
    """Restore one file by its exact original path."""

    dry_run = _require_bool(dry_run, "dry_run")
    if not dry_run:
        linux_preview.require_mutation_allowed("rollback-path")
    absolute = _absolute(original_path)
    if connection.row_factory is None:
        connection.row_factory = sqlite3.Row
    current = now or datetime.now(timezone.utc)
    now_iso = schema.to_utc_iso(current.timestamp()) or schema.utc_now_iso()
    guard = schema.writer_lock(connection) if not dry_run else nullcontext()
    with guard:
        return _rollback_path_locked(
            connection,
            absolute,
            dry_run=dry_run,
            extra_deny=extra_deny,
            policy=policy,
            now_iso=now_iso,
        )

def _rollback_path_locked(
    connection: sqlite3.Connection,
    absolute: str,
    *,
    dry_run: bool,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
    now_iso: str,
) -> QuarantineResult:
    if not dry_run:
        _reconcile_quarantine_journal_locked(
            connection,
            now_iso=now_iso,
            extra_deny=extra_deny,
            policy=policy,
        )
    lookup_key = schema.compute_path_key(absolute, platform.platform_kind())
    rows = connection.execute(
        "SELECT * FROM quarantine_actions "
        "WHERE original_path_key = ? AND status = 'quarantined' ORDER BY action_id DESC",
        (lookup_key,),
    ).fetchall()
    return _rollback_rows(
        connection,
        rows,
        dry_run=dry_run,
        extra_deny=extra_deny,
        policy=policy,
        now_iso=now_iso,
    )

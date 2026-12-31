"""Locked quarantine hash and root-provenance verification/upgrade helpers."""

from __future__ import annotations

import os
import sqlite3
import stat
from collections.abc import Iterable
from contextlib import nullcontext
from datetime import datetime
from typing import Any

import triage_guardrails as guardrails
import triage_linux_preview as linux_preview
import triage_schema as schema

from triage_executor_journal import (
    _has_journal_conflict,
    _journal_conflict_index,
    _stored_action_hash,
    _verify_journal_file,
)
from triage_executor_models import (
    QuarantineItem,
    QuarantineResult,
    _require_bool,
    _utc_iso_for,
    executor_facade,
)
from triage_executor_paths import (
    QUARANTINE_FOLDER_NAME,
    _absolute,
    _is_within,
    _normalized_drive_identity,
    _relative_to_root,
    _validate_mounted_volume_identity,
    _validate_relative_path,
    _validated_action_provenance,
    validate_batch_id,
    validate_quarantine_root,
)

def verify_quarantine_hashes(
    connection: sqlite3.Connection,
    *,
    batch_id: str | None = None,
    dry_run: bool = True,
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
    policy: guardrails.GuardrailPolicy | None = None,
) -> QuarantineResult:
    """Verify quarantined files and baseline-hash legacy NULL rows.

    Existing ``quarantine_actions`` rows created before SHA-256 capture may have
    ``sha256 IS NULL``.  Rollback and purge refuse those rows.  This explicit
    operator step hashes each live quarantined file only when its path passes
    the guardrails and its size still matches the stored action size.  A
    present hash is verified, never overwritten; missing, unreadable, mismatched,
    or conflicting rows stay ``NULL`` and are reported as blocked/missing.
    Rows without trusted root provenance are blocked; run
    ``verify-quarantine-roots --apply`` first.  Non-dry-run calls acquire the
    single-writer lock for the whole upgrade.
    """

    dry_run = _require_bool(dry_run, "dry_run")
    if not dry_run:
        linux_preview.require_mutation_allowed("verify-quarantine-hashes")
    if batch_id is not None:
        validate_batch_id(batch_id)
    guard = schema.writer_lock(connection) if not dry_run else nullcontext()
    with guard:
        return _verify_quarantine_hashes_locked(
            connection,
            batch_id=batch_id,
            dry_run=dry_run,
            extra_deny=extra_deny,
            policy=policy,
        )

def _verify_quarantine_hashes_locked(
    connection: sqlite3.Connection,
    *,
    batch_id: str | None,
    dry_run: bool,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
) -> QuarantineResult:
    if connection.row_factory is None:
        connection.row_factory = sqlite3.Row
    validated_filter = validate_batch_id(batch_id) if batch_id is not None else None
    conflict_index = _journal_conflict_index(connection)
    sql = "SELECT * FROM quarantine_actions WHERE status = 'quarantined'"
    params: list[Any] = []
    if validated_filter is not None:
        sql += " AND batch_id = ?"
        params.append(validated_filter)
    sql += " ORDER BY action_id"
    rows = connection.execute(sql, params).fetchall()
    items: list[QuarantineItem] = []

    for row in rows:
        action_id = int(row["action_id"])
        size = int(row["size_bytes"] or 0)
        file_id = int(row["file_id"]) if row["file_id"] is not None else None
        raw_source = row["quarantine_path"]
        raw_original = row["original_path"]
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
        structure_root = validated["drive_root"]
        source = validated["quarantine"]
        original = validated["original"]
        mount_reason = _validate_mounted_volume_identity(
            (
                structure_root,
                original,
                source,
                validated["quarantine_root"],
            ),
            validated.get("drive_serial"),
            label="quarantine action",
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
        if _has_journal_conflict(
            conflict_index,
            action_id=action_id,
            file_id=file_id,
            paths=(original, source),
        ):
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=(
                        "unresolved quarantine journal conflict blocks hash "
                        "verification for this path"
                    ),
                )
            )
            continue
        stored_sha, hash_error = _stored_action_hash(row)
        if stored_sha is None and row["sha256"] is not None:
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
            if source_result.reason in ("path does not exist", "anchor path does not exist"):
                if not executor_facade()._drive_available(source):
                    items.append(
                        QuarantineItem(
                            file_id=file_id,
                            original_path=original,
                            quarantine_path=source,
                            size_bytes=size,
                            status="blocked",
                            reason="drive offline or unavailable",
                        )
                    )
                else:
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
                continue
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=f"quarantined path blocked: {source_result.reason}",
                )
            )
            continue
        if source_result.info is None or not stat.S_ISREG(source_result.info.st_mode):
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
        if int(source_result.info.st_size) != size:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=(
                        "quarantined file failed verification: size "
                        f"{int(source_result.info.st_size)} != recorded {size}"
                    ),
                )
            )
            continue
        try:
            actual_sha = executor_facade()._sha256(source)
        except (OSError, ValueError) as error:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=guardrails.redact_text(
                        f"quarantined file could not be hashed: {error}"
                    ),
                )
            )
            continue
        if stored_sha is not None:
            if actual_sha.lower() != stored_sha:
                items.append(
                    QuarantineItem(
                        file_id=file_id,
                        original_path=original,
                        quarantine_path=source,
                        size_bytes=size,
                        status="blocked",
                        reason="quarantined file failed verification: hash_mismatch",
                    )
                )
                continue
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="verified",
                    reason="stored SHA-256 verified",
                )
            )
            continue
        if dry_run:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="planned",
                    reason="dry run; baseline SHA-256 not stored",
                )
            )
            continue
        with schema.durable_write(connection):
            with connection:
                cursor = connection.execute(
                    "UPDATE quarantine_actions SET sha256 = ? "
                    "WHERE action_id = ? AND status = 'quarantined' "
                    "AND sha256 IS NULL",
                    (actual_sha, action_id),
                )
        if cursor.rowcount != 1:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason="baseline SHA-256 update conflicted; retry verification",
                )
            )
            continue
        items.append(
            QuarantineItem(
                file_id=file_id,
                original_path=original,
                quarantine_path=source,
                size_bytes=size,
                status="verified",
                reason="baseline SHA-256 stored",
            )
        )

    return QuarantineResult(
        batch_id=validated_filter, dry_run=dry_run, items=tuple(items)
    )

def verify_quarantine_provenance(
    connection: sqlite3.Connection,
    *,
    batch_id: str | None = None,
    drive_root: str | os.PathLike[str] | None = None,
    dry_run: bool = True,
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
    policy: guardrails.GuardrailPolicy | None = None,
) -> QuarantineResult:
    """Verify trusted root provenance and upgrade legacy quarantine rows.

    Rows with missing root provenance are never trusted from their stored
    ``quarantine_path``.  This explicit operator step derives the expected
    ``<drive_root>/_QUARANTINE/<batch>/<relative>`` layout from an explicit
    ``drive_root`` (or, for legacy volume-root actions, the original path's
    volume root), requires the stored quarantine path and live file to match,
    and writes the provenance columns only when all root metadata is absent.
    Conflicting or partially populated provenance is blocked and never
    overwritten.  Non-dry-run calls acquire the single-writer lock.
    """

    dry_run = _require_bool(dry_run, "dry_run")
    if not dry_run:
        linux_preview.require_mutation_allowed("verify-quarantine-roots")
    if batch_id is not None:
        validate_batch_id(batch_id)
    explicit_qroot = validate_quarantine_root(drive_root, None)
    explicit_root = explicit_qroot.parent if explicit_qroot is not None else None
    guard = schema.writer_lock(connection) if not dry_run else nullcontext()
    with guard:
        return _verify_quarantine_provenance_locked(
            connection,
            batch_id=batch_id,
            explicit_root=explicit_root,
            dry_run=dry_run,
            extra_deny=extra_deny,
            policy=policy,
        )

def _verify_quarantine_provenance_locked(
    connection: sqlite3.Connection,
    *,
    batch_id: str | None,
    explicit_root: Path | None,
    dry_run: bool,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
) -> QuarantineResult:
    if connection.row_factory is None:
        connection.row_factory = sqlite3.Row
    validated_filter = validate_batch_id(batch_id) if batch_id is not None else None
    conflict_index = _journal_conflict_index(connection)
    sql = "SELECT * FROM quarantine_actions WHERE status = 'quarantined'"
    params: list[Any] = []
    if validated_filter is not None:
        sql += " AND batch_id = ?"
        params.append(validated_filter)
    sql += " ORDER BY action_id"
    rows = connection.execute(sql, params).fetchall()
    items: list[QuarantineItem] = []

    for row in rows:
        action_id = int(row["action_id"])
        size = int(row["size_bytes"] or 0)
        file_id = int(row["file_id"]) if row["file_id"] is not None else None
        raw_source = row["quarantine_path"]
        raw_original = row["original_path"]
        try:
            guardrails.validate_path_form(raw_original, require_absolute=True)
            guardrails.validate_path_form(raw_source, require_absolute=True)
            original_abs = _absolute(raw_original)
            source_abs = _absolute(raw_source)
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
        if _has_journal_conflict(
            conflict_index,
            action_id=action_id,
            file_id=file_id,
            paths=(original_abs, source_abs),
        ):
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original_abs,
                    quarantine_path=source_abs,
                    size_bytes=size,
                    status="blocked",
                    reason=(
                        "unresolved quarantine journal conflict blocks root "
                        "provenance verification for this path"
                    ),
                )
            )
            continue

        root_values = (
            row["drive_root"],
            row["quarantine_root"],
            row["batch_rel_path"],
        )
        root_present = [
            value is not None and str(value).strip() != "" for value in root_values
        ]
        mode = "verify"
        try:
            if all(root_present):
                validated = _validated_action_provenance(connection, row)
            elif any(root_present):
                raise ValueError(
                    "quarantine action has incomplete trusted quarantine root "
                    "provenance; manual review required"
                )
            else:
                mode = "upgrade"
                validated_batch = validate_batch_id(row["batch_id"])
                root = (
                    explicit_root
                    if explicit_root is not None
                    else executor_facade()._volume_root(original_abs)
                )
                if not _is_within(original_abs, root) or guardrails.normalize_path(
                    original_abs
                ) == guardrails.normalize_path(root):
                    raise ValueError(
                        "legacy action original path is outside the trusted "
                        "drive root"
                    )
                relative_source = _relative_to_root(original_abs, str(root))
                if relative_source is None or not relative_source.parts:
                    raise ValueError(
                        "legacy action original path has no safe relative layout"
                    )
                relative = _validate_relative_path(relative_source)
                qroot = root / QUARANTINE_FOLDER_NAME
                expected_quarantine = qroot / validated_batch / relative
                if guardrails.normalize_path(
                    expected_quarantine
                ) != guardrails.normalize_path(source_abs):
                    raise ValueError(
                        "legacy action quarantine_path does not match the trusted "
                        "root layout"
                    )
                raw_serial = row["drive_serial"]
                serial = _normalized_drive_identity(raw_serial)
                effective_serial = (
                    raw_serial.strip()
                    if isinstance(raw_serial, str) and raw_serial.strip()
                    else None
                )
                if file_id is not None:
                    file_row = connection.execute(
                        "SELECT drive_serial FROM files WHERE file_id = ?",
                        (file_id,),
                    ).fetchone()
                    if (
                        file_row is not None
                        and file_row["drive_serial"] is not None
                    ):
                        file_serial_raw = file_row["drive_serial"]
                        file_serial = _normalized_drive_identity(file_serial_raw)
                        if serial is not None and serial != file_serial:
                            raise ValueError(
                                "legacy action stored drive identity does not "
                                "match inventory drive_serial"
                            )
                        if effective_serial is None:
                            effective_serial = str(file_serial_raw).strip()
                validated = {
                    "batch_id": validated_batch,
                    "original": original_abs,
                    "quarantine": source_abs,
                    "drive_root": str(root),
                    "quarantine_root": str(qroot),
                    "batch_rel_path": relative.as_posix(),
                    "drive_serial": effective_serial,
                }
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

        source = validated["quarantine"]
        original = validated["original"]
        mount_reason = _validate_mounted_volume_identity(
            (
                validated["drive_root"],
                original,
                source,
                validated["quarantine_root"],
            ),
            validated.get("drive_serial"),
            label="quarantine action",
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
        source_result = guardrails.check_guarded_path(
            source,
            anchor=validated["drive_root"],
            extra_deny=extra_deny,
            policy=policy,
            allow_missing=False,
        )
        if not source_result.safe:
            if source_result.reason in (
                "path does not exist",
                "anchor path does not exist",
            ):
                if not executor_facade()._drive_available(source):
                    items.append(
                        QuarantineItem(
                            file_id=file_id,
                            original_path=original,
                            quarantine_path=source,
                            size_bytes=size,
                            status="blocked",
                            reason="drive offline or unavailable",
                        )
                    )
                else:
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
                continue
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=f"quarantined path blocked: {source_result.reason}",
                )
            )
            continue
        if source_result.info is None or not stat.S_ISREG(source_result.info.st_mode):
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
        if int(source_result.info.st_size) != size:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=(
                        "quarantined file failed verification: size "
                        f"{int(source_result.info.st_size)} != recorded {size}"
                    ),
                )
            )
            continue
        if row["sha256"] is not None:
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
            verified, why = _verify_journal_file(
                source,
                source_result.info,
                expected_size=size,
                expected_sha256=stored_sha,
            )
            if not verified:
                items.append(
                    QuarantineItem(
                        file_id=file_id,
                        original_path=original,
                        quarantine_path=source,
                        size_bytes=size,
                        status="blocked",
                        reason=(
                            "quarantined file failed verification: " + why
                        ),
                    )
                )
                continue

        if mode == "verify":
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="verified",
                    reason="trusted quarantine root provenance verified",
                )
            )
            continue
        if dry_run:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="planned",
                    reason="dry run; legacy quarantine root provenance not stored",
                )
            )
            continue
        with schema.durable_write(connection):
            with connection:
                cursor = connection.execute(
                    "UPDATE quarantine_actions SET drive_root = ?, "
                    "drive_serial = ?, quarantine_root = ?, batch_rel_path = ? "
                    "WHERE action_id = ? AND status = 'quarantined' "
                    "AND drive_root IS NULL AND quarantine_root IS NULL "
                    "AND batch_rel_path IS NULL",
                    (
                        validated["drive_root"],
                        validated["drive_serial"],
                        validated["quarantine_root"],
                        validated["batch_rel_path"],
                        action_id,
                    ),
                )
        if cursor.rowcount != 1:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=(
                        "legacy quarantine root provenance update conflicted; "
                        "retry verification"
                    ),
                )
            )
            continue
        items.append(
            QuarantineItem(
                file_id=file_id,
                original_path=original,
                quarantine_path=source,
                size_bytes=size,
                status="verified",
                reason="legacy quarantine root provenance stored and verified",
            )
        )

    return QuarantineResult(
        batch_id=validated_filter, dry_run=dry_run, items=tuple(items)
    )

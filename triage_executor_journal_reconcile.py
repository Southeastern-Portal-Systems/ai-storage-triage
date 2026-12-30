"""Interrupted journal reconciliation for move and rollback intents."""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Iterable
from typing import Any

import triage_guardrails as guardrails
import triage_schema as schema

from triage_executor_journal_purge import _reconcile_purge_entry
from triage_executor_journal_records import (
    _action_matches_journal,
    _journal_item_from_row,
    _journal_sha,
    _mark_journal_needs_operator,
    _mark_journal_terminal,
    _observe_journal_path,
    _quarantine_original_path_key,
    _reconcile_action_hash,
    _validated_journal_paths,
    _verify_journal_file,
)
from triage_executor_models import (
    JournalReconciliationItem,
    JournalReconciliationResult,
    _clean_reason,
)
from triage_executor_paths import (
    _relative_to_root,
    _validate_mounted_volume_identity,
)
from triage_executor_platform import (
    _int_or_none,
    blocking_journal_index,
    footprint_blocked,
    journal_footprint,
    journal_platform_reason,
    linkage_conflict_reason,
    preflight_active_entries,
)


_JOURNAL_ACTIVE_PHASES: dict[str, str] = {
    "prepared": "move",
    "rollback_prepared": "rollback",
    "purge_prepared": "purge",
}

def _reconcile_move_entry(
    connection: sqlite3.Connection,
    row: sqlite3.Row,
    validated: dict[str, Any],
    *,
    now_iso: str,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
) -> JournalReconciliationItem:
    original_state = _observe_journal_path(
        validated["original"], extra_deny=extra_deny, policy=policy
    )
    destination_state = _observe_journal_path(
        validated["quarantine"], extra_deny=extra_deny, policy=policy
    )
    for state in (original_state, destination_state):
        if state.state == "offline":
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state="drive_offline",
                detail=state.reason,
                now_iso=now_iso,
            )
        if state.state == "unsafe":
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state="path_unsafe",
                detail=state.reason,
                now_iso=now_iso,
            )

    if original_state.state == "present" and destination_state.state == "absent":
        existing = connection.execute(
            "SELECT action_id FROM quarantine_actions "
            "WHERE original_path_key = ? AND status = 'quarantined' LIMIT 1",
            (
                _quarantine_original_path_key(
                    connection, row["file_id"], validated["original"]
                ),
            ),
        ).fetchone()
        if existing is not None or row["action_id"] is not None:
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state="action_conflict",
                detail="a live quarantine action already exists for this source",
                now_iso=now_iso,
            )
        return _mark_journal_terminal(
            connection,
            row,
            phase="aborted",
            reason="move intent aborted; source is intact",
            now_iso=now_iso,
        )

    if original_state.state == "absent" and destination_state.state == "present":
        verified, why = _verify_journal_file(
            validated["quarantine"],
            destination_state.info,  # type: ignore[arg-type]
            expected_size=row["size_bytes"],
            expected_sha256=row["expected_sha256"],
        )
        if not verified:
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state=why,
                detail=f"quarantined destination failed verification: {why}",
                now_iso=now_iso,
            )
        expected_sha = _journal_sha(row["expected_sha256"])
        if expected_sha is None:
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state="hash_unavailable",
                detail="journal expected SHA-256 is unavailable",
                now_iso=now_iso,
            )
        decision = (
            connection.execute(
                "SELECT * FROM triage_decisions WHERE decision_id = ?",
                (int(row["decision_id"]),),
            ).fetchone()
            if row["decision_id"] is not None
            else None
        )
        if decision is None:
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state="missing_decision",
                detail="triage decision metadata is unavailable",
                now_iso=now_iso,
            )
        file_id = int(decision["file_id"])
        if row["file_id"] is not None and int(row["file_id"]) != file_id:
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state="metadata_mismatch",
                detail="journal file_id does not match the triage decision",
                now_iso=now_iso,
            )
        if str(decision["verdict"]) != "quarantine" or str(decision["status"]) != "pending":
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state="decision_changed",
                detail="triage decision changed while the move intent was open",
                now_iso=now_iso,
            )
        file_row = connection.execute(
            "SELECT * FROM files WHERE file_id = ?", (file_id,)
        ).fetchone()
        if file_row is None or str(file_row["status"]) != "active":
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state="file_state_conflict",
                detail="file inventory state changed while the move intent was open",
                now_iso=now_iso,
            )
        existing = connection.execute(
            "SELECT action_id FROM quarantine_actions "
            "WHERE original_path_key = ? AND status = 'quarantined' LIMIT 1",
            (
                _quarantine_original_path_key(
                    connection, file_id, validated["original"]
                ),
            ),
        ).fetchone()
        if existing is not None or row["action_id"] is not None:
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state="action_conflict",
                detail="a live quarantine action already exists for this source",
                now_iso=now_iso,
            )
        relative_destination = _relative_to_root(
            validated["quarantine"], str(validated["batch_root"])
        )
        batch_rel_path = (
            relative_destination.as_posix() if relative_destination is not None else ""
        )
        original_path_key = _quarantine_original_path_key(
            connection, file_id, validated["original"]
        )
        with schema.durable_write(connection):
            with connection:
                cursor = connection.execute(
                    "INSERT INTO quarantine_actions ("
                    "batch_id, file_id, original_path, original_path_key, "
                    "quarantine_path, size_bytes, decision_source, confidence, reason, "
                    "status, moved_at, sha256, drive_root, drive_serial, "
                    "quarantine_root, batch_rel_path"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'quarantined', ?, ?, ?, ?, ?, ?)",
                    (
                        validated["batch_id"],
                        file_id,
                        validated["original"],
                        original_path_key,
                        validated["quarantine"],
                        int(row["size_bytes"]),
                        str(decision["decision_source"]),
                        float(decision["confidence"]),
                        _clean_reason(decision["reason"]),
                        now_iso,
                        expected_sha,
                        str(validated["drive_root"]),
                        row["drive_serial"],
                        str(validated["quarantine_root"]),
                        batch_rel_path,
                    ),
                )
                action_id = cursor.lastrowid
                if action_id is None:
                    raise sqlite3.IntegrityError("could not allocate action_id")
                connection.execute(
                    "UPDATE files SET status = 'quarantined' WHERE file_id = ?",
                    (file_id,),
                )
                connection.execute(
                    "UPDATE triage_decisions SET status = 'applied', updated_at = ? "
                    "WHERE decision_id = ?",
                    (now_iso, int(decision["decision_id"])),
                )
                connection.execute(
                    "UPDATE quarantine_journal SET action_id = ?, phase = 'moved', "
                    "conflict_state = NULL, error = NULL, updated_at = ?, "
                    "completed_at = ? WHERE journal_id = ?",
                    (
                        int(action_id),
                        now_iso,
                        now_iso,
                        int(row["journal_id"]),
                    ),
                )
        return _journal_item_from_row(
            row,
            phase="moved",
            reason="verified quarantine move finalized",
            action_id=int(action_id),
        )

    if original_state.state == "present" and destination_state.state == "present":
        conflict_state = "both_present"
        detail = "both the original file and quarantine destination are present"
    else:
        conflict_state = "both_absent"
        detail = "neither the original file nor quarantine destination is present"
    return _mark_journal_needs_operator(
        connection,
        row,
        conflict_state=conflict_state,
        detail=detail,
        now_iso=now_iso,
    )

def _reconcile_rollback_entry(
    connection: sqlite3.Connection,
    row: sqlite3.Row,
    validated: dict[str, Any],
    *,
    now_iso: str,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
) -> JournalReconciliationItem:
    action = connection.execute(
        "SELECT * FROM quarantine_actions WHERE action_id = ?",
        (int(row["action_id"]),)
        if row["action_id"] is not None
        else (-1,),
    ).fetchone()
    if action is None:
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="missing_action",
            detail="linked quarantine action is missing",
            now_iso=now_iso,
        )
    if not _action_matches_journal(action, validated):
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="metadata_mismatch",
            detail="linked quarantine action paths do not match the journal",
            now_iso=now_iso,
        )
    if str(action["status"]) != "quarantined":
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="action_state_conflict",
            detail="linked quarantine action is no longer quarantined",
            now_iso=now_iso,
        )
    _, hash_conflict, hash_detail = _reconcile_action_hash(action, row)
    if hash_conflict:
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state=hash_conflict,
            detail=hash_detail,
            now_iso=now_iso,
        )

    source_state = _observe_journal_path(
        validated["quarantine"], extra_deny=extra_deny, policy=policy
    )
    destination_state = _observe_journal_path(
        validated["original"], extra_deny=extra_deny, policy=policy
    )
    for state in (source_state, destination_state):
        if state.state == "offline":
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state="drive_offline",
                detail=state.reason,
                now_iso=now_iso,
            )
        if state.state == "unsafe":
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state="path_unsafe",
                detail=state.reason,
                now_iso=now_iso,
            )

    if source_state.state == "absent" and destination_state.state == "present":
        verified, why = _verify_journal_file(
            validated["original"],
            destination_state.info,  # type: ignore[arg-type]
            expected_size=row["size_bytes"],
            expected_sha256=row["expected_sha256"],
        )
        if not verified:
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state=why,
                detail=f"restored original failed verification: {why}",
                now_iso=now_iso,
            )
        file_id = (
            int(action["file_id"])
            if action["file_id"] is not None
            else (int(row["file_id"]) if row["file_id"] is not None else None)
        )
        with schema.durable_write(connection):
            with connection:
                connection.execute(
                    "UPDATE quarantine_actions SET status = 'restored', "
                    "restored_at = ? WHERE action_id = ?",
                    (now_iso, int(action["action_id"])),
                )
                if file_id is not None:
                    connection.execute(
                        "UPDATE files SET status = 'restored' WHERE file_id = ?",
                        (file_id,),
                    )
                connection.execute(
                    "UPDATE quarantine_journal SET action_id = ?, phase = 'restored', "
                    "conflict_state = NULL, error = NULL, updated_at = ?, "
                    "completed_at = ? WHERE journal_id = ?",
                    (
                        int(action["action_id"]),
                        now_iso,
                        now_iso,
                        int(row["journal_id"]),
                    ),
                )
        return _journal_item_from_row(
            row,
            phase="restored",
            reason="verified rollback finalized",
            action_id=int(action["action_id"]),
        )

    if source_state.state == "present" and destination_state.state == "absent":
        verified, why = _verify_journal_file(
            validated["quarantine"],
            source_state.info,  # type: ignore[arg-type]
            expected_size=row["size_bytes"],
            expected_sha256=row["expected_sha256"],
        )
        if not verified:
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state=why,
                detail=f"quarantined source failed verification: {why}",
                now_iso=now_iso,
            )
        return _mark_journal_terminal(
            connection,
            row,
            phase="rollback_blocked",
            reason="rollback did not complete; quarantined source is intact",
            now_iso=now_iso,
            error="rollback did not complete; quarantined source is intact",
        )

    if source_state.state == "present" and destination_state.state == "present":
        conflict_state = "both_present"
        detail = "both the original path and quarantined source are present"
    else:
        conflict_state = "both_absent"
        detail = "neither the original path nor quarantined source is present"
    return _mark_journal_needs_operator(
        connection,
        row,
        conflict_state=conflict_state,
        detail=detail,
        now_iso=now_iso,
    )

def _held_journal_item(
    row: sqlite3.Row, hold: tuple[str, str]
) -> JournalReconciliationItem:
    """Render a held entry without trusting its stored links."""
    return JournalReconciliationItem(
        journal_id=int(row["journal_id"]),
        operation=str(row["operation"]),
        previous_phase=str(row["phase"]),
        phase=str(row["phase"]),
        batch_id=str(row["batch_id"]),
        action_id=_int_or_none(row["action_id"]),
        file_id=_int_or_none(row["file_id"]),
        original_path=str(row["original_path"] or ""),
        quarantine_path=str(row["quarantine_path"] or ""),
        temp_path=str(row["temp_path"]) if row["temp_path"] else None,
        size_bytes=_int_or_none(row["size_bytes"]),
        reason=hold[1],
        conflict_state=hold[0],
    )

def _journal_gate(
    connection: sqlite3.Connection, row: sqlite3.Row
) -> tuple[str, str] | None:
    """The platform or linkage hold for one active entry, or ``None``."""
    platform_reason = journal_platform_reason(connection, row)
    if platform_reason:
        return "platform_mismatch", platform_reason
    linkage_reason = linkage_conflict_reason(connection, row)
    return ("linkage_conflict", linkage_reason) if linkage_reason else None

def _reconcile_journal_entry(
    connection: sqlite3.Connection,
    row: sqlite3.Row,
    *,
    now_iso: str,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
) -> JournalReconciliationItem | None:
    previous_phase = str(row["phase"])
    gate = _journal_gate(connection, row)
    if gate is not None:
        return _mark_journal_needs_operator(
            connection, row, conflict_state=gate[0], detail=gate[1], now_iso=now_iso
        )
    expected_operation = _JOURNAL_ACTIVE_PHASES.get(previous_phase)
    if expected_operation is None:
        return None
    operation = str(row["operation"])
    if operation != expected_operation:
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="invalid_journal",
            detail="journal operation does not match its active phase",
            now_iso=now_iso,
        )
    try:
        validated = _validated_journal_paths(row)
    except (TypeError, ValueError) as error:
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="invalid_journal",
            detail=f"journal path metadata failed validation: {error}",
            now_iso=now_iso,
        )

    mount_reason = _validate_mounted_volume_identity(
        (
            validated["drive_root"],
            validated["original"],
            validated["quarantine"],
            validated["quarantine_root"],
        ),
        validated.get("drive_serial"),
        label="journal entry",
    )
    if mount_reason:
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="volume_identity_unverified",
            detail=mount_reason,
            now_iso=now_iso,
        )

    other_conflicts = blocking_journal_index(connection, include_active=False)
    if footprint_blocked(other_conflicts, journal_footprint(connection, row)):
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="existing_conflict",
            detail="another unresolved journal conflict blocks this path",
            now_iso=now_iso,
        )

    if operation == "move":
        return _reconcile_move_entry(
            connection,
            row,
            validated,
            now_iso=now_iso,
            extra_deny=extra_deny,
            policy=policy,
        )
    if operation == "rollback":
        return _reconcile_rollback_entry(
            connection,
            row,
            validated,
            now_iso=now_iso,
            extra_deny=extra_deny,
            policy=policy,
        )
    if operation == "purge":
        return _reconcile_purge_entry(
            connection,
            row,
            validated,
            now_iso=now_iso,
            extra_deny=extra_deny,
            policy=policy,
        )
    return _mark_journal_needs_operator(
        connection,
        row,
        conflict_state="invalid_journal",
        detail="unknown journal operation",
        now_iso=now_iso,
    )

def _reconcile_quarantine_journal_locked(
    connection: sqlite3.Connection,
    *,
    now_iso: str,
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
    policy: guardrails.GuardrailPolicy | None = None,
) -> JournalReconciliationResult:
    if connection.row_factory is None:
        connection.row_factory = sqlite3.Row
    rows = connection.execute(
        "SELECT * FROM quarantine_journal "
        "WHERE phase IN ('prepared', 'rollback_prepared', 'purge_prepared') "
        "ORDER BY journal_id"
    ).fetchall()
    held = preflight_active_entries(connection, rows)
    items: list[JournalReconciliationItem] = []
    for position, row in enumerate(rows):
        hold = held.get(position)
        if hold is not None:
            items.append(_held_journal_item(row, hold))
            continue
        item = _reconcile_journal_entry(
            connection,
            row,
            now_iso=now_iso,
            extra_deny=extra_deny,
            policy=policy,
        )
        if item is not None:
            items.append(item)
    return JournalReconciliationResult(items=tuple(items))

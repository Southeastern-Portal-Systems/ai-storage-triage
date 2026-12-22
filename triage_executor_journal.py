"""Durable quarantine journal entries, crash reconciliation, and audit finalization."""

from __future__ import annotations

import os
import sqlite3
import stat
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import triage_guardrails as guardrails
import triage_identity as content_identity
import triage_schema as schema

from triage_executor_models import (
    JournalReconciliationItem,
    JournalReconciliationResult,
    _SHA256_RE,
    _clean_reason,
    _utc_iso_for,
    executor_facade,
)
from triage_executor_paths import (
    _normalized_drive_identity,
    _relative_to_root,
    _validate_mounted_volume_identity,
    _validated_provenance,
)

_JOURNAL_ACTIVE_PHASES: dict[str, str] = {
    "prepared": "move",
    "rollback_prepared": "rollback",
    "purge_prepared": "purge",
}

def _journal_sha(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip().lower()
    return text if _SHA256_RE.fullmatch(text) else None

def _journal_path_key(value: Any) -> str | None:
    if not value or not isinstance(value, str):
        return None
    try:
        return guardrails.normalize_path(value)
    except (TypeError, ValueError):
        return None

def _journal_conflict_index(
    connection: sqlite3.Connection, *, exclude_journal_id: int | None = None
) -> tuple[frozenset[int], frozenset[int], frozenset[int], frozenset[str]]:
    """Load unresolved journal conflicts for read-only path blocking."""

    decision_ids: set[int] = set()
    file_ids: set[int] = set()
    action_ids: set[int] = set()
    paths: set[str] = set()
    sql = (
        "SELECT journal_id, decision_id, file_id, action_id, original_path, "
        "quarantine_path FROM quarantine_journal WHERE phase = 'needs_operator'"
    )
    params: list[Any] = []
    if exclude_journal_id is not None:
        sql += " AND journal_id <> ?"
        params.append(int(exclude_journal_id))
    for row in connection.execute(sql, params).fetchall():
        if row["decision_id"] is not None:
            decision_ids.add(int(row["decision_id"]))
        if row["file_id"] is not None:
            file_ids.add(int(row["file_id"]))
        if row["action_id"] is not None:
            action_ids.add(int(row["action_id"]))
        for column in ("original_path", "quarantine_path"):
            key = _journal_path_key(row[column])
            if key is not None:
                paths.add(key)
    return (
        frozenset(decision_ids),
        frozenset(file_ids),
        frozenset(action_ids),
        frozenset(paths),
    )

def _has_journal_conflict(
    index: tuple[frozenset[int], frozenset[int], frozenset[int], frozenset[str]],
    *,
    decision_id: int | None = None,
    file_id: int | None = None,
    action_id: int | None = None,
    paths: Iterable[Any] = (),
) -> bool:
    decision_ids, file_ids, action_ids, blocked_paths = index
    if decision_id is not None and int(decision_id) in decision_ids:
        return True
    if file_id is not None and int(file_id) in file_ids:
        return True
    if action_id is not None and int(action_id) in action_ids:
        return True
    for value in paths:
        key = _journal_path_key(value)
        if key is not None and key in blocked_paths:
            return True
    return False

@dataclass(frozen=True)
class _JournalPathState:
    state: str
    reason: str = ""
    info: os.stat_result | None = None

def _observe_journal_path(
    path: str,
    *,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
) -> _JournalPathState:
    try:
        guardrails.validate_path_form(path, require_absolute=True)
    except (TypeError, ValueError) as error:
        return _JournalPathState("unsafe", f"invalid path form: {error}")
    if not executor_facade()._drive_available(path):
        return _JournalPathState("offline", "drive offline or unavailable")
    result = guardrails.check_guarded_path(
        path,
        extra_deny=extra_deny,
        policy=policy,
        allow_missing=True,
    )
    if not result.safe:
        if result.reason == "path does not exist":
            return _JournalPathState("absent")
        if result.reason in ("anchor path does not exist", "anchor is not a directory"):
            if not executor_facade()._drive_available(path):
                return _JournalPathState("offline", "drive offline or unavailable")
        return _JournalPathState("unsafe", result.reason)
    if not result.exists:
        return _JournalPathState("absent")
    if result.info is None or not stat.S_ISREG(result.info.st_mode):
        return _JournalPathState("unsafe", "path is not a regular file")
    return _JournalPathState("present", info=result.info)

def _verify_journal_file(
    path: str,
    info: os.stat_result,
    *,
    expected_size: Any,
    expected_sha256: Any,
) -> tuple[bool, str]:
    if expected_size is None:
        return False, "size_unavailable"
    try:
        if int(info.st_size) != int(expected_size):
            return False, "size_mismatch"
    except (TypeError, ValueError):
        return False, "size_unavailable"
    expected_sha = _journal_sha(expected_sha256)
    if expected_sha is None:
        return False, "hash_unavailable"
    try:
        actual = executor_facade()._sha256(path)
    except (OSError, ValueError):
        return False, "hash_unreadable"
    if actual.lower() != expected_sha:
        return False, "hash_mismatch"
    return True, ""

def _verify_stored_quarantine_source(
    path: str,
    *,
    expected_size: Any,
    stored_sha256: str,
) -> tuple[str, str]:
    """Verify a quarantined file against its stored size and SHA-256."""

    try:
        info = os.lstat(path)
    except OSError as error:
        return "blocked", guardrails.redact_text(
            f"quarantined file could not be inspected: {error}"
        )
    if not stat.S_ISREG(info.st_mode):
        return "blocked", "quarantined path is not a regular file"
    verified, why = _verify_journal_file(
        path,
        info,
        expected_size=expected_size,
        expected_sha256=stored_sha256,
    )
    if not verified:
        return "blocked", f"quarantined file failed verification: {why}"
    return "ok", ""

def _stored_action_hash(
    row: sqlite3.Row, *, action_label: str = "quarantine action"
) -> tuple[str | None, str]:
    raw_sha = row["sha256"]
    stored_sha = _journal_sha(raw_sha) if raw_sha is not None else None
    if stored_sha is not None:
        return stored_sha, ""
    if raw_sha is None:
        return (
            None,
            f"{action_label} has no stored SHA-256; run "
            "'verify-quarantine-hashes --apply' first",
        )
    return None, f"{action_label} has an invalid stored SHA-256"

def _reconcile_action_hash(
    action: sqlite3.Row, row: sqlite3.Row
) -> tuple[str | None, str, str]:
    journal_sha = _journal_sha(row["expected_sha256"])
    if journal_sha is None:
        return None, "hash_unavailable", "journal expected SHA-256 is unavailable"
    action_sha, reason = _stored_action_hash(
        action, action_label="linked quarantine action"
    )
    if action_sha is None:
        return None, "hash_unavailable", reason
    if action_sha != journal_sha:
        return None, "hash_mismatch", (
            "journal expected SHA-256 does not match the quarantine action"
        )
    try:
        if int(action["size_bytes"]) != int(row["size_bytes"]):
            return None, "size_mismatch", (
                "journal size does not match the quarantine action"
            )
    except (TypeError, ValueError):
        return None, "size_unavailable", "quarantine action size is unavailable"
    return action_sha, "", ""

def _validated_journal_paths(row: sqlite3.Row) -> dict[str, Any]:
    validated = _validated_provenance(
        batch_id=row["batch_id"],
        original_path=row["original_path"],
        quarantine_path=row["quarantine_path"],
        drive_root=row["drive_root"],
        quarantine_root=row["quarantine_root"],
        batch_rel_path=row["batch_rel_path"],
        label="journal entry",
    )
    raw_serial = row["drive_serial"]
    try:
        _normalized_drive_identity(raw_serial)
    except ValueError as error:
        raise ValueError("journal drive identity is invalid") from error
    validated["drive_serial"] = (
        raw_serial.strip() if isinstance(raw_serial, str) else None
    )
    return validated

def _journal_item_from_row(
    row: sqlite3.Row,
    *,
    phase: str,
    reason: str = "",
    conflict_state: str | None = None,
    action_id: int | None = None,
) -> JournalReconciliationItem:
    return JournalReconciliationItem(
        journal_id=int(row["journal_id"]),
        operation=str(row["operation"]),
        previous_phase=str(row["phase"]),
        phase=phase,
        batch_id=str(row["batch_id"]),
        action_id=action_id
        if action_id is not None
        else (int(row["action_id"]) if row["action_id"] is not None else None),
        file_id=int(row["file_id"]) if row["file_id"] is not None else None,
        original_path=str(row["original_path"] or ""),
        quarantine_path=str(row["quarantine_path"] or ""),
        temp_path=str(row["temp_path"]) if row["temp_path"] else None,
        size_bytes=int(row["size_bytes"]) if row["size_bytes"] is not None else None,
        reason=_clean_reason(reason),
        conflict_state=conflict_state,
    )

def _mark_journal_needs_operator(
    connection: sqlite3.Connection,
    row: sqlite3.Row,
    *,
    conflict_state: str,
    detail: str,
    now_iso: str,
) -> JournalReconciliationItem:
    safe_detail = _clean_reason(detail)
    with schema.durable_write(connection):
        with connection:
            connection.execute(
                "UPDATE quarantine_journal SET phase = 'needs_operator', "
                "conflict_state = ?, error = ?, updated_at = ?, completed_at = ? "
                "WHERE journal_id = ?",
                (
                    conflict_state,
                    safe_detail or None,
                    now_iso,
                    now_iso,
                    int(row["journal_id"]),
                ),
            )
    return _journal_item_from_row(
        row,
        phase="needs_operator",
        reason=safe_detail or conflict_state,
        conflict_state=conflict_state,
    )

def _mark_journal_terminal(
    connection: sqlite3.Connection,
    row: sqlite3.Row,
    *,
    phase: str,
    reason: str,
    now_iso: str,
    conflict_state: str | None = None,
    error: str | None = None,
) -> JournalReconciliationItem:
    safe_error = _clean_reason(error) if error else None
    with schema.durable_write(connection):
        with connection:
            connection.execute(
                "UPDATE quarantine_journal SET phase = ?, conflict_state = ?, "
                "error = ?, updated_at = ?, completed_at = ? WHERE journal_id = ?",
                (
                    phase,
                    conflict_state,
                    safe_error,
                    now_iso,
                    now_iso,
                    int(row["journal_id"]),
                ),
            )
    return _journal_item_from_row(
        row,
        phase=phase,
        reason=reason,
        conflict_state=conflict_state,
    )

def _action_matches_journal(
    action: sqlite3.Row, validated: dict[str, Any]
) -> bool:
    def serial_key(value: Any) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str) or not value.strip():
            return ""
        return value.strip().casefold()

    return (
        _journal_path_key(action["original_path"])
        == _journal_path_key(validated["original"])
        and _journal_path_key(action["quarantine_path"])
        == _journal_path_key(validated["quarantine"])
        and str(action["batch_id"]) == str(validated["batch_id"])
        and _journal_path_key(action["drive_root"])
        == _journal_path_key(validated["drive_root"])
        and _journal_path_key(action["quarantine_root"])
        == _journal_path_key(validated["quarantine_root"])
        and _journal_path_key(action["batch_rel_path"])
        == _journal_path_key(validated["batch_rel_path"])
        and serial_key(action["drive_serial"])
        == serial_key(validated.get("drive_serial"))
    )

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
            "WHERE original_path = ? AND status = 'quarantined' LIMIT 1",
            (validated["original"],),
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
            "WHERE original_path = ? AND status = 'quarantined' LIMIT 1",
            (validated["original"],),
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
        with schema.durable_write(connection):
            with connection:
                cursor = connection.execute(
                    "INSERT INTO quarantine_actions ("
                    "batch_id, file_id, original_path, quarantine_path, size_bytes, "
                    "decision_source, confidence, reason, status, moved_at, sha256, "
                    "drive_root, drive_serial, quarantine_root, batch_rel_path"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'quarantined', ?, ?, ?, ?, ?, ?)",
                    (
                        validated["batch_id"],
                        file_id,
                        validated["original"],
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

def _purge_file_inventory_scope(
    connection: sqlite3.Connection,
    action: sqlite3.Row,
    *,
    journal_file_id: int | None = None,
) -> tuple[str, str, int | None]:
    """Classify how finalizing a purge may update the linked inventory row.

    Returns ``(scope, detail, file_id)`` where ``scope`` is one of:

    * ``none`` — there is no inventory row to update.
    * ``mark_missing`` — the row still matches the purged action's bound
      content identity/generation and is still quarantined.
    * ``preserve`` — the row is no longer quarantined (for example a rescan
      reactivated it for replacement content), or a valid binding shows the
      row describes different content; leave it untouched.
    * ``ambiguous`` — the action's content binding cannot be resolved safely;
      operator review is required rather than guessing.

    The binding comes from the move journal's linked decision snapshot
    (``source_content_generation`` / ``source_content_identity``) and is
    cross-checked against the action's stored SHA-256 before comparing with
    the current inventory row.
    """

    action_file_id = (
        int(action["file_id"]) if action["file_id"] is not None else None
    )
    if (
        action_file_id is not None
        and journal_file_id is not None
        and action_file_id != int(journal_file_id)
    ):
        return (
            "ambiguous",
            "purge journal file_id does not match the linked quarantine action",
            None,
        )
    file_id = action_file_id if action_file_id is not None else journal_file_id
    if file_id is None:
        return "none", "", None
    file_row = connection.execute(
        "SELECT * FROM files WHERE file_id = ?", (int(file_id),)
    ).fetchone()
    if file_row is None:
        return "none", "", int(file_id)
    if str(file_row["status"]) != "quarantined":
        # A rescan reactivates the same file_id for replacement content at the
        # original path (status becomes active and the generation is bumped).
        # Never let finalizing an old purge clobber that row.
        return (
            "preserve",
            f"inventory row status is {file_row['status']}; "
            "preserving current inventory status",
            int(file_id),
        )

    move_rows = connection.execute(
        "SELECT * FROM quarantine_journal "
        "WHERE operation = 'move' AND action_id = ? ORDER BY journal_id",
        (int(action["action_id"]),),
    ).fetchall()
    if len(move_rows) != 1:
        return (
            "ambiguous",
            "cannot resolve a unique move journal for this quarantine action",
            int(file_id),
        )
    move_row = move_rows[0]
    if move_row["file_id"] is not None and int(move_row["file_id"]) != int(file_id):
        return (
            "ambiguous",
            "move journal file_id does not match the linked quarantine action",
            int(file_id),
        )
    if move_row["decision_id"] is None:
        return (
            "ambiguous",
            "move journal has no linked decision for content identity",
            int(file_id),
        )
    decision = connection.execute(
        "SELECT * FROM triage_decisions WHERE decision_id = ?",
        (int(move_row["decision_id"]),),
    ).fetchone()
    if decision is None:
        return (
            "ambiguous",
            "linked decision for content identity is missing",
            int(file_id),
        )
    if int(decision["file_id"]) != int(file_id):
        return (
            "ambiguous",
            "linked decision belongs to a different inventory row",
            int(file_id),
        )
    raw_generation = decision["source_content_generation"]
    raw_identity = decision["source_content_identity"]
    if (
        raw_generation is None
        or isinstance(raw_generation, bool)
        or not isinstance(raw_identity, str)
        or not raw_identity
    ):
        return (
            "ambiguous",
            "linked decision has no usable content identity binding",
            int(file_id),
        )
    try:
        bound_generation = int(raw_generation)
    except (TypeError, ValueError):
        bound_generation = 0
    if bound_generation < 1:
        return (
            "ambiguous",
            "linked decision content identity binding is malformed",
            int(file_id),
        )
    snapshot = content_identity.parse_content_identity(raw_identity)
    if snapshot is None or snapshot.get("content_generation") != bound_generation:
        return (
            "ambiguous",
            "linked decision content identity snapshot is inconsistent",
            int(file_id),
        )
    for name in content_identity.CONTENT_IDENTITY_FIELDS:
        if name not in snapshot:
            return (
                "ambiguous",
                "linked decision content identity snapshot is incomplete",
                int(file_id),
            )
    numeric_fields = {"size_bytes", "nlink", "content_generation"}
    for name in numeric_fields:
        value = snapshot[name]
        if isinstance(value, bool):
            return (
                "ambiguous",
                "linked decision content identity snapshot is malformed",
                int(file_id),
            )
        try:
            snapshot[name] = int(value)
        except (TypeError, ValueError):
            return (
                "ambiguous",
                "linked decision content identity snapshot is malformed",
                int(file_id),
            )
    stored_sha, _ = _stored_action_hash(
        action, action_label="linked quarantine action"
    )
    snapshot_hash = snapshot.get("full_hash")
    if (
        stored_sha is not None
        and isinstance(snapshot_hash, str)
        and snapshot_hash.strip().lower() != stored_sha
    ):
        return (
            "ambiguous",
            "quarantine action hash does not match the bound decision identity",
            int(file_id),
        )
    if (
        action["size_bytes"] is not None
        and int(action["size_bytes"]) != snapshot["size_bytes"]
    ):
        return (
            "ambiguous",
            "quarantine action size does not match the bound decision identity",
            int(file_id),
        )
    try:
        current = content_identity.content_identity(file_row)
    except (TypeError, ValueError):
        return (
            "ambiguous",
            "current inventory content identity is unavailable",
            int(file_id),
        )
    if current["content_generation"] != bound_generation:
        return (
            "preserve",
            "inventory row content generation changed; preserving replacement inventory",
            int(file_id),
        )
    for name in content_identity.CONTENT_IDENTITY_FIELDS:
        if current[name] != snapshot[name]:
            return (
                "preserve",
                "inventory row no longer matches quarantined content; "
                "preserving replacement inventory",
                int(file_id),
            )
    return "mark_missing", "", int(file_id)

def _reconcile_purge_entry(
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
    if source_state.state == "offline":
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="drive_offline",
            detail=source_state.reason,
            now_iso=now_iso,
        )
    if source_state.state == "unsafe":
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="path_unsafe",
            detail=source_state.reason,
            now_iso=now_iso,
        )
    if source_state.state == "present":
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
            phase="purge_blocked",
            reason="purge did not execute; quarantined source is intact",
            now_iso=now_iso,
            error="purge did not execute; quarantined source is intact",
        )

    journal_file_id = int(row["file_id"]) if row["file_id"] is not None else None
    scope, detail, resolved_file_id = _purge_file_inventory_scope(
        connection,
        action,
        journal_file_id=journal_file_id,
    )
    if scope == "ambiguous":
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="inventory_identity_ambiguous",
            detail=detail,
            now_iso=now_iso,
        )
    with schema.durable_write(connection):
        with connection:
            connection.execute(
                "UPDATE quarantine_actions SET status = 'purged', purged_at = ? "
                "WHERE action_id = ?",
                (now_iso, int(action["action_id"])),
            )
            if scope == "mark_missing" and resolved_file_id is not None:
                connection.execute(
                    "UPDATE files SET status = 'missing' WHERE file_id = ?",
                    (resolved_file_id,),
                )
            connection.execute(
                "UPDATE quarantine_journal SET action_id = ?, phase = 'purged', "
                "conflict_state = NULL, error = NULL, updated_at = ?, "
                "completed_at = ? WHERE journal_id = ?",
                (
                    int(action["action_id"]),
                    now_iso,
                    now_iso,
                    int(row["journal_id"]),
                ),
            )
    reason = "interrupted purge finalized"
    if scope == "preserve":
        reason += "; replacement inventory preserved"
    return _journal_item_from_row(
        row,
        phase="purged",
        reason=reason,
        action_id=int(action["action_id"]),
    )

def _reconcile_journal_entry(
    connection: sqlite3.Connection,
    row: sqlite3.Row,
    *,
    now_iso: str,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
) -> JournalReconciliationItem | None:
    previous_phase = str(row["phase"])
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

    other_conflicts = _journal_conflict_index(
        connection, exclude_journal_id=int(row["journal_id"])
    )
    if _has_journal_conflict(
        other_conflicts,
        decision_id=int(row["decision_id"]) if row["decision_id"] is not None else None,
        file_id=int(row["file_id"]) if row["file_id"] is not None else None,
        action_id=int(row["action_id"]) if row["action_id"] is not None else None,
        paths=(validated["original"], validated["quarantine"]),
    ):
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

def _finalize_move_audit(
    connection: sqlite3.Connection,
    *,
    journal_id: int,
    batch_id: str,
    file_id: int,
    decision_id: int,
    original_path: str,
    quarantine_path: str,
    size_bytes: int,
    decision_source: str,
    confidence: float,
    reason: str,
    sha256: str,
    drive_root: str,
    drive_serial: Any,
    quarantine_root: str,
    batch_rel_path: str,
    now_iso: str,
) -> int:
    with connection:
        cursor = connection.execute(
            "INSERT INTO quarantine_actions ("
            "batch_id, file_id, original_path, quarantine_path, size_bytes, "
            "decision_source, confidence, reason, status, moved_at, sha256, "
            "drive_root, drive_serial, quarantine_root, batch_rel_path"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'quarantined', ?, ?, ?, ?, ?, ?)",
            (
                batch_id,
                file_id,
                original_path,
                quarantine_path,
                size_bytes,
                decision_source,
                confidence,
                _clean_reason(reason),
                now_iso,
                sha256,
                drive_root,
                drive_serial,
                quarantine_root,
                batch_rel_path,
            ),
        )
        if cursor.lastrowid is None:
            raise sqlite3.IntegrityError("could not allocate quarantine action id")
        action_id = int(cursor.lastrowid)
        connection.execute(
            "UPDATE files SET status = 'quarantined' WHERE file_id = ?",
            (file_id,),
        )
        connection.execute(
            "UPDATE triage_decisions SET status = 'applied', updated_at = ? "
            "WHERE decision_id = ?",
            (now_iso, decision_id),
        )
        connection.execute(
            "UPDATE quarantine_journal SET action_id = ?, phase = 'moved', "
            "conflict_state = NULL, error = NULL, updated_at = ?, "
            "completed_at = ? WHERE journal_id = ?",
            (action_id, now_iso, now_iso, journal_id),
        )
    return action_id

def _finalize_rollback_audit(
    connection: sqlite3.Connection,
    *,
    journal_id: int,
    action_id: int,
    file_id: int | None,
    now_iso: str,
) -> None:
    with connection:
        connection.execute(
            "UPDATE quarantine_actions SET status = 'restored', restored_at = ? "
            "WHERE action_id = ?",
            (now_iso, action_id),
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
            (action_id, now_iso, now_iso, journal_id),
        )

def _finalize_purge_audit(
    connection: sqlite3.Connection,
    *,
    journal_id: int,
    action_id: int,
    file_id: int | None,
    now_iso: str,
) -> None:
    action = connection.execute(
        "SELECT * FROM quarantine_actions WHERE action_id = ?", (int(action_id),)
    ).fetchone()
    journal = connection.execute(
        "SELECT * FROM quarantine_journal WHERE journal_id = ?", (int(journal_id),)
    ).fetchone()
    if action is None or journal is None:
        raise sqlite3.IntegrityError(
            "purge audit target is missing its action or journal row"
        )
    journal_file_id = (
        int(journal["file_id"]) if journal["file_id"] is not None else None
    )
    if (
        file_id is not None
        and journal_file_id is not None
        and int(file_id) != journal_file_id
    ):
        scope, detail, resolved_file_id = (
            "ambiguous",
            "purge audit file_id does not match the linked journal",
            None,
        )
    else:
        scope, detail, resolved_file_id = _purge_file_inventory_scope(
            connection,
            action,
            journal_file_id=journal_file_id,
        )
    with connection:
        if scope == "ambiguous":
            connection.execute(
                "UPDATE quarantine_actions SET status = 'purged', purged_at = ? "
                "WHERE action_id = ?",
                (now_iso, int(action_id)),
            )
            connection.execute(
                "UPDATE quarantine_journal SET action_id = ?, "
                "phase = 'needs_operator', "
                "conflict_state = 'inventory_identity_ambiguous', "
                "error = ?, updated_at = ?, completed_at = ? "
                "WHERE journal_id = ?",
                (
                    int(action_id),
                    _clean_reason(detail) or None,
                    now_iso,
                    now_iso,
                    int(journal_id),
                ),
            )
            return
        connection.execute(
            "UPDATE quarantine_actions SET status = 'purged', purged_at = ? "
            "WHERE action_id = ?",
            (now_iso, int(action_id)),
        )
        if scope == "mark_missing" and resolved_file_id is not None:
            connection.execute(
                "UPDATE files SET status = 'missing' WHERE file_id = ?",
                (resolved_file_id,),
            )
        connection.execute(
            "UPDATE quarantine_journal SET action_id = ?, phase = 'purged', "
            "conflict_state = NULL, error = NULL, updated_at = ?, "
            "completed_at = ? WHERE journal_id = ?",
            (int(action_id), now_iso, now_iso, int(journal_id)),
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
    items: list[JournalReconciliationItem] = []
    for row in rows:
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

def reconcile_quarantine_journal(
    connection: sqlite3.Connection,
    *,
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
    policy: guardrails.GuardrailPolicy | None = None,
    now: datetime | None = None,
) -> JournalReconciliationResult:
    """Classify and finalize interrupted move/rollback/purge journal intents.

    The entire reconciliation runs under the single-writer lock.  It only updates
    journal/audit rows based on read-only filesystem observations; it never moves,
    overwrites, or deletes user files or orphan temporary copy files.  Conflicts
    are recorded as ``needs_operator`` and block later operations on those paths.
    """

    if connection.row_factory is None:
        connection.row_factory = sqlite3.Row
    now_iso = _utc_iso_for(now)
    with schema.writer_lock(connection):
        return _reconcile_quarantine_journal_locked(
            connection,
            now_iso=now_iso,
            extra_deny=extra_deny,
            policy=policy,
        )

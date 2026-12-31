"""Journal record helpers, path/hash verification, and move/rollback audit finalization."""

from __future__ import annotations

import os
import sqlite3
import stat
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

import triage_guardrails as guardrails
import triage_platform
import triage_schema as schema

from triage_executor_models import (
    JournalReconciliationItem,
    _SHA256_RE,
    _clean_reason,
    executor_facade,
)
from triage_executor_numeric import int_or_none as _int_or_none
from triage_executor_numeric import size_or_none as _size_or_none
from triage_executor_paths import (
    _normalized_drive_identity,
    _validated_provenance,
)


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


def _quarantine_platform_kind(
    connection: sqlite3.Connection, file_id: int | None
) -> str:
    """The key kind a ``quarantine_actions`` write must use (Slice 4f).

    A linked file decides: its ``scan_runs.platform`` is the recorded kind, and
    ``NULL`` resolves to ``windows`` exactly as the trigger does.  An orphan write
    (``file_id`` is ``NULL``) may use either form, so it takes this host's kind.
    An unrecognised platform fails closed instead of guessing.
    """

    if file_id is None:
        return triage_platform.platform_kind()
    row = connection.execute(
        "SELECT r.platform FROM files f "
        "JOIN scan_runs r ON r.run_id = f.scan_run_id WHERE f.file_id = ?",
        (int(file_id),),
    ).fetchone()
    stored = None if row is None else row[0]
    if stored is None:
        return triage_platform.PLATFORM_WINDOWS
    if stored not in (
        triage_platform.PLATFORM_WINDOWS,
        triage_platform.PLATFORM_POSIX,
    ):
        raise triage_platform.PlatformError(
            f"scan platform {stored!r} cannot derive a quarantine path key"
        )
    return str(stored)


def _quarantine_original_path_key(
    connection: sqlite3.Connection,
    file_id: int | None,
    original_path: str | os.PathLike[str],
) -> str:
    """Compute ``original_path_key`` exactly as the v5 trigger validates it."""

    kind = _quarantine_platform_kind(connection, file_id)
    return schema.compute_path_key(os.fspath(original_path), kind)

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

def _linked_action(
    connection: sqlite3.Connection, row: sqlite3.Row
) -> tuple[sqlite3.Row | None, str]:
    """The entry's linked action, refusing an absent link instead of resolving ``-1``.

    A purge or rollback entry is always written with its ``action_id``, so a NULL
    link only means the link was lost or edited.  Resolving it to a sentinel id
    could finalize the entry against an unrelated action that happens to own it.
    """

    action_id = _int_or_none(row["action_id"])
    if action_id is None:
        if row["action_id"] is None:
            return None, "journal entry has no linked quarantine action"
        return None, "journal action id is malformed"
    action = connection.execute(
        "SELECT * FROM quarantine_actions WHERE action_id = ?", (action_id,)
    ).fetchone()
    if action is None:
        return None, "linked quarantine action is missing"
    return action, ""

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
    action_size = _size_or_none(action["size_bytes"])
    journal_size = _size_or_none(row["size_bytes"])
    if action_size is None or journal_size is None:
        return None, "size_unavailable", "quarantine action size is unavailable"
    if action_size != journal_size:
        return None, "size_mismatch", (
            "journal size does not match the quarantine action"
        )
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
        size_bytes=_size_or_none(row["size_bytes"]),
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
    original_path_key = _quarantine_original_path_key(
        connection, file_id, original_path
    )
    with connection:
        cursor = connection.execute(
            "INSERT INTO quarantine_actions ("
            "batch_id, file_id, original_path, original_path_key, quarantine_path, "
            "size_bytes, decision_source, confidence, reason, status, moved_at, "
            "sha256, drive_root, drive_serial, quarantine_root, batch_rel_path"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'quarantined', ?, ?, ?, ?, ?, ?)",
            (
                batch_id,
                file_id,
                original_path,
                original_path_key,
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

"""Platform and linkage gates for purge and journal reconciliation (Slice R2a).

Every helper only reads.  Each ``*_reason`` function returns ``""`` (allowed)
or a redacted refusal text; the first problem found wins.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping, Sequence
from typing import Any

import triage_guardrails as guardrails
import triage_platform
from triage_executor_journal_records import _journal_path_key
from triage_path_kind import classify_path_kind, resolve_run_platform

_MISMATCH = "recorded platform does not match this host"
_MISSING = "recorded platform is missing; reopen the database to repair it"
_CONTRADICTORY = (
    "scan run records a contradictory platform; reopen the database to repair it"
)
_LINKAGE = "linked quarantine records disagree; operator review required"
_OVERLAP = (
    "another active quarantine journal entry overlaps this one; "
    "operator review required"
)
_HISTORY = "quarantine history does not match this action; operator review required"

_ACTIVE_PHASES = ("prepared", "rollback_prepared", "purge_prepared")
_PATH_PAIR = ("original_path", "quarantine_path")
_JOURNAL_PATHS = ("original_path", "quarantine_path", "temp_path")
_ACTION_PATHS = ("original_path", "quarantine_path")


def _int_or_none(value: Any) -> int | None:
    return None if value is None else int(value)


def _path_text(value: Any) -> str:
    key = _journal_path_key(value)
    return key if key is not None else f"raw:{value}"


def _sha_text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    return value.strip().lower() or None


def _scalar_equal(left: Any, right: Any, *, paths: bool = False) -> bool:
    if left is None or right is None:
        return True
    if paths:
        return _path_text(left) == _path_text(right)
    return str(left).strip().casefold() == str(right).strip().casefold()


def _run_reason(connection: sqlite3.Connection, run_id: Any) -> str:
    try:
        resolved = resolve_run_platform(connection, run_id, check_conflict=True)
    except triage_platform.PlatformError as error:
        return guardrails.redact_text(str(error))
    if resolved.source != "column" and resolved.kind == triage_platform.PLATFORM_POSIX:
        return _MISSING
    if resolved.conflict:
        return _CONTRADICTORY
    if resolved.kind != triage_platform.platform_kind():
        return _MISMATCH
    return ""


def file_platform_reason(connection: sqlite3.Connection, file_id: int | None) -> str:
    """The platform refusal for one inventory row, or ``""``."""
    if file_id is None:
        return ""
    row = connection.execute(
        "SELECT scan_run_id FROM files WHERE file_id = ?", (int(file_id),)
    ).fetchone()
    if row is None:
        return ""
    return _run_reason(connection, row["scan_run_id"])


def path_platform_reason(*paths: object) -> str:
    """Refuse a path that is evidence for the other platform."""
    host = triage_platform.platform_kind()
    for value in paths:
        kind = classify_path_kind(value)
        if kind is not None and kind != host:
            return _MISMATCH
    return ""


def _decision_row(connection: sqlite3.Connection, decision_id: Any) -> sqlite3.Row | None:
    if decision_id is None:
        return None
    return connection.execute(
        "SELECT * FROM triage_decisions WHERE decision_id = ?", (int(decision_id),)
    ).fetchone()


def _decision_file_id(connection: sqlite3.Connection, decision_id: Any) -> int | None:
    row = _decision_row(connection, decision_id)
    return None if row is None else _int_or_none(row["file_id"])


def _latest_decision(connection: sqlite3.Connection, file_id: int | None) -> sqlite3.Row | None:
    if file_id is None:
        return None
    return connection.execute(
        "SELECT * FROM triage_decisions WHERE file_id = ? "
        "ORDER BY decision_id DESC LIMIT 1",
        (int(file_id),),
    ).fetchone()


def _action_row(connection: sqlite3.Connection, action_id: Any) -> sqlite3.Row | None:
    if action_id is None:
        return None
    return connection.execute(
        "SELECT * FROM quarantine_actions WHERE action_id = ?", (int(action_id),)
    ).fetchone()


def _entries_for_action(
    connection: sqlite3.Connection, action_id: Any
) -> list[sqlite3.Row]:
    if action_id is None:
        return []
    return connection.execute(
        "SELECT * FROM quarantine_journal WHERE action_id = ? ORDER BY journal_id",
        (int(action_id),),
    ).fetchall()


def decision_platform_reason(
    connection: sqlite3.Connection, decision_id: int | None
) -> str:
    """The platform refusal for a decision's file, or ``""``."""
    return file_platform_reason(connection, _decision_file_id(connection, decision_id))


def _entries_platform_reason(
    connection: sqlite3.Connection, entries: Sequence[sqlite3.Row]
) -> str:
    for entry in entries:
        reason = file_platform_reason(connection, entry["file_id"])
        if reason:
            return reason
        reason = decision_platform_reason(connection, entry["decision_id"])
        if reason:
            return reason
        reason = path_platform_reason(
            entry["original_path"],
            entry["quarantine_path"],
            entry["drive_root"],
            entry["quarantine_root"],
            entry["temp_path"],
        )
        if reason:
            return reason
    return ""


def action_platform_reason(
    connection: sqlite3.Connection, action: Mapping[str, Any] | sqlite3.Row
) -> str:
    """The platform refusal for an action and every journal entry naming it."""
    reason = file_platform_reason(connection, action["file_id"])
    if reason:
        return reason
    decision = _latest_decision(connection, action["file_id"])
    if decision is not None:
        reason = file_platform_reason(connection, decision["file_id"])
        if reason:
            return reason
    reason = path_platform_reason(*(action[column] for column in _ACTION_PATHS))
    if reason:
        return reason
    reason = path_platform_reason(action["drive_root"], action["quarantine_root"])
    if reason:
        return reason
    return _entries_platform_reason(
        connection, _entries_for_action(connection, action["action_id"])
    )


def journal_platform_reason(connection: sqlite3.Connection, journal: sqlite3.Row) -> str:
    reason = file_platform_reason(connection, journal["file_id"])
    if reason:
        return reason
    reason = decision_platform_reason(connection, journal["decision_id"])
    if reason:
        return reason
    action = _action_row(connection, journal["action_id"])
    if action is not None:
        reason = action_platform_reason(connection, action)
        if reason:
            return reason
    return path_platform_reason(
        journal["original_path"],
        journal["quarantine_path"],
        journal["drive_root"],
        journal["quarantine_root"],
        journal["temp_path"],
    )


def _files_exist(connection: sqlite3.Connection, file_ids: set[int]) -> bool:
    return any(
        connection.execute(
            "SELECT 1 FROM files WHERE file_id = ?", (file_id,)
        ).fetchone()
        is not None
        for file_id in file_ids
    )


def action_history_reason(
    connection: sqlite3.Connection,
    action: Mapping[str, Any] | sqlite3.Row,
    *,
    skip_journal_id: int | None = None,
) -> str:
    """The history refusal for an action seen without one journal entry."""
    sql = "SELECT * FROM quarantine_journal WHERE action_id = ?"
    params: list[Any] = [int(action["action_id"])]
    if skip_journal_id is not None:
        sql += " AND journal_id <> ?"
        params.append(int(skip_journal_id))
    entries = connection.execute(sql + " ORDER BY journal_id", params).fetchall()

    file_ids: set[int] = set()
    null_file_id = action["file_id"] is None
    if not null_file_id:
        file_ids.add(int(action["file_id"]))
    for entry in entries:
        if entry["file_id"] is None:
            null_file_id = True
        else:
            file_ids.add(int(entry["file_id"]))
        decision_file = _decision_file_id(connection, entry["decision_id"])
        if decision_file is not None:
            file_ids.add(decision_file)
    if len(file_ids) > 1:
        return _HISTORY
    if null_file_id and _files_exist(connection, file_ids):
        return _HISTORY

    for entry in entries:
        if str(entry["batch_id"] or "") != str(action["batch_id"] or ""):
            return _HISTORY
        for column in _PATH_PAIR:
            if _path_text(entry[column]) != _path_text(action[column]):
                return _HISTORY

    moves = [entry for entry in entries if str(entry["operation"]) == "move"]
    if len(moves) > 1:
        return _HISTORY
    if moves and str(moves[0]["phase"]) != "moved":
        return _HISTORY
    if moves:
        move = moves[0]
        if not _scalar_equal(action["size_bytes"], move["size_bytes"]):
            return _HISTORY
        if not _scalar_equal(action["sha256"], move["expected_sha256"]):
            return _HISTORY
        for column in ("drive_root", "quarantine_root", "batch_rel_path"):
            if not _scalar_equal(action[column], move[column], paths=True):
                return _HISTORY
        if not _scalar_equal(action["drive_serial"], move["drive_serial"]):
            return _HISTORY

    if not moves:
        completed = connection.execute(
            "SELECT * FROM quarantine_journal "
            "WHERE batch_id = ? AND operation = 'move' AND phase = 'moved'",
            (action["batch_id"],),
        ).fetchall()
        for entry in completed:
            if _path_text(entry["quarantine_path"]) == _path_text(
                action["quarantine_path"]
            ):
                return _HISTORY
    return ""


def original_move(connection: sqlite3.Connection, action_id: int) -> sqlite3.Row | None:
    """The action's one completed move entry, or ``None`` if it has none/several."""
    rows = connection.execute(
        "SELECT * FROM quarantine_journal "
        "WHERE action_id = ? AND operation = 'move' AND phase = 'moved'",
        (int(action_id),),
    ).fetchall()
    return rows[0] if len(rows) == 1 else None


def is_host_file(connection: sqlite3.Connection, file_id: int | None) -> bool:
    """True only for an existing file row native to this host."""
    if file_id is None:
        return False
    if (
        connection.execute(
            "SELECT 1 FROM files WHERE file_id = ?", (int(file_id),)
        ).fetchone()
        is None
    ):
        return False
    return file_platform_reason(connection, int(file_id)) == ""


def linkage_conflict_reason(connection: sqlite3.Connection, journal: sqlite3.Row) -> str:
    """The linkage refusal for one active journal entry, or ``""``."""
    action = _action_row(connection, journal["action_id"])
    ids = [
        value
        for value in (
            journal["file_id"],
            _decision_file_id(connection, journal["decision_id"]),
            None if action is None else action["file_id"],
        )
        if value is not None
    ]
    if len({int(value) for value in ids}) > 1:
        return _LINKAGE
    if action is not None:
        reason = action_history_reason(
            connection, action, skip_journal_id=int(journal["journal_id"])
        )
        if reason:
            return reason
        if str(journal["phase"]) in ("rollback_prepared", "purge_prepared"):
            for column in _PATH_PAIR:
                if _path_text(journal[column]) != _path_text(action[column]):
                    return _LINKAGE
    return ""


def journal_footprint(
    connection: sqlite3.Connection, journal: sqlite3.Row
) -> frozenset[tuple[str, int | str]]:
    """Everything one journal entry touches or refers to."""
    action_id = _int_or_none(journal["action_id"])
    entries = _entries_for_action(connection, action_id) or [journal]
    footprint: set[tuple[str, int | str]] = set()
    if action_id is not None:
        footprint.add(("action", action_id))
    for entry in entries:
        decision_id = _int_or_none(entry["decision_id"])
        if decision_id is not None:
            footprint.add(("decision", decision_id))
        decision_file = _decision_file_id(connection, entry["decision_id"])
        for file_id in (_int_or_none(entry["file_id"]), decision_file):
            if file_id is not None:
                footprint.add(("file", file_id))
        for column in _JOURNAL_PATHS:
            if entry[column] is not None:
                footprint.add(("path", _path_text(entry[column])))
    action = _action_row(connection, action_id)
    if action is not None:
        file_id = _int_or_none(action["file_id"])
        if file_id is not None:
            footprint.add(("file", file_id))
        decision = _latest_decision(connection, file_id)
        if decision is not None:
            footprint.add(("decision", int(decision["decision_id"])))
            footprint.add(("file", int(decision["file_id"])))
        for column in _ACTION_PATHS:
            if action[column] is not None:
                footprint.add(("path", _path_text(action[column])))
    return frozenset(footprint)


def action_footprint(
    connection: sqlite3.Connection, action: Mapping[str, Any] | sqlite3.Row
) -> frozenset[tuple[str, int | str]]:
    """Everything one quarantine action touches or refers to."""
    action_id = _int_or_none(action["action_id"])
    footprint: set[tuple[str, int | str]] = set()
    if action_id is not None:
        footprint.add(("action", action_id))
    file_id = _int_or_none(action["file_id"])
    if file_id is not None:
        footprint.add(("file", file_id))
    decision = _latest_decision(connection, file_id)
    if decision is not None:
        footprint.add(("decision", int(decision["decision_id"])))
        footprint.add(("file", int(decision["file_id"])))
    for entry in _entries_for_action(connection, action_id):
        decision_id = _int_or_none(entry["decision_id"])
        if decision_id is not None:
            footprint.add(("decision", decision_id))
        decision_file = _decision_file_id(connection, entry["decision_id"])
        for value in (_int_or_none(entry["file_id"]), decision_file):
            if value is not None:
                footprint.add(("file", value))
    for column in _ACTION_PATHS:
        if action[column] is not None:
            footprint.add(("path", _path_text(action[column])))
    return frozenset(footprint)


def preflight_active_entries(connection: sqlite3.Connection, rows: Sequence[sqlite3.Row]) -> dict[int, tuple[str, str]]:
    """Hold every active entry that must not be finalized by this call."""
    footprints = {
        int(row["journal_id"]): journal_footprint(connection, row) for row in rows
    }
    held: dict[int, tuple[str, str]] = {}
    for row in rows:
        journal_id = int(row["journal_id"])
        reason = journal_platform_reason(connection, row)
        if reason:
            held[journal_id] = ("platform_mismatch", reason)
            continue
        reason = linkage_conflict_reason(connection, row)
        if reason:
            held[journal_id] = ("linkage_conflict", reason)
            continue
        own = footprints[journal_id]
        if any(
            own & other for other_id, other in footprints.items() if other_id != journal_id
        ):
            held[journal_id] = ("overlapping_entry", _OVERLAP)
    return held


def blocking_journal_index(
    connection: sqlite3.Connection, *, include_active: bool
) -> tuple[frozenset[int], frozenset[int], frozenset[int], frozenset[str]]:
    """Blocking ids and paths from unresolved entries, plus active ones if asked."""
    phases = ["needs_operator"]
    if include_active:
        phases.extend(_ACTIVE_PHASES)
    placeholders = ", ".join("?" for _ in phases)
    rows = connection.execute(
        f"SELECT * FROM quarantine_journal WHERE phase IN ({placeholders}) "
        "ORDER BY journal_id",
        phases,
    ).fetchall()
    decision_ids: set[int] = set()
    file_ids: set[int] = set()
    action_ids: set[int] = set()
    paths: set[str] = set()
    for row in rows:
        for kind, value in journal_footprint(connection, row):
            if kind == "decision":
                decision_ids.add(int(value))
            elif kind == "file":
                file_ids.add(int(value))
            elif kind == "action":
                action_ids.add(int(value))
            else:
                paths.add(str(value))
    return (
        frozenset(decision_ids),
        frozenset(file_ids),
        frozenset(action_ids),
        frozenset(paths),
    )


def footprint_blocked(
    index: tuple[frozenset[int], frozenset[int], frozenset[int], frozenset[str]],
    footprint: frozenset[tuple[str, int | str]],
) -> bool:
    """True when any value in ``footprint`` is already blocked by ``index``."""
    decision_ids, file_ids, action_ids, paths = index
    for kind, value in footprint:
        if kind == "decision" and int(value) in decision_ids:
            return True
        if kind == "file" and int(value) in file_ids:
            return True
        if kind == "action" and int(value) in action_ids:
            return True
        if kind == "path" and str(value) in paths:
            return True
    return False

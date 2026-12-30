"""Platform and linkage gates for purge and journal reconciliation (Slice R2a).

Read-only: each ``*_reason`` returns ``""`` (allowed) or a redacted refusal.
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
_MALFORMED = "quarantine journal identity is malformed; operator review required"

_ACTIVE_PHASES = ("prepared", "rollback_prepared", "purge_prepared")
_JOURNAL_PATHS = ("original_path", "quarantine_path", "temp_path")
_ACTION_PATHS = ("original_path", "quarantine_path")
_ENTRY_PATHS = (*_JOURNAL_PATHS, "drive_root", "quarantine_root")
_ACTION_ALL_PATHS = (*_ACTION_PATHS, "drive_root", "quarantine_root")
_JOURNAL_IDS = ("journal_id", "action_id", "decision_id", "file_id")
_ID_LIMIT = 2**63  # SQLite stores signed 64-bit integers only.


def _int_or_none(value: Any) -> int | None:
    """An exactly integral id inside SQLite's range; text and reals never convert."""
    if isinstance(value, str) and value.isascii():
        text = value.strip()
        try:
            value = int(text) if text.lstrip("-").isdigit() else None
        except ValueError:  # e.g. "--1", or more digits than int() accepts
            return None
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if -_ID_LIMIT <= value < _ID_LIMIT else None


def journal_identity_reason(
    row: Mapping[str, Any], columns: tuple[str, ...] = _JOURNAL_IDS
) -> str:
    """Refuse a stored row whose id columns are not exactly integral."""
    for column in columns:
        value = row[column]
        if value is not None and _int_or_none(value) is None:
            return _MALFORMED
    return ""


def _path_text(value: Any) -> str:
    key = _journal_path_key(value)
    return key if key is not None else f"raw:{value}"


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
    identifier = _int_or_none(file_id)
    if identifier is None:
        return "" if file_id is None else _MALFORMED
    row = connection.execute(
        "SELECT scan_run_id FROM files WHERE file_id = ?", (identifier,)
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
    identifier = _int_or_none(decision_id)
    if identifier is None:
        return None
    return connection.execute("SELECT * FROM triage_decisions WHERE decision_id = ?", (identifier,)).fetchone()


def _decision_file_id(connection: sqlite3.Connection, decision_id: Any) -> int | None:
    row = _decision_row(connection, decision_id)
    return None if row is None else _int_or_none(row["file_id"])


def decision_identity_reason(connection: sqlite3.Connection, decision_id: Any) -> str:
    """Refuse a linked decision row whose own ids are not exactly integral."""
    row = _decision_row(connection, decision_id)
    return "" if row is None else journal_identity_reason(row, ("decision_id", "file_id"))


def _latest_decision(connection: sqlite3.Connection, file_id: int | None) -> sqlite3.Row | None:
    identifier = _int_or_none(file_id)
    if identifier is None:
        return None
    return connection.execute("SELECT * FROM triage_decisions WHERE file_id = ? ORDER BY decision_id DESC LIMIT 1", (identifier,)).fetchone()


def _action_row(connection: sqlite3.Connection, action_id: Any) -> sqlite3.Row | None:
    identifier = _int_or_none(action_id)
    if identifier is None:
        return None
    return connection.execute("SELECT * FROM quarantine_actions WHERE action_id = ?", (identifier,)).fetchone()


def _entries_for_action(connection: sqlite3.Connection, action_id: Any) -> list[sqlite3.Row]:
    identifier = _int_or_none(action_id)
    if identifier is None:
        return []
    return connection.execute("SELECT * FROM quarantine_journal WHERE action_id = ? ORDER BY journal_id", (identifier,)).fetchall()


def decision_platform_reason(
    connection: sqlite3.Connection, decision_id: int | None
) -> str:
    """The platform refusal for a decision's file, or ``""``."""
    return file_platform_reason(connection, _decision_file_id(connection, decision_id))


def _entries_platform_reason(
    connection: sqlite3.Connection, entries: Sequence[sqlite3.Row]
) -> str:
    for entry in entries:
        paths = [entry[column] for column in _ENTRY_PATHS]
        for reason in (
            file_platform_reason(connection, entry["file_id"]),
            decision_platform_reason(connection, entry["decision_id"]),
            path_platform_reason(*paths),
        ):
            if reason:
                return reason
    return ""


def action_platform_reason(
    connection: sqlite3.Connection, action: Mapping[str, Any] | sqlite3.Row
) -> str:
    """The platform refusal for an action and every journal entry naming it."""
    decision = _latest_decision(connection, action["file_id"])
    linked = (action["file_id"], None if decision is None else decision["file_id"])
    checks = [file_platform_reason(connection, file_id) for file_id in linked]
    checks.append(path_platform_reason(*(action[c] for c in _ACTION_ALL_PATHS)))
    checks.append(
        _entries_platform_reason(connection, _entries_for_action(connection, action["action_id"]))
    )
    return next((reason for reason in checks if reason), "")


def journal_platform_reason(connection: sqlite3.Connection, journal: sqlite3.Row) -> str:
    action = _action_row(connection, journal["action_id"])
    checks = [
        file_platform_reason(connection, journal["file_id"]),
        decision_platform_reason(connection, journal["decision_id"]),
        path_platform_reason(*(journal[column] for column in _ENTRY_PATHS)),
    ]
    if action is not None:
        checks.insert(2, action_platform_reason(connection, action))
    for reason in checks:
        if reason:
            return reason
    return ""


def _files_exist(connection: sqlite3.Connection, file_ids: set[int]) -> bool:
    return any(connection.execute("SELECT 1 FROM files WHERE file_id = ?", (file_id,)).fetchone() for file_id in file_ids)


def action_history_reason(
    connection: sqlite3.Connection,
    action: Mapping[str, Any] | sqlite3.Row,
    *,
    skip_journal_id: int | None = None,
) -> str:
    """The history refusal for an action seen without one journal entry."""
    malformed = journal_identity_reason(action, ("action_id", "file_id"))
    if malformed:
        return malformed
    sql = "SELECT * FROM quarantine_journal WHERE action_id = ?"
    params: list[Any] = [_int_or_none(action["action_id"])]
    if skip_journal_id is not None:
        sql += " AND journal_id <> ?"
        params.append(int(skip_journal_id))
    entries = connection.execute(sql + " ORDER BY journal_id", params).fetchall()

    file_ids: set[int] = set()
    null_file_id = action["file_id"] is None
    if not null_file_id:
        file_ids.add(_int_or_none(action["file_id"]))
    for entry in entries:
        malformed = journal_identity_reason(entry) or decision_identity_reason(
            connection, entry["decision_id"]
        )
        if malformed:
            return malformed
        entry_file = _int_or_none(entry["file_id"])
        if entry_file is None:
            null_file_id = True
        else:
            file_ids.add(entry_file)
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
        if any(_path_text(entry[c]) != _path_text(action[c]) for c in _ACTION_PATHS):
            return _HISTORY

    moves = [entry for entry in entries if str(entry["operation"]) == "move"]
    if len(moves) > 1 or (moves and str(moves[0]["phase"]) != "moved"):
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
        same_path = _path_text(action["quarantine_path"])
        completed = connection.execute(
            "SELECT * FROM quarantine_journal "
            "WHERE batch_id = ? AND operation = 'move' AND phase = 'moved'",
            (action["batch_id"],),
        ).fetchall()
        if any(_path_text(entry["quarantine_path"]) == same_path for entry in completed):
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
    identifier = _int_or_none(file_id)
    if identifier is None:
        return False
    exists = connection.execute(
        "SELECT 1 FROM files WHERE file_id = ?", (identifier,)
    ).fetchone()
    return exists is not None and file_platform_reason(connection, identifier) == ""


def linkage_conflict_reason(connection: sqlite3.Connection, journal: sqlite3.Row) -> str:
    """The linkage refusal for one active journal entry, or ``""``."""
    malformed = journal_identity_reason(journal) or decision_identity_reason(
        connection, journal["decision_id"]
    )
    if malformed:
        return malformed
    action = _action_row(connection, journal["action_id"])
    journal_file = _int_or_none(journal["file_id"])
    decision_file = _decision_file_id(connection, journal["decision_id"])
    action_file = None if action is None else _int_or_none(action["file_id"])
    ids = {value for value in (journal_file, decision_file, action_file) if value is not None}
    if len(ids) > 1:
        return _LINKAGE
    if action is not None and action_file is None:
        # A NULL action file may only stand beside links that no longer exist.
        linked = {value for value in (journal_file, decision_file) if value is not None}
        if _files_exist(connection, linked):
            return _HISTORY
    if action is not None:
        reason = action_history_reason(
            connection, action, skip_journal_id=_int_or_none(journal["journal_id"])
        )
        if reason:
            return reason
        if str(journal["phase"]) in ("rollback_prepared", "purge_prepared"):
            for column in _ACTION_PATHS:
                if _path_text(journal[column]) != _path_text(action[column]):
                    return _LINKAGE
    return ""


def _entry_links(
    connection: sqlite3.Connection, entries: Sequence[Mapping[str, Any]]
) -> set[tuple[str, int | str]]:
    """The file and decision values each stored journal entry names."""
    links: set[tuple[str, int | str]] = set()
    for entry in entries:
        decision_id = _int_or_none(entry["decision_id"])
        if decision_id is not None:
            links.add(("decision", decision_id))
        values = (_int_or_none(entry["file_id"]), _decision_file_id(connection, entry["decision_id"]))
        links.update(("file", value) for value in values if value is not None)
    return links


def _action_values(
    connection: sqlite3.Connection, action: Mapping[str, Any]
) -> set[tuple[str, int | str]]:
    """The file, latest-decision and path values one action names."""
    values: set[tuple[str, int | str]] = set()
    file_id = _int_or_none(action["file_id"])
    if file_id is not None:
        values.add(("file", file_id))
    decision = _latest_decision(connection, file_id)
    if decision is not None:
        linked = (("decision", decision["decision_id"]), ("file", decision["file_id"]))
        for kind, raw in linked:
            identifier = _int_or_none(raw)
            if identifier is not None:
                values.add((kind, identifier))
    values.update(
        ("path", _path_text(action[c])) for c in _ACTION_PATHS if action[c] is not None
    )
    return values


def journal_footprint(
    connection: sqlite3.Connection, journal: sqlite3.Row
) -> frozenset[tuple[str, int | str]]:
    """Everything one journal entry touches or refers to."""
    action_id = _int_or_none(journal["action_id"])
    entries = _entries_for_action(connection, action_id) or [journal]
    footprint = _entry_links(connection, entries)
    if action_id is not None:
        footprint.add(("action", action_id))
    for entry in entries:
        footprint.update(
            ("path", _path_text(entry[c])) for c in _JOURNAL_PATHS if entry[c] is not None
        )
    action = _action_row(connection, action_id)
    if action is not None:
        footprint |= _action_values(connection, action)
    return frozenset(footprint)


def action_footprint(
    connection: sqlite3.Connection, action: Mapping[str, Any] | sqlite3.Row
) -> frozenset[tuple[str, int | str]]:
    """Everything one quarantine action touches or refers to."""
    action_id = _int_or_none(action["action_id"])
    footprint = _action_values(connection, action)
    if action_id is not None:
        footprint.add(("action", action_id))
    footprint |= _entry_links(connection, _entries_for_action(connection, action_id))
    return frozenset(footprint)


def preflight_active_entries(connection: sqlite3.Connection, rows: Sequence[sqlite3.Row]) -> dict[int, tuple[str, str]]:
    """Hold reasons keyed by position; a malformed row is held, not fatal."""
    footprints: dict[int, frozenset[tuple[str, int | str]]] = {}
    held: dict[int, tuple[str, str]] = {}
    for position, row in enumerate(rows):
        footprints[position] = journal_footprint(connection, row)
        malformed = journal_identity_reason(row)
        if malformed:
            held[position] = ("malformed_journal", malformed)
    for position, row in enumerate(rows):
        if position in held:
            continue
        reason = journal_platform_reason(connection, row)
        if reason:
            held[position] = ("platform_mismatch", reason)
            continue
        reason = linkage_conflict_reason(connection, row)
        if reason:
            held[position] = ("linkage_conflict", reason)
            continue
        own = footprints[position]
        if any(own & other for other_pos, other in footprints.items() if other_pos != position):
            held[position] = ("overlapping_entry", _OVERLAP)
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

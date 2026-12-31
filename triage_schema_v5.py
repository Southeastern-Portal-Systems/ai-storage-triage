"""SQLite schema v5: explicit path-identity keys, a recorded platform, key guards.

Nothing imports this module yet: Slice 4d wires ``initialize_schema`` to
:func:`migrate_v4_to_v5` and Slice 4f moves the quarantine writers, so the risky migration
is proven on its own first (roadmap §2.3.2, Slice 4c).  The static DDL and its SQL-text
helpers live in ``triage_schema_v5_ddl`` to stay inside the line budget.

v4 expresses identity only through ``COLLATE NOCASE``, so on POSIX ``Report.txt`` and
``report.txt`` are one ``files`` record and one silently loses its row.  v5 decides
identity with explicit keys, drops the inline ``UNIQUE`` on ``abs_path``, and folds ASCII
only on Windows - exactly what ``COLLATE NOCASE`` folds - while POSIX keys stay exact.

The ``files`` guards reject an *empty* key only, so every writer (Slice 4d's scanner and
reconciler) binds both keys itself; the quarantine guards recompute the expected
``original_path_key`` and refuse anything else.  The rebuild is one transaction behind a
separate read-only backup connection (§0.2) and nothing it calls may commit.
``include_quarantine=False`` stops after the ``files`` and platform phases (review H1)
while keeping v4's live-path unique index (review N1).  ``_FAILURE_HOOK`` is test-only.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import triage_path_kind
import triage_platform
import triage_schema_v5_ddl as _ddl

TARGET_SCHEMA_VERSION = 5
_KIND_WINDOWS = triage_platform.PLATFORM_WINDOWS
_KIND_POSIX = triage_platform.PLATFORM_POSIX
_KINDS: tuple[str, ...] = (_KIND_WINDOWS, _KIND_POSIX)

# The backup copies in page batches and aborts if no page moves for this long, so a
# stalled source can never hang the migration (roadmap §0.2 step 3).
BACKUP_PAGES = 64
BACKUP_STALL_SECONDS = 30.0
_UTC_BACKUP_FORMAT = "%Y%m%dT%H%M%S%fZ"
_MONOTONIC: Callable[[], float] = time.monotonic
_FAILURE_HOOK: Callable[[int, str], None] | None = None

# Re-exported so callers and tests keep one import for the schema surface.
V5_DDL_STATEMENTS = _ddl.V5_DDL_STATEMENTS
split_sql_statements = _ddl.split_sql_statements
_normalize_sql = _ddl.normalize_sql

# ``ux_*`` indexes and every trigger are compared by definition, not only by name (M2).
_GUARDED_SQL_SELECT = (
    "SELECT name, sql FROM sqlite_master"
    " WHERE type = 'trigger' OR (type = 'index' AND name GLOB 'ux_*')"
)


class SchemaMigrationError(RuntimeError):
    """Raised when a v4 -> v5 rebuild refuses, fails or rolls back."""


# --- path identity ----------------------------------------------------------


def _require_kind(platform_kind: str) -> str:
    if platform_kind not in _KINDS:
        raise triage_platform.UnsupportedPlatform(f"unsupported platform kind: {platform_kind!r}")
    return platform_kind


def _require_path(value: object, label: str) -> str:
    if not isinstance(value, str) or value == "":
        raise ValueError(f"{label} must be a non-empty string")
    if "\x00" in value:
        raise ValueError(f"{label} must not contain a NUL character")
    return value


def compute_path_key(raw_path: str, platform_kind: str) -> str:
    """``files.path_key`` for ``raw_path``: ASCII-folded on Windows, exact on POSIX."""

    kind = _require_kind(platform_kind)
    return triage_platform.path_key(_require_path(raw_path, "raw_path"), kind=kind)


def compute_rel_path_key(raw_rel_path: str, platform_kind: str) -> str:
    """``files.rel_path_key`` for ``raw_rel_path``; same rule as ``compute_path_key``."""

    kind = _require_kind(platform_kind)
    return triage_platform.path_key(_require_path(raw_rel_path, "raw_rel_path"), kind=kind)


# --- structure check --------------------------------------------------------

_EXPECTED: dict[tuple[bool, bool], dict[str, Any]] = {}


def _names(connection: sqlite3.Connection, kind: str) -> set[str]:
    rows = connection.execute("SELECT name FROM sqlite_master WHERE type = ?", (kind,))
    return {str(row[0]) for row in rows}


def _table_columns(connection: sqlite3.Connection, table: str) -> set[str]:
    return {str(row[1]) for row in connection.execute(f"PRAGMA table_info({table})")}


def _legacy_live_required(
    connection: sqlite3.Connection, include_quarantine: bool
) -> bool:
    """Whether this run must create v4's live-path index (review N1).

    Only the files-only shape, and only while ``quarantine_actions`` has no v5 key
    column: a full v5 database opened by a files-only caller must never get the old
    ``NOCASE`` index back, because it would collapse two POSIX paths again.
    """

    if include_quarantine:
        return False
    if "quarantine_actions" not in _names(connection, "table"):
        return True
    return "original_path_key" not in _table_columns(connection, "quarantine_actions")


def _expected_structure(
    include_quarantine: bool = True, legacy_live: bool | None = None
) -> dict[str, Any]:
    """Tables, columns, indexes, triggers and guarded definitions (memoized per shape)."""

    mode = bool(include_quarantine)
    legacy = (not mode) if legacy_live is None else bool(legacy_live and not mode)
    cached = _EXPECTED.get((mode, legacy))
    if cached is None:
        template = sqlite3.connect(":memory:")
        try:
            for statement in _ddl.all_statements(mode, legacy_live=legacy):
                template.execute(statement)
            tables = sorted(_names(template, "table"))
            cached = {
                "tables": tables,
                "columns": {t: sorted(_table_columns(template, t)) for t in tables},
                "indexes": sorted(_names(template, "index")),
                "triggers": sorted(_names(template, "trigger")),
                "guarded": {str(row[0]): _normalize_sql(row[1]) for row in template.execute(_GUARDED_SQL_SELECT)},
                "forbidden": _ddl.forbidden_indexes(mode),
                "key_indexes": _ddl.key_unique_indexes(mode, legacy_live=legacy),
            }
            _EXPECTED[(mode, legacy)] = cached
        finally:
            template.close()
    return cached


def _recorded_version(connection: sqlite3.Connection) -> int:
    if "schema_meta" not in _names(connection, "table"):
        return 0
    row = connection.execute(
        "SELECT value FROM schema_meta WHERE key = 'schema_version'"
    ).fetchone()
    try:
        return int(row[0]) if row is not None else 0
    except (TypeError, ValueError):
        return 0


def _user_version(connection: sqlite3.Connection) -> int:
    return int(connection.execute("PRAGMA user_version").fetchone()[0])


def _refuse_newer(connection: sqlite3.Connection) -> None:
    """Refuse a database stamped above this build by *either* version stamp (M3)."""

    newest = max(_recorded_version(connection), _user_version(connection))
    if newest > TARGET_SCHEMA_VERSION:
        raise SchemaMigrationError(f"database schema version {newest} is newer than this build ({TARGET_SCHEMA_VERSION}); upgrade the tool")


def _nocase_unique_indexes(
    connection: sqlite3.Connection, include_quarantine: bool
) -> list[tuple[str, str, str]]:
    """``(index, table, column)`` for every UNIQUE index over a ``NOCASE`` path column.

    v4 expressed identity that way; in v5 such an index silently collapses two POSIX
    paths again, so it must be reported and, on repair, dropped (review M2).
    """

    found: list[tuple[str, str, str]] = []
    tables = ["files"] + (["quarantine_actions"] if include_quarantine else [])
    present = _names(connection, "table")
    for table in tables:
        if table not in present:
            continue
        for row in connection.execute(f"PRAGMA index_list({table})"):
            if not int(row[2]):
                continue
            name = str(row[1])
            for info in connection.execute(f'PRAGMA index_xinfo("{name}")'):
                if int(info[5]) and str(info[4]).upper() == "NOCASE":
                    found.append((name, table, str(info[2])))
                    break
    return found


def _nocase_unique_problems(
    connection: sqlite3.Connection, include_quarantine: bool
) -> list[str]:
    return [
        f"{table} has a UNIQUE index over the NOCASE column {column}: {name}"
        for name, table, column in _nocase_unique_indexes(connection, include_quarantine)
    ]


def structure_problems(
    connection: sqlite3.Connection, *, include_quarantine: bool = True
) -> list[str]:
    """Return every way ``connection`` is not a complete v5 database."""

    mode = bool(include_quarantine)
    legacy = _legacy_live_required(connection, mode)
    expected, problems = _expected_structure(mode, legacy), []
    tables = _names(connection, "table")
    for kind, key in (("table", "tables"), ("index", "indexes"), ("trigger", "triggers")):
        present = _names(connection, kind)
        absent = sorted(name for name in expected[key] if name not in present)
        if absent:
            problems.append(f"missing {kind} objects: {absent}")
    for table, columns in expected["columns"].items():
        if table in tables:
            gone = sorted(set(columns) - _table_columns(connection, table))
            if gone:
                problems.append(f"{table} is missing columns: {gone}")
    stale = sorted(
        name for name in _names(connection, "index")
        if name in expected["forbidden"] or name.startswith(_ddl._FORBIDDEN_INDEX_PREFIXES)
    )
    if stale:
        problems.append(f"legacy case-folding unique indexes present: {stale}")
    for name, table in expected["key_indexes"].items():
        if table in tables:
            unique = {str(row[1]) for row in connection.execute(f"PRAGMA index_list({table})") if int(row[2])}
            if name not in unique:
                problems.append(f"index {name} is missing or not unique")
    guarded = {str(row[0]): _normalize_sql(row[1]) for row in connection.execute(_GUARDED_SQL_SELECT)}
    for name, expected_sql in expected["guarded"].items():
        if name in guarded and guarded[name] != expected_sql:
            problems.append(f"{name} definition does not match the v5 shape")
    problems.extend(_nocase_unique_problems(connection, mode))
    recorded, version = _recorded_version(connection), _user_version(connection)
    if "schema_meta" in tables and recorded != TARGET_SCHEMA_VERSION:
        problems.append(f"schema_meta.schema_version is {recorded}; expected {TARGET_SCHEMA_VERSION}")
    if version != TARGET_SCHEMA_VERSION:
        problems.append(f"PRAGMA user_version is {version}; expected {TARGET_SCHEMA_VERSION}")
    return problems


def verify_v5_schema(
    connection: sqlite3.Connection, *, include_quarantine: bool = True
) -> None:
    """Raise :class:`SchemaMigrationError` unless ``connection`` is complete v5."""

    problems = structure_problems(connection, include_quarantine=include_quarantine)
    if problems:
        raise SchemaMigrationError("database is not a complete v5 schema: " + "; ".join(problems))


def _stamp_version(connection: sqlite3.Connection, ticker: _Ticker | None = None) -> None:
    """Write both version stamps, each observable to the failure hook on its own (L4)."""

    connection.execute(
        "INSERT INTO schema_meta(key, value) VALUES ('schema_version', ?)"
        " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (str(TARGET_SCHEMA_VERSION),),
    )
    if ticker is not None:
        ticker.tick("schema-version")
    connection.execute(f"PRAGMA user_version = {TARGET_SCHEMA_VERSION}")
    if ticker is not None:
        ticker.tick("user-version")


def create_v5_schema(
    connection: sqlite3.Connection, *, include_quarantine: bool = True
) -> None:
    """Create a fresh, complete v5 database in one transaction."""

    if connection.in_transaction:
        raise SchemaMigrationError("create_v5_schema requires no open transaction")
    legacy = _legacy_live_required(connection, include_quarantine)
    connection.execute("BEGIN IMMEDIATE")
    try:
        for statement in _ddl.all_statements(include_quarantine, legacy_live=legacy):
            connection.execute(statement)
        _stamp_version(connection)
        verify_v5_schema(connection, include_quarantine=include_quarantine)
        connection.commit()
    except BaseException:
        if connection.in_transaction:
            connection.rollback()
        raise


# --- backup (roadmap §0.2) ---------------------------------------------------


def _main_database_path(connection: sqlite3.Connection) -> Path | None:
    for row in connection.execute("PRAGMA database_list").fetchall():
        if str(row[1]) == "main":
            raw = str(row[2] or "")
            return Path(raw).expanduser().resolve() if raw else None
    return None


def _row_count(connection: sqlite3.Connection, table: str) -> int:
    if table not in _names(connection, "table"):
        return 0
    return int(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])


def _backup_source(path: Path) -> sqlite3.Connection:
    """Open the backup source: a separate read-only connection, never the writer."""

    return sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)


def _stall_guard() -> Callable[[int, int, int], None]:
    state = {"remaining": None, "since": _MONOTONIC()}

    def progress(status: int, remaining: int, total: int) -> None:
        now = _MONOTONIC()
        if remaining != state["remaining"]:
            state["remaining"], state["since"] = remaining, now
        elif now - state["since"] > BACKUP_STALL_SECONDS:
            raise sqlite3.OperationalError(f"backup made no progress within {BACKUP_STALL_SECONDS:g} seconds")

    return progress


def _flush(path: Path) -> None:
    """Push the finished copy to disk before it replaces anything (§0.2 step 5, M5).

    Windows ``_commit`` refuses a read-only descriptor, so the file is opened ``O_RDWR``;
    nothing is written through it.
    """

    handle = os.open(str(path), os.O_RDWR)
    try:
        os.fsync(handle)
    finally:
        os.close(handle)


def _quick_check(connection: sqlite3.Connection) -> str:
    """``PRAGMA quick_check`` on the finished copy (review M6/N3)."""

    return str(connection.execute("PRAGMA quick_check").fetchone()[0])


def _backup_before_migration(
    connection: sqlite3.Connection, backup_path: str | os.PathLike[str] | None
) -> Path | None:
    """Copy the database beside itself before any schema change is written.

    The writer holds ``BEGIN IMMEDIATE``; the copy comes from a separate read-only
    connection, because a writer-sourced ``backup()`` retries forever (§0.2).  Any
    failure names the incomplete copy it leaves behind, and never deletes it (M4); only
    an ``Exception`` is wrapped, so an interrupt propagates untouched (N4).
    """

    source = _main_database_path(connection)
    if source is None or (
        _row_count(connection, "scan_runs") == 0 and _row_count(connection, "files") == 0
    ):
        return None
    if backup_path is None:
        stamp = datetime.now(UTC).strftime(_UTC_BACKUP_FORMAT)
        final = source.with_name(f"{source.stem}.pre-v5-{stamp}.sqlite3")
    else:
        final = Path(backup_path).expanduser().resolve()
    partial = final.with_name(final.name + ".partial")
    if final.exists() or partial.exists():
        raise SchemaMigrationError(f"backup target already exists: {final}")
    reader, target = _backup_source(source), None
    try:
        target = sqlite3.connect(str(partial))
        reader.backup(target, pages=BACKUP_PAGES, progress=_stall_guard(), sleep=0.01)
        if target.in_transaction:
            target.commit()
        check = _quick_check(target)
        if check != "ok":
            raise SchemaMigrationError(f"backup quick_check failed: {check}")
        if (_user_version(target), _recorded_version(target)) != (
            _user_version(connection), _recorded_version(connection)
        ):
            raise SchemaMigrationError("backup version stamps do not match the writer")
        for table in _expected_structure()["tables"]:
            if _row_count(target, table) != _row_count(connection, table):
                raise SchemaMigrationError(f"backup row count differs for {table}")
    except Exception as error:
        raise SchemaMigrationError(f"backup failed before migration; incomplete copy left at {partial}: {error}") from error
    finally:
        for handle in (target, reader):
            if handle is not None:
                handle.close()
    try:
        _flush(partial)
    except OSError as error:
        raise SchemaMigrationError(f"could not flush the backup copy {partial}: {error}") from error
    try:
        os.replace(partial, final)
    except OSError as error:
        raise SchemaMigrationError(f"could not move the backup to {final}; incomplete copy left at {partial}: {error}") from error
    return final


# --- migration --------------------------------------------------------------


class _Ticker:
    """Counts instrumented actions and calls the test seam after each one."""

    __slots__ = ("count",)

    def __init__(self) -> None:
        self.count = 0

    def tick(self, label: str) -> None:
        self.count += 1
        hook = _FAILURE_HOOK
        if hook is not None:
            hook(self.count, label)


def _execute(
    connection: sqlite3.Connection, ticker: _Ticker, sql: str, params: tuple = ()
) -> None:
    connection.execute(sql, params)
    if not connection.in_transaction:
        raise SchemaMigrationError("migration lost its transaction")
    ticker.tick(" ".join(sql.split())[:48])


def _roots_declaration(roots_json: Any, *, tolerant: bool) -> str | None:
    """The platform ``roots_json`` declares, or ``None`` when it declares nothing.

    ``tolerant`` is used when the stored column already decides the run: a malformed or
    unknown ``roots_json`` must then not block repair (review M1).
    """

    if not roots_json:
        return None
    try:
        payload = json.loads(roots_json)
    except (TypeError, ValueError) as error:
        if tolerant:
            return None
        raise SchemaMigrationError(f"scan run roots_json is not valid JSON: {error}") from error
    declared = [
        str(entry["platform"])
        for entry in (payload if isinstance(payload, list) else [payload])
        if isinstance(entry, dict) and entry.get("platform") is not None
    ]
    invalid = sorted({value for value in declared if value not in _KINDS})
    if invalid or len(set(declared)) > 1:
        if tolerant:
            return None
        detail = invalid or sorted(set(declared))
        raise SchemaMigrationError(f"scan run roots_json declares an unusable platform: {detail}")
    return declared[0] if declared else None


def _resolve_run_platforms(
    connection: sqlite3.Connection, default_platform: str
) -> tuple[dict[int, str], list[int]]:
    """Per-run platform: the stored column, then ``roots_json``, then the paths.

    A run with no stored value is read exactly as every reader reads it, through
    ``triage_path_kind.resolve_run_platform`` (review R3a); the column wins for the keys,
    and the runs whose column and ``roots_json`` disagree come back too (M1, R1).
    """

    if "scan_runs" not in _names(connection, "table"):
        return {}, []
    has_column = "platform" in _table_columns(connection, "scan_runs")
    platforms: dict[int, str] = {}
    conflicts: list[int] = []
    query = "SELECT run_id, roots_json" + (", platform" if has_column else ", NULL") + " FROM scan_runs"
    for row in connection.execute(query):
        run_id = int(row[0])
        stored = None if row[2] is None else str(row[2])
        if stored is not None:
            if stored not in _KINDS:
                raise SchemaMigrationError(f"scan run {run_id} records an unsupported platform: {stored!r}")
            declared = _roots_declaration(row[1], tolerant=True)
            if declared is not None and declared != stored:
                conflicts.append(run_id)
            platforms[run_id] = stored
            continue
        if has_column:
            # Read an unset run the way the readers do, never the default (review R3a).
            try:
                platforms[run_id] = triage_path_kind.resolve_run_platform(
                    connection, run_id, default_platform=default_platform
                ).kind
            except triage_path_kind.PlatformEvidenceError as error:
                raise SchemaMigrationError(str(error)) from error
            continue
        declared = _roots_declaration(row[1], tolerant=False)
        platforms[run_id] = default_platform if declared is None else declared
    return platforms, conflicts


def _sequence_value(connection: sqlite3.Connection, table: str) -> int | None:
    try:
        row = connection.execute(
            "SELECT seq FROM sqlite_sequence WHERE name = ?", (table,)
        ).fetchone()
    except sqlite3.OperationalError:
        return None
    return None if row is None else int(row[0])


def _snapshot(connection: sqlite3.Connection) -> dict[str, Any]:
    """Dependent rows compared before and after the rebuild (steps 5 and 9).

    A brand-new database has no tables yet, so a missing table contributes nothing.
    """

    present = _names(connection, "table")

    def pairs(table: str, columns: str) -> list[tuple[Any, ...]]:
        if table not in present:
            return []
        sql = f"SELECT {columns} FROM {table} ORDER BY 1"
        return [
            tuple(None if value is None else int(value) for value in row)
            for row in connection.execute(sql)
        ]

    return {
        "files": _row_count(connection, "files"),
        "decisions": pairs("triage_decisions", "decision_id, file_id"),
        "actions": pairs("quarantine_actions", "action_id, file_id"),
        "sequence": _sequence_value(connection, "files"),
    }


def _rebuild_files(
    connection: sqlite3.Connection,
    ticker: _Ticker,
    runs: dict[int, str],
    include_quarantine: bool,
) -> None:
    """Step 8: copy ``files`` into the v5 shape, computing both keys in Python."""

    saved_sequence = _sequence_value(connection, "files")
    _execute(connection, ticker, _ddl._FILES_V5_REBUILD_SQL)
    columns = [
        name
        for name in _expected_structure(include_quarantine)["columns"]["files"]
        if name not in ("path_key", "rel_path_key")
    ]
    at = {name: position for position, name in enumerate(columns)}
    insert = (
        "INSERT INTO files_v5 (" + ", ".join(columns) + ", path_key, rel_path_key)"
        " VALUES (" + ", ".join("?" for _ in range(len(columns) + 2)) + ")"
    )
    select = "SELECT " + ", ".join(columns) + " FROM files ORDER BY file_id"
    # Streamed, never ``fetchall()``: a million-row inventory must not be buffered (L1).
    for row in connection.execute(select):
        kind = runs.get(int(row[at["scan_run_id"]]), _KIND_WINDOWS)
        path_key = triage_platform.path_key(str(row[at["abs_path"]]), kind=kind)
        rel_path_key = triage_platform.path_key(str(row[at["rel_path"]]), kind=kind)
        connection.execute(insert, tuple(row) + (path_key, rel_path_key))
    ticker.tick("files-copy")
    _execute(connection, ticker, "DROP TABLE files")
    _execute(connection, ticker, "ALTER TABLE files_v5 RENAME TO files")
    for statement in _ddl._FILES_INDEX_STATEMENTS:
        _execute(connection, ticker, statement)
    if saved_sequence is not None:
        _execute(connection, ticker, "DELETE FROM sqlite_sequence WHERE name = 'files'")
        _execute(
            connection,
            ticker,
            "INSERT INTO sqlite_sequence(name, seq) VALUES ('files', ?)",
            (saved_sequence,),
        )


def _add_missing_columns(
    connection: sqlite3.Connection, ticker: _Ticker, include_quarantine: bool
) -> None:
    present = _names(connection, "table")
    for added in (_ddl._V2_ADDED_COLUMNS, _ddl._V3_ADDED_COLUMNS, _ddl._V4_ADDED_COLUMNS):
        for table, columns in added.items():
            if table not in present:
                continue
            existing = _table_columns(connection, table)
            for name, definition in columns:
                if name not in existing:
                    _execute(connection, ticker,
                             f"ALTER TABLE {table} ADD COLUMN {name} {definition}")
    if include_quarantine and "quarantine_actions" in present:
        name, definition = _ddl._QUARANTINE_KEY_COLUMN
        if name not in _table_columns(connection, "quarantine_actions"):
            _execute(connection, ticker,
                     f"ALTER TABLE quarantine_actions ADD COLUMN {name} {definition}")


def _apply_platforms(
    connection: sqlite3.Connection, ticker: _Ticker, runs: dict[int, str]
) -> int:
    """Fill ``scan_runs.platform``; a value already written always wins (§2.3.1)."""

    written = 0
    for run_id in sorted(runs):
        row = connection.execute(
            "SELECT platform FROM scan_runs WHERE run_id = ?", (run_id,)
        ).fetchone()
        if row is not None and row[0] is not None:
            continue
        _execute(connection, ticker, "UPDATE scan_runs SET platform = ? WHERE run_id = ?",
                 (runs[run_id], run_id))
        written += 1
    return written


def _backfill_quarantine_keys(connection: sqlite3.Connection, ticker: _Ticker) -> None:
    """Step 10: fill empty ``original_path_key`` values by the trigger's own rule."""

    for kind in _KINDS:
        expression = "lower(original_path)" if kind == _KIND_WINDOWS else "original_path"
        _execute(
            connection,
            ticker,
            "UPDATE quarantine_actions SET original_path_key = "
            + expression
            + " WHERE (original_path_key IS NULL OR original_path_key = '')"
            " AND COALESCE((SELECT r.platform FROM files f"
            " JOIN scan_runs r ON r.run_id = f.scan_run_id"
            " WHERE f.file_id = quarantine_actions.file_id), 'windows') = ?",
            (kind,),
        )


def _assert_keys_complete(
    connection: sqlite3.Connection, include_quarantine: bool
) -> None:
    clauses = {
        "files": "path_key IS NULL OR path_key = '' "
        "OR rel_path_key IS NULL OR rel_path_key = ''",
    }
    if include_quarantine:
        clauses["quarantine_actions"] = "original_path_key IS NULL OR original_path_key = ''"
    for table, clause in clauses.items():
        count = int(connection.execute(f"SELECT COUNT(*) FROM {table} WHERE {clause}").fetchone()[0])
        if count:
            raise SchemaMigrationError(f"{table} has {count} rows with a missing identity key; rolling back")


def _refuse_orphans(connection: sqlite3.Connection) -> None:
    violations = connection.execute("PRAGMA foreign_key_check").fetchall()
    if violations:
        raise SchemaMigrationError(f"foreign_key_check found {len(violations)} orphaned rows; rolling back")


def migrate_v4_to_v5(
    connection: sqlite3.Connection,
    *,
    backup_path: str | os.PathLike[str] | None = None,
    default_platform: str = _KIND_WINDOWS,
    include_quarantine: bool = True,
) -> dict[str, Any]:
    """Rebuild any pre-v5 database into the complete v5 schema, atomically.

    Roadmap §2.3.2 steps 1-15: only the foreign-key switch sits outside the transaction,
    the backup comes from a separate read-only connection, and a failure anywhere leaves
    the original database untouched with foreign keys back on.  Read-only refusals run
    before the backup is written, a repair writes no backup, and
    ``include_quarantine=False`` stops after the platform and ``files`` phases (H1, M4).
    Every failure after the copy exists names it, so the backup is never a puzzle (N2).
    """

    if connection.in_transaction:
        raise SchemaMigrationError("migration requires a connection with no open transaction")
    _require_kind(default_platform)
    mode = bool(include_quarantine)
    report: dict[str, Any] = {
        "migrated": False, "from_version": 0, "to_version": TARGET_SCHEMA_VERSION,
        "backup_path": None, "platforms": {}, "platform_conflicts": [],
        "files_rebuilt": False, "checkpoints": 0, "include_quarantine": mode,
        "platforms_written": 0,
    }
    try:
        # A corrupt header raises here, before any transaction exists (N5).
        _refuse_newer(connection)
        report["from_version"] = _recorded_version(connection)
        if not structure_problems(connection, include_quarantine=mode):
            return report
    except (sqlite3.Error, OSError) as error:
        raise SchemaMigrationError(f"schema v5 inspection failed: {error}") from error
    ticker = _Ticker()
    report["migrated"] = True
    try:
        connection.execute("PRAGMA foreign_keys = OFF")
        if int(connection.execute("PRAGMA foreign_keys").fetchone()[0]) != 0:
            raise SchemaMigrationError("could not disable foreign-key enforcement")
        connection.execute("BEGIN IMMEDIATE")
        ticker.tick("begin")
        # Re-read both stamps under the write lock: another process may have upgraded (M3).
        _refuse_newer(connection)
        ticker.tick("version-recheck")
        if not structure_problems(connection, include_quarantine=mode):
            connection.rollback()
            report.update({"migrated": False, "checkpoints": ticker.count})
            return report
        # Read-only refusals first, so an unmigratable database writes no backup (M4).
        legacy = _legacy_live_required(connection, mode)
        # Only an upgrade that adds the column fills it: an unset run in a database that
        # already had ``platform`` is read through path evidence, never rewritten (R3a).
        fills_platforms = "platform" not in _table_columns(connection, "scan_runs")
        runs, conflicts = _resolve_run_platforms(connection, default_platform)
        ticker.tick("platforms")
        report["platforms"] = runs
        report["platform_conflicts"] = conflicts
        _refuse_orphans(connection)
        ticker.tick("foreign-key-precheck")
        backup = None
        if "path_key" not in _table_columns(connection, "files"):
            backup = _backup_before_migration(connection, backup_path)
            ticker.tick("backup")
        report["backup_path"] = None if backup is None else str(backup)
        before = _snapshot(connection)
        ticker.tick("snapshot")
        for statement in _ddl.schema_statements(mode):
            _execute(connection, ticker, statement)
        _add_missing_columns(connection, ticker, mode)
        if "path_key" not in _table_columns(connection, "files"):
            _rebuild_files(connection, ticker, runs, mode)
            report["files_rebuilt"] = True
        ticker.tick("snapshot-ready")
        if _snapshot(connection) != before:
            raise SchemaMigrationError("dependent rows changed during the files rebuild; rolling back")
        ticker.tick("snapshot-verify")
        _refuse_orphans(connection)
        ticker.tick("foreign-key-check")
        if fills_platforms:
            report["platforms_written"] = _apply_platforms(connection, ticker, runs)
        if mode:
            _backfill_quarantine_keys(connection, ticker)
        # Drop the key objects before recreating them: ``IF NOT EXISTS`` would keep a
        # wrong-column index or a gutted trigger in place (M2).
        for name in _ddl.forbidden_indexes(mode):
            _execute(connection, ticker, f"DROP INDEX IF EXISTS {name}")
        for name in _ddl.key_unique_indexes(mode, legacy_live=legacy):
            _execute(connection, ticker, f"DROP INDEX IF EXISTS {name}")
        # Any other UNIQUE index over a NOCASE path column would re-collapse POSIX paths.
        for name, _, _ in _nocase_unique_indexes(connection, mode):
            if not name.startswith("sqlite_autoindex"):
                _execute(connection, ticker, f'DROP INDEX IF EXISTS "{name}"')
        for statement in _ddl.key_index_statements(mode, legacy_live=legacy):
            _execute(connection, ticker, statement)
        for name in _expected_structure(mode)["triggers"]:
            _execute(connection, ticker, f"DROP TRIGGER IF EXISTS {name}")
        for statement in _ddl.trigger_statements(mode):
            _execute(connection, ticker, statement)
        _assert_keys_complete(connection, mode)
        ticker.tick("key-completeness")
        _stamp_version(connection, ticker)
        verify_v5_schema(connection, include_quarantine=mode)
        ticker.tick("structure-check")
        ticker.tick("pre-commit")
        connection.commit()
    except BaseException as error:
        if connection.in_transaction:
            connection.rollback()
        # Every failure raised from here names the copy that is now on disk (N2).
        kept = report.get("backup_path")
        note = f"; pre-v5 backup kept at {kept}" if kept else ""
        if isinstance(error, SchemaMigrationError):
            raise SchemaMigrationError(f"{error}{note}") from error
        if isinstance(error, (sqlite3.Error, OSError)):
            raise SchemaMigrationError(f"schema v5 migration rolled back: {error}{note}") from error
        raise
    finally:
        connection.execute("PRAGMA foreign_keys = ON")
        if int(connection.execute("PRAGMA foreign_keys").fetchone()[0]) != 1:
            connection.close()
            raise SchemaMigrationError("foreign-key enforcement could not be restored")
    report["checkpoints"] = ticker.count
    return report

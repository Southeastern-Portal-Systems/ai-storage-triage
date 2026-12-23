"""Idempotent SQLite store for the AI storage triage inventory.

Phase 1 persists exactly one row per observed directory entry (``files``) plus one
row per inventory pass (``scan_runs``).  Phase 2 adds two purely additive tables:
``duplicate_groups`` (materialized exact-duplicate sets) and ``triage_decisions``
(deterministic rule verdicts, later LLM/operator verdicts).  Phase 4 adds
``llm_batches``, which records one row per prompt fingerprint so budget-capped runs
resume without re-sending completed work.  Phase 5 adds ``quarantine_actions``, the
reversible audit trail for every file moved into ``_QUARANTINE``.  Phase 7A.6 adds
an additive v2 migration: nullable action SHA-256 and independent quarantine-root
provenance columns, nullable decision target provenance, and the durable
``quarantine_journal`` table.  Phase 7A.14 adds an additive v3 migration: a
monotonic ``files.content_generation`` bumped on every scan-detected change and a
nullable decision binding snapshot (``source_content_generation`` and
``source_content_identity``); legacy decisions keep ``NULL`` bindings and remain
fail-closed.  Phase 7C.1 adds additive v4 scan-checkpoint tables:
``scan_checkpoints`` (resumable cursor, phase, and counters),
``scan_queue`` (pending traversal frontier), ``scan_seen_paths`` (missing-file
reconciliation without an in-memory seen set), and ``scan_seen_inodes``
(hardlink byte deduplication across committed batches).  Hash columns are
deliberately left ``NULL`` until computed: per the project contract, ``NULL``
means "not computed or unknown", while ``0`` means a verified zero-byte value.

The connection helper enables WAL journaling and foreign-key enforcement on every
connection.  DDL is additive and idempotent so the module can be called from tests,
the future CLI, and long-lived tools without special-casing.
"""

from __future__ import annotations

import errno
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO

SCHEMA_VERSION = 4
MEMORY_DATABASE = ":memory:"

FILE_STATUSES: tuple[str, ...] = ("active", "quarantined", "restored", "missing")
SCAN_RUN_STATUSES: tuple[str, ...] = ("running", "completed", "failed", "aborted")
JOURNAL_OPERATIONS: tuple[str, ...] = ("move", "rollback", "purge")
JOURNAL_PHASES: tuple[str, ...] = (
    "prepared",
    "moved",
    "aborted",
    "rollback_prepared",
    "restored",
    "rollback_blocked",
    "purge_prepared",
    "purged",
    "purge_blocked",
    "needs_operator",
)

_UTC_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS schema_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_runs (
    run_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at    TEXT    NOT NULL,
    finished_at   TEXT,
    roots_json    TEXT    NOT NULL DEFAULT '[]',
    files_scanned INTEGER NOT NULL DEFAULT 0 CHECK (files_scanned >= 0),
    bytes_scanned INTEGER NOT NULL DEFAULT 0 CHECK (bytes_scanned >= 0),
    status        TEXT    NOT NULL DEFAULT 'running'
        CHECK (status IN ('running', 'completed', 'failed', 'aborted'))
);

CREATE TABLE IF NOT EXISTS files (
    file_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    drive_serial TEXT,
    drive_label  TEXT,
    rel_path     TEXT    NOT NULL COLLATE NOCASE,
    abs_path     TEXT    NOT NULL COLLATE NOCASE UNIQUE,
    parent_dir   TEXT    NOT NULL COLLATE NOCASE,
    filename     TEXT    NOT NULL,
    ext          TEXT    NOT NULL DEFAULT '',
    size_bytes   INTEGER NOT NULL CHECK (size_bytes >= 0),
    mtime_utc    TEXT    NOT NULL,
    ctime_utc    TEXT    NOT NULL,
    inode_id     TEXT,
    nlink        INTEGER NOT NULL DEFAULT 1 CHECK (nlink >= 1),
    is_reparse   INTEGER NOT NULL DEFAULT 0 CHECK (is_reparse IN (0, 1)),
    partial_hash TEXT,
    full_hash    TEXT,
    scan_run_id  INTEGER NOT NULL REFERENCES scan_runs(run_id) ON DELETE RESTRICT,
    status       TEXT    NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'quarantined', 'restored', 'missing')),
    content_generation INTEGER NOT NULL DEFAULT 1
        CHECK (content_generation >= 1)
);

CREATE INDEX IF NOT EXISTS idx_files_size_bytes   ON files(size_bytes);
CREATE INDEX IF NOT EXISTS idx_files_partial_hash ON files(partial_hash);
CREATE INDEX IF NOT EXISTS idx_files_full_hash    ON files(full_hash);
CREATE INDEX IF NOT EXISTS idx_files_parent_dir   ON files(parent_dir);
CREATE INDEX IF NOT EXISTS idx_files_status       ON files(status);
CREATE INDEX IF NOT EXISTS idx_files_inode        ON files(inode_id);
CREATE INDEX IF NOT EXISTS idx_files_scan_run     ON files(scan_run_id);
-- Slice B1 read-only lookup indexes.  abs_path already has a UNIQUE NOCASE index
-- from the table definition; these cover name/extension/mtime sorting-filters and
-- the drive-letter/drive-label predicates used by triage_lookup.find_files().
CREATE INDEX IF NOT EXISTS idx_files_filename     ON files(filename COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS idx_files_ext          ON files(ext);
CREATE INDEX IF NOT EXISTS idx_files_mtime_utc    ON files(mtime_utc);
CREATE INDEX IF NOT EXISTS idx_files_drive_letter
    ON files(UPPER(SUBSTR(abs_path, 1, 1)));
CREATE INDEX IF NOT EXISTS idx_files_drive_label
    ON files(UPPER(COALESCE(drive_label, '')));

-- Phase 7C.1 additive checkpoint tables.  A resumable scan keeps its cursor and
-- counters here, with pending traversal frontier and bounded-memory seen state in
-- SQLite.  Completed runs delete their queue/seen rows but keep the summary row.
CREATE TABLE IF NOT EXISTS scan_checkpoints (
    run_id                INTEGER PRIMARY KEY
        REFERENCES scan_runs(run_id) ON DELETE CASCADE,
    status                TEXT    NOT NULL DEFAULT 'running'
        CHECK (status IN ('running', 'completed', 'failed', 'aborted')),
    phase                 TEXT    NOT NULL DEFAULT 'scanning'
        CHECK (phase IN ('scanning', 'reconciling', 'completed')),
    next_root_index       INTEGER NOT NULL DEFAULT 0 CHECK (next_root_index >= 0),
    scanned_roots_json    TEXT    NOT NULL DEFAULT '[]',
    active_root_index     INTEGER CHECK (active_root_index IS NULL OR active_root_index >= 0),
    active_dir            TEXT,
    active_cursor         TEXT,
    pending_directories   INTEGER NOT NULL DEFAULT 0 CHECK (pending_directories >= 0),
    directories_processed INTEGER NOT NULL DEFAULT 0 CHECK (directories_processed >= 0),
    reconcile_last_file_id INTEGER NOT NULL DEFAULT 0
        CHECK (reconcile_last_file_id >= 0),
    files_scanned         INTEGER NOT NULL DEFAULT 0 CHECK (files_scanned >= 0),
    bytes_scanned         INTEGER NOT NULL DEFAULT 0 CHECK (bytes_scanned >= 0),
    inserted              INTEGER NOT NULL DEFAULT 0 CHECK (inserted >= 0),
    updated               INTEGER NOT NULL DEFAULT 0 CHECK (updated >= 0),
    unchanged             INTEGER NOT NULL DEFAULT 0 CHECK (unchanged >= 0),
    missing_marked        INTEGER NOT NULL DEFAULT 0 CHECK (missing_marked >= 0),
    skipped_protected     INTEGER NOT NULL DEFAULT 0 CHECK (skipped_protected >= 0),
    skipped_reparse       INTEGER NOT NULL DEFAULT 0 CHECK (skipped_reparse >= 0),
    skipped_roots         INTEGER NOT NULL DEFAULT 0 CHECK (skipped_roots >= 0),
    hardlink_paths        INTEGER NOT NULL DEFAULT 0 CHECK (hardlink_paths >= 0),
    hardlink_bytes        INTEGER NOT NULL DEFAULT 0 CHECK (hardlink_bytes >= 0),
    errors                INTEGER NOT NULL DEFAULT 0 CHECK (errors >= 0),
    created_at            TEXT    NOT NULL,
    updated_at            TEXT    NOT NULL,
    finished_at           TEXT
);

CREATE TABLE IF NOT EXISTS scan_queue (
    queue_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id      INTEGER NOT NULL
        REFERENCES scan_runs(run_id) ON DELETE CASCADE,
    root_index  INTEGER NOT NULL CHECK (root_index >= 0),
    path_key    TEXT    NOT NULL,
    path        TEXT    NOT NULL,
    created_at  TEXT    NOT NULL,
    UNIQUE (run_id, path_key)
);

CREATE INDEX IF NOT EXISTS idx_scan_queue_run
    ON scan_queue(run_id, path_key);

CREATE TABLE IF NOT EXISTS scan_seen_paths (
    run_id    INTEGER NOT NULL
        REFERENCES scan_runs(run_id) ON DELETE CASCADE,
    path_key  TEXT    NOT NULL,
    abs_path  TEXT    NOT NULL,
    PRIMARY KEY (run_id, path_key)
);

CREATE TABLE IF NOT EXISTS scan_seen_inodes (
    run_id     INTEGER NOT NULL
        REFERENCES scan_runs(run_id) ON DELETE CASCADE,
    inode_id   TEXT    NOT NULL,
    first_path TEXT,
    PRIMARY KEY (run_id, inode_id)
);

-- A volume serial survives drive-letter changes; rel_path is relative to the
-- volume root, so (serial, rel_path) is the durable file identity for rescans.
CREATE UNIQUE INDEX IF NOT EXISTS ux_files_volume_rel_path
    ON files(drive_serial, rel_path)
    WHERE drive_serial IS NOT NULL;

-- Phase 2 additive tables.  They are created on every connection, so a Phase 1
-- database upgrades in place without a migration or a schema-version bump.
CREATE TABLE IF NOT EXISTS duplicate_groups (
    group_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    full_hash         TEXT    NOT NULL UNIQUE,
    size_bytes        INTEGER NOT NULL CHECK (size_bytes > 0),
    file_count        INTEGER NOT NULL CHECK (file_count >= 2),
    reclaimable_bytes INTEGER NOT NULL CHECK (reclaimable_bytes >= 0),
    created_at        TEXT    NOT NULL,
    updated_at        TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_duplicate_groups_size
    ON duplicate_groups(size_bytes);

CREATE TABLE IF NOT EXISTS triage_decisions (
    decision_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id         INTEGER NOT NULL UNIQUE
        REFERENCES files(file_id) ON DELETE CASCADE,
    group_id        INTEGER
        REFERENCES duplicate_groups(group_id) ON DELETE SET NULL,
    verdict         TEXT    NOT NULL
        CHECK (verdict IN ('keep', 'quarantine', 'review', 'unassigned')),
    confidence      REAL    NOT NULL DEFAULT 0.0
        CHECK (confidence >= 0.0 AND confidence <= 1.0),
    category        TEXT,
    reason          TEXT    NOT NULL DEFAULT '',
    decision_source TEXT    NOT NULL
        CHECK (decision_source IN ('rule', 'llm', 'operator')),
    status          TEXT    NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'applied', 'blocked_by_guardrail', 'dismissed')),
    created_at      TEXT    NOT NULL,
    updated_at      TEXT    NOT NULL,
    target_type     TEXT,
    source_content_generation INTEGER
        CHECK (source_content_generation IS NULL OR source_content_generation >= 1),
    source_content_identity   TEXT
);

CREATE INDEX IF NOT EXISTS idx_triage_decisions_verdict
    ON triage_decisions(verdict, status);
CREATE INDEX IF NOT EXISTS idx_triage_decisions_group
    ON triage_decisions(group_id);

-- Phase 4 additive table.  ``prompt_hash`` fingerprints the endpoint, model, prompt,
-- and dossier payload, so an interrupted (budget-capped) run can skip batches that
-- already completed and retry only pending/failed ones.  ``endpoint`` is stored
-- sanitized (scheme and host only; no userinfo, path, query, or credentials);
-- ``error`` is redacted before insertion.
CREATE TABLE IF NOT EXISTS llm_batches (
    batch_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    prompt_hash       TEXT    NOT NULL,
    model             TEXT    NOT NULL,
    endpoint          TEXT    NOT NULL DEFAULT '',
    item_count        INTEGER NOT NULL DEFAULT 0 CHECK (item_count >= 0),
    estimated_tokens  INTEGER NOT NULL DEFAULT 0 CHECK (estimated_tokens >= 0),
    prompt_tokens     INTEGER CHECK (prompt_tokens IS NULL OR prompt_tokens >= 0),
    completion_tokens INTEGER CHECK (completion_tokens IS NULL OR completion_tokens >= 0),
    total_tokens      INTEGER CHECK (total_tokens IS NULL OR total_tokens >= 0),
    latency_ms        INTEGER CHECK (latency_ms IS NULL OR latency_ms >= 0),
    attempts          INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    status            TEXT    NOT NULL DEFAULT 'pending'
        CHECK (status IN (
            'pending', 'completed', 'failed', 'invalid',
            'skipped_budget', 'skipped_circuit', 'skipped_completed'
        )),
    error             TEXT,
    created_at        TEXT    NOT NULL,
    finished_at       TEXT,
    UNIQUE (prompt_hash, model)
);

CREATE INDEX IF NOT EXISTS idx_llm_batches_status
    ON llm_batches(status, created_at);

-- Phase 5 additive table.  Every successful quarantine move records both paths so
-- rollback is a pure filesystem operation with no path reconstruction guesswork.
-- ``status`` is the action lifecycle: quarantined -> restored | purged, with
-- ``missing`` used when an operator moved/deleted a file outside the engine.
-- A file can have at most one live quarantine action at a time.
CREATE TABLE IF NOT EXISTS quarantine_actions (
    action_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id       TEXT    NOT NULL,
    file_id        INTEGER
        REFERENCES files(file_id) ON DELETE SET NULL,
    original_path  TEXT    NOT NULL COLLATE NOCASE,
    quarantine_path TEXT   NOT NULL COLLATE NOCASE,
    size_bytes     INTEGER NOT NULL CHECK (size_bytes >= 0),
    decision_source TEXT   NOT NULL
        CHECK (decision_source IN ('rule', 'llm', 'operator')),
    confidence     REAL    NOT NULL
        CHECK (confidence >= 0.0 AND confidence <= 1.0),
    reason         TEXT    NOT NULL DEFAULT '',
    status         TEXT    NOT NULL DEFAULT 'quarantined'
        CHECK (status IN ('quarantined', 'restored', 'missing', 'purged')),
    moved_at       TEXT    NOT NULL,
    restored_at    TEXT,
    purged_at      TEXT,
    sha256         TEXT    CHECK (sha256 IS NULL OR (length(sha256) = 64 AND sha256 <> '')),
    drive_root     TEXT,
    drive_serial   TEXT,
    quarantine_root TEXT,
    batch_rel_path TEXT
);

CREATE INDEX IF NOT EXISTS idx_quarantine_actions_batch
    ON quarantine_actions(batch_id, status);
CREATE INDEX IF NOT EXISTS idx_quarantine_actions_file
    ON quarantine_actions(file_id);
CREATE INDEX IF NOT EXISTS idx_quarantine_actions_moved
    ON quarantine_actions(status, moved_at);

-- Only one *live* quarantine action may exist per original path.  Restored and
-- purged rows stay in the audit trail without blocking a later re-quarantine.
CREATE UNIQUE INDEX IF NOT EXISTS ux_quarantine_actions_live_path
    ON quarantine_actions(original_path)
    WHERE status = 'quarantined';

-- Phase 7A.6 additive durable intent journal.  Every mutating move, rollback, and
-- purge records durable intent here before filesystem mutation.  Root provenance
-- (canonical drive/quarantine roots, volume serial, and batch-relative path) is
-- recorded independently of ``quarantine_path`` so recovery never trusts a stored
-- path to derive its containment anchor.  Hash columns stay NULL until verified.
CREATE TABLE IF NOT EXISTS quarantine_journal (
    journal_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    action_id       INTEGER
        REFERENCES quarantine_actions(action_id) ON DELETE SET NULL,
    batch_id        TEXT    NOT NULL,
    decision_id     INTEGER,
    file_id         INTEGER,
    operation       TEXT    NOT NULL
        CHECK (operation IN ('move', 'rollback', 'purge')),
    phase           TEXT    NOT NULL
        CHECK (phase IN (
            'prepared', 'moved', 'aborted', 'needs_operator',
            'rollback_prepared', 'restored', 'rollback_blocked',
            'purge_prepared', 'purged', 'purge_blocked'
        )),
    drive_root      TEXT,
    drive_serial    TEXT,
    quarantine_root TEXT,
    batch_rel_path  TEXT,
    original_path   TEXT,
    quarantine_path TEXT,
    temp_path       TEXT,
    size_bytes      INTEGER CHECK (size_bytes IS NULL OR size_bytes >= 0),
    expected_sha256 TEXT
        CHECK (expected_sha256 IS NULL OR (length(expected_sha256) = 64 AND expected_sha256 <> '')),
    error           TEXT,
    conflict_state  TEXT,
    created_at      TEXT    NOT NULL,
    updated_at      TEXT    NOT NULL,
    completed_at    TEXT
);

CREATE INDEX IF NOT EXISTS idx_quarantine_journal_batch
    ON quarantine_journal(batch_id, phase);
CREATE INDEX IF NOT EXISTS idx_quarantine_journal_phase
    ON quarantine_journal(operation, phase);
CREATE INDEX IF NOT EXISTS idx_quarantine_journal_action
    ON quarantine_journal(action_id);
CREATE INDEX IF NOT EXISTS idx_quarantine_journal_file
    ON quarantine_journal(file_id);
"""

# Additive v1 -> v2 migration.  Existing tables are extended with ALTER TABLE so
# v1 rows are preserved; fresh databases already contain these columns.
_V2_ADDED_COLUMNS: dict[str, tuple[tuple[str, str], ...]] = {
    "triage_decisions": (
        ("target_type", "TEXT"),
    ),
    "quarantine_actions": (
        (
            "sha256",
            "TEXT CHECK (sha256 IS NULL OR (length(sha256) = 64 AND sha256 <> ''))",
        ),
        ("drive_root", "TEXT"),
        ("drive_serial", "TEXT"),
        ("quarantine_root", "TEXT"),
        ("batch_rel_path", "TEXT"),
    ),
}

# Additive v2 -> v3 migration for durable content identity (Phase 7A.14).
# Existing rows keep generation 1; legacy decisions stay NULL (fail-closed).
_V3_ADDED_COLUMNS: dict[str, tuple[tuple[str, str], ...]] = {
    "files": (
        (
            "content_generation",
            "INTEGER NOT NULL DEFAULT 1 CHECK (content_generation >= 1)",
        ),
    ),
    "triage_decisions": (
        (
            "source_content_generation",
            "INTEGER CHECK (source_content_generation IS NULL "
            "OR source_content_generation >= 1)",
        ),
        ("source_content_identity", "TEXT"),
    ),
}


class SchemaError(RuntimeError):
    """Raised when the on-disk database does not match the expected schema."""


def utc_now_iso() -> str:
    """Return the current UTC time as a sortable ISO-8601 string."""

    return datetime.now(timezone.utc).strftime(_UTC_FORMAT)


def to_utc_iso(timestamp: float | int | None) -> str | None:
    """Convert a POSIX timestamp to an ISO-8601 UTC string (``None`` stays ``None``)."""

    if timestamp is None:
        return None
    return datetime.fromtimestamp(float(timestamp), timezone.utc).strftime(_UTC_FORMAT)


def parse_utc_iso(value: str | None) -> datetime | None:
    """Parse a stored UTC timestamp, returning ``None`` for unknown/invalid text."""

    if not value or not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _is_memory(db_path: str | Path) -> bool:
    text = str(db_path)
    return text == MEMORY_DATABASE or text.startswith("file::memory:")


def connect_database(
    db_path: str | Path = MEMORY_DATABASE,
    *,
    timeout: float = 30.0,
    initialize: bool = True,
) -> sqlite3.Connection:
    """Open (and by default initialize) a triage SQLite database.

    WAL mode and foreign-key enforcement are enabled per connection.  The parent
    directory is created for file-backed databases; the OS temp directory is not
    used implicitly.
    """

    if not _is_memory(db_path):
        Path(db_path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(str(db_path), timeout=timeout)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout = 5000")
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA journal_mode = WAL")
    connection.execute("PRAGMA synchronous = NORMAL")
    if initialize:
        initialize_schema(connection)
    return connection


def connect_readonly_database(
    db_path: str | Path, *, timeout: float = 30.0
) -> sqlite3.Connection:
    """Open an existing database in SQLite read-only mode.

    Used by read-only preview commands so they cannot create a database, write
    schema metadata, or change journal mode.  The caller closes the connection.
    """

    path = Path(db_path).expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError(f"database not found: {path}")
    connection = sqlite3.connect(
        f"{path.as_uri()}?mode=ro", uri=True, timeout=timeout
    )
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout = 5000")
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def _table_columns(connection: sqlite3.Connection, table: str) -> set[str]:
    return {
        str(row[1])
        for row in connection.execute(f"PRAGMA table_info({table})").fetchall()
    }


def _migrate_schema(connection: sqlite3.Connection) -> None:
    """Apply additive column migrations idempotently, preserving existing rows."""

    for added_columns in (_V2_ADDED_COLUMNS, _V3_ADDED_COLUMNS):
        for table, columns in added_columns.items():
            existing = _table_columns(connection, table)
            for name, definition in columns:
                if name not in existing:
                    connection.execute(
                        f"ALTER TABLE {table} ADD COLUMN {name} {definition}"
                    )


def initialize_schema(connection: sqlite3.Connection) -> None:
    """Create tables/indexes if absent and apply additive migrations.

    Safe to call repeatedly.  Existing rows are preserved; schema metadata is
    upgraded in place so a v1 database remains readable after migration.
    """

    connection.executescript(_SCHEMA_SQL)
    _migrate_schema(connection)
    connection.execute(
        "INSERT INTO schema_meta(key, value) VALUES ('schema_version', ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (str(SCHEMA_VERSION),),
    )
    connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    connection.commit()


class WriterLockBusy(RuntimeError):
    """Raised when another operation already holds the single-writer lock."""


def writer_lock_path(connection: sqlite3.Connection) -> Path:
    """Return the advisory lock file path next to a file-backed database.

    SQLite does not expose the database filename on the connection object, so
    resolve it from ``PRAGMA database_list``.  In-memory databases have no lock
    file location and fail closed for mutating operations.
    """

    raw_path = ""
    for row in connection.execute("PRAGMA database_list").fetchall():
        if str(row[1]) == "main":
            raw_path = str(row[2] or "")
            break
    if not raw_path:
        raise ValueError("single-writer lock requires a file-backed database")
    database = Path(raw_path).expanduser().resolve()
    return database.with_name(database.name + ".lock")


def _os_lock(handle: BinaryIO, *, acquire: bool) -> None:
    if os.name == "nt":
        import msvcrt

        mode = msvcrt.LK_NBLCK if acquire else msvcrt.LK_UNLCK
        handle.seek(0)
        msvcrt.locking(handle.fileno(), mode, 1)
        return

    import fcntl

    flags = fcntl.LOCK_EX if acquire else fcntl.LOCK_UN
    if acquire:
        flags |= fcntl.LOCK_NB
    fcntl.flock(handle.fileno(), flags)


@contextmanager
def writer_lock(connection: sqlite3.Connection) -> Iterator[Path]:
    """Acquire the process-wide advisory single-writer lock for ``connection``.

    The lock file lives next to the database (for example
    ``.runtime/triage.sqlite3.lock``).  It is never unlinked: the operating
    system releases the advisory lock when the handle closes or the process
    crashes, so a leftover zero-byte lock file can never make the database
    permanently busy.  Release is always attempted in ``finally``.
    """

    lock_path = writer_lock_path(connection)
    flags = os.O_RDWR | os.O_CREAT
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    descriptor = os.open(str(lock_path), flags, 0o600)
    try:
        handle = os.fdopen(descriptor, "r+b", buffering=0)
    except Exception:
        os.close(descriptor)
        raise

    locked = False
    try:
        try:
            _os_lock(handle, acquire=True)
        except OSError as error:
            busy_errnos = {
                errno.EACCES,
                errno.EAGAIN,
                getattr(errno, "EDEADLK", errno.EACCES),
                getattr(errno, "EWOULDBLOCK", errno.EAGAIN),
            }
            if error.errno in busy_errnos:
                raise WriterLockBusy(
                    f"database is busy: another triage writer holds {lock_path.name}"
                ) from error
            raise
        locked = True
        yield lock_path
    finally:
        try:
            if locked:
                try:
                    _os_lock(handle, acquire=False)
                except OSError:
                    pass
        finally:
            handle.close()


@contextmanager
def durable_write(connection: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Temporarily upgrade ``PRAGMA synchronous`` to ``FULL`` for durable writes.

    Move, rollback, and purge mutations use this around their filesystem step and
    audit transaction so a crash cannot leave a moved/restored/deleted file with
    only a NORMAL-synced journal or audit record.  The previous setting is restored
    afterward so a shared connection returns to its configured durability level.
    The pragma cannot be changed inside an open transaction, so any pending work
    on the shared connection is committed first to start from a clean durable
    boundary; the executor operations are top-level write entry points.
    """

    if connection.in_transaction:
        connection.commit()
    previous = int(connection.execute("PRAGMA synchronous").fetchone()[0])
    if previous != 2:
        connection.execute("PRAGMA synchronous = FULL")
    try:
        yield connection
    finally:
        if previous != 2:
            connection.execute(f"PRAGMA synchronous = {previous}")


def schema_version(connection: sqlite3.Connection) -> int:
    """Return the recorded schema version, or ``0`` for an uninitialized database."""

    row = connection.execute(
        "SELECT value FROM schema_meta WHERE key = 'schema_version'"
    ).fetchone()
    return int(row["value"]) if row is not None else 0


def verify_schema(connection: sqlite3.Connection) -> None:
    """Fail loudly if required tables or the expected schema version are missing."""

    tables = {
        row["name"]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        )
    }
    missing = {
        "schema_meta",
        "scan_runs",
        "files",
        "duplicate_groups",
        "triage_decisions",
        "llm_batches",
        "quarantine_actions",
        "quarantine_journal",
        "scan_checkpoints",
        "scan_queue",
        "scan_seen_paths",
        "scan_seen_inodes",
    } - tables
    if missing:
        raise SchemaError(f"database is missing required tables: {sorted(missing)}")
    recorded = schema_version(connection)
    if recorded != SCHEMA_VERSION:
        raise SchemaError(
            f"unexpected schema version {recorded}; expected {SCHEMA_VERSION}"
        )

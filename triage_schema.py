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
connection.  Schema creation and every v1-v4 upgrade run through
:func:`triage_schema_v5.migrate_v4_to_v5` in one transaction.  Slice 4f turns on the
quarantine phase (``include_quarantine=True``): ``quarantine_actions.original_path_key``,
its live-key unique index and both key triggers are created beside the ``files`` keys,
and the legacy ``ux_quarantine_actions_live_path`` index is dropped.  This module is the
stable facade: it re-exports the v5 path-key helpers and the
:class:`SchemaMigrationError` that the migration raises.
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

import triage_linux_preview as linux_preview
from triage_schema_v5 import (
    SchemaMigrationError,
    migrate_v4_to_v5,
    structure_problems,
    verify_v5_schema,
)
from triage_schema_v5 import compute_path_key as compute_path_key
from triage_schema_v5 import compute_rel_path_key as compute_rel_path_key

SCHEMA_VERSION = 5
MEMORY_DATABASE = ":memory:"

EXISTING_DATABASE_MIGRATION_REFUSED_MESSAGE = (
    "existing database requires schema v5 migration or repair on the read-only "
    "Linux preview; back up the database first and use a copy or a fresh "
    "database under .runtime/ instead of migrating in place"
)


class ExistingDatabaseMigrationRefused(SchemaMigrationError):
    """Raised before any write when an existing DB needs v5 migration on POSIX."""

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


def _database_version_stamp(connection: sqlite3.Connection) -> int:
    user_version = int(connection.execute("PRAGMA user_version").fetchone()[0])
    recorded = 0
    try:
        row = connection.execute(
            "SELECT value FROM schema_meta WHERE key = 'schema_version'"
        ).fetchone()
        if row is not None:
            recorded = int(row[0])
    except (sqlite3.Error, TypeError, ValueError):
        recorded = 0
    return max(user_version, recorded)


def _inspect_existing_database(path: Path, *, timeout: float = 30.0) -> None:
    """Fail closed when an existing DB is not already a complete v5 database.

    Runs on a separate read-only connection before the caller opens a
    read-write handle, so a POSIX preview open can never change journal mode,
    run the v5 migration, or write a pre-v5 backup.  The default
    ``connect_database`` path keeps its Windows migration behaviour.
    """

    try:
        reader = sqlite3.connect(
            f"{path.as_uri()}?mode=ro", uri=True, timeout=timeout
        )
    except sqlite3.Error as error:
        raise SchemaMigrationError(f"schema v5 inspection failed: {error}") from error
    try:
        reader.row_factory = sqlite3.Row
        reader.execute("PRAGMA busy_timeout = 5000")
        newest = _database_version_stamp(reader)
        if newest > SCHEMA_VERSION:
            raise SchemaMigrationError(
                f"database schema version {newest} is newer than this build "
                f"({SCHEMA_VERSION}); upgrade the tool"
            )
        problems = structure_problems(reader, include_quarantine=True)
    except sqlite3.Error as error:
        raise SchemaMigrationError(f"schema v5 inspection failed: {error}") from error
    finally:
        reader.close()
    if problems:
        raise ExistingDatabaseMigrationRefused(
            EXISTING_DATABASE_MIGRATION_REFUSED_MESSAGE
        )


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

    Initialization runs the single-transaction v5 migration
    (:func:`triage_schema_v5.migrate_v4_to_v5`).  A refused, locked or corrupt
    migration closes the handle before re-raising, so a failed open never leaks
    a SQLite file handle on Windows.  ``locked``/``busy`` failures surface as
    :class:`SchemaMigrationError` with an :class:`sqlite3.OperationalError` cause.

    On the read-only POSIX preview, an existing database is inspected read-only
    first: if it is not already complete schema v5 the open is refused before
    any journal-mode, WAL, migration, or backup write.  An existing complete v5
    database is opened without a WAL upgrade or schema initialization.
    """

    resolved: Path | None = None
    guarded_existing = False
    if not _is_memory(db_path):
        resolved = Path(db_path).expanduser().resolve()
        exists = resolved.is_file()
        resolved.parent.mkdir(parents=True, exist_ok=True)
        guarded_existing = exists and linux_preview.is_read_only_preview_host()
        if guarded_existing and resolved is not None:
            _inspect_existing_database(resolved, timeout=timeout)

    connection = sqlite3.connect(str(db_path), timeout=timeout)
    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 5000")
        connection.execute("PRAGMA foreign_keys = ON")
        if not guarded_existing:
            try:
                connection.execute("PRAGMA journal_mode = WAL")
            except sqlite3.DatabaseError as error:
                # A non-SQLite file fails here before the migration can inspect it.
                raise SchemaMigrationError(
                    f"schema v5 inspection failed: {error}"
                ) from error
        connection.execute("PRAGMA synchronous = NORMAL")
        if initialize and not guarded_existing:
            initialize_schema(connection)
    except BaseException:
        connection.close()
        raise
    return connection


def connect_readonly_database(
    db_path: str | Path, *, timeout: float = 30.0
) -> sqlite3.Connection:
    """Open an existing database in SQLite read-only mode.

    Used by read-only preview commands so they cannot create a database, write
    schema metadata, or change journal mode.  On the read-only POSIX preview an
    existing database that still needs v5 migration or repair is refused with a
    copy-first error before any query runs.  The caller closes the connection.
    """

    path = Path(db_path).expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError(f"database not found: {path}")
    if linux_preview.is_read_only_preview_host():
        _inspect_existing_database(path, timeout=timeout)
    connection = sqlite3.connect(
        f"{path.as_uri()}?mode=ro", uri=True, timeout=timeout
    )
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout = 5000")
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def initialize_schema(connection: sqlite3.Connection) -> None:
    """Create or upgrade the database to the complete v5 schema in one transaction.

    Safe to call repeatedly.  New, v1, v2, v3 and v4 databases all take the same
    ``migrate_v4_to_v5`` path; an already-complete database returns without writing.
    ``default_platform="windows"`` is deliberate (R1): a pre-v5 database could only
    have been written by a Windows build, so unannotated historical runs resolve to
    ``windows``.  ``include_quarantine=True`` adds ``quarantine_actions.original_path_key``,
    its live-key index and both key triggers, and drops v4's ``NOCASE`` live-path index
    (Slice 4f).
    """

    migrate_v4_to_v5(
        connection, default_platform="windows", include_quarantine=True
    )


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
    """Fail loudly unless ``connection`` is the complete v5 schema with quarantine keys.

    Runs the same structure check as the migration, so the key columns, key
    indexes, ``files`` guards, the ``quarantine_actions`` key guards and the downgrade
    trigger are all required, and any leftover UNIQUE index over a ``NOCASE`` path
    column (including ``ux_quarantine_actions_live_path``) is rejected.  Raises
    :class:`triage_schema_v5.SchemaMigrationError` (a ``RuntimeError``) on drift.
    """

    verify_v5_schema(connection, include_quarantine=True)

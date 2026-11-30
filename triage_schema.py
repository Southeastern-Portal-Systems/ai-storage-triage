"""Idempotent SQLite store for the AI storage triage inventory.

Phase 1 persists exactly one row per observed directory entry (``files``) plus one
row per inventory pass (``scan_runs``).  Phase 2 adds two purely additive tables:
``duplicate_groups`` (materialized exact-duplicate sets) and ``triage_decisions``
(deterministic rule verdicts, later LLM/operator verdicts).  Phase 4 adds
``llm_batches``, which records one row per prompt fingerprint so budget-capped runs
resume without re-sending completed work.  Phase 5 adds ``quarantine_actions``, the
reversible audit trail for every file moved into ``_QUARANTINE``.  Hash columns are
deliberately left ``NULL`` until Phase 2 computes them: per the project contract,
``NULL`` means "not computed or unknown", while ``0`` means a verified zero-byte
value.

The connection helper enables WAL journaling and foreign-key enforcement on every
connection.  DDL is additive and idempotent so the module can be called from tests,
the future CLI, and long-lived tools without special-casing.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = 1
MEMORY_DATABASE = ":memory:"

FILE_STATUSES: tuple[str, ...] = ("active", "quarantined", "restored", "missing")
SCAN_RUN_STATUSES: tuple[str, ...] = ("running", "completed", "failed", "aborted")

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
        CHECK (status IN ('active', 'quarantined', 'restored', 'missing'))
);

CREATE INDEX IF NOT EXISTS idx_files_size_bytes   ON files(size_bytes);
CREATE INDEX IF NOT EXISTS idx_files_partial_hash ON files(partial_hash);
CREATE INDEX IF NOT EXISTS idx_files_full_hash    ON files(full_hash);
CREATE INDEX IF NOT EXISTS idx_files_parent_dir   ON files(parent_dir);
CREATE INDEX IF NOT EXISTS idx_files_status       ON files(status);
CREATE INDEX IF NOT EXISTS idx_files_inode        ON files(inode_id);
CREATE INDEX IF NOT EXISTS idx_files_scan_run     ON files(scan_run_id);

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
    updated_at      TEXT    NOT NULL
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
    purged_at      TEXT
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
"""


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


def initialize_schema(connection: sqlite3.Connection) -> None:
    """Create tables/indexes if absent.  Safe to call repeatedly."""

    connection.executescript(_SCHEMA_SQL)
    connection.execute(
        "INSERT OR IGNORE INTO schema_meta(key, value) VALUES ('schema_version', ?)",
        (str(SCHEMA_VERSION),),
    )
    connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    connection.commit()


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
    } - tables
    if missing:
        raise SchemaError(f"database is missing required tables: {sorted(missing)}")
    recorded = schema_version(connection)
    if recorded != SCHEMA_VERSION:
        raise SchemaError(
            f"unexpected schema version {recorded}; expected {SCHEMA_VERSION}"
        )

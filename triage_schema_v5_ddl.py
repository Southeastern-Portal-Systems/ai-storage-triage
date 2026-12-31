"""Static v5 DDL: table text, index sets, trigger text and the additive column lists.

Split out of the migration module so both files stay inside the 800-line budget (Opus
review M6/H1).  Nothing here talks to a database except :func:`split_sql_statements`,
which only uses ``sqlite3.complete_statement`` to cut a script into statements.
:func:`normalize_sql` compares stored DDL text and keeps the case of string literals (N6).

Two shapes exist, selected by ``include_quarantine`` (review finding H1): Slice 4d wires
the ``files`` keys and the recorded platform, and only Slice 4f adds
``quarantine_actions.original_path_key``, its live-key index and its triggers.  Until
then a v4-style quarantine insert must keep working, so the column, backfill and guards
are simply absent from the files-only shape.
"""

from __future__ import annotations

import sqlite3

# ``abs_path`` keeps ``COLLATE NOCASE`` (every implicit Windows sort and comparison is
# unchanged) but loses its inline ``UNIQUE``: identity moved to the key columns, and an
# inline UNIQUE creates an autoindex that cannot be dropped.
_FILES_COLUMNS = (
    "file_id INTEGER PRIMARY KEY AUTOINCREMENT, drive_serial TEXT, drive_label TEXT, "
    "rel_path TEXT NOT NULL COLLATE NOCASE, abs_path TEXT NOT NULL COLLATE NOCASE, "
    "parent_dir TEXT NOT NULL COLLATE NOCASE, filename TEXT NOT NULL, ext TEXT NOT NULL DEFAULT '', "
    "size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0), mtime_utc TEXT NOT NULL, "
    "ctime_utc TEXT NOT NULL, inode_id TEXT, nlink INTEGER NOT NULL DEFAULT 1 CHECK (nlink >= 1), "
    "is_reparse INTEGER NOT NULL DEFAULT 0 CHECK (is_reparse IN (0, 1)), partial_hash TEXT, "
    "full_hash TEXT, scan_run_id INTEGER NOT NULL REFERENCES scan_runs(run_id) ON DELETE RESTRICT, "
    "status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'quarantined', 'restored', 'missing')), "
    "content_generation INTEGER NOT NULL DEFAULT 1 CHECK (content_generation >= 1), "
    "path_key TEXT NOT NULL, rel_path_key TEXT NOT NULL"
)
_FILES_V5_REBUILD_SQL = "CREATE TABLE files_v5 (" + _FILES_COLUMNS + ");"

# One text for the platform rule, so the fresh table and the column an upgrade adds
# reject exactly the same values (roadmap §2.3.1, R3a).  ``ALTER TABLE ... ADD COLUMN``
# keeps a column-level ``CHECK``, so an upgraded database carries it too.
_PLATFORM_CHECK = "CHECK (platform IS NULL OR platform IN ('windows', 'posix'))"

_HEAD_SQL = (
    "\nCREATE TABLE IF NOT EXISTS schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);\n"
    "CREATE TABLE IF NOT EXISTS scan_runs (run_id INTEGER PRIMARY KEY AUTOINCREMENT, "
    "started_at TEXT NOT NULL, finished_at TEXT, roots_json TEXT NOT NULL DEFAULT '[]', "
    "files_scanned INTEGER NOT NULL DEFAULT 0 CHECK (files_scanned >= 0), "
    "bytes_scanned INTEGER NOT NULL DEFAULT 0 CHECK (bytes_scanned >= 0), "
    "status TEXT NOT NULL DEFAULT 'running'"
    " CHECK (status IN ('running', 'completed', 'failed', 'aborted')), "
    "platform TEXT " + _PLATFORM_CHECK + ");\n"
)

_FILES_SQL = "CREATE TABLE IF NOT EXISTS files (" + _FILES_COLUMNS + ");\n"

# Non-key ``files`` indexes, verbatim from v4 plus ``idx_files_abs_path``, which
# replaces the autoindex lost with the inline UNIQUE (sorting only).
_FILES_INDEX_SQL = """
CREATE INDEX IF NOT EXISTS idx_files_size_bytes ON files(size_bytes);
CREATE INDEX IF NOT EXISTS idx_files_partial_hash ON files(partial_hash);
CREATE INDEX IF NOT EXISTS idx_files_full_hash ON files(full_hash);
CREATE INDEX IF NOT EXISTS idx_files_parent_dir ON files(parent_dir);
CREATE INDEX IF NOT EXISTS idx_files_status ON files(status);
CREATE INDEX IF NOT EXISTS idx_files_inode ON files(inode_id);
CREATE INDEX IF NOT EXISTS idx_files_scan_run ON files(scan_run_id);
CREATE INDEX IF NOT EXISTS idx_files_filename ON files(filename COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS idx_files_ext ON files(ext);
CREATE INDEX IF NOT EXISTS idx_files_mtime_utc ON files(mtime_utc);
CREATE INDEX IF NOT EXISTS idx_files_drive_letter ON files(UPPER(SUBSTR(abs_path, 1, 1)));
CREATE INDEX IF NOT EXISTS idx_files_drive_label ON files(UPPER(COALESCE(drive_label, '')));
CREATE INDEX IF NOT EXISTS idx_files_abs_path ON files(abs_path);
"""

# ``quarantine_actions`` in its v4 shape; ``original_path_key`` is appended only when the
# quarantine phase is included (H1), so a files-only database keeps accepting v4 writers.
_QUARANTINE_ACTIONS_COLUMNS = (
    "action_id INTEGER PRIMARY KEY AUTOINCREMENT, batch_id TEXT NOT NULL, "
    "file_id INTEGER REFERENCES files(file_id) ON DELETE SET NULL, "
    "original_path TEXT NOT NULL COLLATE NOCASE, quarantine_path TEXT NOT NULL COLLATE NOCASE, "
    "size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0), "
    "decision_source TEXT NOT NULL CHECK (decision_source IN ('rule', 'llm', 'operator')), "
    "confidence REAL NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0), "
    "reason TEXT NOT NULL DEFAULT '', "
    "status TEXT NOT NULL DEFAULT 'quarantined' CHECK (status IN ('quarantined', 'restored', 'missing', 'purged')), "
    "moved_at TEXT NOT NULL, restored_at TEXT, purged_at TEXT, "
    "sha256 TEXT CHECK (sha256 IS NULL OR (length(sha256) = 64 AND sha256 <> '')), "
    "drive_root TEXT, drive_serial TEXT, quarantine_root TEXT, batch_rel_path TEXT"
)
_QUARANTINE_KEY_COLUMN = ("original_path_key", "TEXT NOT NULL DEFAULT ''")
_QUARANTINE_ACTIONS_INDEX_SQL = """
CREATE INDEX IF NOT EXISTS idx_quarantine_actions_batch ON quarantine_actions(batch_id, status);
CREATE INDEX IF NOT EXISTS idx_quarantine_actions_file ON quarantine_actions(file_id);
CREATE INDEX IF NOT EXISTS idx_quarantine_actions_moved ON quarantine_actions(status, moved_at);
"""

# Tables v5 does not change.  Grouped onto one line each to stay inside the line budget;
# every column, CHECK, foreign key and index is exactly v4's, and the drift test in
# tests/test_schema.py proves it column by column.
_REST_SQL = """
CREATE TABLE IF NOT EXISTS scan_checkpoints (run_id INTEGER PRIMARY KEY REFERENCES scan_runs(run_id) ON DELETE CASCADE, status TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'completed', 'failed', 'aborted')), phase TEXT NOT NULL DEFAULT 'scanning' CHECK (phase IN ('scanning', 'reconciling', 'completed')), next_root_index INTEGER NOT NULL DEFAULT 0 CHECK (next_root_index >= 0), scanned_roots_json TEXT NOT NULL DEFAULT '[]', active_root_index INTEGER CHECK (active_root_index IS NULL OR active_root_index >= 0), active_dir TEXT, active_cursor TEXT, pending_directories INTEGER NOT NULL DEFAULT 0 CHECK (pending_directories >= 0), directories_processed INTEGER NOT NULL DEFAULT 0 CHECK (directories_processed >= 0), reconcile_last_file_id INTEGER NOT NULL DEFAULT 0 CHECK (reconcile_last_file_id >= 0), files_scanned INTEGER NOT NULL DEFAULT 0 CHECK (files_scanned >= 0), bytes_scanned INTEGER NOT NULL DEFAULT 0 CHECK (bytes_scanned >= 0), inserted INTEGER NOT NULL DEFAULT 0 CHECK (inserted >= 0), updated INTEGER NOT NULL DEFAULT 0 CHECK (updated >= 0), unchanged INTEGER NOT NULL DEFAULT 0 CHECK (unchanged >= 0), missing_marked INTEGER NOT NULL DEFAULT 0 CHECK (missing_marked >= 0), skipped_protected INTEGER NOT NULL DEFAULT 0 CHECK (skipped_protected >= 0), skipped_reparse INTEGER NOT NULL DEFAULT 0 CHECK (skipped_reparse >= 0), skipped_roots INTEGER NOT NULL DEFAULT 0 CHECK (skipped_roots >= 0), skipped_mount INTEGER NOT NULL DEFAULT 0 CHECK (skipped_mount >= 0), hardlink_paths INTEGER NOT NULL DEFAULT 0 CHECK (hardlink_paths >= 0), hardlink_bytes INTEGER NOT NULL DEFAULT 0 CHECK (hardlink_bytes >= 0), errors INTEGER NOT NULL DEFAULT 0 CHECK (errors >= 0), created_at TEXT NOT NULL, updated_at TEXT NOT NULL, finished_at TEXT);
CREATE TABLE IF NOT EXISTS scan_queue (queue_id INTEGER PRIMARY KEY AUTOINCREMENT, run_id INTEGER NOT NULL REFERENCES scan_runs(run_id) ON DELETE CASCADE, root_index INTEGER NOT NULL CHECK (root_index >= 0), path_key TEXT NOT NULL, path TEXT NOT NULL, created_at TEXT NOT NULL, UNIQUE (run_id, path_key));
CREATE INDEX IF NOT EXISTS idx_scan_queue_run ON scan_queue(run_id, path_key);
CREATE TABLE IF NOT EXISTS scan_seen_paths (run_id INTEGER NOT NULL REFERENCES scan_runs(run_id) ON DELETE CASCADE, path_key TEXT NOT NULL, abs_path TEXT NOT NULL, PRIMARY KEY (run_id, path_key));
CREATE TABLE IF NOT EXISTS scan_seen_inodes (run_id INTEGER NOT NULL REFERENCES scan_runs(run_id) ON DELETE CASCADE, inode_id TEXT NOT NULL, first_path TEXT, PRIMARY KEY (run_id, inode_id));
CREATE TABLE IF NOT EXISTS duplicate_groups (group_id INTEGER PRIMARY KEY AUTOINCREMENT, full_hash TEXT NOT NULL UNIQUE, size_bytes INTEGER NOT NULL CHECK (size_bytes > 0), file_count INTEGER NOT NULL CHECK (file_count >= 2), reclaimable_bytes INTEGER NOT NULL CHECK (reclaimable_bytes >= 0), created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_duplicate_groups_size ON duplicate_groups(size_bytes);
CREATE TABLE IF NOT EXISTS triage_decisions (decision_id INTEGER PRIMARY KEY AUTOINCREMENT, file_id INTEGER NOT NULL UNIQUE REFERENCES files(file_id) ON DELETE CASCADE, group_id INTEGER REFERENCES duplicate_groups(group_id) ON DELETE SET NULL, verdict TEXT NOT NULL CHECK (verdict IN ('keep', 'quarantine', 'review', 'unassigned')), confidence REAL NOT NULL DEFAULT 0.0 CHECK (confidence >= 0.0 AND confidence <= 1.0), category TEXT, reason TEXT NOT NULL DEFAULT '', decision_source TEXT NOT NULL CHECK (decision_source IN ('rule', 'llm', 'operator')), status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'applied', 'blocked_by_guardrail', 'dismissed')), created_at TEXT NOT NULL, updated_at TEXT NOT NULL, target_type TEXT, source_content_generation INTEGER CHECK (source_content_generation IS NULL OR source_content_generation >= 1), source_content_identity TEXT);
CREATE INDEX IF NOT EXISTS idx_triage_decisions_verdict ON triage_decisions(verdict, status);
CREATE INDEX IF NOT EXISTS idx_triage_decisions_group ON triage_decisions(group_id);
CREATE TABLE IF NOT EXISTS llm_batches (batch_id INTEGER PRIMARY KEY AUTOINCREMENT, prompt_hash TEXT NOT NULL, model TEXT NOT NULL, endpoint TEXT NOT NULL DEFAULT '', item_count INTEGER NOT NULL DEFAULT 0 CHECK (item_count >= 0), estimated_tokens INTEGER NOT NULL DEFAULT 0 CHECK (estimated_tokens >= 0), prompt_tokens INTEGER CHECK (prompt_tokens IS NULL OR prompt_tokens >= 0), completion_tokens INTEGER CHECK (completion_tokens IS NULL OR completion_tokens >= 0), total_tokens INTEGER CHECK (total_tokens IS NULL OR total_tokens >= 0), latency_ms INTEGER CHECK (latency_ms IS NULL OR latency_ms >= 0), attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0), status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'completed', 'failed', 'invalid', 'skipped_budget', 'skipped_circuit', 'skipped_completed')), error TEXT, created_at TEXT NOT NULL, finished_at TEXT, UNIQUE (prompt_hash, model));
CREATE INDEX IF NOT EXISTS idx_llm_batches_status ON llm_batches(status, created_at);
CREATE TABLE IF NOT EXISTS quarantine_journal (journal_id INTEGER PRIMARY KEY AUTOINCREMENT, action_id INTEGER REFERENCES quarantine_actions(action_id) ON DELETE SET NULL, batch_id TEXT NOT NULL, decision_id INTEGER, file_id INTEGER, operation TEXT NOT NULL CHECK (operation IN ('move', 'rollback', 'purge')), phase TEXT NOT NULL CHECK (phase IN ('prepared', 'moved', 'aborted', 'needs_operator', 'rollback_prepared', 'restored', 'rollback_blocked', 'purge_prepared', 'purged', 'purge_blocked')), drive_root TEXT, drive_serial TEXT, quarantine_root TEXT, batch_rel_path TEXT, original_path TEXT, quarantine_path TEXT, temp_path TEXT, size_bytes INTEGER CHECK (size_bytes IS NULL OR size_bytes >= 0), expected_sha256 TEXT CHECK (expected_sha256 IS NULL OR (length(expected_sha256) = 64 AND expected_sha256 <> '')), error TEXT, conflict_state TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, completed_at TEXT);
CREATE INDEX IF NOT EXISTS idx_quarantine_journal_batch ON quarantine_journal(batch_id, phase);
CREATE INDEX IF NOT EXISTS idx_quarantine_journal_phase ON quarantine_journal(operation, phase);
CREATE INDEX IF NOT EXISTS idx_quarantine_journal_action ON quarantine_journal(action_id);
CREATE INDEX IF NOT EXISTS idx_quarantine_journal_file ON quarantine_journal(file_id);
"""

# Key indexes are deliberately *not* in the table script: on a v4 database they would fail
# at DDL time with "no such column: path_key".  Created after the key backfill.
_FILES_KEY_INDEX_SQL = """
CREATE UNIQUE INDEX IF NOT EXISTS ux_files_path_key ON files(path_key);
CREATE UNIQUE INDEX IF NOT EXISTS ux_files_volume_rel_path_key ON files(drive_serial, rel_path_key) WHERE drive_serial IS NOT NULL;
"""
_QUARANTINE_KEY_INDEX_SQL = """
CREATE UNIQUE INDEX IF NOT EXISTS ux_quarantine_actions_live_path_key ON quarantine_actions(original_path_key) WHERE status = 'quarantined';
"""

# v4's live-quarantine index, which the files-only shape keeps (review N1).  Without it a
# new database has no live-path uniqueness at all, a v4 database that lost the index never
# gets it back, and v4 code recreates it on every open.  ``legacy_live=False`` is the one
# exception: ``quarantine_actions`` already has ``original_path_key`` (a full v5 database),
# so creating the NOCASE index again would collapse two POSIX paths.
_LEGACY_LIVE_INDEX = "ux_quarantine_actions_live_path"
_LEGACY_QUARANTINE_LIVE_INDEX_SQL = (
    "CREATE UNIQUE INDEX IF NOT EXISTS " + _LEGACY_LIVE_INDEX
    + " ON quarantine_actions(original_path) WHERE status = 'quarantined';\n"
)

# Write-time key enforcement (roadmap §2.3.4).  ``lower()`` folds ASCII only, so it
# matches ``ascii_fold`` exactly; comparisons use BINARY because ``original_path`` is a
# NOCASE column.  A run whose platform is neither kind is rejected outright.
_QUARANTINE_KEY_WHEN = """
WHEN NEW.original_path_key IS NULL OR NEW.original_path_key = ''
  OR (NEW.file_id IS NOT NULL AND (SELECT COUNT(*) FROM files f
        JOIN scan_runs r ON r.run_id = f.scan_run_id
        WHERE f.file_id = NEW.file_id
          AND CASE COALESCE(r.platform, 'windows')
                WHEN 'windows' THEN NEW.original_path_key = (lower(NEW.original_path) COLLATE BINARY)
                WHEN 'posix' THEN NEW.original_path_key = (NEW.original_path COLLATE BINARY)
                ELSE 0 END) = 0)
  OR (NEW.file_id IS NULL
      AND NEW.original_path_key <> (lower(NEW.original_path) COLLATE BINARY)
      AND NEW.original_path_key <> (NEW.original_path COLLATE BINARY))
BEGIN
    SELECT RAISE(ABORT, 'quarantine original_path_key is missing or invalid');
END;
"""
# The ``files`` guards only reject empty keys (review L2).  They cannot tell a stale key
# from a fresh one, so callers bind ``path_key``/``rel_path_key`` themselves (Slice 4d).
_FILES_KEYS_WHEN = """
WHEN NEW.path_key IS NULL OR NEW.path_key = ''
  OR NEW.rel_path_key IS NULL OR NEW.rel_path_key = ''
BEGIN
    SELECT RAISE(ABORT, 'files path identity key is missing or invalid');
END;
"""

_FILES_TRIGGER_SQL = (
    "CREATE TRIGGER IF NOT EXISTS trg_files_path_key_insert BEFORE INSERT ON files"
    + _FILES_KEYS_WHEN
    + "CREATE TRIGGER IF NOT EXISTS trg_files_path_key_update"
    " BEFORE UPDATE OF abs_path, rel_path, path_key, rel_path_key ON files"
    + _FILES_KEYS_WHEN
)
_QUARANTINE_TRIGGER_SQL = (
    "CREATE TRIGGER IF NOT EXISTS trg_quarantine_actions_key_insert"
    " BEFORE INSERT ON quarantine_actions"
    + _QUARANTINE_KEY_WHEN
    + "CREATE TRIGGER IF NOT EXISTS trg_quarantine_actions_key_update"
    " BEFORE UPDATE OF original_path, original_path_key, file_id ON quarantine_actions"
    + _QUARANTINE_KEY_WHEN
)
# ``scan_runs.platform`` is checked by the fresh table's ``CHECK``; an older upgrade added
# the column as plain ``TEXT``, so both shapes also get a trigger.  Values already stored
# are not re-checked: a pre-v5 run with no platform stays ``NULL`` until the migration
# resolves it (roadmap §2.3.1, R3a).
_SCAN_RUNS_PLATFORM_WHEN = """
WHEN NEW.platform IS NOT NULL AND NEW.platform NOT IN ('windows', 'posix')
BEGIN
    SELECT RAISE(ABORT, 'scan run platform is not supported');
END;
"""
_SCAN_RUNS_TRIGGER_SQL = (
    "CREATE TRIGGER IF NOT EXISTS trg_scan_runs_platform_insert"
    " BEFORE INSERT ON scan_runs"
    + _SCAN_RUNS_PLATFORM_WHEN
    + "CREATE TRIGGER IF NOT EXISTS trg_scan_runs_platform_update"
    " BEFORE UPDATE OF platform ON scan_runs"
    + _SCAN_RUNS_PLATFORM_WHEN
)
_DOWNGRADE_TRIGGER_SQL = """CREATE TRIGGER IF NOT EXISTS trg_schema_no_downgrade
BEFORE UPDATE ON schema_meta
WHEN NEW.key = 'schema_version'
 AND CAST(NEW.value AS INTEGER) < CAST(OLD.value AS INTEGER)
BEGIN
    SELECT RAISE(ABORT, 'database was written by a newer triage version');
END;
"""

# Additive columns an older database may be missing (roadmap §2.3, names locked).
_SHA256_CHECK = "TEXT CHECK (sha256 IS NULL OR (length(sha256) = 64 AND sha256 <> ''))"
_V2_ADDED_COLUMNS: dict[str, tuple[tuple[str, str], ...]] = {
    "triage_decisions": (("target_type", "TEXT"),),
    "quarantine_actions": (
        ("sha256", _SHA256_CHECK), ("drive_root", "TEXT"), ("drive_serial", "TEXT"),
        ("quarantine_root", "TEXT"), ("batch_rel_path", "TEXT"),
    ),
}
_V3_ADDED_COLUMNS: dict[str, tuple[tuple[str, str], ...]] = {
    "files": (
        ("content_generation", "INTEGER NOT NULL DEFAULT 1 CHECK (content_generation >= 1)"),
    ),
    "triage_decisions": (
        ("source_content_generation", "INTEGER CHECK (source_content_generation IS NULL OR source_content_generation >= 1)"),
        ("source_content_identity", "TEXT"),
    ),
}
# ``platform`` and ``skipped_mount`` always arrive; ``original_path_key`` is appended
# only by the quarantine phase, because a files-only database must still accept the
# v4 writers until Slice 4f moves them (review H1).
_V4_ADDED_COLUMNS: dict[str, tuple[tuple[str, str], ...]] = {
    "scan_runs": (("platform", "TEXT " + _PLATFORM_CHECK),),
    "scan_checkpoints": (
        ("skipped_mount", "INTEGER NOT NULL DEFAULT 0 CHECK (skipped_mount >= 0)"),
    ),
}

# Indexes that must never exist again: the two legacy case-folding unique indexes, and
# any surviving autoindex on ``files`` (proof the inline UNIQUE is still there).  The
# live-path one is only forbidden once the quarantine phase replaces it with the key index.
_LEGACY_INDEXES: tuple[str, ...] = ("ux_files_volume_rel_path", _LEGACY_LIVE_INDEX)
_FORBIDDEN_INDEX_PREFIXES: tuple[str, ...] = ("sqlite_autoindex_files",)
_KEY_UNIQUE_INDEXES: dict[str, str] = {
    "ux_files_path_key": "files",
    "ux_files_volume_rel_path_key": "files",
    "ux_quarantine_actions_live_path_key": "quarantine_actions",
}

_MODES: tuple[bool, ...] = (False, True)


def split_sql_statements(script: str) -> tuple[str, ...]:
    """Split a DDL script at statement boundaries, keeping comments with their SQL.

    ``complete_statement`` is used rather than splitting on ``;`` because comment text
    may contain semicolons, and ``executescript`` is never used: it would commit an open
    transaction before running anything.
    """

    statements: list[str] = []
    buffer: list[str] = []

    def flush() -> None:
        text = "".join(buffer).strip()
        if text:
            statements.append(text)
        buffer.clear()

    for line in script.splitlines(keepends=True):
        buffer.append(line)
        if sqlite3.complete_statement("".join(buffer)):
            flush()
    flush()
    return tuple(statements)


def _fold_outside_literals(text: str) -> str:
    """Lower-case SQL outside single-quoted literals, so ``'POSIX'`` stays distinct (N6).

    SQL has no escapes other than a doubled quote, and the two toggles of ``''`` cancel,
    so the text between them is folded like the rest of the literal.
    """

    out, quoted = [], False
    for character in text:
        quoted = not quoted if character == "'" else quoted
        out.append(character if quoted or character == "'" else character.lower())
    return "".join(out)


def normalize_sql(sql: object) -> str:
    """Whitespace- and keyword-case-insensitive form of a stored DDL statement."""

    text = _fold_outside_literals(str(sql or "")).replace("if not exists", "")
    return " ".join(text.split()).rstrip(";")


def schema_statements(include_quarantine: bool = True) -> tuple[str, ...]:
    """Every table and non-key index, in creation order, for the requested shape."""

    columns = _QUARANTINE_ACTIONS_COLUMNS
    if include_quarantine:
        columns += ", " + _QUARANTINE_KEY_COLUMN[0] + " " + _QUARANTINE_KEY_COLUMN[1]
    script = (
        _HEAD_SQL
        + _FILES_SQL
        + _FILES_INDEX_SQL
        + "CREATE TABLE IF NOT EXISTS quarantine_actions (" + columns + ");\n"
        + _QUARANTINE_ACTIONS_INDEX_SQL
        + _REST_SQL
    )
    return split_sql_statements(script)


def key_index_statements(include_quarantine: bool = True, *, legacy_live: bool = True) -> tuple[str, ...]:
    """The unique key indexes; a files-only shape also keeps v4's live-path index (N1)."""

    script = _FILES_KEY_INDEX_SQL
    if include_quarantine:
        script += _QUARANTINE_KEY_INDEX_SQL
    elif legacy_live:
        script += _LEGACY_QUARANTINE_LIVE_INDEX_SQL
    return split_sql_statements(script)


def trigger_statements(include_quarantine: bool = True) -> tuple[str, ...]:
    """The ``files`` guards, the platform guards, the quarantine guards, and the downgrade
    guard."""

    script = _FILES_TRIGGER_SQL + _SCAN_RUNS_TRIGGER_SQL
    if include_quarantine:
        script += _QUARANTINE_TRIGGER_SQL
    return split_sql_statements(script + _DOWNGRADE_TRIGGER_SQL)


def all_statements(include_quarantine: bool = True, *, legacy_live: bool = True) -> tuple[str, ...]:
    """Everything needed to build a database of the requested shape from scratch."""

    return (
        schema_statements(include_quarantine)
        + key_index_statements(include_quarantine, legacy_live=legacy_live)
        + trigger_statements(include_quarantine)
    )


def forbidden_indexes(include_quarantine: bool = True) -> tuple[str, ...]:
    """Legacy indexes that must not survive; the quarantine one only once it is replaced."""

    if include_quarantine:
        return _LEGACY_INDEXES
    return _LEGACY_INDEXES[:1]


def key_unique_indexes(include_quarantine: bool = True, *, legacy_live: bool = True) -> dict[str, str]:
    """``index -> table`` for the unique key indexes of the requested shape."""

    if include_quarantine:
        return dict(_KEY_UNIQUE_INDEXES)
    keys = {name: table for name, table in _KEY_UNIQUE_INDEXES.items()
            if table != "quarantine_actions"}
    if legacy_live:
        keys[_LEGACY_LIVE_INDEX] = "quarantine_actions"
    return keys


# Non-key ``files`` indexes, replayed by the table rebuild after it recreates ``files``.
_FILES_INDEX_STATEMENTS: tuple[str, ...] = split_sql_statements(_FILES_INDEX_SQL)
# The full-size shape, kept as a constant for callers and tests that predate H1.
V5_DDL_STATEMENTS: tuple[str, ...] = schema_statements(True)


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

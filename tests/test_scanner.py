"""Phase 1 tests: SQLite schema and read-only multi-drive inventory scanner.

Every fixture is a synthetic tree under ``.runtime/test-tmp``.  No test scans a live
drive, opens a secret file, or mutates a real user file.
"""

from __future__ import annotations

import ast
import contextlib
import dataclasses
import gc
import io
import json
import os
import sqlite3
import tempfile
import tracemalloc
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest import mock

import triage_guardrails as guardrails
import triage_identity as identity
import triage_platform
import triage_rules as rules
import triage_scan_identity as scan_identity
import triage_scanner as scanner
import triage_scanner_mounts as scanner_mounts
import triage_schema as schema
from tests.helpers import (
    DUPLICATE_PAYLOAD,
    create_junction,
    file_identity_columns,
    insert_file_row,
    remove_junction,
    synthetic_drives,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = REPO_ROOT / "config" / "triage.config.json"
FIXTURE_PARENT = REPO_ROOT / ".runtime" / "test-tmp"
SCHEMA_V4_PATH = Path(__file__).resolve().parent / "fixtures" / "schema_v4.sql"

PROTECTED_NAMES = {".env", ".git", ".ssh", "AppData", "Windows", "known_hosts", "session.tmp"}


class SimulatedInterruption(RuntimeError):
    """Deterministic interruption raised from a scan progress callback."""


def build_bulk_tree(
    root: Path, *, directories: int = 8, files_per_directory: int = 15
) -> list[Path]:
    """Create a synthetic multi-directory tree with many small files."""

    created: list[Path] = []
    for index in range(directories):
        folder = root / "bulk" / f"group-{index % 3}" / f"dir-{index:02d}"
        folder.mkdir(parents=True, exist_ok=True)
        for file_index in range(files_per_directory):
            path = folder / f"file-{file_index:03d}.txt"
            path.write_text(
                f"synthetic bulk file {index}-{file_index}\n", encoding="utf-8", newline="\n"
            )
            created.append(path)
    return created


def resolver_for(volumes: dict[str, str]) -> Callable[[str], scanner.VolumeIdentity]:
    """Build a fake volume resolver mapping root prefixes to serial numbers."""

    entries = [
        (os.path.normcase(os.path.abspath(root)), os.path.abspath(root), serial)
        for root, serial in volumes.items()
    ]

    def resolve(path: str) -> scanner.VolumeIdentity:
        absolute = os.path.abspath(os.fspath(path))
        normalized = os.path.normcase(absolute)
        for root_norm, root_abs, serial in entries:
            if normalized == root_norm or normalized.startswith(root_norm + os.sep):
                return scanner.VolumeIdentity(
                    root=root_abs, serial=serial, label=f"Mock {serial}"
                )
        return scanner.VolumeIdentity(root=absolute, serial=None, label=None)

    return resolve


class _FixtureMountProfile:
    """Synthetic POSIX profile for the mock-drive fixtures (R1c review remediation 2).

    The shared fixtures inject a resolver whose serials are fake, so on a POSIX
    host they must not run against the shipped ``LinuxProfile``: its real mount
    table disagrees with every fake serial and skips every root.  This profile
    pins one mount per mock drive to that same fake identity, so the whole scanner
    suite still exercises the POSIX keys, mount gate and checkpoint path on Linux.
    """

    kind = "posix"

    def __init__(self, volumes: dict[str, str]) -> None:
        self.mounts = [
            (os.path.abspath(root), serial, index + 1)
            for index, (root, serial) in enumerate(volumes.items())
        ]

    def _scope(self, path: str | os.PathLike[str]) -> triage_platform.RootScope:
        absolute = os.path.abspath(os.fspath(path))
        for root, serial, mount_id in self.mounts:
            if absolute == root or absolute.startswith(root + os.sep):
                return triage_platform.RootScope(
                    root=absolute,
                    mount_point=root,
                    mount_id=mount_id,
                    device=int(os.stat(root).st_dev),
                    nested_mounts=(),
                    serial=serial,
                    kind="posix",
                    fs_root="/",
                )
        raise triage_platform.MountIdentityUnknown(
            f"no fixture mount covers {absolute!r}"
        )

    def begin_root(self, root: str) -> triage_platform.RootScope:
        return self._scope(root)

    def volume_identity(
        self, path: str | os.PathLike[str]
    ) -> triage_platform.VolumeIdentity:
        scope = self._scope(path)
        return triage_platform.VolumeIdentity(
            scope.mount_point, scope.serial, f"Mock {scope.serial}", "fs-uuid"
        )

    def check_entry(
        self,
        scope: triage_platform.RootScope,
        path: str,
        stat_result: object | None = None,
    ) -> triage_platform.MountCheck:
        device = getattr(stat_result, "st_dev", None)
        if device is not None and int(device) != int(scope.device or 0):
            return triage_platform.MountCheck(False, "device mismatch", scope.mount_point)
        return triage_platform.MountCheck(True, "")


class DatabaseTestCase(unittest.TestCase):
    def setUp(self) -> None:
        FIXTURE_PARENT.mkdir(parents=True, exist_ok=True)
        self._temp = tempfile.TemporaryDirectory(
            prefix="triage-db-", dir=FIXTURE_PARENT
        )
        self.addCleanup(self._temp.cleanup)
        self.db_path = Path(self._temp.name) / "triage.sqlite3"
        self.connection = schema.connect_database(self.db_path)
        self.addCleanup(self.connection.close)

    def fixture_profile(self, volumes: dict[str, str]) -> object | None:
        """The profile the mock-drive fixtures need: synthetic POSIX on a POSIX host.

        The fixture volume serials are fake, so a POSIX host must not bind them
        against the shipped ``LinuxProfile`` (its real mount table would skip every
        root).  Windows keeps ``None`` and its default profile.
        """

        if triage_platform.get_profile().kind != triage_platform.PLATFORM_POSIX:
            return None
        return _FixtureMountProfile(volumes)

    def fixture_inventory(
        self, volumes: dict[str, str], **kwargs
    ) -> scanner.InventoryScanner:
        return scanner.InventoryScanner(
            self.connection,
            volume_resolver=resolver_for(volumes),
            profile=kwargs.pop("profile", None) or self.fixture_profile(volumes),
            **kwargs,
        )

    def fixture_scanner(self, fixtures, **kwargs) -> scanner.InventoryScanner:
        volumes = {
            str(drive): f"FAKE-{letter}" for letter, drive in fixtures.drives.items()
        }
        return self.fixture_inventory(volumes, **kwargs)

    def scan_all(self, fixtures, **kwargs) -> scanner.ScanStats:
        inventory = self.fixture_scanner(fixtures, **kwargs)
        return inventory.scan(
            [fixtures.c_mock, fixtures.d_mock, fixtures.e_mock]
        )

    def rows(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        return self.connection.execute(sql, params).fetchall()

    def file_row(self, filename: str) -> sqlite3.Row:
        row = self.connection.execute(
            "SELECT * FROM files WHERE filename = ?", (filename,)
        ).fetchone()
        self.assertIsNotNone(row, f"missing inventory row for {filename}")
        return row


class SchemaTests(DatabaseTestCase):
    def test_wal_foreign_keys_and_version(self) -> None:
        journal_mode = self.connection.execute("PRAGMA journal_mode").fetchone()[0]
        self.assertEqual(str(journal_mode).lower(), "wal")
        self.assertEqual(
            self.connection.execute("PRAGMA foreign_keys").fetchone()[0], 1
        )
        self.assertEqual(schema.schema_version(self.connection), schema.SCHEMA_VERSION)
        schema.verify_schema(self.connection)

    def test_schema_is_idempotent_and_complete(self) -> None:
        schema.initialize_schema(self.connection)
        schema.initialize_schema(self.connection)

        tables = {
            row["name"]
            for row in self.rows("SELECT name FROM sqlite_master WHERE type = 'table'")
        }
        self.assertTrue({"schema_meta", "scan_runs", "files"} <= tables)

        columns = {
            row["name"] for row in self.rows("PRAGMA table_info('files')")
        }
        expected = {
            "file_id",
            "drive_serial",
            "drive_label",
            "rel_path",
            "abs_path",
            "parent_dir",
            "filename",
            "ext",
            "size_bytes",
            "mtime_utc",
            "ctime_utc",
            "inode_id",
            "nlink",
            "is_reparse",
            "partial_hash",
            "full_hash",
            "scan_run_id",
            "status",
            "content_generation",
            "path_key",
            "rel_path_key",
        }
        self.assertEqual(columns, expected)

        indexes = {
            row["name"] for row in self.rows("PRAGMA index_list('files')")
        }
        for required in (
            "idx_files_size_bytes",
            "idx_files_partial_hash",
            "idx_files_full_hash",
            "idx_files_parent_dir",
            "idx_files_status",
            "ux_files_path_key",
            "ux_files_volume_rel_path_key",
        ):
            self.assertIn(required, indexes)

    def test_v1_database_upgrades_additively_to_v5(self) -> None:
        legacy_path = self.db_path.parent / "legacy-v1.sqlite3"
        legacy = sqlite3.connect(legacy_path)
        legacy.executescript(
            """
            CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE scan_runs (
                run_id INTEGER PRIMARY KEY AUTOINCREMENT,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                roots_json TEXT NOT NULL DEFAULT '[]',
                files_scanned INTEGER NOT NULL DEFAULT 0,
                bytes_scanned INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'running'
            );
            CREATE TABLE files (
                file_id INTEGER PRIMARY KEY AUTOINCREMENT,
                drive_serial TEXT,
                drive_label TEXT,
                rel_path TEXT NOT NULL,
                abs_path TEXT NOT NULL UNIQUE,
                parent_dir TEXT NOT NULL,
                filename TEXT NOT NULL,
                ext TEXT NOT NULL DEFAULT '',
                size_bytes INTEGER NOT NULL,
                mtime_utc TEXT NOT NULL,
                ctime_utc TEXT NOT NULL,
                inode_id TEXT,
                nlink INTEGER NOT NULL DEFAULT 1,
                is_reparse INTEGER NOT NULL DEFAULT 0,
                partial_hash TEXT,
                full_hash TEXT,
                scan_run_id INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'active'
            );
            CREATE TABLE duplicate_groups (
                group_id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_hash TEXT NOT NULL UNIQUE,
                size_bytes INTEGER NOT NULL,
                file_count INTEGER NOT NULL,
                reclaimable_bytes INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE triage_decisions (
                decision_id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_id INTEGER NOT NULL UNIQUE,
                group_id INTEGER,
                verdict TEXT NOT NULL,
                confidence REAL NOT NULL DEFAULT 0.0,
                category TEXT,
                reason TEXT NOT NULL DEFAULT '',
                decision_source TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE llm_batches (
                batch_id INTEGER PRIMARY KEY AUTOINCREMENT,
                prompt_hash TEXT NOT NULL,
                model TEXT NOT NULL,
                endpoint TEXT NOT NULL DEFAULT '',
                item_count INTEGER NOT NULL DEFAULT 0,
                estimated_tokens INTEGER NOT NULL DEFAULT 0,
                prompt_tokens INTEGER,
                completion_tokens INTEGER,
                total_tokens INTEGER,
                latency_ms INTEGER,
                attempts INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'pending',
                error TEXT,
                created_at TEXT NOT NULL,
                finished_at TEXT,
                UNIQUE (prompt_hash, model)
            );
            CREATE TABLE quarantine_actions (
                action_id INTEGER PRIMARY KEY AUTOINCREMENT,
                batch_id TEXT NOT NULL,
                file_id INTEGER,
                original_path TEXT NOT NULL,
                quarantine_path TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                decision_source TEXT NOT NULL,
                confidence REAL NOT NULL,
                reason TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'quarantined',
                moved_at TEXT NOT NULL,
                restored_at TEXT,
                purged_at TEXT
            );
            INSERT INTO schema_meta(key, value) VALUES ('schema_version', '1');
            INSERT INTO scan_runs(run_id, started_at, status)
                VALUES (1, '2026-01-01T00:00:00.000000Z', 'completed');
            INSERT INTO files (
                file_id, rel_path, abs_path, parent_dir, filename, size_bytes,
                mtime_utc, ctime_utc, scan_run_id
            ) VALUES (
                1, 'Old/a.txt', 'C:\\Old\\a.txt', 'C:\\Old', 'a.txt', 3,
                '2026-01-01T00:00:00.000000Z', '2026-01-01T00:00:00.000000Z', 1
            );
            INSERT INTO triage_decisions (
                file_id, verdict, confidence, category, reason, decision_source,
                status, created_at, updated_at
            ) VALUES (
                1, 'quarantine', 0.95, 'legacy', 'legacy row', 'rule', 'pending',
                '2026-01-01T00:00:00.000000Z', '2026-01-01T00:00:00.000000Z'
            );
            INSERT INTO quarantine_actions (
                batch_id, file_id, original_path, quarantine_path, size_bytes,
                decision_source, confidence, reason, status, moved_at
            ) VALUES (
                'batch-v1', 1, 'C:\\Old\\a.txt',
                'C:\\_QUARANTINE\\batch-v1\\Old\\a.txt', 3, 'rule', 1.0,
                'legacy row', 'quarantined', '2026-01-01T00:00:00.000000Z'
            );
            PRAGMA user_version = 1;
            """
        )
        legacy.commit()
        legacy.close()

        upgraded = schema.connect_database(legacy_path)
        self.addCleanup(upgraded.close)
        self.assertEqual(schema.schema_version(upgraded), 5)
        schema.verify_schema(upgraded)
        checkpoint_tables = {
            row["name"]
            for row in upgraded.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        for table in (
            "scan_checkpoints",
            "scan_queue",
            "scan_seen_paths",
            "scan_seen_inodes",
        ):
            self.assertIn(table, checkpoint_tables)

        file_columns = {
            row["name"] for row in upgraded.execute("PRAGMA table_info('files')")
        }
        for column in ("content_generation", "path_key", "rel_path_key"):
            self.assertIn(column, file_columns)
        run_columns = {
            row["name"] for row in upgraded.execute("PRAGMA table_info('scan_runs')")
        }
        self.assertIn("platform", run_columns)
        action_columns = {
            row["name"] for row in upgraded.execute("PRAGMA table_info('quarantine_actions')")
        }
        for column in (
            "sha256",
            "drive_root",
            "drive_serial",
            "quarantine_root",
            "batch_rel_path",
        ):
            self.assertIn(column, action_columns)
        decision_columns = {
            row["name"] for row in upgraded.execute("PRAGMA table_info('triage_decisions')")
        }
        self.assertIn("target_type", decision_columns)
        self.assertIn("source_content_generation", decision_columns)
        self.assertIn("source_content_identity", decision_columns)
        journal_columns = {
            row["name"] for row in upgraded.execute("PRAGMA table_info('quarantine_journal')")
        }
        for column in (
            "journal_id",
            "action_id",
            "batch_id",
            "decision_id",
            "file_id",
            "operation",
            "phase",
            "drive_root",
            "drive_serial",
            "quarantine_root",
            "batch_rel_path",
            "original_path",
            "quarantine_path",
            "temp_path",
            "size_bytes",
            "expected_sha256",
            "error",
            "conflict_state",
            "created_at",
            "updated_at",
            "completed_at",
        ):
            self.assertIn(column, journal_columns)

        action = upgraded.execute(
            "SELECT * FROM quarantine_actions WHERE batch_id = 'batch-v1'"
        ).fetchone()
        self.assertEqual(action["reason"], "legacy row")
        self.assertIsNone(action["sha256"])
        decision = upgraded.execute(
            "SELECT * FROM triage_decisions WHERE file_id = 1"
        ).fetchone()
        self.assertEqual(decision["reason"], "legacy row")
        self.assertIsNone(decision["target_type"])
        self.assertIsNone(decision["source_content_generation"])
        self.assertIsNone(decision["source_content_identity"])
        legacy_file = upgraded.execute(
            "SELECT * FROM files WHERE file_id = 1"
        ).fetchone()
        self.assertEqual(legacy_file["content_generation"], 1)
        self.assertTrue(legacy_file["path_key"])
        self.assertTrue(legacy_file["rel_path_key"])
        self.assertEqual(
            upgraded.execute(
                "SELECT platform FROM scan_runs WHERE run_id = 1"
            ).fetchone()["platform"],
            "windows",
        )

        schema.initialize_schema(upgraded)
        self.assertEqual(schema.schema_version(upgraded), 5)
        preserved = upgraded.execute(
            "SELECT COUNT(*) FROM quarantine_actions WHERE batch_id = 'batch-v1'"
        ).fetchone()[0]
        self.assertEqual(preserved, 1)

    def test_v2_database_upgrades_additively_to_v5(self) -> None:
        legacy_path = self.db_path.parent / "legacy-v2.sqlite3"
        legacy = sqlite3.connect(legacy_path)
        legacy.executescript(
            """
            CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE scan_runs (
                run_id INTEGER PRIMARY KEY AUTOINCREMENT,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                roots_json TEXT NOT NULL DEFAULT '[]',
                files_scanned INTEGER NOT NULL DEFAULT 0,
                bytes_scanned INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'running'
            );
            CREATE TABLE files (
                file_id INTEGER PRIMARY KEY AUTOINCREMENT,
                drive_serial TEXT,
                drive_label TEXT,
                rel_path TEXT NOT NULL,
                abs_path TEXT NOT NULL UNIQUE,
                parent_dir TEXT NOT NULL,
                filename TEXT NOT NULL,
                ext TEXT NOT NULL DEFAULT '',
                size_bytes INTEGER NOT NULL,
                mtime_utc TEXT NOT NULL,
                ctime_utc TEXT NOT NULL,
                inode_id TEXT,
                nlink INTEGER NOT NULL DEFAULT 1,
                is_reparse INTEGER NOT NULL DEFAULT 0,
                partial_hash TEXT,
                full_hash TEXT,
                scan_run_id INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'active'
            );
            CREATE TABLE duplicate_groups (
                group_id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_hash TEXT NOT NULL UNIQUE,
                size_bytes INTEGER NOT NULL,
                file_count INTEGER NOT NULL,
                reclaimable_bytes INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE triage_decisions (
                decision_id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_id INTEGER NOT NULL UNIQUE,
                group_id INTEGER,
                verdict TEXT NOT NULL,
                confidence REAL NOT NULL DEFAULT 0.0,
                category TEXT,
                reason TEXT NOT NULL DEFAULT '',
                decision_source TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                target_type TEXT
            );
            CREATE TABLE llm_batches (
                batch_id INTEGER PRIMARY KEY AUTOINCREMENT,
                prompt_hash TEXT NOT NULL,
                model TEXT NOT NULL,
                endpoint TEXT NOT NULL DEFAULT '',
                item_count INTEGER NOT NULL DEFAULT 0,
                estimated_tokens INTEGER NOT NULL DEFAULT 0,
                prompt_tokens INTEGER,
                completion_tokens INTEGER,
                total_tokens INTEGER,
                latency_ms INTEGER,
                attempts INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'pending',
                error TEXT,
                created_at TEXT NOT NULL,
                finished_at TEXT,
                UNIQUE (prompt_hash, model)
            );
            CREATE TABLE quarantine_actions (
                action_id INTEGER PRIMARY KEY AUTOINCREMENT,
                batch_id TEXT NOT NULL,
                file_id INTEGER,
                original_path TEXT NOT NULL,
                quarantine_path TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                decision_source TEXT NOT NULL,
                confidence REAL NOT NULL,
                reason TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'quarantined',
                moved_at TEXT NOT NULL,
                restored_at TEXT,
                purged_at TEXT,
                sha256 TEXT,
                drive_root TEXT,
                drive_serial TEXT,
                quarantine_root TEXT,
                batch_rel_path TEXT
            );
            CREATE TABLE quarantine_journal (
                journal_id INTEGER PRIMARY KEY AUTOINCREMENT,
                action_id INTEGER,
                batch_id TEXT NOT NULL,
                decision_id INTEGER,
                file_id INTEGER,
                operation TEXT NOT NULL,
                phase TEXT NOT NULL,
                drive_root TEXT,
                drive_serial TEXT,
                quarantine_root TEXT,
                batch_rel_path TEXT,
                original_path TEXT,
                quarantine_path TEXT,
                temp_path TEXT,
                size_bytes INTEGER,
                expected_sha256 TEXT,
                error TEXT,
                conflict_state TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                completed_at TEXT
            );
            INSERT INTO schema_meta(key, value) VALUES ('schema_version', '2');
            INSERT INTO scan_runs(run_id, started_at, status)
                VALUES (1, '2026-01-01T00:00:00.000000Z', 'completed');
            INSERT INTO files (
                file_id, drive_serial, rel_path, abs_path, parent_dir, filename,
                size_bytes, mtime_utc, ctime_utc, full_hash, scan_run_id
            ) VALUES (
                1, 'FAKE-V2', 'Old/b.txt', 'C:\\Old\\b.txt', 'C:\\Old', 'b.txt',
                4, '2026-01-01T00:00:00.000000Z', '2026-01-01T00:00:00.000000Z',
                'hash-v2', 1
            );
            INSERT INTO triage_decisions (
                file_id, verdict, confidence, category, reason, decision_source,
                status, created_at, updated_at, target_type
            ) VALUES (
                1, 'quarantine', 0.95, 'legacy', 'v2 row', 'rule', 'pending',
                '2026-01-01T00:00:00.000000Z', '2026-01-01T00:00:00.000000Z', 'file'
            );
            PRAGMA user_version = 2;
            """
        )
        legacy.commit()
        legacy.close()

        upgraded = schema.connect_database(legacy_path)
        self.addCleanup(upgraded.close)
        self.assertEqual(schema.schema_version(upgraded), 5)
        schema.verify_schema(upgraded)

        file_row = upgraded.execute(
            "SELECT * FROM files WHERE file_id = 1"
        ).fetchone()
        self.assertEqual(file_row["content_generation"], 1)
        self.assertEqual(file_row["full_hash"], "hash-v2")
        self.assertTrue(file_row["path_key"])
        self.assertTrue(file_row["rel_path_key"])
        decision = upgraded.execute(
            "SELECT * FROM triage_decisions WHERE file_id = 1"
        ).fetchone()
        self.assertEqual(decision["reason"], "v2 row")
        self.assertEqual(decision["target_type"], "file")
        self.assertIsNone(decision["source_content_generation"])
        self.assertIsNone(decision["source_content_identity"])

        schema.initialize_schema(upgraded)
        self.assertEqual(schema.schema_version(upgraded), 5)
        self.assertEqual(
            upgraded.execute("SELECT COUNT(*) FROM files").fetchone()[0], 1
        )

    def test_foreign_key_and_status_constraints_are_enforced(self) -> None:
        identity = file_identity_columns(r"C:\a", "a")
        columns = [
            *identity,
            "parent_dir",
            "filename",
            "ext",
            "size_bytes",
            "mtime_utc",
            "ctime_utc",
            "scan_run_id",
        ]
        values = [
            *identity.values(),
            "C:\\",
            "a",
            "",
            1,
            "now",
            "now",
            999,
        ]
        placeholders = ", ".join("?" for _ in columns)
        with self.assertRaises(sqlite3.IntegrityError) as caught:
            self.connection.execute(
                f"INSERT INTO files ({', '.join(columns)}) VALUES ({placeholders})",
                values,
            )
        self.assertEqual(
            caught.exception.sqlite_errorname, "SQLITE_CONSTRAINT_FOREIGNKEY"
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute(
                "INSERT INTO scan_runs (started_at, status) VALUES ('now', 'bogus')"
            )


class SchemaV4MigrationTest(DatabaseTestCase):
    """Slice 4d: a populated v4 database migrates to v5 on ``connect_database``."""

    def _build_v4_database(self) -> Path:
        path = self.db_path.parent / "populated-v4.sqlite3"
        legacy = sqlite3.connect(path)
        try:
            legacy.executescript(SCHEMA_V4_PATH.read_text(encoding="utf-8"))
            legacy.execute(
                "INSERT INTO schema_meta(key, value) VALUES ('schema_version', '4')"
            )
            legacy.execute(
                "INSERT INTO scan_runs(run_id, started_at, status) "
                "VALUES (1, '2026-01-01T00:00:00.000000Z', 'completed')"
            )
            legacy.execute(
                "INSERT INTO files (file_id, rel_path, abs_path, parent_dir, filename, "
                "size_bytes, mtime_utc, ctime_utc, scan_run_id) VALUES "
                "(1, 'Old\\a.txt', 'C:\\Old\\a.txt', 'C:\\Old', 'a.txt', 3, "
                "'2026-01-01T00:00:00.000000Z', '2026-01-01T00:00:00.000000Z', 1)"
            )
            legacy.execute(
                "INSERT INTO quarantine_actions (batch_id, file_id, original_path, "
                "quarantine_path, size_bytes, decision_source, confidence, reason, "
                "status, moved_at) VALUES ('batch-v4', 1, 'C:\\Old\\a.txt', "
                "'C:\\_QUARANTINE\\batch-v4\\Old\\a.txt', 3, 'rule', 1.0, 'legacy', "
                "'quarantined', '2026-01-01T00:00:00.000000Z')"
            )
            legacy.execute("PRAGMA user_version = 4")
            legacy.commit()
        finally:
            legacy.close()
        return path

    def test_v4_database_backs_up_and_migrates_to_v5(self) -> None:
        path = self._build_v4_database()
        upgraded = schema.connect_database(path)
        self.addCleanup(upgraded.close)

        self.assertEqual(schema.schema_version(upgraded), 5)
        schema.verify_schema(upgraded)
        backups = sorted(path.parent.glob("*.pre-v5-*.sqlite3"))
        self.assertEqual(len(backups), 1)
        self.assertGreater(backups[0].stat().st_size, 0)

        file_row = upgraded.execute(
            "SELECT * FROM files WHERE file_id = 1"
        ).fetchone()
        self.assertTrue(file_row["path_key"])
        self.assertTrue(file_row["rel_path_key"])
        self.assertEqual(
            upgraded.execute(
                "SELECT platform FROM scan_runs WHERE run_id = 1"
            ).fetchone()["platform"],
            "windows",
        )
        action_indexes = {
            row["name"]
            for row in upgraded.execute("PRAGMA index_list('quarantine_actions')")
        }
        self.assertIn("ux_quarantine_actions_live_path_key", action_indexes)
        self.assertNotIn("ux_quarantine_actions_live_path", action_indexes)
        file_indexes = {
            row["name"] for row in upgraded.execute("PRAGMA index_list('files')")
        }
        self.assertIn("ux_files_path_key", file_indexes)
        self.assertNotIn("ux_files_volume_rel_path", file_indexes)
        self.assertEqual(
            upgraded.execute(
                "SELECT COUNT(*) FROM quarantine_actions WHERE batch_id = 'batch-v4'"
            ).fetchone()[0],
            1,
        )

    def test_corrupt_and_newer_databases_raise_and_close(self) -> None:
        corrupt = self.db_path.parent / "corrupt.sqlite3"
        corrupt.write_bytes(b"not a sqlite database\n" * 200)
        with self.assertRaises(schema.SchemaMigrationError):
            schema.connect_database(corrupt)
        os.replace(corrupt, corrupt.with_name("corrupt.moved"))

        newer = self.db_path.parent / "newer.sqlite3"
        schema.connect_database(newer).close()
        raw = sqlite3.connect(newer)
        try:
            raw.execute("PRAGMA user_version = 6")
            raw.commit()
        finally:
            raw.close()
        with self.assertRaises(schema.SchemaMigrationError):
            schema.connect_database(newer)
        os.replace(newer, newer.with_name("newer.moved"))


class ScannerPlatformKeyTest(DatabaseTestCase):
    """Slice 4d: a scan records its platform and binds both identity keys."""

    def test_scan_records_platform_and_keys_and_rescan_is_idempotent(self) -> None:
        with synthetic_drives() as fixtures:
            stats = self.scan_all(fixtures)
            self.assertEqual(stats.status, "completed")
            run = self.connection.execute(
                "SELECT platform, roots_json FROM scan_runs WHERE run_id = ?",
                (stats.run_id,),
            ).fetchone()
            self.assertEqual(run["platform"], triage_platform.platform_kind())
            self.assertEqual(
                {entry.get("platform") for entry in json.loads(run["roots_json"])},
                {triage_platform.platform_kind()},
            )
            missing_keys = self.connection.execute(
                "SELECT COUNT(*) FROM files WHERE path_key IS NULL OR path_key = '' "
                "OR rel_path_key IS NULL OR rel_path_key = ''"
            ).fetchone()[0]
            self.assertEqual(missing_keys, 0)
            before = self.connection.execute(
                "SELECT COUNT(*) FROM files"
            ).fetchone()[0]

            again = self.scan_all(fixtures)
            self.assertEqual(again.inserted, 0)
            self.assertEqual(again.updated, 0)
            self.assertEqual(again.unchanged, before)
            self.assertEqual(
                self.connection.execute("SELECT COUNT(*) FROM files").fetchone()[0],
                before,
            )


class CaseSensitivePathTest(DatabaseTestCase):
    """M2.2c: keys keep POSIX case variants distinct and fold them on Windows."""

    @staticmethod
    def _record(abs_path: str, rel_path: str, kind: str) -> scanner._FileRecord:
        return scanner._FileRecord(
            drive_serial=None,
            drive_label=None,
            rel_path=rel_path,
            abs_path=abs_path,
            parent_dir=os.path.dirname(abs_path),
            filename=os.path.basename(abs_path),
            ext=".txt",
            size_bytes=1,
            mtime_utc="2026-01-01T00:00:00.000000Z",
            ctime_utc="2026-01-01T00:00:00.000000Z",
            inode_id=None,
            nlink=1,
            path_key=schema.compute_path_key(abs_path, kind),
            rel_path_key=schema.compute_rel_path_key(rel_path, kind),
        )

    def _posix_run(self) -> int:
        cursor = self.connection.execute(
            "INSERT INTO scan_runs (started_at, status, platform) "
            "VALUES ('2026-01-01T00:00:00.000000Z', 'running', 'posix')"
        )
        run_id = int(cursor.lastrowid)
        self.connection.execute(
            "INSERT INTO scan_checkpoints "
            "(run_id, status, phase, created_at, updated_at) "
            "VALUES (?, 'running', 'reconciling', 'x', 'x')",
            (run_id,),
        )
        self.connection.commit()
        return run_id

    def test_posix_case_variants_coexist_and_both_survive_reconciliation(self) -> None:
        root = str(self.db_path.parent / "loose")
        upper = os.path.join(root, "Report.txt")
        lower = os.path.join(root, "report.txt")
        run_id = self._posix_run()
        upper_id = insert_file_row(self.connection, upper, run_id=run_id)
        lower_id = insert_file_row(self.connection, lower, run_id=run_id)

        rows = self.connection.execute(
            "SELECT file_id, path_key, rel_path_key, status FROM files ORDER BY file_id"
        ).fetchall()
        self.assertEqual([row["file_id"] for row in rows], [upper_id, lower_id])
        self.assertNotEqual(rows[0]["path_key"], rows[1]["path_key"])
        self.assertNotEqual(rows[0]["rel_path_key"], rows[1]["rel_path_key"])

        inventory = scanner.InventoryScanner(self.connection, platform_kind="posix")
        self.assertEqual(
            inventory._find_existing(
                self._record(upper, "Report.txt", "posix")
            )["file_id"],
            upper_id,
        )
        self.assertEqual(
            inventory._find_existing(
                self._record(lower, "report.txt", "posix")
            )["file_id"],
            lower_id,
        )

        # A real POSIX scan records each exact path in scan_seen_paths, so neither
        # case variant marks the other missing.
        for path in (upper, lower):
            self.connection.execute(
                "INSERT INTO scan_seen_paths (run_id, path_key, abs_path) "
                "VALUES (?, ?, ?)",
                (run_id, schema.compute_path_key(path, "posix"), path),
            )
        state = scanner._RunState(
            run_id=run_id,
            roots=(root,),
            root_entries=(),
            volumes={},
            stats=scanner.ScanStats(run_id=run_id, roots=(root,)),
            scanned_roots=[root],
        )
        inventory._reconcile_missing(state, None, 0.0, False)
        self.assertEqual(
            self.connection.execute(
                "SELECT COUNT(*) FROM files WHERE status = 'missing'"
            ).fetchone()[0],
            0,
        )

    def test_windows_case_variants_fold_to_one_row(self) -> None:
        root = str(self.db_path.parent / "loose")
        upper = os.path.join(root, "Report.txt")
        lower = os.path.join(root, "report.txt")
        cursor = self.connection.execute(
            "INSERT INTO scan_runs (started_at, status, platform) "
            "VALUES ('2026-01-01T00:00:00.000000Z', 'running', 'windows')"
        )
        run_id = int(cursor.lastrowid)
        self.connection.commit()
        insert_file_row(self.connection, upper, run_id=run_id)
        with self.assertRaises(sqlite3.IntegrityError) as caught:
            insert_file_row(self.connection, lower, run_id=run_id)
        self.assertEqual(
            caught.exception.sqlite_errorname, "SQLITE_CONSTRAINT_UNIQUE"
        )
        self.connection.rollback()
        self.assertEqual(
            self.connection.execute("SELECT COUNT(*) FROM files").fetchone()[0], 1
        )


class TraversalKeyParityTest(DatabaseTestCase):
    """M2 R1a (#1): traversal keys fold like v4, identity keys stay ASCII-only.

    ``scan_seen_paths`` and ``scan_queue`` are keyed with ``os.path.normcase``
    (Unicode folding on Windows), while ``files.path_key`` is ASCII-folded.  A
    Windows path with an uppercase non-ASCII letter therefore has two different
    keys, so reconciliation must look seen paths up by the traversal key rather
    than by ``path_key``; otherwise such a file is marked ``missing`` on every
    scan.
    """

    def inventory(self, root: Path) -> scanner.InventoryScanner:
        return self.fixture_inventory({str(root): "FAKE-TRAVERSAL"})

    def test_non_ascii_uppercase_names_stay_active_across_scans(self) -> None:
        root = Path(self._temp.name) / "unicode-drive"
        (root / "Ünï").mkdir(parents=True)
        (root / "Ünï" / "inside.txt").write_text(
            "inside\n", encoding="utf-8", newline="\n"
        )
        for name in ("ÉCOLE.txt", "Αρχείο.txt", "ФАЙЛ.txt", "plain.txt"):
            (root / name).write_text(f"{name}\n", encoding="utf-8", newline="\n")

        first = self.inventory(root).scan([root])
        self.assertEqual(first.status, "completed")
        self.assertEqual(first.inserted, 5)
        self.assertEqual(first.missing_marked, 0)
        self.assertEqual(
            {row["status"] for row in self.rows("SELECT status FROM files")},
            {"active"},
        )

        second = self.inventory(root).scan([root])
        self.assertEqual(second.missing_marked, 0)
        self.assertEqual(second.inserted, 0)
        self.assertEqual(second.updated, 0)
        self.assertEqual(second.unchanged, 5)
        self.assertEqual(
            {row["status"] for row in self.rows("SELECT status FROM files")},
            {"active"},
        )

        (root / "ÉCOLE.txt").unlink()
        third = self.inventory(root).scan([root])
        self.assertEqual(third.missing_marked, 1)
        self.assertEqual(self.file_row("ÉCOLE.txt")["status"], "missing")
        others = self.rows(
            "SELECT status FROM files WHERE filename <> 'ÉCOLE.txt'"
        )
        self.assertEqual({row["status"] for row in others}, {"active"})

    def test_interrupted_v4_form_checkpoint_resumes_without_false_missing(self) -> None:
        root = Path(self._temp.name) / "v4-resume-drive"
        root.mkdir()
        (root / "ÉCOLE.txt").write_text("school\n", encoding="utf-8", newline="\n")
        (root / "plain.txt").write_text("plain\n", encoding="utf-8", newline="\n")

        def stop_before_reconcile(event: scanner.ScanProgress) -> None:
            if event.phase == "reconciling":
                raise SimulatedInterruption("stop after traversal, before reconcile")

        with self.assertLogs(scanner.logger, level="ERROR"):
            with self.assertRaises(SimulatedInterruption):
                self.inventory(root).scan(
                    [root], progress_callback=stop_before_reconcile
                )

        run_id = int(
            self.rows("SELECT run_id FROM scan_runs ORDER BY run_id DESC LIMIT 1")[0][
                "run_id"
            ]
        )
        checkpoint = self.rows(
            "SELECT status, phase FROM scan_checkpoints WHERE run_id = ?", (run_id,)
        )[0]
        self.assertEqual(checkpoint["phase"], "reconciling")
        seen = int(
            self.rows(
                "SELECT COUNT(*) AS n FROM scan_seen_paths WHERE run_id = ?", (run_id,)
            )[0]["n"]
        )
        self.assertGreater(seen, 0)

        # Rewrite the traversal frontier with the exact v4 pre-fix form.
        for row in self.rows(
            "SELECT abs_path FROM scan_seen_paths WHERE run_id = ?", (run_id,)
        ):
            self.connection.execute(
                "UPDATE scan_seen_paths SET path_key = ? "
                "WHERE run_id = ? AND abs_path = ?",
                (
                    os.path.normcase(os.path.abspath(str(row["abs_path"]))),
                    run_id,
                    str(row["abs_path"]),
                ),
            )
        self.connection.commit()

        resumed = self.inventory(root).scan([root], resume_run_id=run_id)
        self.assertEqual(resumed.run_id, run_id)
        self.assertEqual(resumed.missing_marked, 0)
        self.assertEqual(
            {row["status"] for row in self.rows("SELECT status FROM files")},
            {"active"},
        )

    def test_traversal_key_matches_v4_and_keeps_posix_case_variants_distinct(
        self,
    ) -> None:
        drive = Path(self._temp.name) / "case-drive"
        drive.mkdir()
        upper = str(drive / "Report.txt")
        lower = str(drive / "report.txt")
        windows = scanner.InventoryScanner(self.connection, platform_kind="windows")
        posix = scanner.InventoryScanner(self.connection, platform_kind="posix")

        # v4 wrote every key through os.path.normcase(os.path.abspath(...)).
        self.assertEqual(
            windows._traversal_key(upper), os.path.normcase(os.path.abspath(upper))
        )
        self.assertEqual(
            windows._traversal_key(lower), os.path.normcase(os.path.abspath(lower))
        )
        self.assertEqual(posix._traversal_key(upper), os.path.abspath(upper))
        self.assertEqual(posix._traversal_key(lower), os.path.abspath(lower))
        self.assertNotEqual(
            posix._traversal_key(upper), posix._traversal_key(lower)
        )

        # Neither POSIX case variant hides the other from reconciliation.
        cursor = self.connection.execute(
            "INSERT INTO scan_runs (started_at, status, platform) "
            "VALUES ('2026-01-01T00:00:00.000000Z', 'running', 'posix')"
        )
        run_id = int(cursor.lastrowid or 0)
        insert_file_row(self.connection, upper, run_id=run_id)
        insert_file_row(self.connection, lower, run_id=run_id)
        for path in (upper, lower):
            self.connection.execute(
                "INSERT INTO scan_seen_paths (run_id, path_key, abs_path) "
                "VALUES (?, ?, ?)",
                (run_id, posix._traversal_key(path), path),
            )
        self.connection.commit()
        state = scanner._RunState(
            run_id=run_id,
            roots=(str(drive),),
            root_entries=(),
            volumes={},
            stats=scanner.ScanStats(run_id=run_id, roots=(str(drive),)),
            scanned_roots=[str(drive)],
        )
        posix._reconcile_missing(state, None, 0.0, False)
        self.assertEqual(
            self.connection.execute(
                "SELECT COUNT(*) FROM files WHERE status = 'missing'"
            ).fetchone()[0],
            0,
        )


class FakePosixProfile:
    """Minimal injected ``posix`` profile for the Slice 4e scanner tests.

    It models exactly the two platform decisions the scanner consumes: the root
    scope (with a serial) and a per-entry mount gate.  A test can make a path a
    nested mount (``nested``), drift its device (``drifted``) or make the root
    identity unresolvable (``unknown_roots``).  ``serial`` is what
    ``volume_identity`` reports (the legacy resume claim); ``root_serial`` is what
    ``begin_root`` reports, so a test can prove the Slice 4e revalidation.
    """

    kind = "posix"

    def __init__(
        self,
        root: str | os.PathLike[str],
        *,
        serial: str = "UUID-TEST",
        root_serial: str | None = None,
        nested: tuple[str | os.PathLike[str], ...] = (),
        drifted: tuple[str | os.PathLike[str], ...] = (),
        unknown_roots: tuple[str | os.PathLike[str], ...] = (),
        scope_nested: tuple[str, ...] = (),
    ) -> None:
        self.root = os.path.abspath(os.fspath(root))
        self.serial = serial
        self.root_serial = serial if root_serial is None else root_serial
        self.device = int(os.stat(self.root).st_dev)
        self.nested = tuple(os.path.abspath(os.fspath(path)) for path in nested)
        self.drifted = frozenset(
            os.path.abspath(os.fspath(path)) for path in drifted
        )
        self.unknown_roots = frozenset(
            os.path.abspath(os.fspath(path)) for path in unknown_roots
        )
        # ``scope_nested`` names mounts below the root that ``begin_root`` reports
        # (a component suffix, joined with "/" so ``bind_root`` sees the ancestry).
        self.scope_nested = tuple(scope_nested)
        self.begin_root_calls = 0

    def volume_identity(self, path: str | os.PathLike[str]) -> triage_platform.VolumeIdentity:
        return triage_platform.VolumeIdentity(
            self.root, self.serial, "Fake volume", "fs-uuid"
        )

    def begin_root(self, root: str) -> triage_platform.RootScope:
        absolute = os.path.abspath(os.fspath(root))
        self.begin_root_calls += 1
        if absolute in self.unknown_roots:
            raise triage_platform.MountIdentityUnknown("synthetic unknown mount")
        return triage_platform.RootScope(
            root=absolute,
            mount_point=self.root,
            mount_id=1,
            device=self.device,
            nested_mounts=tuple(
                triage_platform.MountRecord(
                    mount_id=2,
                    parent_id=1,
                    major=0,
                    minor=2,
                    fs_root="/",
                    mount_point=f"{absolute}/{name}",
                    options="rw",
                    fs_type="fake",
                    source="/dev/fake-nested",
                )
                for name in self.scope_nested
            ),
            serial=self.root_serial,
            kind="posix",
            fs_root="/",
        )

    def check_entry(
        self,
        scope: triage_platform.RootScope,
        path: str,
        stat_result: object | None = None,
    ) -> triage_platform.MountCheck:
        absolute = os.path.abspath(os.fspath(path))
        for nested in self.nested:
            if absolute == nested or absolute.startswith(nested + os.sep):
                return triage_platform.MountCheck(
                    False, "nested mount point", nested
                )
        if absolute in self.drifted:
            return triage_platform.MountCheck(
                False, "device mismatch", scope.mount_point
            )
        device = getattr(stat_result, "st_dev", None)
        if device is not None and int(device) != int(scope.device or 0):
            return triage_platform.MountCheck(
                False, "device mismatch", scope.mount_point
            )
        return triage_platform.MountCheck(True, "")


class ScannerMountBoundaryTest(DatabaseTestCase):
    """Slice 4e: a POSIX scan never crosses a mount; Windows output is unchanged."""

    def make_root(self, name: str) -> Path:
        root = Path(self._temp.name) / name
        root.mkdir()
        return root

    def rewind_to_resume(self, run_id: int, root: Path) -> None:
        """Turn a completed run back into a resumable one after traversal."""

        self.connection.execute(
            "UPDATE scan_checkpoints SET status = 'failed', phase = 'reconciling', "
            "scanned_roots_json = ?, finished_at = NULL WHERE run_id = ?",
            (json.dumps([str(root)]), run_id),
        )
        self.connection.execute(
            "UPDATE scan_runs SET status = 'failed', finished_at = NULL "
            "WHERE run_id = ?",
            (run_id,),
        )
        self.connection.commit()

    def test_skipped_mount_is_a_separate_bucket_and_never_inserted(self) -> None:
        root = self.make_root("mount-drive")
        (root / "kept.txt").write_text("kept\n", encoding="utf-8")
        nested = root / "nested"
        nested.mkdir()
        (nested / "inside.txt").write_text("inside\n", encoding="utf-8")

        profile = FakePosixProfile(root, nested=(nested,))
        stats = scanner.InventoryScanner(self.connection, profile=profile).scan([root])

        self.assertEqual(stats.status, "completed")
        self.assertEqual(stats.skipped_mount, 1)
        self.assertEqual(stats.skipped_protected, 0)
        self.assertEqual(stats.skipped_reparse, 0)
        names = {row["filename"] for row in self.rows("SELECT filename FROM files")}
        self.assertEqual(names, {"kept.txt"})
        checkpoint = self.rows(
            "SELECT skipped_mount FROM scan_checkpoints WHERE run_id = ?",
            (stats.run_id,),
        )[0]
        self.assertEqual(checkpoint["skipped_mount"], 1)
        self.assertEqual(stats.as_dict()["skipped_mount"], 1)

    def test_windows_result_omits_the_mount_bucket(self) -> None:
        payload = scanner.ScanStats().as_dict()
        self.assertNotIn("skipped_mount", payload)
        self.assertIn("skipped_protected", payload)
        posix_payload = scanner.ScanStats(platform="posix").as_dict()
        self.assertEqual(posix_payload["skipped_mount"], 0)

    def test_mid_scan_device_drift_is_skipped_and_not_inserted(self) -> None:
        root = self.make_root("drift-drive")
        (root / "stable.txt").write_text("stable\n", encoding="utf-8")
        drifted = root / "drifted.txt"
        drifted.write_text("drifted\n", encoding="utf-8")

        profile = FakePosixProfile(root, drifted=(drifted,))
        stats = scanner.InventoryScanner(self.connection, profile=profile).scan([root])

        self.assertEqual(stats.skipped_mount, 1)
        self.assertEqual(stats.files_scanned, 1)
        names = {row["filename"] for row in self.rows("SELECT filename FROM files")}
        self.assertEqual(names, {"stable.txt"})

    def test_unknown_root_identity_fails_closed_without_reconciling(self) -> None:
        root = self.make_root("unknown-mount")
        existing = root / "existing.txt"
        existing.write_text("existing\n", encoding="utf-8")
        cursor = self.connection.execute(
            "INSERT INTO scan_runs (started_at, status, platform, roots_json) "
            "VALUES ('2026-01-01T00:00:00.000000Z', 'completed', 'posix', ?)",
            (
                json.dumps(
                    [
                        {
                            "path": str(root),
                            "drive_serial": "UUID-TEST",
                            "platform": "posix",
                        }
                    ]
                ),
            ),
        )
        run_id = int(cursor.lastrowid or 0)
        self.connection.commit()
        file_id = insert_file_row(
            self.connection,
            existing,
            run_id=run_id,
            drive_serial="UUID-TEST",
            rel_path="existing.txt",
        )

        profile = FakePosixProfile(root, unknown_roots=(root,))
        stats = scanner.InventoryScanner(self.connection, profile=profile).scan([root])

        self.assertEqual(stats.status, "completed")
        self.assertEqual(stats.skipped_mount, 1)
        self.assertEqual(stats.files_scanned, 0)
        self.assertEqual(stats.missing_marked, 0)
        row = self.connection.execute(
            "SELECT status FROM files WHERE file_id = ?", (file_id,)
        ).fetchone()
        self.assertEqual(row["status"], "active")

    def test_resume_reacquires_the_scope_and_restores_skipped_mount(self) -> None:
        root = self.make_root("resume-mount")
        (root / "kept.txt").write_text("kept\n", encoding="utf-8")
        nested = root / "nested"
        nested.mkdir()
        (nested / "inside.txt").write_text("inside\n", encoding="utf-8")

        first = scanner.InventoryScanner(
            self.connection, profile=FakePosixProfile(root, nested=(nested,))
        ).scan([root])
        self.assertEqual(first.skipped_mount, 1)
        self.rewind_to_resume(first.run_id, root)

        probe = FakePosixProfile(root, nested=(nested,))
        resumed = scanner.InventoryScanner(self.connection, profile=probe).scan(
            [root], resume_run_id=first.run_id
        )

        self.assertEqual(resumed.status, "completed")
        self.assertEqual(resumed.skipped_mount, 1)
        self.assertGreaterEqual(probe.begin_root_calls, 1)
        checkpoint = self.rows(
            "SELECT skipped_mount FROM scan_checkpoints WHERE run_id = ?",
            (first.run_id,),
        )[0]
        self.assertEqual(checkpoint["skipped_mount"], 1)

    def test_resume_refuses_when_the_root_scope_serial_changed(self) -> None:
        root = self.make_root("changed-mount")
        (root / "kept.txt").write_text("kept\n", encoding="utf-8")

        first = scanner.InventoryScanner(
            self.connection, profile=FakePosixProfile(root, serial="UUID-OLD")
        ).scan([root])
        self.rewind_to_resume(first.run_id, root)

        # The legacy volume resolver still reports the old serial, so the binding
        # and the resolver disagree and the root is unknown (R1c rule 2).
        changed = FakePosixProfile(root, serial="UUID-OLD", root_serial="UUID-NEW")
        with self.assertRaises(scanner.ScanResumeError) as caught:
            scanner.InventoryScanner(self.connection, profile=changed).scan(
                [root], resume_run_id=first.run_id
            )
        self.assertIn("mount identity", str(caught.exception))


class _BindingChangesAtAdvance(FakePosixProfile):
    """The root binds at scan start, then its serial changes before traversal."""

    def begin_root(self, root: str) -> triage_platform.RootScope:
        scope = super().begin_root(root)
        if self.begin_root_calls > 1:
            return dataclasses.replace(scope, serial="UUID-REBOUND")
        return scope


class _UnknownAtStartThenBindable(FakePosixProfile):
    """The mount is unknown when the run starts and available by traversal."""

    ready = False

    def begin_root(self, root: str) -> triage_platform.RootScope:
        if not self.ready:
            raise triage_platform.MountIdentityUnknown("synthetic start failure")
        return super().begin_root(root)


class _ScriptedMountScanner(scanner.InventoryScanner):
    """A scan whose live mount table is scripted per read (R1c #5b)."""

    def __init__(self, *args, mount_reads, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.mount_reads = [
            None if points is None else frozenset(points) for points in mount_reads
        ]
        self.mount_read_calls = 0

    def _live_points(
        self, state: scanner._RunState, root_index: int, directory: str
    ) -> frozenset[str] | None:
        index = min(self.mount_read_calls, len(self.mount_reads) - 1)
        self.mount_read_calls += 1
        return self.mount_reads[index]


class _TwoMountProfile:
    """A parent root with a second filesystem separately mounted below it."""

    kind = "posix"

    def __init__(self, parent: str | os.PathLike[str], child: str | os.PathLike[str]) -> None:
        self.parent = os.path.abspath(os.fspath(parent))
        self.child = os.path.abspath(os.fspath(child))
        parent_point = self.parent.replace(os.sep, "/")
        child_point = self.child.replace(os.sep, "/")
        parent_device = int(os.stat(self.parent).st_dev)
        self.scopes = {
            self.parent: triage_platform.RootScope(
                root=parent_point,
                mount_point=parent_point,
                mount_id=1,
                device=parent_device,
                nested_mounts=(
                    triage_platform.MountRecord(
                        mount_id=2,
                        parent_id=0,
                        major=0,
                        minor=2,
                        fs_root="/",
                        mount_point=child_point,
                        options="rw",
                        fs_type="fake",
                        source="/dev/child",
                    ),
                ),
                serial="UUID-PARENT",
                kind="posix",
                fs_root="/",
            ),
            self.child: triage_platform.RootScope(
                root=child_point,
                mount_point=child_point,
                mount_id=2,
                device=parent_device + 1,
                nested_mounts=(),
                serial="UUID-CHILD",
                kind="posix",
                fs_root="/",
            ),
        }

    def begin_root(self, root: str) -> triage_platform.RootScope:
        return self.scopes[os.path.abspath(os.fspath(root))]

    def volume_identity(self, path: str | os.PathLike[str]) -> triage_platform.VolumeIdentity:
        scope = self.begin_root(path)
        return triage_platform.VolumeIdentity(
            scope.mount_point, scope.serial, "Fake volume", "fs-uuid"
        )

    def check_entry(
        self,
        scope: triage_platform.RootScope,
        path: str,
        stat_result: object | None = None,
    ) -> triage_platform.MountCheck:
        absolute = os.path.abspath(os.fspath(path))
        if scope.mount_id == 1 and (
            absolute == self.child or absolute.startswith(self.child + os.sep)
        ):
            return triage_platform.MountCheck(False, "nested mount point", self.child)
        return triage_platform.MountCheck(True, "")


class _AliasProfile:
    """Two bind mounts of one filesystem whose roots alias one path."""

    kind = "posix"

    def __init__(self, mapping: dict[str, tuple[str, str]]) -> None:
        # real root -> (mount point, filesystem root), both POSIX.
        self.mapping = {
            os.path.abspath(root): value for root, value in mapping.items()
        }
        self.mount_ids = {
            root: index + 1 for index, root in enumerate(self.mapping)
        }

    def _scope(self, path: str | os.PathLike[str]) -> triage_platform.RootScope:
        root = os.path.abspath(os.fspath(path))
        mount_point, fs_root = self.mapping[root]
        return triage_platform.RootScope(
            root=mount_point,
            mount_point=mount_point,
            mount_id=self.mount_ids[root],
            device=41,
            nested_mounts=(),
            serial="UUID-ALIAS",
            kind="posix",
            fs_root=fs_root,
        )

    def begin_root(self, root: str) -> triage_platform.RootScope:
        return self._scope(root)

    def volume_identity(self, path: str | os.PathLike[str]) -> triage_platform.VolumeIdentity:
        scope = self._scope(path)
        return triage_platform.VolumeIdentity(
            scope.mount_point, scope.serial, "Fake volume", "fs-uuid"
        )


class _SameMountProfile:
    """One mount exposing a root and a subtree of itself (R1c alias ordering)."""

    kind = "posix"

    def __init__(
        self, parent: str | os.PathLike[str], child: str | os.PathLike[str]
    ) -> None:
        self.parent = os.path.abspath(os.fspath(parent))
        self.child = os.path.abspath(os.fspath(child))
        # Both roots expose the same mount, so the child is a subtree of the
        # parent's own filesystem path (the R1c alias-ordering case).
        self.mapping = {self.parent: "/a", self.child: "/a/sub"}
        self.point = "/a"
        self.device = int(os.stat(self.parent).st_dev)

    def _scope(self, root: str | os.PathLike[str]) -> triage_platform.RootScope:
        absolute = os.path.abspath(os.fspath(root))
        return triage_platform.RootScope(
            root=self.mapping[absolute],
            mount_point=self.point,
            mount_id=1,
            device=self.device,
            nested_mounts=(),
            serial="UUID-ONE",
            kind="posix",
            fs_root="/",
        )

    def begin_root(self, root: str) -> triage_platform.RootScope:
        return self._scope(root)

    def volume_identity(
        self, path: str | os.PathLike[str]
    ) -> triage_platform.VolumeIdentity:
        return triage_platform.VolumeIdentity(
            self.point, "UUID-ONE", "Fake volume", "fs-uuid"
        )

    def check_entry(
        self,
        scope: triage_platform.RootScope,
        path: str,
        stat_result: object | None = None,
    ) -> triage_platform.MountCheck:
        return triage_platform.MountCheck(True, "")


class _ChildVolumeUnknown(_TwoMountProfile):
    """The parent resolves and binds; the child's volume resolver refuses."""

    def volume_identity(
        self, path: str | os.PathLike[str]
    ) -> triage_platform.VolumeIdentity:
        if os.path.abspath(os.fspath(path)) == self.child:
            raise triage_platform.MountIdentityUnknown("synthetic unreadable mount")
        return super().volume_identity(path)


class ScannerBindingTraversalTest(DatabaseTestCase):
    """R1c: root binding, the advance re-bind, resume proof and #5b live mounts."""

    def make_root(self, name: str) -> Path:
        root = Path(self._temp.name) / name
        root.mkdir()
        return root

    def rewind(self, run_id: int, root: Path) -> None:
        self.connection.execute(
            "UPDATE scan_checkpoints SET status = 'failed', phase = 'reconciling', "
            "scanned_roots_json = ?, finished_at = NULL WHERE run_id = ?",
            (json.dumps([str(root)]), run_id),
        )
        self.connection.execute(
            "UPDATE scan_runs SET status = 'failed', finished_at = NULL "
            "WHERE run_id = ?",
            (run_id,),
        )
        self.connection.commit()

    def roots_json(self, run_id: int) -> list[dict]:
        row = self.rows(
            "SELECT roots_json FROM scan_runs WHERE run_id = ?", (run_id,)
        )[0]
        return json.loads(row["roots_json"])

    def test_root_unknown_at_start_is_not_adopted_before_advance(self) -> None:
        root = self.make_root("late-bind")
        (root / "late.txt").write_text("late\n", encoding="utf-8")

        profile = _UnknownAtStartThenBindable(root)
        stats = scanner.InventoryScanner(self.connection, profile=profile).scan(
            [root],
            progress_callback=lambda event: setattr(profile, "ready", True),
        )

        self.assertEqual(stats.status, "completed")
        self.assertEqual(stats.skipped_mount, 1)
        self.assertEqual(stats.inserted, 0)
        self.assertEqual(self.rows("SELECT * FROM files"), [])
        checkpoint = self.rows(
            "SELECT scanned_roots_json FROM scan_checkpoints WHERE run_id = ?",
            (stats.run_id,),
        )[0]
        self.assertEqual(json.loads(checkpoint["scanned_roots_json"]), [])

    def test_root_whose_binding_changes_before_advance_is_skipped(self) -> None:
        root = self.make_root("rebind-before-advance")
        (root / "rebound.txt").write_text("rebound\n", encoding="utf-8")

        stats = scanner.InventoryScanner(
            self.connection, profile=_BindingChangesAtAdvance(root)
        ).scan([root])

        self.assertEqual(stats.skipped_mount, 1)
        self.assertEqual(stats.inserted, 0)
        self.assertEqual(self.rows("SELECT * FROM files"), [])
        checkpoint = self.rows(
            "SELECT scanned_roots_json FROM scan_checkpoints WHERE run_id = ?",
            (stats.run_id,),
        )[0]
        self.assertEqual(json.loads(checkpoint["scanned_roots_json"]), [])

    def test_mount_appearing_between_listing_and_commit_drops_the_chunk(self) -> None:
        root = self.make_root("appearing-mount")
        (root / "kept.txt").write_text("kept\n", encoding="utf-8")
        (root / "sub").mkdir()
        (root / "sub" / "inside.txt").write_text("inside\n", encoding="utf-8")
        nested = f"{root}/sub"

        inventory = _ScriptedMountScanner(
            self.connection,
            profile=FakePosixProfile(root),
            mount_reads=[(), (nested,)],
        )
        stats = inventory.scan([root])

        self.assertGreaterEqual(inventory.mount_read_calls, 2)
        self.assertEqual(stats.skipped_mount, 1)
        self.assertEqual(stats.inserted, 0)
        self.assertEqual(self.rows("SELECT * FROM files"), [])
        checkpoint = self.rows(
            "SELECT scanned_roots_json FROM scan_checkpoints WHERE run_id = ?",
            (stats.run_id,),
        )[0]
        self.assertEqual(json.loads(checkpoint["scanned_roots_json"]), [])

    def test_unprovable_mount_table_stops_the_directory(self) -> None:
        root = self.make_root("unprovable-mount")
        (root / "kept.txt").write_text("kept\n", encoding="utf-8")

        inventory = _ScriptedMountScanner(
            self.connection,
            profile=FakePosixProfile(root),
            mount_reads=[None],
        )
        stats = inventory.scan([root])

        self.assertEqual(stats.skipped_mount, 1)
        self.assertEqual(stats.inserted, 0)
        self.assertEqual(self.rows("SELECT * FROM files"), [])
        checkpoint = self.rows(
            "SELECT scanned_roots_json FROM scan_checkpoints WHERE run_id = ?",
            (stats.run_id,),
        )[0]
        self.assertEqual(json.loads(checkpoint["scanned_roots_json"]), [])

    def test_entries_below_a_live_nested_mount_are_skipped(self) -> None:
        root = self.make_root("live-nested")
        (root / "kept.txt").write_text("kept\n", encoding="utf-8")
        (root / "sub").mkdir()
        (root / "sub" / "inside.txt").write_text("inside\n", encoding="utf-8")
        nested = f"{root}/sub"

        inventory = _ScriptedMountScanner(
            self.connection,
            profile=FakePosixProfile(root, scope_nested=("sub",)),
            mount_reads=[(nested,)],
        )
        stats = inventory.scan([root])

        self.assertEqual(stats.skipped_mount, 1)
        self.assertEqual(
            {row["filename"] for row in self.rows("SELECT filename FROM files")},
            {"kept.txt"},
        )

    def test_separately_mounted_nested_root_is_scanned(self) -> None:
        parent = self.make_root("two-mount")
        (parent / "top.txt").write_text("top\n", encoding="utf-8")
        child = parent / "sub"
        child.mkdir()
        (child / "deep.txt").write_text("deep\n", encoding="utf-8")

        profile = _TwoMountProfile(parent, child)
        stats = scanner.InventoryScanner(self.connection, profile=profile).scan(
            [parent, child]
        )

        self.assertEqual(stats.status, "completed")
        self.assertEqual(
            json.loads(
                self.rows(
                    "SELECT scanned_roots_json FROM scan_checkpoints "
                    "WHERE run_id = ?",
                    (stats.run_id,),
                )[0]["scanned_roots_json"]
            ),
            [str(parent), str(child)],
        )
        self.assertEqual(
            [row["abs_path"] for row in self.rows("SELECT abs_path FROM files")].count(
                str(child / "deep.txt")
            ),
            1,
        )
        self.assertEqual(stats.skipped_mount, 1)

    def test_aliased_roots_leave_no_scan_run_row(self) -> None:
        first = self.make_root("alias-a")
        second = first / "sub"
        second.mkdir()
        profile = _AliasProfile(
            {
                str(first): ("/mnt/a", "/a"),
                str(second): ("/mnt/a/sub", "/a"),
            }
        )

        with (
            mock.patch.object(scanner.os, "scandir", side_effect=AssertionError("no walk")),
            mock.patch.object(
                scanner.InventoryScanner, "_real_mount_table", lambda self: True
            ),
            self.assertRaises(scan_identity.AmbiguousMountRoots),
        ):
            scanner.InventoryScanner(self.connection, profile=profile).scan(
                [first, second]
            )

        self.assertEqual(self.rows("SELECT * FROM scan_runs"), [])
        self.assertEqual(self.rows("SELECT * FROM files"), [])

    def test_resume_refuses_when_a_binding_field_is_absent(self) -> None:
        root = self.make_root("resume-absent")
        (root / "kept.txt").write_text("kept\n", encoding="utf-8")
        first = scanner.InventoryScanner(
            self.connection, profile=FakePosixProfile(root)
        ).scan([root])
        self.rewind(first.run_id, root)
        entries = self.roots_json(first.run_id)
        entries[0].pop("fs_root")
        entries[0].pop("nested_mounts")
        self.connection.execute(
            "UPDATE scan_runs SET roots_json = ? WHERE run_id = ?",
            (json.dumps(entries), first.run_id),
        )
        self.connection.commit()

        with self.assertRaises(scanner.ScanResumeError):
            scanner.InventoryScanner(
                self.connection, profile=FakePosixProfile(root)
            ).scan([root])

    def test_resume_refuses_when_a_binding_field_differs(self) -> None:
        root = self.make_root("resume-differs")
        (root / "kept.txt").write_text("kept\n", encoding="utf-8")
        first = scanner.InventoryScanner(
            self.connection, profile=FakePosixProfile(root)
        ).scan([root])
        self.rewind(first.run_id, root)
        entries = self.roots_json(first.run_id)
        self.assertEqual(entries[0]["fs_root"], "/")
        entries[0]["fs_root"] = "/other"
        self.connection.execute(
            "UPDATE scan_runs SET roots_json = ? WHERE run_id = ?",
            (json.dumps(entries), first.run_id),
        )
        self.connection.commit()

        with self.assertRaises(scanner.ScanResumeError) as caught:
            scanner.InventoryScanner(
                self.connection, profile=FakePosixProfile(root)
            ).scan([root])
        self.assertIn("mount identity changed", str(caught.exception))


class ScannerBindingRemediationTest(DatabaseTestCase):
    """R1c review remediation: one refusal per finding, each failing before it."""

    def make_root(self, name: str) -> Path:
        root = Path(self._temp.name) / name
        root.mkdir()
        return root

    def rewind(self, run_id: int, *, phase: str = "reconciling") -> None:
        """Reopen a finished run as resumable, keeping its persisted subsets."""

        self.connection.execute(
            "UPDATE scan_checkpoints SET status = 'failed', phase = ?, "
            "finished_at = NULL, reconcile_last_file_id = 0 WHERE run_id = ?",
            (phase, run_id),
        )
        self.connection.execute(
            "UPDATE scan_runs SET status = 'failed', finished_at = NULL "
            "WHERE run_id = ?",
            (run_id,),
        )
        self.connection.commit()

    def root_entry(self, run_id: int) -> dict:
        row = self.rows(
            "SELECT roots_json FROM scan_runs WHERE run_id = ?", (run_id,)
        )[0]
        return json.loads(row["roots_json"])[0]

    def set_root_entry(self, run_id: int, **changes: object) -> None:
        row = self.rows(
            "SELECT roots_json FROM scan_runs WHERE run_id = ?", (run_id,)
        )[0]
        entries = json.loads(row["roots_json"])
        for key, value in changes.items():
            if value is None:
                entries[0].pop(key, None)
            else:
                entries[0][key] = value
        self.connection.execute(
            "UPDATE scan_runs SET roots_json = ? WHERE run_id = ?",
            (json.dumps(entries), run_id),
        )
        self.connection.commit()

    def scanned_roots(self, run_id: int) -> list[str]:
        row = self.rows(
            "SELECT scanned_roots_json FROM scan_checkpoints WHERE run_id = ?",
            (run_id,),
        )[0]
        return json.loads(row["scanned_roots_json"])

    def filename_status(self, filename: str) -> str | None:
        rows = self.rows(
            "SELECT status FROM files WHERE filename = ?", (filename,)
        )
        return None if not rows else str(rows[0]["status"])

    def test_one_unreadable_root_does_not_abort_the_others(self) -> None:
        parent = self.make_root("resolver-parent")
        (parent / "top.txt").write_text("top\n", encoding="utf-8")
        child = parent / "sub"
        child.mkdir()
        (child / "deep.txt").write_text("deep\n", encoding="utf-8")

        stats = scanner.InventoryScanner(
            self.connection, profile=_ChildVolumeUnknown(parent, child)
        ).scan([parent, child])

        self.assertEqual(stats.status, "completed")
        self.assertEqual(self.scanned_roots(stats.run_id), [str(parent)])
        self.assertEqual(stats.skipped_mount, 2)  # the unknown root, the nested entry
        self.assertEqual(
            [row["filename"] for row in self.rows("SELECT filename FROM files")],
            ["top.txt"],
        )

    def test_mount_appearing_while_entries_are_recorded_rolls_back_the_chunk(
        self,
    ) -> None:
        root = self.make_root("late-mount")
        (root / "kept.txt").write_text("kept\n", encoding="utf-8")
        appeared = f"{root}/sub"

        inventory = _ScriptedMountScanner(
            self.connection,
            profile=FakePosixProfile(root),
            mount_reads=[frozenset(), frozenset(), frozenset({appeared})],
        )
        stats = inventory.scan([root])

        self.assertEqual(inventory.mount_read_calls, 3)
        self.assertEqual(stats.inserted, 0)
        self.assertEqual(stats.files_scanned, 0)
        self.assertEqual(stats.skipped_mount, 1)
        self.assertEqual(self.rows("SELECT * FROM files"), [])
        self.assertEqual(self.rows("SELECT * FROM scan_seen_paths"), [])
        self.assertEqual(self.scanned_roots(stats.run_id), [])

    def abandoned_nested_root(
        self, *, interrupt: bool = False
    ) -> tuple[Path, Path, int, object]:
        """A parent scan plus a child root that #5b abandons mid-run."""

        parent = self.make_root("abandon-parent")
        (parent / "top.txt").write_text("top\n", encoding="utf-8")
        child = parent / "sub"
        child.mkdir()
        (child / "deep.txt").write_text("deep\n", encoding="utf-8")
        first = scanner.InventoryScanner(
            self.connection, profile=_TwoMountProfile(parent, child)
        ).scan([child])
        self.assertEqual(first.inserted, 1)
        inventory = _ScriptedMountScanner(
            self.connection,
            profile=_TwoMountProfile(parent, child),
            # Read 1 lists the parent, 2 and 3 write and commit its only chunk;
            # read 4 is the child's pre-listing check and shows the new mount.
            mount_reads=[
                frozenset(),
                frozenset(),
                frozenset(),
                frozenset({"/late-nested-mount"}),
            ],
        )
        if not interrupt:
            stats = inventory.scan([parent, child])
            return parent, child, stats.run_id, stats

        def stop(event: scanner.ScanProgress) -> None:
            # The parent directory is done and the child has been abandoned.
            if event.directories_processed >= 2 and event.files_scanned >= 1:
                raise SimulatedInterruption("stop after the abandoned child")

        with (
            self.assertLogs(scanner.logger, level="ERROR"),
            self.assertRaises(SimulatedInterruption),
        ):
            inventory.scan([parent, child], progress_callback=stop)
        row = self.rows("SELECT MAX(run_id) AS run_id FROM scan_runs")[0]
        return parent, child, int(row["run_id"]), None

    def test_abandoned_nested_root_is_not_reconciled_missing(self) -> None:
        parent, _child, run_id, stats = self.abandoned_nested_root()

        self.assertEqual(stats.status, "completed")
        self.assertEqual(self.scanned_roots(run_id), [str(parent)])
        self.assertEqual(self.filename_status("deep.txt"), "active")

    def test_abandoned_nested_root_stays_unreconciled_after_resume(self) -> None:
        parent, child, run_id, _stats = self.abandoned_nested_root(interrupt=True)

        resumed = scanner.InventoryScanner(
            self.connection, profile=_TwoMountProfile(parent, child)
        ).scan([parent, child], resume_run_id=run_id)

        self.assertEqual(resumed.status, "completed")
        self.assertEqual(resumed.missing_marked, 0)
        self.assertEqual(self.filename_status("deep.txt"), "active")
        self.assertEqual(self.filename_status("top.txt"), "active")

    def test_resume_refuses_when_the_device_was_replaced(self) -> None:
        root = self.make_root("device-swap")
        (root / "kept.txt").write_text("kept\n", encoding="utf-8")
        first = scanner.InventoryScanner(
            self.connection, profile=FakePosixProfile(root)
        ).scan([root])
        entry = self.root_entry(first.run_id)
        self.assertIn("device", entry)
        self.assertEqual(len(entry["device"]), 2)
        self.rewind(first.run_id)
        self.set_root_entry(
            first.run_id, device=[entry["device"][0], entry["device"][1] + 1]
        )

        with self.assertRaises(scanner.ScanResumeError):
            scanner.InventoryScanner(
                self.connection, profile=FakePosixProfile(root)
            ).scan([root])

    def test_resume_refuses_when_the_device_was_not_recorded(self) -> None:
        root = self.make_root("device-absent")
        (root / "kept.txt").write_text("kept\n", encoding="utf-8")
        first = scanner.InventoryScanner(
            self.connection, profile=FakePosixProfile(root)
        ).scan([root])
        self.rewind(first.run_id)
        self.set_root_entry(first.run_id, device=None)

        with self.assertRaises(scanner.ScanResumeError):
            scanner.InventoryScanner(
                self.connection, profile=FakePosixProfile(root)
            ).scan([root])

    def test_alias_refusal_sees_only_the_selected_roots(self) -> None:
        parent = self.make_root("same-mount")
        (parent / "top.txt").write_text("top\n", encoding="utf-8")
        child = parent / "sub"
        child.mkdir()
        (child / "deep.txt").write_text("deep\n", encoding="utf-8")
        profile = _SameMountProfile(parent, child)
        inventory = scanner.InventoryScanner(self.connection, profile=profile)
        seen: list[list[str]] = []
        refuse = scan_identity.refuse_aliased_roots

        def spy(bindings: object) -> None:
            items = list(bindings)
            seen.append([item.scope.root for item in items])
            refuse(items)

        with (
            mock.patch.object(scanner.scan_identity, "refuse_aliased_roots", spy),
            mock.patch.object(
                scanner.InventoryScanner, "_real_mount_table", lambda self: True
            ),
        ):
            selected, bindings, volumes = scanner_mounts._prepare_roots(
                inventory, [parent, child]
            )

        # The child shares the parent's mount, so ``select_roots`` drops it and
        # the refusal must not see it: only the surviving root can alias.
        self.assertEqual(selected, (str(parent),))
        self.assertEqual(len(bindings), 1)
        self.assertEqual(list(volumes), [str(parent)])
        self.assertEqual(seen, [["/a"]])


class _CheckpointFailureScanner(scanner.InventoryScanner):
    """A scan whose checkpoint write fails after a chunk's rows are written."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.fail_once = True

    def _persist_state(
        self, state: scanner._RunState, *, finished_at: str | None = None
    ) -> None:
        # ``active_cursor`` is only set immediately before a chunk's checkpoint
        # write, so this fails exactly once, after the chunk rows are written.
        if self.fail_once and state.active_cursor is not None:
            self.fail_once = False
            raise sqlite3.OperationalError("simulated checkpoint write failure")
        super()._persist_state(state, finished_at=finished_at)


class ScannerChunkAtomicityTest(DatabaseTestCase):
    """R1c remediation 2: a chunk and its checkpoint commit or roll back together."""

    def make_root(self, name: str) -> Path:
        root = Path(self._temp.name) / name
        root.mkdir()
        return root

    def test_checkpoint_failure_after_a_chunk_rolls_it_back_for_a_clean_resume(
        self,
    ) -> None:
        root = self.make_root("checkpoint-failure")
        (root / "kept.txt").write_text("kept\n", encoding="utf-8")
        (root / "other.txt").write_text("other\n", encoding="utf-8")

        failing = _CheckpointFailureScanner(
            self.connection, profile=FakePosixProfile(root)
        )
        with self.assertRaises(sqlite3.OperationalError):
            failing.scan([root])

        # Releasing the chunk savepoint is the commit, so the checkpoint write
        # must happen inside it: a failed write leaves no committed inventory row
        # or seen path behind a stale counter.
        self.assertEqual(self.rows("SELECT * FROM files"), [])
        self.assertEqual(self.rows("SELECT * FROM scan_seen_paths"), [])

        failed = self.rows("SELECT run_id, status FROM scan_runs")
        self.assertEqual(len(failed), 1)
        self.assertEqual(failed[0]["status"], "failed")

        events: list[scanner.ScanProgress] = []
        stats = scanner.InventoryScanner(
            self.connection, profile=FakePosixProfile(root)
        ).scan([root], progress_callback=events.append)

        # The rolled-back chunk must leave the failed run's checkpoint intact, so
        # the next scan resumes that run instead of starting a fresh one.
        self.assertEqual(stats.run_id, failed[0]["run_id"])
        self.assertTrue(events)
        self.assertTrue(events[0].resumed)
        self.assertEqual(stats.status, "completed")
        self.assertEqual(stats.files_scanned, 2)
        self.assertEqual(stats.inserted, 2)
        self.assertEqual(
            {row["filename"] for row in self.rows("SELECT filename FROM files")},
            {"kept.txt", "other.txt"},
        )
        checkpoint = self.rows(
            "SELECT files_scanned, inserted FROM scan_checkpoints WHERE run_id = ?",
            (stats.run_id,),
        )[0]
        self.assertEqual((checkpoint["files_scanned"], checkpoint["inserted"]), (2, 2))
        run = self.rows(
            "SELECT files_scanned FROM scan_runs WHERE run_id = ?", (stats.run_id,)
        )[0]
        self.assertEqual(run["files_scanned"], 2)

    def test_abandoned_chunk_restores_queued_directories(self) -> None:
        root = self.make_root("queued-rollback")
        (root / "kept.txt").write_text("kept\n", encoding="utf-8")
        nested = root / "nested"
        nested.mkdir()
        (nested / "deep.txt").write_text("deep\n", encoding="utf-8")
        appeared = f"{root}/appeared"

        inventory = _ScriptedMountScanner(
            self.connection,
            profile=FakePosixProfile(root),
            mount_reads=[frozenset(), frozenset(), frozenset({appeared})],
        )
        events: list[scanner.ScanProgress] = []
        stats = inventory.scan([root], progress_callback=events.append)

        # The chunk queued ``nested`` before the mount appeared at commit time; the
        # rollback must take the queue row and the pending counter back together.
        self.assertEqual(inventory.mount_read_calls, 3)
        self.assertEqual(stats.inserted, 0)
        self.assertEqual(stats.skipped_mount, 1)
        self.assertEqual(self.rows("SELECT * FROM scan_queue"), [])
        abandoned = [
            event
            for event in events
            if event.phase == "scanning" and event.directories_processed == 1
        ]
        self.assertEqual([event.pending_directories for event in abandoned], [0])


class ScannerInventoryTests(DatabaseTestCase):
    def test_scans_files_across_all_mock_drives(self) -> None:
        with synthetic_drives() as fixtures:
            stats = self.scan_all(fixtures)

            self.assertEqual(stats.status, "completed")
            self.assertEqual(stats.files_scanned, 14)
            self.assertEqual(stats.inserted, 14)
            self.assertEqual(stats.updated, 0)
            self.assertEqual(stats.unchanged, 0)
            self.assertEqual(stats.errors, 0)

            filenames = [row["filename"] for row in self.rows("SELECT filename FROM files")]
            for expected in (
                "README.md",
                "main.py",
                "requirements.txt",
                "duplicate.bin",
                "Copy of IMG_0001.jpg",
                "package.json",
                "index.js",
                "python.exe",
                "app.js",
                "empty.txt",
                "stale-notes.txt",
            ):
                self.assertIn(expected, filenames)

            for forbidden in PROTECTED_NAMES:
                self.assertNotIn(forbidden, filenames)
            self.assertNotIn("cmd.exe", filenames)

            # The junction points at the active project; its README must appear once.
            self.assertEqual(filenames.count("README.md"), 1)
            self.assertGreaterEqual(stats.skipped_protected, 5)
            if fixtures.junction is not None:
                self.assertGreaterEqual(stats.skipped_reparse, 1)

    def test_records_volume_serial_label_and_relative_path(self) -> None:
        with synthetic_drives() as fixtures:
            self.scan_all(fixtures)
            row = self.file_row("README.md")

            self.assertEqual(row["drive_serial"], "FAKE-C")
            self.assertEqual(row["drive_label"], "Mock FAKE-C")
            self.assertEqual(
                Path(row["rel_path"]).parts,
                ("Users", "Me", "Documents", "active-project", "README.md"),
            )
            self.assertEqual(row["status"], "active")
            self.assertEqual(row["is_reparse"], 0)
            self.assertTrue(row["abs_path"].endswith("README.md"))

    def test_scan_run_is_completed_and_aggregates_match(self) -> None:
        with synthetic_drives() as fixtures:
            stats = self.scan_all(fixtures)
            run = self.connection.execute(
                "SELECT * FROM scan_runs WHERE run_id = ?", (stats.run_id,)
            ).fetchone()

            self.assertIsNotNone(run)
            self.assertEqual(run["status"], "completed")
            self.assertIsNotNone(run["finished_at"])
            self.assertEqual(run["files_scanned"], stats.files_scanned)
            self.assertEqual(run["bytes_scanned"], stats.bytes_scanned)

            roots = json.loads(run["roots_json"])
            self.assertEqual(len(roots), 3)
            self.assertEqual(
                {entry["drive_serial"] for entry in roots},
                {"FAKE-C", "FAKE-D", "FAKE-E"},
            )
            for entry in roots:
                self.assertTrue(Path(entry["path"]).is_dir())
                self.assertTrue(entry["volume_root"])

    def test_zero_byte_file_uses_zero_size_and_null_hashes(self) -> None:
        with synthetic_drives() as fixtures:
            self.scan_all(fixtures)
            row = self.file_row("empty.txt")

            self.assertEqual(row["size_bytes"], 0)
            self.assertEqual(row["ext"], ".txt")
            self.assertIsNone(row["partial_hash"])
            self.assertIsNone(row["full_hash"])
            self.assertEqual(row["status"], "active")

    def test_protected_scan_root_is_never_walked(self) -> None:
        with synthetic_drives() as fixtures:
            inventory = self.fixture_scanner(fixtures)
            stats = inventory.scan([fixtures.c_mock / ".git"])

            self.assertEqual(stats.skipped_roots, 1)
            self.assertEqual(stats.files_scanned, 0)
            self.assertEqual(self.rows("SELECT * FROM files"), [])

    def test_scanner_logs_redact_credential_shaped_paths(self) -> None:
        missing = Path(self._temp.name) / "missing api_key=placeholder-not-a-secret"
        inventory = scanner.InventoryScanner(
            self.connection,
            volume_resolver=resolver_for({}),
        )

        with self.assertLogs(scanner.logger, level="WARNING") as captured:
            stats = inventory.scan([missing])

        logged = "\n".join(captured.output)
        self.assertEqual(stats.errors, 1)
        self.assertNotIn("placeholder-not-a-secret", logged)
        self.assertIn("[REDACTED]", logged)

    def test_quarantine_and_runtime_directories_are_excluded_from_scan(self) -> None:
        with synthetic_drives() as fixtures:
            quarantined = fixtures.d_mock / "_QUARANTINE" / "batch-1" / "moved.txt"
            quarantined.parent.mkdir(parents=True, exist_ok=True)
            quarantined.write_text("quarantined file\n", encoding="utf-8")
            runtime_file = (
                fixtures.c_mock / "Projects" / "web" / ".runtime" / "state.txt"
            )
            runtime_file.parent.mkdir(parents=True, exist_ok=True)
            runtime_file.write_text("runtime file\n", encoding="utf-8")
            case_variant = fixtures.e_mock / "_quarantine" / "lower.txt"
            case_variant.parent.mkdir(parents=True, exist_ok=True)
            case_variant.write_text("case variant\n", encoding="utf-8")

            stats = self.scan_all(fixtures)
            filenames = {
                row["filename"] for row in self.rows("SELECT filename FROM files")
            }

            self.assertEqual(stats.errors, 0)
            self.assertEqual(stats.files_scanned, 14)
            for forbidden in ("moved.txt", "state.txt", "lower.txt"):
                self.assertNotIn(forbidden, filenames)
            for expected in ("README.md", "main.py", "duplicate.bin", "stale-notes.txt"):
                self.assertIn(expected, filenames)

    def test_internal_scan_roots_are_skipped(self) -> None:
        with synthetic_drives() as fixtures:
            runtime_root = fixtures.c_mock / ".runtime"
            runtime_root.mkdir()
            (runtime_root / "state.txt").write_text("runtime\n", encoding="utf-8")
            quarantine_root = fixtures.d_mock / "_QUARANTINE" / "batch-1"
            quarantine_root.mkdir(parents=True, exist_ok=True)
            (quarantine_root / "quarantined.txt").write_text(
                "quarantined\n", encoding="utf-8"
            )

            inventory = self.fixture_scanner(fixtures)
            stats = inventory.scan([runtime_root, quarantine_root])

            self.assertEqual(stats.skipped_roots, 2)
            self.assertEqual(stats.files_scanned, 0)
            self.assertEqual(stats.missing_marked, 0)
            self.assertEqual(self.rows("SELECT * FROM files"), [])

    def test_configured_database_and_wal_artifacts_are_excluded_from_scan(self) -> None:
        with synthetic_drives() as fixtures:
            db_base = fixtures.c_mock / "triage-state.sqlite3"
            artifact_names = [
                db_base.name + suffix
                for suffix in ("", "-wal", "-shm", "-journal")
            ]
            for name in artifact_names:
                (fixtures.c_mock / name).write_bytes(b"synthetic database artifact")
            backup = (
                fixtures.c_mock / "triage-state.pre-v5-20261229T000000000000Z.sqlite3"
            )
            backup.write_bytes(b"synthetic pre-v5 backup")
            settings = scanner.ScanSettings(database_path=str(db_base))
            inventory = self.fixture_inventory(
                {str(fixtures.c_mock): "FAKE-C"}, settings=settings
            )

            stats = inventory.scan([fixtures.c_mock])
            filenames = {
                row["filename"] for row in self.rows("SELECT filename FROM files")
            }

            self.assertEqual(stats.errors, 0)
            self.assertIn("README.md", filenames)
            for name in artifact_names:
                self.assertNotIn(name, filenames)
            self.assertNotIn(backup.name, filenames)

    def test_connection_database_artifacts_are_excluded_from_scan(self) -> None:
        with synthetic_drives() as fixtures:
            db_path = fixtures.c_mock / "state" / "triage.sqlite3"
            connection = schema.connect_database(db_path)
            try:
                inventory = scanner.InventoryScanner(
                    connection,
                    volume_resolver=resolver_for({str(fixtures.c_mock): "FAKE-C"}),
                    profile=self.fixture_profile({str(fixtures.c_mock): "FAKE-C"}),
                )

                stats = inventory.scan([fixtures.c_mock])
                filenames = {
                    row["filename"]
                    for row in connection.execute(
                        "SELECT filename FROM files"
                    ).fetchall()
                }

                self.assertEqual(stats.errors, 0)
                self.assertIn("README.md", filenames)
                for name in (
                    "triage.sqlite3",
                    "triage.sqlite3-wal",
                    "triage.sqlite3-shm",
                ):
                    self.assertNotIn(name, filenames)
            finally:
                connection.close()

    def test_empty_history_is_not_marked_missing_outside_roots(self) -> None:
        with synthetic_drives() as fixtures:
            self.scan_all(fixtures)
            # Rescanning a single root must leave the other drives' rows active.
            inventory = self.fixture_scanner(fixtures)
            stats = inventory.scan([fixtures.e_mock])

            self.assertEqual(stats.missing_marked, 0)
            statuses = {
                row["status"] for row in self.rows("SELECT status FROM files")
            }
            self.assertEqual(statuses, {"active"})


class HardlinkTests(DatabaseTestCase):
    def test_hardlinks_share_inode_and_bytes_are_counted_once(self) -> None:
        with synthetic_drives() as fixtures:
            source = fixtures.c_mock / "Users" / "Me" / "Downloads" / "duplicate.bin"
            link = fixtures.c_mock / "Users" / "Me" / "Documents" / "hardlink-copy.bin"
            try:
                os.link(source, link)
            except OSError as exc:
                self.skipTest(f"host cannot create hardlinks: {exc}")

            inventory = self.fixture_scanner(fixtures)
            stats = inventory.scan([fixtures.c_mock])

            duplicates = self.rows(
                "SELECT * FROM files WHERE filename IN "
                "('duplicate.bin', 'hardlink-copy.bin')"
            )
            self.assertEqual(len(duplicates), 2)
            inodes = {row["inode_id"] for row in duplicates}
            self.assertEqual(len(inodes), 1)
            self.assertIsNotNone(next(iter(inodes)))
            for row in duplicates:
                self.assertGreaterEqual(row["nlink"], 2)

            self.assertEqual(stats.hardlink_paths, 1)
            self.assertEqual(stats.hardlink_bytes, len(DUPLICATE_PAYLOAD))

            unique_bytes = 0
            counted: set[str] = set()
            for row in self.rows("SELECT inode_id, size_bytes FROM files"):
                key = row["inode_id"]
                if key is None or key not in counted:
                    unique_bytes += row["size_bytes"]
                    if key is not None:
                        counted.add(key)
            self.assertEqual(stats.bytes_scanned, unique_bytes)


class IncrementalRescanTests(DatabaseTestCase):
    def test_excluded_drive_root_does_not_mark_prior_rows_missing(self) -> None:
        with synthetic_drives() as fixtures:
            first = self.fixture_scanner(fixtures).scan([fixtures.c_mock])
            letter = scanner.drive_letter(fixtures.c_mock)
            if not letter:
                self.skipTest("host does not expose drive letters")
            inventory = self.fixture_scanner(
                fixtures, exclude_drive_letters=[letter]
            )
            second = inventory.scan([fixtures.c_mock])

            self.assertEqual(second.skipped_roots, 1)
            self.assertEqual(second.files_scanned, 0)
            self.assertEqual(second.missing_marked, 0)
            statuses = {
                row["status"] for row in self.rows("SELECT status FROM files")
            }
            self.assertEqual(statuses, {"active"})
            self.assertEqual(len(self.rows("SELECT * FROM files")), first.inserted)

    def test_protected_root_skip_does_not_mark_prior_rows_missing(self) -> None:
        with synthetic_drives() as fixtures:
            first = self.fixture_scanner(fixtures).scan([fixtures.c_mock])
            inventory = self.fixture_scanner(
                fixtures, extra_deny=[str(fixtures.c_mock)]
            )
            second = inventory.scan([fixtures.c_mock])

            self.assertEqual(second.skipped_roots, 1)
            self.assertEqual(second.files_scanned, 0)
            self.assertEqual(second.missing_marked, 0)
            statuses = {
                row["status"] for row in self.rows("SELECT status FROM files")
            }
            self.assertEqual(statuses, {"active"})
            self.assertEqual(len(self.rows("SELECT * FROM files")), first.inserted)

    def test_skipped_root_is_ignored_while_scanned_root_reconciles(self) -> None:
        with synthetic_drives() as fixtures:
            roots = [fixtures.c_mock, fixtures.e_mock]
            self.fixture_scanner(fixtures).scan(roots)
            fixtures.stale_file.unlink()
            inventory = self.fixture_scanner(
                fixtures, extra_deny=[str(fixtures.c_mock)]
            )
            second = inventory.scan(roots)

            self.assertEqual(second.skipped_roots, 1)
            self.assertEqual(second.missing_marked, 1)
            self.assertEqual(self.file_row("stale-notes.txt")["status"], "missing")
            c_statuses = {
                row["status"]
                for row in self.rows("SELECT abs_path, status FROM files")
                if Path(row["abs_path"]).is_relative_to(fixtures.c_mock)
            }
            self.assertEqual(c_statuses, {"active"})
            self.assertEqual(self.file_row("README.md")["status"], "active")

    def test_unchanged_rescan_writes_no_file_rows(self) -> None:
        with synthetic_drives() as fixtures:
            inventory = self.fixture_scanner(fixtures)
            roots = [fixtures.c_mock, fixtures.d_mock, fixtures.e_mock]
            first = inventory.scan(roots)

            self.connection.execute(
                "UPDATE files SET partial_hash = 'deadbeef' WHERE filename = 'README.md'"
            )
            self.connection.commit()

            second = inventory.scan(roots)
            self.assertGreater(second.run_id, first.run_id)
            self.assertEqual(second.inserted, 0)
            self.assertEqual(second.updated, 0)
            self.assertEqual(second.unchanged, first.files_scanned)
            self.assertEqual(second.missing_marked, 0)

            self.assertEqual(
                self.rows("SELECT COUNT(*) AS n FROM files")[0]["n"],
                first.files_scanned,
            )
            readme = self.file_row("README.md")
            self.assertEqual(readme["partial_hash"], "deadbeef")
            self.assertEqual(readme["scan_run_id"], first.run_id)

    def test_changed_file_updates_row_and_invalidates_hashes(self) -> None:
        with synthetic_drives() as fixtures:
            inventory = self.fixture_scanner(fixtures)
            roots = [fixtures.c_mock, fixtures.d_mock, fixtures.e_mock]
            first = inventory.scan(roots)

            self.connection.execute(
                "UPDATE files SET partial_hash = 'deadbeef', full_hash = 'cafebabe' "
                "WHERE filename = 'stale-notes.txt'"
            )
            self.connection.commit()

            fixtures.stale_file.write_text("old notes\nappended\n", encoding="utf-8", newline="\n")
            future = fixtures.stale_file.stat().st_mtime + 120
            os.utime(fixtures.stale_file, (future, future))

            second = inventory.scan(roots)
            self.assertEqual(second.updated, 1)
            self.assertEqual(second.unchanged, first.files_scanned - 1)

            row = self.file_row("stale-notes.txt")
            self.assertEqual(row["size_bytes"], fixtures.stale_file.stat().st_size)
            self.assertEqual(row["scan_run_id"], second.run_id)
            self.assertIsNone(row["partial_hash"])
            self.assertIsNone(row["full_hash"])

    def test_deleted_file_becomes_missing_and_reappears_active(self) -> None:
        with synthetic_drives() as fixtures:
            inventory = self.fixture_scanner(fixtures)
            roots = [fixtures.c_mock, fixtures.d_mock, fixtures.e_mock]
            first = inventory.scan(roots)

            main_py = fixtures.c_mock / "Users" / "Me" / "Documents" / "active-project" / "main.py"
            original = main_py.read_bytes()
            main_py.unlink()

            second = inventory.scan(roots)
            self.assertEqual(second.missing_marked, 1)
            self.assertEqual(second.inserted, 0)
            self.assertEqual(self.file_row("main.py")["status"], "missing")

            main_py.write_bytes(original)
            third = inventory.scan(roots)
            self.assertEqual(third.updated, 1)
            self.assertEqual(third.missing_marked, 0)
            row = self.file_row("main.py")
            self.assertEqual(row["status"], "active")
            self.assertEqual(row["scan_run_id"], third.run_id)
            self.assertEqual(first.files_scanned, third.files_scanned)

    def test_new_file_is_inserted(self) -> None:
        with synthetic_drives() as fixtures:
            inventory = self.fixture_scanner(fixtures)
            roots = [fixtures.c_mock, fixtures.d_mock, fixtures.e_mock]
            first = inventory.scan(roots)

            new_file = fixtures.c_mock / "Users" / "Me" / "Documents" / "brand-new.txt"
            new_file.write_text("new fixture note\n", encoding="utf-8")

            second = inventory.scan(roots)
            self.assertEqual(second.inserted, 1)
            self.assertEqual(second.updated, 0)
            self.assertEqual(second.unchanged, first.files_scanned)
            row = self.file_row("brand-new.txt")
            self.assertEqual(row["status"], "active")
            self.assertEqual(row["drive_serial"], "FAKE-C")

    def test_volume_serial_keeps_identity_after_drive_rename(self) -> None:
        with synthetic_drives() as fixtures:
            first = self.fixture_scanner(fixtures).scan([fixtures.d_mock])
            self.assertEqual(first.inserted, 3)

            renamed = fixtures.d_mock.with_name("D_mock_remounted")
            fixtures.d_mock.rename(renamed)
            inventory = self.fixture_inventory({str(renamed): "FAKE-D"})
            second = inventory.scan([renamed])

            self.assertEqual(second.inserted, 0)
            self.assertEqual(second.updated, 3)
            self.assertEqual(second.unchanged, 0)
            rows = self.rows("SELECT * FROM files")
            self.assertEqual(len(rows), 3)
            for row in rows:
                self.assertEqual(row["drive_serial"], "FAKE-D")
                self.assertEqual(row["content_generation"], 2)
                self.assertTrue(Path(row["abs_path"]).is_relative_to(renamed))


class CheckpointedScanTests(DatabaseTestCase):
    def bulk_inventory(
        self, root: Path, *, batch_size: int = 11
    ) -> scanner.InventoryScanner:
        return self.fixture_inventory(
            {str(root): "FAKE-BULK"}, checkpoint_batch_size=batch_size
        )

    def checkpoint_counts(self, run_id: int) -> tuple[int, int, int]:
        return tuple(
            int(
                self.rows(
                    f"SELECT COUNT(*) AS n FROM {table} WHERE run_id = ?", (run_id,)
                )[0]["n"]
            )
            for table in ("scan_queue", "scan_seen_paths", "scan_seen_inodes")
        )  # type: ignore[return-value]

    def test_large_tree_uses_bounded_checkpoints_and_rescan_is_unchanged(
        self,
    ) -> None:
        root = Path(self._temp.name) / "bulk-drive"
        files = build_bulk_tree(root, directories=8, files_per_directory=15)
        events: list[scanner.ScanProgress] = []
        seen_during_scan: list[int] = []

        def on_progress(event: scanner.ScanProgress) -> None:
            events.append(event)
            if event.status == "running":
                seen_during_scan.append(
                    int(
                        self.rows(
                            "SELECT COUNT(*) AS n FROM scan_seen_paths WHERE run_id = ?",
                            (event.run_id,),
                        )[0]["n"]
                    )
                )

        gc.collect()
        tracemalloc.start()
        try:
            stats = self.bulk_inventory(root, batch_size=11).scan(
                [root], progress_callback=on_progress
            )
        finally:
            _current, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()

        self.assertEqual(stats.status, "completed")
        self.assertEqual(stats.files_scanned, len(files))
        self.assertEqual(stats.inserted, len(files))
        self.assertEqual(stats.errors, 0)
        self.assertEqual(self.rows("SELECT COUNT(*) AS n FROM files")[0]["n"], len(files))
        self.assertEqual(
            self.rows("SELECT COUNT(DISTINCT abs_path) AS n FROM files")[0]["n"],
            len(files),
        )
        self.assertGreater(len(events), 2)
        self.assertTrue(all(event.status == "running" for event in events[:-1]))
        self.assertEqual(events[-1].status, "completed")
        self.assertEqual(events[-1].eta_seconds, 0.0)
        self.assertTrue(any(count > 0 for count in seen_during_scan))
        # Structural memory check: state lives in SQLite checkpoints, not an
        # unbounded in-memory set; the peak stays modest for the synthetic tree.
        self.assertLess(peak, 32 * 1024 * 1024)
        self.assertFalse(hasattr(self.bulk_inventory(root), "_seen_paths"))
        self.assertEqual(self.checkpoint_counts(stats.run_id), (0, 0, 0))
        checkpoint = self.rows(
            "SELECT * FROM scan_checkpoints WHERE run_id = ?", (stats.run_id,)
        )[0]
        self.assertEqual(checkpoint["status"], "completed")
        self.assertEqual(checkpoint["phase"], "completed")
        self.assertEqual(checkpoint["pending_directories"], 0)

        first_file = self.rows("SELECT file_id FROM files ORDER BY file_id LIMIT 1")[0]
        self.connection.execute(
            "UPDATE files SET partial_hash = 'deadbeef' WHERE file_id = ?",
            (int(first_file["file_id"]),),
        )
        self.connection.commit()
        before = {
            row["abs_path"]: row["scan_run_id"]
            for row in self.rows("SELECT abs_path, scan_run_id FROM files")
        }

        second = self.bulk_inventory(root, batch_size=11).scan([root])
        self.assertGreater(second.run_id, stats.run_id)
        self.assertEqual(second.status, "completed")
        self.assertEqual(second.inserted, 0)
        self.assertEqual(second.updated, 0)
        self.assertEqual(second.unchanged, len(files))
        self.assertEqual(second.missing_marked, 0)
        self.assertEqual(second.errors, 0)
        after = {
            row["abs_path"]: row["scan_run_id"]
            for row in self.rows("SELECT abs_path, scan_run_id FROM files")
        }
        self.assertEqual(after, before)
        preserved = self.rows(
            "SELECT partial_hash FROM files WHERE file_id = ?",
            (int(first_file["file_id"]),),
        )[0]
        self.assertEqual(preserved["partial_hash"], "deadbeef")

    def test_interrupted_scan_resumes_without_duplicates_or_premature_missing(
        self,
    ) -> None:
        root = Path(self._temp.name) / "interrupt-drive"
        files = build_bulk_tree(root, directories=8, files_per_directory=15)
        baseline = self.bulk_inventory(root, batch_size=17).scan([root])
        self.assertEqual(baseline.inserted, len(files))

        deleted = files[len(files) // 2]
        deleted.unlink()
        calls = {"count": 0}

        def interrupt(event: scanner.ScanProgress) -> None:
            if event.status == "running" and event.files_scanned >= 10:
                calls["count"] += 1
                if calls["count"] == 1:
                    raise SimulatedInterruption("simulated interruption")

        with self.assertLogs(scanner.logger, level="ERROR"):
            with self.assertRaises(SimulatedInterruption):
                self.bulk_inventory(root, batch_size=5).scan(
                    [root], progress_callback=interrupt
                )

        failed_run = self.rows(
            "SELECT * FROM scan_runs ORDER BY run_id DESC LIMIT 1"
        )[0]
        failed_id = int(failed_run["run_id"])
        self.assertGreater(failed_id, baseline.run_id)
        self.assertEqual(failed_run["status"], "failed")
        checkpoint = self.rows(
            "SELECT * FROM scan_checkpoints WHERE run_id = ?", (failed_id,)
        )[0]
        self.assertEqual(checkpoint["status"], "failed")
        self.assertNotEqual(checkpoint["phase"], "completed")
        partial_seen = int(
            self.rows(
                "SELECT COUNT(*) AS n FROM scan_seen_paths WHERE run_id = ?",
                (failed_id,),
            )[0]["n"]
        )
        self.assertGreater(partial_seen, 0)
        self.assertLess(partial_seen, len(files))
        # Partial checkpoints must never reconcile missing rows early.
        statuses = {
            row["status"] for row in self.rows("SELECT DISTINCT status FROM files")
        }
        self.assertEqual(statuses, {"active"})
        self.assertEqual(
            self.rows("SELECT COUNT(*) AS n FROM files")[0]["n"], len(files)
        )

        resume_events: list[scanner.ScanProgress] = []
        resumed = self.bulk_inventory(root, batch_size=5).scan(
            [root], progress_callback=resume_events.append
        )
        self.assertEqual(resumed.run_id, failed_id)
        self.assertTrue(resume_events[0].resumed)
        self.assertGreater(resume_events[0].files_scanned, 0)
        self.assertEqual(resumed.status, "completed")
        self.assertEqual(resumed.inserted, 0)
        self.assertEqual(resumed.updated, 0)
        self.assertEqual(resumed.unchanged, len(files) - 1)
        self.assertEqual(resumed.missing_marked, 1)
        self.assertEqual(
            self.rows("SELECT COUNT(*) AS n FROM files")[0]["n"], len(files)
        )
        self.assertEqual(
            self.rows("SELECT COUNT(DISTINCT abs_path) AS n FROM files")[0]["n"],
            len(files),
        )
        deleted_norm = os.path.normcase(os.path.abspath(deleted))
        for row in self.rows("SELECT abs_path, status FROM files"):
            expected = (
                "missing"
                if os.path.normcase(str(row["abs_path"])) == deleted_norm
                else "active"
            )
            self.assertEqual(row["status"], expected)
        checkpoint = self.rows(
            "SELECT * FROM scan_checkpoints WHERE run_id = ?", (failed_id,)
        )[0]
        self.assertEqual(checkpoint["status"], "completed")
        self.assertEqual(checkpoint["phase"], "completed")
        self.assertEqual(self.checkpoint_counts(failed_id), (0, 0, 0))

    def test_resume_refuses_after_drive_swap_under_same_root(self) -> None:
        root = Path(self._temp.name) / "swap-drive"
        files = build_bulk_tree(root, directories=4, files_per_directory=10)
        mounted = {"serial": "FAKE-DRIVE-A"}

        def inventory() -> scanner.InventoryScanner:
            return self.fixture_inventory(
                {str(root): mounted["serial"]}, checkpoint_batch_size=5
            )

        def interrupt(event: scanner.ScanProgress) -> None:
            if event.status == "running" and event.files_scanned >= 8:
                raise SimulatedInterruption("simulated interruption")

        with self.assertLogs(scanner.logger, level="ERROR"):
            with self.assertRaises(SimulatedInterruption):
                inventory().scan([root], progress_callback=interrupt)
        failed_id = int(
            self.rows("SELECT run_id FROM scan_runs ORDER BY run_id DESC LIMIT 1")[0][
                "run_id"
            ]
        )

        # Same root path and drive letter, different physical volume serial.
        mounted["serial"] = "FAKE-DRIVE-B"
        with self.assertRaises(scanner.ScanResumeError) as caught:
            inventory().scan([root])
        expected = (
            "mounted volume identity changed"
            if triage_platform.platform_kind() == triage_platform.PLATFORM_WINDOWS
            else "mount identity changed"
        )
        self.assertIn(expected, str(caught.exception))
        with self.assertRaises(scanner.ScanResumeError):
            inventory().scan([root], resume_run_id=failed_id)

        runs = self.rows("SELECT run_id, status FROM scan_runs ORDER BY run_id")
        self.assertEqual(int(runs[-1]["run_id"]), failed_id)
        checkpoint = self.rows(
            "SELECT status, phase FROM scan_checkpoints WHERE run_id = ?",
            (failed_id,),
        )[0]
        self.assertEqual(checkpoint["status"], "failed")
        self.assertNotEqual(checkpoint["phase"], "completed")
        statuses = {
            row["status"] for row in self.rows("SELECT DISTINCT status FROM files")
        }
        self.assertNotIn("missing", statuses)

        fresh = inventory().scan([root], resume=False)
        self.assertEqual(fresh.status, "completed")
        self.assertEqual(fresh.files_scanned, len(files))

    def test_directory_entries_stream_in_checkpoint_chunks(self) -> None:
        root = Path(self._temp.name) / "stream-drive"
        root.mkdir(parents=True, exist_ok=True)
        for index in range(23):
            (root / f"file-{index:02d}.txt").write_text(
                f"streamed file {index}\n", encoding="utf-8", newline="\n"
            )

        real_scandir = os.scandir
        target_norm = os.path.normcase(os.path.abspath(root))
        yielded = {"count": 0}

        class CountingScandir:
            def __init__(self, path: object, *args: object, **kwargs: object) -> None:
                self._inner = real_scandir(path, *args, **kwargs)
                self._path_norm = os.path.normcase(
                    os.path.abspath(os.fspath(path))
                )

            def __enter__(self) -> "CountingScandir":
                return self

            def __exit__(self, *_exc: object) -> bool:
                self._inner.close()
                return False

            def __iter__(self) -> "CountingScandir":
                return self

            def __next__(self) -> os.DirEntry[str]:
                entry = next(self._inner)
                if self._path_norm == target_norm:
                    yielded["count"] += 1
                return entry

        observed: list[int] = []

        def on_progress(event: scanner.ScanProgress) -> None:
            if event.status == "running" and event.files_scanned > 0 and not observed:
                observed.append(yielded["count"])

        with mock.patch.object(
            scanner.os,
            "scandir",
            side_effect=lambda path, *args, **kwargs: CountingScandir(
                path, *args, **kwargs
            ),
        ):
            stats = self.bulk_inventory(root, batch_size=5).scan(
                [root], progress_callback=on_progress
            )

        self.assertEqual(stats.status, "completed")
        self.assertEqual(stats.files_scanned, 23)
        self.assertEqual(len(observed), 1)
        # The first committed checkpoint must happen before the directory
        # iterator is fully consumed; there is no in-memory sorted snapshot.
        self.assertLessEqual(observed[0], 5)
        self.assertLess(observed[0], 23)

    def test_stale_running_checkpoint_resumes_after_power_loss_state(self) -> None:
        root = Path(self._temp.name) / "power-loss-drive"
        files = build_bulk_tree(root, directories=4, files_per_directory=8)

        def interrupt(event: scanner.ScanProgress) -> None:
            if event.status == "running" and event.files_scanned >= 4:
                raise SimulatedInterruption("power-loss simulation")

        with self.assertLogs(scanner.logger, level="ERROR"):
            with self.assertRaises(SimulatedInterruption):
                self.bulk_inventory(root, batch_size=3).scan(
                    [root], progress_callback=interrupt
                )
        run_id = int(
            self.rows("SELECT run_id FROM scan_runs ORDER BY run_id DESC LIMIT 1")[0][
                "run_id"
            ]
        )
        # Simulate a process kill: no failure handler ran, so the persistent
        # checkpoint still says "running" with its last committed cursor.
        with self.connection:
            self.connection.execute(
                "UPDATE scan_checkpoints SET status = 'running', finished_at = NULL "
                "WHERE run_id = ?",
                (run_id,),
            )
            self.connection.execute(
                "UPDATE scan_runs SET status = 'running', finished_at = NULL "
                "WHERE run_id = ?",
                (run_id,),
            )

        resumed = self.bulk_inventory(root, batch_size=3).scan([root])
        self.assertEqual(resumed.run_id, run_id)
        self.assertEqual(resumed.status, "completed")
        self.assertEqual(resumed.files_scanned, len(files))
        self.assertEqual(self.rows("SELECT COUNT(*) AS n FROM files")[0]["n"], len(files))
        self.assertEqual(resumed.missing_marked, 0)

    def test_fresh_scan_supersedes_interrupted_checkpoint(self) -> None:
        root = Path(self._temp.name) / "fresh-drive"
        files = build_bulk_tree(root, directories=4, files_per_directory=8)

        def interrupt(event: scanner.ScanProgress) -> None:
            if event.status == "running" and event.files_scanned >= 4:
                raise SimulatedInterruption("simulated interruption")

        with self.assertLogs(scanner.logger, level="ERROR"):
            with self.assertRaises(SimulatedInterruption):
                self.bulk_inventory(root, batch_size=3).scan(
                    [root], progress_callback=interrupt
                )
        old_run = int(
            self.rows("SELECT run_id FROM scan_runs ORDER BY run_id DESC LIMIT 1")[0][
                "run_id"
            ]
        )
        fresh = self.bulk_inventory(root, batch_size=3).scan([root], resume=False)
        self.assertGreater(fresh.run_id, old_run)
        self.assertEqual(fresh.status, "completed")
        self.assertEqual(fresh.files_scanned, len(files))
        old_checkpoint = self.rows(
            "SELECT * FROM scan_checkpoints WHERE run_id = ?", (old_run,)
        )[0]
        old_run_row = self.rows(
            "SELECT * FROM scan_runs WHERE run_id = ?", (old_run,)
        )[0]
        self.assertEqual(old_checkpoint["status"], "aborted")
        self.assertEqual(old_run_row["status"], "aborted")
        self.assertEqual(self.checkpoint_counts(old_run), (0, 0, 0))
        with self.assertRaises(ValueError):
            self.bulk_inventory(root, batch_size=3).scan(
                [root], resume_run_id=old_run
            )
        with self.assertRaises(ValueError):
            self.bulk_inventory(root, batch_size=3).scan(
                [root], resume_run_id=fresh.run_id
            )

    def test_cli_scan_emits_progress_and_eta_on_stderr(self) -> None:
        import triage_cli as cli

        root = Path(self._temp.name) / "cli-drive"
        files = build_bulk_tree(root, directories=3, files_per_directory=6)
        config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        config["scan"]["exclude_drive_letters"] = []
        config_path = Path(self._temp.name) / "cli-config.json"
        config_path.write_text(json.dumps(config), encoding="utf-8")
        fake_volume = scanner.VolumeIdentity(
            root=str(root), serial="FAKE-CLI", label="Mock CLI"
        )
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.object(scanner, "resolve_volume", lambda _path: fake_volume):
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = cli.main(
                    [
                        "scan",
                        "--config",
                        str(config_path),
                        "--db",
                        str(self.db_path),
                        "--roots",
                        str(root),
                    ]
                )
        self.assertEqual(code, 0, stderr.getvalue())
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["status"], "completed")
        self.assertEqual(payload["files_scanned"], len(files))
        progress_output = stderr.getvalue()
        self.assertIn("scan progress:", progress_output)
        for token in ("files=", "bytes=", "skipped=", "errors=", "eta="):
            self.assertIn(token, progress_output)

        quiet_out = io.StringIO()
        quiet_err = io.StringIO()
        with mock.patch.object(scanner, "resolve_volume", lambda _path: fake_volume):
            with contextlib.redirect_stdout(quiet_out), contextlib.redirect_stderr(
                quiet_err
            ):
                quiet_code = cli.main(
                    [
                        "scan",
                        "--no-progress",
                        "--fresh",
                        "--config",
                        str(config_path),
                        "--db",
                        str(self.db_path),
                        "--roots",
                        str(root),
                    ]
                )
        self.assertEqual(quiet_code, 0, quiet_err.getvalue())
        self.assertEqual(quiet_err.getvalue(), "")


class ContentIdentityTests(DatabaseTestCase):
    def bind_pending_decision(
        self,
        file_id: int,
        *,
        verdict: str = "quarantine",
        status: str = "pending",
        source: str = "operator",
        reason: str = "operator approved",
    ) -> tuple[int, str]:
        row = self.connection.execute(
            "SELECT * FROM files WHERE file_id = ?", (int(file_id),)
        ).fetchone()
        self.assertIsNotNone(row)
        generation, snapshot = identity.decision_binding(row)
        now = schema.utc_now_iso()
        self.connection.execute(
            "INSERT INTO triage_decisions ("
            "file_id, verdict, confidence, category, reason, decision_source, "
            "status, created_at, updated_at, target_type, "
            "source_content_generation, source_content_identity"
            ") VALUES (?, ?, 1.0, 'stale', ?, ?, ?, ?, ?, 'file', ?, ?)",
            (
                int(file_id),
                verdict,
                reason,
                source,
                status,
                now,
                now,
                generation,
                snapshot,
            ),
        )
        self.connection.commit()
        return generation, snapshot

    def decision_for(self, file_id: int) -> sqlite3.Row:
        row = self.connection.execute(
            "SELECT * FROM triage_decisions WHERE file_id = ?", (int(file_id),)
        ).fetchone()
        self.assertIsNotNone(row, f"missing decision for file_id {file_id}")
        return row

    def test_changed_file_bumps_generation_and_invalidates_pending_approval(
        self,
    ) -> None:
        with synthetic_drives() as fixtures:
            inventory = self.fixture_scanner(fixtures)
            roots = [fixtures.c_mock, fixtures.d_mock, fixtures.e_mock]
            first = inventory.scan(roots)
            row = self.file_row("stale-notes.txt")
            file_id = int(row["file_id"])
            self.assertEqual(row["content_generation"], 1)
            snapshot = self.bind_pending_decision(file_id)[1]

            fixtures.stale_file.write_text(
                "replacement notes content\n", encoding="utf-8", newline="\n"
            )
            future = fixtures.stale_file.stat().st_mtime + 120
            os.utime(fixtures.stale_file, (future, future))

            second = inventory.scan(roots)
            self.assertEqual(second.updated, 1)
            self.assertEqual(second.unchanged, first.files_scanned - 1)

            updated = self.file_row("stale-notes.txt")
            self.assertEqual(updated["content_generation"], 2)
            decision = self.decision_for(file_id)
            self.assertEqual(decision["verdict"], "review")
            self.assertEqual(decision["confidence"], 0.0)
            self.assertEqual(decision["status"], "pending")
            self.assertEqual(decision["decision_source"], "operator")
            self.assertIn("operator approved", decision["reason"])
            self.assertIn("invalidated: file content changed", decision["reason"])
            # The stale binding is retained as audit evidence, not re-bound.
            self.assertEqual(decision["source_content_generation"], 1)
            self.assertEqual(decision["source_content_identity"], snapshot)

    def test_invalidation_leaves_non_pending_decisions_untouched(self) -> None:
        with synthetic_drives() as fixtures:
            inventory = self.fixture_scanner(fixtures)
            roots = [fixtures.c_mock, fixtures.d_mock, fixtures.e_mock]
            inventory.scan(roots)
            row = self.file_row("stale-notes.txt")
            self.bind_pending_decision(
                int(row["file_id"]),
                verdict="quarantine",
                status="applied",
                reason="already applied",
            )

            fixtures.stale_file.write_text("changed after apply\n", encoding="utf-8")
            future = fixtures.stale_file.stat().st_mtime + 120
            os.utime(fixtures.stale_file, (future, future))
            inventory.scan(roots)

            self.assertEqual(self.file_row("stale-notes.txt")["content_generation"], 2)
            decision = self.decision_for(int(row["file_id"]))
            self.assertEqual(decision["verdict"], "quarantine")
            self.assertEqual(decision["status"], "applied")
            self.assertEqual(decision["reason"], "already applied")

    def test_unchanged_rescan_preserves_generation_and_pending_approval(self) -> None:
        with synthetic_drives() as fixtures:
            inventory = self.fixture_scanner(fixtures)
            roots = [fixtures.c_mock, fixtures.d_mock, fixtures.e_mock]
            first = inventory.scan(roots)
            row = self.file_row("README.md")
            file_id = int(row["file_id"])
            generation, snapshot = self.bind_pending_decision(file_id)
            decision_before = self.decision_for(file_id)

            second = inventory.scan(roots)
            self.assertEqual(second.updated, 0)
            self.assertEqual(second.unchanged, first.files_scanned)

            unchanged = self.file_row("README.md")
            self.assertEqual(unchanged["content_generation"], generation)
            self.assertEqual(unchanged["scan_run_id"], first.run_id)
            decision = self.decision_for(file_id)
            self.assertEqual(decision["verdict"], "quarantine")
            self.assertEqual(decision["confidence"], 1.0)
            self.assertEqual(decision["status"], "pending")
            self.assertEqual(decision["source_content_generation"], generation)
            self.assertEqual(decision["source_content_identity"], snapshot)
            self.assertEqual(decision["reason"], "operator approved")
            self.assertEqual(decision["updated_at"], decision_before["updated_at"])

    def test_replacement_after_missing_gets_new_generation_and_never_inherits_approval(
        self,
    ) -> None:
        with synthetic_drives() as fixtures:
            inventory = self.fixture_scanner(fixtures)
            roots = [fixtures.c_mock, fixtures.d_mock, fixtures.e_mock]
            inventory.scan(roots)
            target = (
                fixtures.c_mock
                / "Users"
                / "Me"
                / "Documents"
                / "active-project"
                / "main.py"
            )
            row = self.file_row("main.py")
            file_id = int(row["file_id"])
            self.assertEqual(row["content_generation"], 1)
            _, snapshot = self.bind_pending_decision(file_id)

            target.unlink()
            missing_scan = inventory.scan(roots)
            self.assertEqual(missing_scan.missing_marked, 1)
            missing_row = self.file_row("main.py")
            self.assertEqual(missing_row["status"], "missing")
            self.assertEqual(missing_row["content_generation"], 2)
            decision = self.decision_for(file_id)
            self.assertEqual(decision["verdict"], "review")
            self.assertEqual(decision["source_content_generation"], 1)
            self.assertEqual(decision["source_content_identity"], snapshot)

            target.write_text("replacement main content\n", encoding="utf-8")
            reappeared = inventory.scan(roots)
            self.assertEqual(reappeared.updated, 1)
            replacement = self.file_row("main.py")
            self.assertEqual(replacement["status"], "active")
            self.assertEqual(replacement["content_generation"], 3)
            self.assertEqual(replacement["file_id"], file_id)
            decision = self.decision_for(file_id)
            self.assertEqual(decision["verdict"], "review")
            self.assertEqual(decision["status"], "pending")
            self.assertEqual(decision["source_content_generation"], 1)
            self.assertEqual(decision["source_content_identity"], snapshot)


class _MappedPosixProfile:
    """A synthetic POSIX profile with one mounted filesystem per root (R1d).

    ``mounts`` maps a root to the ``(fs_root, serial)`` its mount exposes, so a
    test can remount one path with a different filesystem root, or expose one
    file through two bind mounts.  ``nested`` records mount points below a root.
    ``flip_serial_after`` changes the serial reported from that ``begin_root``
    call on, which models a mount that moves between traversal and reconciliation.
    """

    kind = "posix"

    def __init__(
        self,
        mounts: dict[str, tuple[str, str]],
        *,
        nested: dict[str, tuple[str, ...]] | None = None,
        flip_serial_after: int | None = None,
    ) -> None:
        self.mounts = {
            os.path.abspath(root): (fs_root, serial)
            for root, (fs_root, serial) in mounts.items()
        }
        self.mount_ids = {
            root: index + 1 for index, root in enumerate(self.mounts)
        }
        self.nested = {
            os.path.abspath(root): tuple(
                os.path.abspath(point) for point in points
            )
            for root, points in (nested or {}).items()
        }
        self.flip_serial_after = flip_serial_after
        self.begin_root_calls = 0

    def _mount_for(self, path: str | os.PathLike[str]) -> str:
        absolute = os.path.abspath(os.fspath(path))
        for root in self.mounts:
            if absolute == root or absolute.startswith(root + os.sep):
                return root
        raise triage_platform.MountIdentityUnknown("no fixture mount covers the path")

    def begin_root(self, root: str) -> triage_platform.RootScope:
        absolute = os.path.abspath(os.fspath(root))
        if absolute not in self.mounts:
            raise triage_platform.MountIdentityUnknown("no fixture mount for the root")
        self.begin_root_calls += 1
        fs_root, serial = self.mounts[absolute]
        if (
            self.flip_serial_after is not None
            and self.begin_root_calls > self.flip_serial_after
        ):
            serial = f"{serial}-moved"
        return triage_platform.RootScope(
            root=absolute,
            mount_point=absolute,
            mount_id=self.mount_ids[absolute],
            device=int(os.stat(absolute).st_dev),
            nested_mounts=tuple(
                triage_platform.MountRecord(
                    mount_id=100 + index,
                    parent_id=1,
                    major=0,
                    minor=100 + index,
                    fs_root="/",
                    mount_point=point,
                    options="rw",
                    fs_type="fake",
                    source="/dev/fake-nested",
                )
                for index, point in enumerate(self.nested.get(absolute, ()))
            ),
            serial=serial,
            kind="posix",
            fs_root=fs_root,
        )

    def volume_identity(
        self, path: str | os.PathLike[str]
    ) -> triage_platform.VolumeIdentity:
        root = self._mount_for(path)
        _fs_root, serial = self.mounts[root]
        return triage_platform.VolumeIdentity(root, serial, "Mapped", "fs-uuid")

    def check_entry(
        self,
        scope: triage_platform.RootScope,
        path: str,
        stat_result: object | None = None,
    ) -> triage_platform.MountCheck:
        absolute = os.path.abspath(os.fspath(path))
        for points in self.nested.values():
            for point in points:
                if absolute == point or absolute.startswith(point + os.sep):
                    return triage_platform.MountCheck(
                        False, "nested mount point", point
                    )
        device = getattr(stat_result, "st_dev", None)
        if device is not None and int(device) != int(scope.device or 0):
            return triage_platform.MountCheck(False, "device mismatch", scope.mount_point)
        return triage_platform.MountCheck(True, "")


@unittest.skipUnless(
    triage_platform.platform_kind() == triage_platform.PLATFORM_POSIX,
    "POSIX host only: filesystem-relative identity needs POSIX paths; run in WSL",
)
class ScannerRebindReconciliationTest(DatabaseTestCase):
    """M2 R1d: a rebound path inherits nothing, and history gates reconciliation.

    Of the nine behaviour tests added with R1d, seven fail on ``fa28258``: a rebind
    kept its hashes and approval, and a row was marked ``missing`` whenever its
    mount identity could not be proven.  Two are safe-direction guards that pass on
    both sides by design.  The two fault-injection tests added in the R1d
    remediation fail on ``89cea3f`` (the partial reset committed) and pass only with
    the chunk rollback.
    """

    def make_root(self, name: str) -> Path:
        root = Path(self._temp.name) / name
        root.mkdir()
        return root

    def entry_for(self, run_id: int) -> dict:
        row = self.rows(
            "SELECT roots_json FROM scan_runs WHERE run_id = ?", (run_id,)
        )[0]
        return json.loads(row["roots_json"])[0]

    def set_root_entry(self, run_id: int, **changes: object) -> None:
        row = self.rows(
            "SELECT roots_json FROM scan_runs WHERE run_id = ?", (run_id,)
        )[0]
        entries = json.loads(row["roots_json"])
        for key, value in changes.items():
            if value is None:
                entries[0].pop(key, None)
            else:
                entries[0][key] = value
        self.connection.execute(
            "UPDATE scan_runs SET roots_json = ? WHERE run_id = ?",
            (json.dumps(entries), run_id),
        )
        self.connection.commit()

    def set_decision(self, file_id: int, *, source: str, status: str) -> None:
        now = "2026-01-01T00:00:00.000000Z"
        self.connection.execute(
            "INSERT INTO triage_decisions ("
            "file_id, group_id, verdict, confidence, category, reason, "
            "decision_source, status, created_at, updated_at, target_type, "
            "source_content_generation, source_content_identity) "
            "VALUES (?, NULL, 'quarantine', 0.95, 'legacy', 'operator approved', "
            "?, ?, ?, ?, 'file', 1, '{\"content_generation\": 1}')",
            (file_id, source, status, now, now),
        )
        self.connection.commit()

    def decision_for(self, file_id: int) -> sqlite3.Row:
        rows = self.rows(
            "SELECT * FROM triage_decisions WHERE file_id = ?", (file_id,)
        )
        self.assertTrue(rows, "no decision for the file")
        return rows[0]

    def file_state(self) -> dict[str, tuple[int, str, str, int, str]]:
        """The identity columns a rebind owns, keyed by absolute path."""

        return {
            str(row["abs_path"]): (
                int(row["file_id"]),
                str(row["path_key"]),
                str(row["rel_path_key"]),
                int(row["scan_run_id"]),
                str(row["status"]),
            )
            for row in self.rows("SELECT * FROM files")
        }

    def fail_decision_update(self, file_id: int) -> None:
        """Make every decision update for one row raise, as a constraint would.

        ``RAISE(ABORT)`` fails the statement exactly like a violated constraint and
        leaves the surrounding ``scan_chunk`` savepoint intact, so the scanner's own
        rollback path is what gets exercised.
        """

        self.connection.execute(
            "CREATE TRIGGER fail_decision_update BEFORE UPDATE ON triage_decisions "
            f"WHEN OLD.file_id = {int(file_id)} "
            "BEGIN SELECT RAISE(ABORT, 'injected decision failure'); END"
        )
        self.connection.commit()

    def test_a_rebound_path_clears_hashes_and_resets_every_decision(self) -> None:
        root = self.make_root("rebind")
        sources = ("rule", "llm", "operator")
        statuses = ("pending", "applied", "blocked_by_guardrail", "dismissed")
        names = []
        for source in sources:
            for status in statuses:
                name = f"{source}-{status}.txt"
                (root / name).write_text(f"{name}\n", encoding="utf-8")
                names.append((name, source, status))
        first = scanner.InventoryScanner(
            self.connection,
            profile=_MappedPosixProfile({str(root): ("/a", "UUID-REBIND")}),
        ).scan([root])
        self.assertEqual(first.inserted, len(names))
        for name, source, status in names:
            self.set_decision(
                int(self.file_row(name)["file_id"]), source=source, status=status
            )
        # Identical size and mtime are kept on purpose: only the identity differs.
        self.connection.execute(
            "UPDATE files SET partial_hash = 'partial', full_hash = 'full'"
        )
        self.connection.commit()

        second = scanner.InventoryScanner(
            self.connection,
            profile=_MappedPosixProfile({str(root): ("/c", "UUID-REBIND")}),
        ).scan([root])

        self.assertEqual(second.inserted, 0)
        self.assertEqual(second.updated, len(names))
        self.assertEqual(second.unchanged, 0)
        for name, _source, _status in names:
            row = self.file_row(name)
            self.assertEqual(row["rel_path_key"], f"c/{name}")
            self.assertEqual(row["rel_path"], name)
            self.assertEqual(row["content_generation"], 2)
            self.assertIsNone(row["partial_hash"])
            self.assertIsNone(row["full_hash"])
            self.assertEqual(row["scan_run_id"], second.run_id)
            decision = self.decision_for(int(row["file_id"]))
            self.assertEqual(decision["verdict"], "unassigned")
            self.assertEqual(decision["confidence"], 0.0)
            self.assertEqual(decision["status"], "pending")
            self.assertEqual(decision["decision_source"], "rule")
            self.assertIsNone(decision["category"])
            self.assertIsNone(decision["group_id"])
            self.assertIsNone(decision["target_type"])
            self.assertIsNone(decision["source_content_generation"])
            self.assertIsNone(decision["source_content_identity"])
            self.assertEqual(
                decision["reason"],
                "operator approved | invalidated: path now refers to a different "
                "file; re-triage required",
            )

        # Reset to ``rule`` means the rule engine may re-triage, not skip it.
        stats = rules.apply_rules(self.connection, settings=rules.RuleSettings())
        self.assertEqual(stats.skipped_existing, 0)

    def test_the_same_file_through_a_new_mount_keeps_its_hashes(self) -> None:
        mount_a = self.make_root("bind-one")
        mount_b = self.make_root("bind-two")
        stamp = 1_700_000_000
        for mount in (mount_a, mount_b):
            target = mount / "report.txt"
            if mount is mount_a:
                target.write_text("report\n", encoding="utf-8")
                os.utime(target, (stamp, stamp))
            else:
                os.link(mount_a / "report.txt", target)
        first = scanner.InventoryScanner(
            self.connection,
            profile=_MappedPosixProfile({str(mount_a): ("/", "UUID-ONE")}),
        ).scan([mount_a])
        file_id = int(self.file_row("report.txt")["file_id"])
        self.connection.execute(
            "UPDATE files SET partial_hash = 'partial', full_hash = 'full'"
        )
        self.connection.commit()

        second = scanner.InventoryScanner(
            self.connection,
            profile=_MappedPosixProfile({str(mount_b): ("/", "UUID-ONE")}),
        ).scan([mount_b])

        self.assertEqual(second.inserted, 0)
        self.assertEqual(second.updated, 1)
        self.assertEqual(len(self.rows("SELECT * FROM files")), 1)
        row = self.file_row("report.txt")
        self.assertEqual(row["file_id"], file_id)
        self.assertEqual(row["abs_path"], str(mount_b / "report.txt"))
        self.assertEqual(row["rel_path_key"], "report.txt")
        self.assertEqual(row["partial_hash"], "partial")
        self.assertEqual(row["full_hash"], "full")
        self.assertNotEqual(first.run_id, second.run_id)

    def test_two_swapped_binds_reset_both_rows_and_skip_reconciliation(self) -> None:
        mount_a = self.make_root("swap-a")
        mount_b = self.make_root("swap-b")
        control = self.make_root("swap-control")
        for mount in (mount_a, mount_b):
            (mount / "report.txt").write_text(f"{mount.name}\n", encoding="utf-8")
        gone = mount_a / "gone.txt"
        gone.write_text("gone\n", encoding="utf-8")
        control_gone = control / "control-gone.txt"
        control_gone.write_text("control\n", encoding="utf-8")
        first = scanner.InventoryScanner(
            self.connection,
            profile=_MappedPosixProfile(
                {
                    str(mount_a): ("/a", "UUID-SWAP"),
                    str(mount_b): ("/b", "UUID-SWAP"),
                    # An unaffected third root: same binding in both passes, with its
                    # own deleted file behind a fully annotated history.
                    str(control): ("/c", "UUID-CONTROL"),
                }
            ),
        ).scan([mount_a, mount_b, control])
        self.assertEqual(first.inserted, 4)
        before = self.file_state()
        first_id = before[str(mount_a / "report.txt")][0]
        second_id = before[str(mount_b / "report.txt")][0]
        self.set_decision(first_id, source="operator", status="applied")
        self.set_decision(second_id, source="llm", status="dismissed")
        self.connection.execute(
            "UPDATE files SET partial_hash = 'partial', full_hash = 'full'"
        )
        self.connection.commit()
        gone.unlink()
        control_gone.unlink()

        swapped = scanner.InventoryScanner(
            self.connection,
            profile=_MappedPosixProfile(
                {
                    str(mount_a): ("/b", "UUID-SWAP"),
                    str(mount_b): ("/a", "UUID-SWAP"),
                    str(control): ("/c", "UUID-CONTROL"),
                }
            ),
        ).scan([mount_a, mount_b, control])

        self.assertEqual(swapped.errors, 2)
        self.assertEqual(swapped.updated, 0)
        self.assertEqual(swapped.inserted, 0)
        self.assertEqual(swapped.missing_marked, 0)
        # The control root kept its binding and `control-gone.txt` carries a fully
        # annotated history, so only the run-wide error suppression keeps that row
        # active.  The settled pass at the end proves the proof chain otherwise holds.
        self.assertEqual(self.file_row("control-gone.txt")["status"], "active")
        after = self.file_state()
        self.assertEqual(after, before)
        self.assertEqual(self.file_row("gone.txt")["status"], "active")
        roots_json = self.rows(
            "SELECT roots_json FROM scan_runs WHERE run_id = ?", (first.run_id,)
        )[0]["roots_json"]
        for row in self.rows("SELECT abs_path, rel_path, rel_path_key FROM files"):
            self.assertEqual(
                scan_identity.historical_rel_key(
                    roots_json, str(row["abs_path"]), str(row["rel_path"])
                ),
                row["rel_path_key"],
            )
        for file_id in (first_id, second_id):
            row = self.rows(
                "SELECT content_generation, partial_hash, full_hash FROM files "
                "WHERE file_id = ?",
                (file_id,),
            )[0]
            self.assertGreaterEqual(row["content_generation"], 2)
            self.assertIsNone(row["partial_hash"])
            self.assertIsNone(row["full_hash"])
            decision = self.decision_for(file_id)
            self.assertEqual(decision["verdict"], "unassigned")
            self.assertEqual(decision["status"], "pending")
            self.assertEqual(decision["decision_source"], "rule")
            self.assertIsNone(decision["source_content_identity"])

        # Same tree with no swap: the run error is gone, the control root's proof
        # holds, and reconciliation marks both deleted files missing.  This is what
        # the active control row above is measuring: suppression, not a broken proof.
        settled = scanner.InventoryScanner(
            self.connection,
            profile=_MappedPosixProfile(
                {
                    str(mount_a): ("/a", "UUID-SWAP"),
                    str(mount_b): ("/b", "UUID-SWAP"),
                    str(control): ("/c", "UUID-CONTROL"),
                }
            ),
        ).scan([mount_a, mount_b, control])
        self.assertEqual(settled.errors, 0)
        self.assertEqual(settled.missing_marked, 2)
        for name in ("gone.txt", "control-gone.txt"):
            self.assertEqual(self.file_row(name)["status"], "missing")

    def test_a_failed_rebind_reset_rolls_the_inventory_back(self) -> None:
        root = self.make_root("rebind-fault")
        (root / "report.txt").write_text("report\n", encoding="utf-8")
        first = scanner.InventoryScanner(
            self.connection,
            profile=_MappedPosixProfile({str(root): ("/a", "UUID-FAULT")}),
        ).scan([root])
        file_id = int(self.file_row("report.txt")["file_id"])
        self.set_decision(file_id, source="operator", status="applied")
        self.connection.execute(
            "UPDATE files SET partial_hash = 'partial', full_hash = 'full'"
        )
        self.connection.commit()
        self.fail_decision_update(file_id)

        with self.assertRaises(sqlite3.IntegrityError):
            scanner.InventoryScanner(
                self.connection,
                profile=_MappedPosixProfile({str(root): ("/c", "UUID-FAULT")}),
            ).scan([root])

        # The rebind's file UPDATE landed before the decision reset failed; the
        # chunk savepoint must take it back with the decision.
        row = self.file_row("report.txt")
        self.assertEqual(row["rel_path_key"], "a/report.txt")
        self.assertEqual(row["content_generation"], 1)
        self.assertEqual(row["partial_hash"], "partial")
        self.assertEqual(row["full_hash"], "full")
        self.assertEqual(row["scan_run_id"], first.run_id)
        decision = self.decision_for(file_id)
        self.assertEqual(decision["verdict"], "quarantine")
        self.assertEqual(decision["status"], "applied")
        self.assertEqual(decision["decision_source"], "operator")
        self.assertEqual(
            self.rows("SELECT status FROM scan_runs ORDER BY run_id")[-1]["status"],
            "failed",
        )

    def test_a_failed_swap_reset_rolls_both_rows_back(self) -> None:
        mount_a = self.make_root("swap-fault-a")
        mount_b = self.make_root("swap-fault-b")
        for mount in (mount_a, mount_b):
            (mount / "report.txt").write_text(f"{mount.name}\n", encoding="utf-8")
        first = scanner.InventoryScanner(
            self.connection,
            profile=_MappedPosixProfile(
                {
                    str(mount_a): ("/a", "UUID-FAULT"),
                    str(mount_b): ("/b", "UUID-FAULT"),
                }
            ),
        ).scan([mount_a, mount_b])
        first_id = int(
            self.rows(
                "SELECT file_id FROM files WHERE abs_path = ?",
                (str(mount_a / "report.txt"),),
            )[0]["file_id"]
        )
        second_id = int(
            self.rows(
                "SELECT file_id FROM files WHERE abs_path = ?",
                (str(mount_b / "report.txt"),),
            )[0]["file_id"]
        )
        self.assertLess(first_id, second_id)
        self.set_decision(first_id, source="operator", status="applied")
        self.set_decision(second_id, source="llm", status="dismissed")
        self.connection.execute(
            "UPDATE files SET partial_hash = 'partial', full_hash = 'full'"
        )
        self.connection.commit()
        # ``_reset_swapped_paths`` resets the lower id first, so the trigger fires
        # after one row is fully reset: the chunk must still roll both rows back.
        self.fail_decision_update(second_id)

        with self.assertRaises(sqlite3.IntegrityError):
            scanner.InventoryScanner(
                self.connection,
                profile=_MappedPosixProfile(
                    {
                        str(mount_a): ("/b", "UUID-FAULT"),
                        str(mount_b): ("/a", "UUID-FAULT"),
                    }
                ),
            ).scan([mount_a, mount_b])

        for file_id, source, status in (
            (first_id, "operator", "applied"),
            (second_id, "llm", "dismissed"),
        ):
            row = self.rows(
                "SELECT * FROM files WHERE file_id = ?", (file_id,)
            )[0]
            self.assertEqual(row["content_generation"], 1)
            self.assertEqual(row["partial_hash"], "partial")
            self.assertEqual(row["full_hash"], "full")
            self.assertEqual(row["scan_run_id"], first.run_id)
            decision = self.decision_for(file_id)
            self.assertEqual(decision["verdict"], "quarantine")
            self.assertEqual(decision["status"], status)
            self.assertEqual(decision["decision_source"], source)
        self.assertEqual(
            self.rows("SELECT status FROM scan_runs ORDER BY run_id")[-1]["status"],
            "failed",
        )

    def test_a_mount_that_moves_before_reconciliation_never_marks_missing(
        self,
    ) -> None:
        root = self.make_root("moved-gate")
        target = root / "gone.txt"
        target.write_text("gone\n", encoding="utf-8")
        scanner.InventoryScanner(
            self.connection,
            profile=_MappedPosixProfile({str(root): ("/", "UUID-MOVED")}),
        ).scan([root])
        target.unlink()

        moved = scanner.InventoryScanner(
            self.connection,
            profile=_MappedPosixProfile(
                {str(root): ("/", "UUID-MOVED")}, flip_serial_after=2
            ),
        ).scan([root])

        self.assertEqual(moved.missing_marked, 0)
        self.assertEqual(self.file_row("gone.txt")["status"], "active")

    def test_a_row_below_a_new_nested_mount_never_marks_missing(self) -> None:
        root = self.make_root("nested-gate")
        sub = root / "sub"
        sub.mkdir()
        (sub / "deep.txt").write_text("deep\n", encoding="utf-8")
        scanner.InventoryScanner(
            self.connection,
            profile=_MappedPosixProfile({str(root): ("/", "UUID-NEST")}),
        ).scan([root])

        nested = scanner.InventoryScanner(
            self.connection,
            profile=_MappedPosixProfile(
                {str(root): ("/", "UUID-NEST")},
                nested={str(root): (str(sub),)},
            ),
        ).scan([root])

        self.assertGreaterEqual(nested.skipped_mount, 1)
        self.assertEqual(nested.missing_marked, 0)
        self.assertEqual(self.file_row("deep.txt")["status"], "active")

    def test_a_history_without_a_recorded_binding_never_marks_missing(self) -> None:
        root = self.make_root("legacy-history")
        target = root / "kept.txt"
        target.write_text("kept\n", encoding="utf-8")
        first = scanner.InventoryScanner(
            self.connection,
            profile=_MappedPosixProfile({str(root): ("/", "UUID-LEGACY")}),
        ).scan([root])
        self.set_root_entry(first.run_id, fs_root=None, nested_mounts=None)
        target.unlink()

        second = scanner.InventoryScanner(
            self.connection,
            profile=_MappedPosixProfile({str(root): ("/", "UUID-LEGACY")}),
        ).scan([root])

        self.assertEqual(second.missing_marked, 0)
        self.assertEqual(self.file_row("kept.txt")["status"], "active")

    def test_each_differing_binding_field_leaves_the_row_active(self) -> None:
        changes = {
            "volume_root": lambda root: {"volume_root": f"{root}-other"},
            "drive_serial": lambda root: {"drive_serial": "UUID-OTHER"},
            "fs_root": lambda root: {"fs_root": "/other"},
            "nested_mounts": lambda root: {
                "nested_mounts": [str(root / "phantom")]
            },
        }
        for index, (field, change) in enumerate(changes.items()):
            with self.subTest(field=field):
                root = self.make_root(f"unproven-{index}")
                target = root / f"kept-{index}.txt"
                target.write_text("kept\n", encoding="utf-8")
                first = scanner.InventoryScanner(
                    self.connection,
                    profile=_MappedPosixProfile({str(root): ("/", "UUID-FIELD")}),
                ).scan([root])
                self.set_root_entry(first.run_id, **change(root))
                target.unlink()

                second = scanner.InventoryScanner(
                    self.connection,
                    profile=_MappedPosixProfile({str(root): ("/", "UUID-FIELD")}),
                ).scan([root])

                self.assertEqual(second.missing_marked, 0)
                self.assertEqual(
                    self.file_row(f"kept-{index}.txt")["status"], "active"
                )

    def test_a_proven_history_marks_a_deleted_file_missing(self) -> None:
        root = self.make_root("proven-history")
        target = root / "kept.txt"
        target.write_text("kept\n", encoding="utf-8")
        scanner.InventoryScanner(
            self.connection,
            profile=_MappedPosixProfile({str(root): ("/", "UUID-PROVEN")}),
        ).scan([root])
        target.unlink()

        second = scanner.InventoryScanner(
            self.connection,
            profile=_MappedPosixProfile({str(root): ("/", "UUID-PROVEN")}),
        ).scan([root])

        self.assertEqual(second.missing_marked, 1)
        self.assertEqual(self.file_row("kept.txt")["status"], "missing")

    def test_an_unchanged_file_is_relinked_then_marked_missing(self) -> None:
        root = self.make_root("relink")
        target = root / "kept.txt"
        target.write_text("kept\n", encoding="utf-8")
        first = scanner.InventoryScanner(
            self.connection,
            profile=_MappedPosixProfile({str(root): ("/", "UUID-RELINK")}),
        ).scan([root])
        file_id = int(self.file_row("kept.txt")["file_id"])
        self.set_decision(file_id, source="operator", status="applied")
        self.set_root_entry(first.run_id, fs_root=None, nested_mounts=None)

        second = scanner.InventoryScanner(
            self.connection,
            profile=_MappedPosixProfile({str(root): ("/", "UUID-RELINK")}),
        ).scan([root])

        self.assertEqual(second.unchanged, 1)
        self.assertEqual(second.updated, 0)
        row = self.file_row("kept.txt")
        self.assertEqual(row["scan_run_id"], second.run_id)
        self.assertEqual(row["content_generation"], 1)
        self.assertEqual(self.decision_for(file_id)["status"], "applied")

        target.unlink()
        third = scanner.InventoryScanner(
            self.connection,
            profile=_MappedPosixProfile({str(root): ("/", "UUID-RELINK")}),
        ).scan([root])

        self.assertEqual(third.missing_marked, 1)
        self.assertEqual(self.file_row("kept.txt")["status"], "missing")


class GuardrailConsumerIntegrationTests(DatabaseTestCase):
    def test_custom_policy_and_floor_are_blocked_at_scanner_boundary(self) -> None:
        with synthetic_drives() as fixtures:
            custom = fixtures.c_mock / "CustomKeep"
            self.assertTrue(
                (fixtures.c_mock / "Users" / "Me" / "Downloads").is_dir()
            )
            custom.mkdir(parents=True, exist_ok=True)
            (custom / "blocked.txt").write_text("blocked\n", encoding="utf-8")

            config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            config["scan"]["extra_deny"] = [str(custom)]
            config["scan"]["exclude_drive_letters"] = []
            config["deny_list"]["components"].append("CustomProtected")
            guardrails.validate_config(config)
            settings = scanner.settings_from_config(config)
            self.assertIsNotNone(settings.policy)

            inventory = self.fixture_inventory(
                {str(fixtures.c_mock): "FAKE-C"}, settings=settings
            )
            stats = inventory.scan([fixtures.c_mock])
            filenames = {
                row["filename"] for row in self.rows("SELECT filename FROM files")
            }

            self.assertNotIn("blocked.txt", filenames)
            self.assertNotIn("config", filenames)  # .git/config hard floor
            self.assertNotIn(".env", filenames)  # secret-bearing hard floor
            self.assertIn("README.md", filenames)
            self.assertGreaterEqual(stats.skipped_protected, 2)

            blocked_root_stats = self.fixture_inventory(
                {str(fixtures.c_mock): "FAKE-C"}, settings=settings
            ).scan([custom])
            self.assertEqual(blocked_root_stats.skipped_roots, 1)
            self.assertEqual(blocked_root_stats.files_scanned, 0)

    def test_ancestor_junction_above_scan_root_is_refused_before_traversal(self) -> None:
        case = Path(self._temp.name) / "ancestor-junction"
        nested = case / "real" / "nested"
        nested.mkdir(parents=True)
        (nested / "note.txt").write_text("synthetic\n", encoding="utf-8")
        link = create_junction(case / "linked", case / "real")
        if link is None:
            self.skipTest("host could not create a junction")
        self.addCleanup(remove_junction, link)

        inventory = scanner.InventoryScanner(
            self.connection,
            volume_resolver=resolver_for({str(case): "FAKE-J"}),
        )
        with mock.patch.object(
            scanner.os, "scandir", side_effect=AssertionError("must not traverse")
        ):
            stats = inventory.scan([link / "nested"])

        self.assertEqual(stats.skipped_roots, 1)
        self.assertEqual(stats.files_scanned, 0)
        self.assertEqual(self.rows("SELECT * FROM files"), [])


class ConfigAndVolumeTests(DatabaseTestCase):
    def test_settings_load_through_infisical_validating_loader(self) -> None:
        config_path = Path(self._temp.name) / "triage.config.json"
        config_path.write_text(
            CONFIG_PATH.read_text(encoding="utf-8"), encoding="utf-8"
        )
        config = guardrails.load_config(config_path)
        settings = scanner.load_scan_settings(config_path)

        self.assertEqual(config["secrets"]["provider"], "infisical")
        self.assertTrue(config["secrets"]["forbid_dotenv"])
        self.assertEqual(config["scan"]["roots"], [])
        self.assertEqual(settings.roots, ())
        self.assertIn("C", settings.exclude_drive_letters)
        self.assertTrue(settings.count_hardlinks_once)
        self.assertEqual(settings.database_path, ".runtime/triage.sqlite3")
        self.assertEqual(settings.checkpoint_batch_size, 500)

        overlay_path = guardrails.local_overlay_path(config_path)
        overlay_path.write_text(
            json.dumps(
                {
                    "scan": {
                        "roots": [r"E:\Archive"],
                        "exclude_drive_letters": ["C", "Z"],
                    },
                    "drive_priority": [
                        {"pattern": r"E:\Archive", "rank": 10}
                    ],
                }
            ),
            encoding="utf-8",
        )
        overlaid_config = guardrails.load_config(config_path)
        overlaid_settings = scanner.load_scan_settings(config_path)
        self.assertEqual(overlaid_config["scan"]["roots"], [r"E:\Archive"])
        self.assertEqual(overlaid_settings.roots, (r"E:\Archive",))
        self.assertEqual(
            overlaid_settings.exclude_drive_letters, frozenset({"C", "Z"})
        )

    def test_configured_scan_refuses_to_guess_a_volume(self) -> None:
        config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        config["scan"]["roots"] = []
        empty_roots_config = Path(self._temp.name) / "empty-roots-config.json"
        empty_roots_config.write_text(json.dumps(config), encoding="utf-8")
        with self.assertRaises(ValueError):
            scanner.scan_configured(empty_roots_config)
        self.assertEqual(
            self.rows("SELECT COUNT(*) AS n FROM scan_runs")[0]["n"], 0
        )

    @unittest.skipUnless(os.name == "nt", "Windows volume API")
    def test_windows_volume_serial_resolution(self) -> None:
        identity = scanner.resolve_volume(REPO_ROOT)
        drive, _ = os.path.splitdrive(str(REPO_ROOT))
        self.assertEqual(identity.root.upper(), f"{drive}\\".upper())
        if identity.serial is not None:
            self.assertRegex(identity.serial, r"^[0-9A-F]{8}$")


class ForeignScannerPinTests(DatabaseTestCase):
    """Slice R1a2: a live scan never walks the host under another OS's rules."""

    def make_root(self, name: str) -> Path:
        root = Path(self._temp.name) / name
        root.mkdir()
        return root

    def rewind_to_resume(self, run_id: int, root: Path) -> None:
        """Turn a completed run back into a resumable one after traversal."""

        self.connection.execute(
            "UPDATE scan_checkpoints SET status = 'failed', phase = 'reconciling', "
            "scanned_roots_json = ?, finished_at = NULL WHERE run_id = ?",
            (json.dumps([str(root)]), run_id),
        )
        self.connection.execute(
            "UPDATE scan_runs SET status = 'failed', finished_at = NULL "
            "WHERE run_id = ?",
            (run_id,),
        )
        self.connection.commit()

    def snapshot(self) -> tuple:
        """Byte-level view of the tables a refused scan must not touch."""

        return (
            [tuple(row) for row in self.rows("SELECT * FROM scan_runs ORDER BY run_id")],
            [
                tuple(row)
                for row in self.rows(
                    "SELECT * FROM scan_checkpoints ORDER BY run_id"
                )
            ],
            [tuple(row) for row in self.rows("SELECT * FROM files ORDER BY file_id")],
        )

    def assert_refused(self, inventory: scanner.InventoryScanner, root: Path) -> None:
        with (
            mock.patch.object(
                scanner.os, "scandir", side_effect=AssertionError("must not traverse")
            ),
            self.assertRaises(triage_platform.UnsupportedPlatform) as caught,
        ):
            inventory.scan([root])
        self.assertEqual(
            str(caught.exception),
            "foreign platform_kind not permitted for live filesystem operations",
        )

    def test_opposite_platform_kind_is_refused_before_any_io(self) -> None:
        root = self.make_root("foreign-kind")
        (root / "kept.txt").write_text("kept\n", encoding="utf-8")
        inventory = scanner.InventoryScanner(
            self.connection, platform_kind=foreign_platform_kind()
        )

        self.assert_refused(inventory, root)
        self.assertEqual(self.rows("SELECT * FROM scan_runs"), [])
        self.assertEqual(self.rows("SELECT * FROM files"), [])

    def test_opposite_profile_is_refused_before_any_io(self) -> None:
        root = self.make_root("foreign-profile")
        (root / "kept.txt").write_text("kept\n", encoding="utf-8")
        inventory = scanner.InventoryScanner(
            self.connection, profile=triage_platform.get_profile(foreign_platform_kind())
        )

        self.assert_refused(inventory, root)
        self.assertEqual(self.rows("SELECT * FROM scan_runs"), [])

    def test_existing_resumable_run_is_unchanged_by_a_refused_pin(self) -> None:
        root = self.make_root("resumable")
        (root / "kept.txt").write_text("kept\n", encoding="utf-8")
        host = triage_platform.platform_kind()
        completed = scanner.InventoryScanner(
            self.connection,
            platform_kind=host,
            volume_resolver=resolver_for({str(root): "FAKE-HOST"}),
        ).scan([root])
        self.rewind_to_resume(completed.run_id, root)
        before = self.snapshot()
        self.assertEqual(len(before[0]), 1)

        inventory = scanner.InventoryScanner(
            self.connection, platform_kind=foreign_platform_kind()
        )
        self.assert_refused(inventory, root)

        self.assertEqual(self.snapshot(), before)

    def test_host_pin_still_scans(self) -> None:
        root = self.make_root("host-pin")
        (root / "host.txt").write_text("host\n", encoding="utf-8")
        host = triage_platform.platform_kind()
        # A POSIX scan resolves the real mount identity itself, so a synthetic
        # serial would contradict the binding and make the root unknown (R1c
        # rule 2); only Windows keeps the fake serial for determinism.
        overrides: dict[str, object] = (
            {}
            if host == triage_platform.PLATFORM_POSIX
            else {"volume_resolver": resolver_for({str(root): "FAKE-HOST"})}
        )
        stats = scanner.InventoryScanner(
            self.connection, platform_kind=host, **overrides
        ).scan([root])

        self.assertEqual(stats.status, "completed")
        self.assertEqual(stats.files_scanned, 1)
        self.assertEqual(
            {row["filename"] for row in self.rows("SELECT filename FROM files")},
            {"host.txt"},
        )

    def test_synthetic_profile_still_scans(self) -> None:
        root = self.make_root("synthetic-profile")
        (root / "synthetic.txt").write_text("synthetic\n", encoding="utf-8")

        stats = scanner.InventoryScanner(
            self.connection, profile=FakePosixProfile(root)
        ).scan([root])

        self.assertEqual(stats.status, "completed")
        self.assertEqual(
            {row["filename"] for row in self.rows("SELECT filename FROM files")},
            {"synthetic.txt"},
        )

    def test_injected_adapters_do_not_make_a_foreign_linux_profile_legal(self) -> None:
        adapters = triage_platform.LinuxAdapters(
            stat=os.stat,
            lstat=os.lstat,
            access=os.access,
            scandir=os.scandir,
            read_text=lambda *_args, **_kwargs: "",
            by_uuid_dir="/dev/disk/by-uuid",
            by_label_dir="/dev/disk/by-label",
        )
        inventory = scanner.InventoryScanner(
            self.connection, profile=triage_platform.LinuxProfile(adapters)
        )
        root = self.make_root("adapter-pin")

        if triage_platform.platform_kind() == triage_platform.PLATFORM_POSIX:
            # A POSIX host may walk its own filesystem with its own seams.
            inventory._require_live_host()
        else:
            self.assert_refused(inventory, root)
            self.assertEqual(self.rows("SELECT * FROM scan_runs"), [])

    def test_no_product_module_passes_a_profile_keyword(self) -> None:
        offenders: list[str] = []
        for path in sorted(REPO_ROOT.glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and any(
                    keyword.arg == "profile" for keyword in node.keywords
                ):
                    offenders.append(f"{path.name}:{node.lineno}")

        self.assertEqual(offenders, [])


def foreign_platform_kind() -> str:
    """The shipped platform kind this host is *not*."""

    if triage_platform.platform_kind() == triage_platform.PLATFORM_WINDOWS:
        return triage_platform.PLATFORM_POSIX
    return triage_platform.PLATFORM_WINDOWS


class ScannerHelperExtractionTest(DatabaseTestCase):
    """R1c follow-up: the mount/chunk helpers have exactly one owner.

    The helpers moved to :mod:`triage_scanner_mounts`; the four policy hooks that
    a test overrides or patches (``_mount_gate_enabled``, ``_real_mount_table``,
    ``_live_points``, ``_points_unstable``) must stay on the scanner, because a
    free function cannot be reached by ``mock.patch.object`` or a subclass.
    """

    MOVED = (
        "_prepare_roots",
        "_root_entry",
        "_start_binding",
        "_binding_volume",
        "_safe_volume",
        "_resume_bindings",
        "_validated_resume_volumes",
        "_recorded_binding_matches",
        "_entries_match_roots",
        "_allows_mount_entry",
        "_abandon_unstable_root",
        "_skipped_subtree",
        "_roll_back_chunk",
        "_at_or_below",
        "_dedupe_roots",
        "_binding_entry_fields",
        "_stored_device_matches",
        "_snapshot_counters",
        "_restore_counters",
    )
    SEAMS = ("_mount_gate_enabled", "_real_mount_table", "_live_points", "_points_unstable")
    #: R1d's stored-binding helpers: the same one-owner rule applies to them.
    R1D = (
        "_same_identity",
        "_entry_rel_path_key",
        "_run_roots",
        "_history_proves",
        "_relink",
        "_swapped_owner",
        "_reset_swapped_paths",
        "_proven_roots",
        "_missing_proof",
    )

    def test_each_moved_helper_has_one_owner(self) -> None:
        for name in (*self.MOVED, *self.R1D):
            self.assertNotIn(name, vars(scanner.InventoryScanner), name)
            self.assertTrue(callable(getattr(scanner_mounts, name)), name)

    def test_policy_seams_stay_on_the_scanner(self) -> None:
        for name in self.SEAMS:
            self.assertIn(name, vars(scanner.InventoryScanner), name)
            self.assertFalse(hasattr(scanner_mounts, name), name)

    def test_public_names_are_the_same_objects(self) -> None:
        self.assertIs(scanner.ScanResumeError, scanner_mounts.ScanResumeError)
        self.assertIs(scanner.VolumeIdentity, scanner_mounts.VolumeIdentity)
        self.assertIs(scanner._NO_VOLUME, scanner_mounts._NO_VOLUME)

    def test_mount_module_imports_no_scanner_state_at_run_time(self) -> None:
        # A run-time import of ``triage_scanner`` would be circular; only the
        # annotation-only import under ``TYPE_CHECKING`` may exist.
        self.assertNotIn("triage_scanner", vars(scanner_mounts))
        self.assertNotIn("ScanStats", vars(scanner_mounts))

    def test_both_modules_stay_within_their_line_bounds(self) -> None:
        scanner_lines = len(Path(scanner.__file__).read_text(encoding="utf-8").splitlines())
        module_lines = len(
            Path(scanner_mounts.__file__).read_text(encoding="utf-8").splitlines()
        )
        self.assertLessEqual(scanner_lines, 1909)
        self.assertLess(module_lines, 800)


if __name__ == "__main__":
    unittest.main()

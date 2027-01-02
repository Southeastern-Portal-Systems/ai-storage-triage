"""Slice 4c: schema v5 rebuild, atomicity, backup and key enforcement.

Every case runs against a throwaway file or an in-memory database.  No real inventory is
opened, and nothing outside ``tempfile`` is migrated.
"""

from __future__ import annotations

import ast
import errno
import inspect
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import triage_platform
import triage_schema_v5 as v5

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_V4_PATH = REPO_ROOT / "tests" / "fixtures" / "schema_v4.sql"
MODULE_PATH = REPO_ROOT / "triage_schema_v5.py"
DDL_PATH = REPO_ROOT / "triage_schema_v5_ddl.py"
STAMP = "2026-01-01T00:00:00.000000Z"
WINDOWS_PATH = "D:\\Loose\\Extra.txt"
FILES = {
    "files": ("files", "triage_decisions", "quarantine_actions", "quarantine_journal",
              "duplicate_groups", "scan_runs", "llm_batches", "scan_checkpoints"),
}
BUDGETED = ("triage_schema_v5.py", "triage_schema_v5_ddl.py", "tests/test_schema.py",
            "tests/test_schema_migration.py", "triage_platform.py",
            "tests/test_platform.py", "tests/test_platform_linux.py")


class InjectedFailure(RuntimeError):
    """Raised by the failure hook to simulate a crash after one action."""


def _fail_at(index):
    def hook(count, label):
        if count == index:
            raise InjectedFailure(f"injected after action {count}: {label}")

    return hook


def _populate(connection):
    """One linked row in every table, so a rebuild can be shown not to lose any."""
    connection.execute(
        "INSERT INTO scan_runs (started_at, roots_json, status)"
        " VALUES (?, '[]', 'completed')", (STAMP,))
    for rel_path, abs_path, size in (
        ("Report.txt", "D:\\Loose\\Report.txt", 10),
        ("Other.bin", "D:\\Loose\\Other.bin", 20),
    ):
        connection.execute(
            "INSERT INTO files (drive_serial, drive_label, rel_path, abs_path, parent_dir,"
            " filename, ext, size_bytes, mtime_utc, ctime_utc, inode_id, nlink, scan_run_id)"
            " VALUES ('FAKE-D', 'D', ?, ?, 'D:\\Loose', ?, ?, ?, ?, ?, ?, 1, 1)",
            (rel_path, abs_path, rel_path, Path(rel_path).suffix, size, STAMP, STAMP, rel_path))
    connection.execute(
        "INSERT INTO duplicate_groups (full_hash, size_bytes, file_count, reclaimable_bytes,"
        " created_at, updated_at) VALUES (?, 10, 2, 10, ?, ?)", ("a" * 64, STAMP, STAMP))
    connection.execute(
        "INSERT INTO triage_decisions (file_id, group_id, verdict, confidence, decision_source,"
        " status, created_at, updated_at)"
        " VALUES (1, 1, 'quarantine', 0.95, 'rule', 'pending', ?, ?)", (STAMP, STAMP))
    connection.execute(
        "INSERT INTO quarantine_actions (batch_id, file_id, original_path, quarantine_path,"
        " size_bytes, decision_source, confidence, reason, status, moved_at)"
        " VALUES ('B1', 1, ?, ?, 10, 'operator', 1.0, 'fixture', 'quarantined', ?)",
        ("D:\\Loose\\Report.txt", "D:\\_QUARANTINE\\B1\\Report.txt", STAMP))
    connection.execute(
        "INSERT INTO quarantine_journal (action_id, batch_id, operation, phase, created_at,"
        " updated_at) VALUES (1, 'B1', 'move', 'moved', ?, ?)", (STAMP, STAMP))
    connection.execute(
        "INSERT INTO scan_checkpoints (run_id, created_at, updated_at) VALUES (1, ?, ?)",
        (STAMP, STAMP))
    connection.execute(
        "INSERT INTO llm_batches (prompt_hash, model, created_at) VALUES (?, 'model', ?)",
        ("b" * 64, STAMP))
    connection.commit()


def build_database(path, version=4, *, populate=True):
    """A v1/v2/v3/v4-shaped database: today's schema with the later additions removed."""
    connection = open_database(path)
    try:
        for statement in v5.split_sql_statements(SCHEMA_V4_PATH.read_text(encoding="utf-8")):
            connection.execute(statement)
        if populate:
            _populate(connection)
        if version < 4:
            for table in ("scan_checkpoints", "scan_queue", "scan_seen_paths", "scan_seen_inodes"):
                connection.execute(f"DROP TABLE {table}")
        if version < 3:
            connection.execute("ALTER TABLE files DROP COLUMN content_generation")
            for name in ("source_content_generation", "source_content_identity"):
                connection.execute(f"ALTER TABLE triage_decisions DROP COLUMN {name}")
        if version < 2:
            connection.execute("ALTER TABLE triage_decisions DROP COLUMN target_type")
            for name in ("sha256", "drive_root", "drive_serial", "quarantine_root",
                         "batch_rel_path"):
                connection.execute(f"ALTER TABLE quarantine_actions DROP COLUMN {name}")
            connection.execute("DROP TABLE quarantine_journal")
        connection.execute(
            "INSERT INTO schema_meta(key, value) VALUES ('schema_version', ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value", (str(version),))
        connection.execute(f"PRAGMA user_version = {version}")
        connection.commit()
    finally:
        connection.close()
    return Path(path)


def open_database(path, *, writable=True):
    connection = sqlite3.connect(str(path))
    connection.row_factory = sqlite3.Row
    if writable:
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("PRAGMA foreign_keys = ON")
    return connection


def dump(path):
    connection = sqlite3.connect(str(path))
    try:
        return "\n".join(connection.iterdump())
    finally:
        connection.close()


def one(connection, sql, params=()):
    return connection.execute(sql, params).fetchone()[0]


def rows(connection, sql, params=()):
    return [tuple(row) for row in connection.execute(sql, params)]


def describe(connection):
    tables = sorted(r[0] for r in connection.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table'"))
    shape = {"tables": set(tables), "columns": {}, "definitions": {}, "foreign_keys": {}}
    for table in tables:
        info = [tuple(row) for row in connection.execute(f"PRAGMA table_info({table})")]
        shape["columns"][table] = {row[1] for row in info}
        shape["definitions"][table] = {row[1]: (row[2], row[3], row[4], row[5]) for row in info}
        shape["foreign_keys"][table] = sorted(
            (row[2], row[3], row[4], row[6])
            for row in connection.execute(f"PRAGMA foreign_key_list({table})"))
    for kind, key in (("index", "indexes"), ("trigger", "triggers")):
        shape[key] = {r[0] for r in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = ?", (kind,))}
    return shape


def add_file(connection, run_id, rel_path, abs_path, kind):
    """Insert one keyed ``files`` row into a v5 database."""
    return int(connection.execute(
        "INSERT INTO files (rel_path, abs_path, parent_dir, filename, size_bytes, mtime_utc,"
        " ctime_utc, scan_run_id, path_key, rel_path_key)"
        " VALUES (?, ?, '.', ?, 1, ?, ?, ?, ?, ?)",
        (rel_path, abs_path, rel_path, STAMP, STAMP, run_id,
         v5.compute_path_key(abs_path, kind),
         v5.compute_rel_path_key(rel_path, kind))).lastrowid)


class SchemaCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="triage-v5-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def path(self, name="triage.sqlite3"):
        return self.root / name

    def build(self, version=4, name="triage.sqlite3", **kwargs):
        return build_database(self.root / name, version, **kwargs)

    def copy(self, source, name):
        target = self.root / name
        source_connection, target_connection = sqlite3.connect(str(source)), sqlite3.connect(str(target))
        try:
            source_connection.backup(target_connection)
        finally:
            source_connection.close()
            target_connection.close()
        return target

    def migrate(self, path, **kwargs):
        connection = open_database(path)
        try:
            return v5.migrate_v4_to_v5(connection, **kwargs)
        finally:
            connection.close()

    def migrated(self, version=4, name="triage.sqlite3"):
        path = self.build(version, name)
        self.assertTrue(self.migrate(path, backup_path=self.root / f"{name}.backup")["migrated"])
        return path

    def fresh_v5(self, name="fresh.sqlite3"):
        path = self.root / name
        connection = sqlite3.connect(str(path))
        try:
            v5.create_v5_schema(connection)
        finally:
            connection.close()
        return path

    def query(self, path, sql, params=()):
        connection = open_database(path)
        try:
            return rows(connection, sql, params)
        finally:
            connection.close()

    def execute(self, path, *statements):
        connection = open_database(path)
        try:
            for sql, params in statements:
                connection.execute(sql, params)
            connection.commit()
        finally:
            connection.close()


class SchemaV5RebuildTest(SchemaCase):
    def test_fresh_schema_is_complete_and_stamped(self):
        connection = sqlite3.connect(":memory:")
        self.addCleanup(connection.close)
        v5.create_v5_schema(connection)
        self.assertEqual(one(connection, "PRAGMA user_version"), v5.TARGET_SCHEMA_VERSION)
        self.assertEqual(one(connection, "SELECT value FROM schema_meta WHERE key = 'schema_version'"),
                         str(v5.TARGET_SCHEMA_VERSION))
        self.assertEqual(v5.structure_problems(connection), [])
        v5.verify_v5_schema(connection)
        self.assertEqual(len(v5.V5_DDL_STATEMENTS), 37)

    def test_splitter_counts_the_real_v4_script_and_ignores_comment_semicolons(self):
        self.assertEqual(len(v5.split_sql_statements(
            SCHEMA_V4_PATH.read_text(encoding="utf-8"))), 38)
        script = "-- one; two\nCREATE TABLE t (a INTEGER);\n-- three; four\nCREATE TABLE u (b INTEGER);\n"
        statements = v5.split_sql_statements(script)
        self.assertEqual(len(statements), 2)
        self.assertTrue(statements[0].startswith("-- one; two"))

    def test_platform_column_check_constraint(self):
        connection = sqlite3.connect(":memory:")
        self.addCleanup(connection.close)
        v5.create_v5_schema(connection)
        connection.execute("INSERT INTO scan_runs (started_at) VALUES ('x')")
        connection.execute("INSERT INTO scan_runs (started_at, platform) VALUES ('y', 'posix')")
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("INSERT INTO scan_runs (started_at, platform) VALUES ('z', 'darwin')")

    def test_posix_case_variants_coexist_and_windows_folds_them(self):
        posix = sqlite3.connect(":memory:")
        self.addCleanup(posix.close)
        v5.create_v5_schema(posix)
        run = posix.execute("INSERT INTO scan_runs (started_at, platform) VALUES (?, 'posix')",
                            (STAMP,)).lastrowid
        add_file(posix, run, "Report.txt", "/mnt/d/Report.txt", "posix")
        add_file(posix, run, "report.txt", "/mnt/d/report.txt", "posix")
        self.assertEqual(one(posix, "SELECT COUNT(*) FROM files"), 2)
        self.assertNotEqual(v5.compute_path_key("/mnt/d/Report.txt", "posix"),
                            v5.compute_path_key("/mnt/d/report.txt", "posix"))

        windows = sqlite3.connect(":memory:")
        self.addCleanup(windows.close)
        v5.create_v5_schema(windows)
        run = windows.execute("INSERT INTO scan_runs (started_at, platform) VALUES (?, 'windows')",
                              (STAMP,)).lastrowid
        add_file(windows, run, "Report.txt", "D:\\Loose\\Report.txt", "windows")
        self.assertEqual(v5.compute_path_key("D:\\Loose\\Report.txt", "windows"),
                         v5.compute_path_key("D:\\Loose\\report.txt", "windows"))
        with self.assertRaises(sqlite3.IntegrityError):
            add_file(windows, run, "report.txt", "D:\\Loose\\report.txt", "windows")

    def test_key_helpers_validate_their_input(self):
        self.assertEqual(v5.compute_rel_path_key("A/B.txt", "windows"), "a/b.txt")
        self.assertEqual(v5.compute_rel_path_key("A/B.txt", "posix"), "A/B.txt")
        for bad in ("", None, 7):
            with self.assertRaises(ValueError):
                v5.compute_path_key(bad, "windows")
        with self.assertRaises(ValueError):
            v5.compute_path_key("C:\\a", "darwin")

    def test_migration_preserves_dependent_rows_and_backfills_keys(self):
        path = self.build()
        before = {}
        connection = open_database(path)
        try:
            for table in FILES["files"]:
                before[table] = one(connection, f"SELECT COUNT(*) FROM {table}")
        finally:
            connection.close()

        report = self.migrate(path, backup_path=self.root / "backup.sqlite3")
        self.assertEqual((report["migrated"], report["files_rebuilt"], report["from_version"],
                          report["platforms"]), (True, True, 4, {1: "windows"}))
        connection = open_database(path)
        try:
            self.assertEqual({table: one(connection, f"SELECT COUNT(*) FROM {table}")
                              for table in before}, before)
            self.assertEqual(one(connection, "SELECT platform FROM scan_runs"), "windows")
            self.assertEqual(one(connection, "SELECT original_path_key FROM quarantine_actions"),
                             "d:\\loose\\report.txt")
            self.assertEqual(rows(connection, "SELECT file_id, path_key, rel_path_key FROM files"
                                             " ORDER BY file_id"),
                             [(1, "d:\\loose\\report.txt", "report.txt"),
                              (2, "d:\\loose\\other.bin", "other.bin")])
            self.assertEqual(rows(connection, "SELECT decision_id, file_id FROM triage_decisions"),
                             [(1, 1)])
            self.assertEqual(rows(connection, "SELECT action_id, file_id FROM quarantine_actions"),
                             [(1, 1)])
            self.assertEqual(one(connection, "SELECT seq FROM sqlite_sequence WHERE name = 'files'"), 2)
            self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])
            self.assertEqual(one(connection, "PRAGMA foreign_keys"), 1)
            self.assertEqual(v5.structure_problems(connection), [])
        finally:
            connection.close()

    def test_second_run_writes_nothing(self):
        path = self.migrated()
        before = dump(path)
        report = self.migrate(path)
        self.assertEqual((report["migrated"], report["checkpoints"]), (False, 0))
        self.assertEqual(dump(path), before)

    def test_v5_shape_is_v4_plus_the_locked_additions(self):
        connection = open_database(self.build())
        try:
            v4_shape = describe(connection)
        finally:
            connection.close()
        connection = sqlite3.connect(":memory:")
        self.addCleanup(connection.close)
        v5.create_v5_schema(connection)
        v5_shape = describe(connection)

        self.assertEqual(v4_shape["tables"], v5_shape["tables"])
        added = {"files": {"path_key", "rel_path_key"}, "scan_runs": {"platform"},
                 "scan_checkpoints": {"skipped_mount"},
                 "quarantine_actions": {"original_path_key"}}
        for table, columns in v4_shape["columns"].items():
            self.assertEqual(v5_shape["columns"][table] - columns, added.get(table, set()), table)
            self.assertEqual(columns - v5_shape["columns"][table], set(), table)
            for name, definition in v4_shape["definitions"][table].items():
                self.assertEqual(v5_shape["definitions"][table][name], definition, f"{table}.{name}")
            self.assertEqual(v5_shape["foreign_keys"][table], v4_shape["foreign_keys"][table], table)
        self.assertEqual(v5_shape["indexes"] - v4_shape["indexes"],
                         {"ux_files_path_key", "ux_files_volume_rel_path_key",
                          "ux_quarantine_actions_live_path_key", "idx_files_abs_path"})
        self.assertEqual(v4_shape["indexes"] - v5_shape["indexes"],
                         {"ux_files_volume_rel_path", "ux_quarantine_actions_live_path",
                          "sqlite_autoindex_files_1"})
        self.assertEqual(v5_shape["triggers"], set(v5._expected_structure()["triggers"]))

    def test_foreign_key_switch_happens_before_the_transaction(self):
        path = self.build()
        observed = []
        connection = open_database(path)

        def hook(count, label):
            if count == 1:
                observed.append((connection.in_transaction, one(connection, "PRAGMA foreign_keys")))

        try:
            with mock.patch.object(v5, "_FAILURE_HOOK", hook):
                v5.migrate_v4_to_v5(connection, backup_path=self.root / "backup.sqlite3")
        finally:
            connection.close()
        self.assertEqual(observed, [(True, 0)])

    def test_mixed_runs_take_their_platform_from_roots_json(self):
        path = self.build()
        self.execute(
            path,
            ("INSERT INTO scan_runs (started_at, roots_json, status) VALUES (?, ?, 'completed')",
             (STAMP, '[{"path": "/mnt/d", "platform": "posix"}]')),
            (("INSERT INTO files (rel_path, abs_path, parent_dir, filename, size_bytes, mtime_utc,"
              " ctime_utc, scan_run_id) VALUES ('Report.txt', '/mnt/d/Report.txt', '/mnt/d',"
              " 'Report.txt', 1, ?, ?, 2)"), (STAMP, STAMP)),
        )
        report = self.migrate(path, backup_path=self.root / "backup.sqlite3")
        self.assertEqual(report["platforms"], {1: "windows", 2: "posix"})
        self.assertEqual(self.query(path, "SELECT run_id, platform FROM scan_runs ORDER BY run_id"),
                         [(1, "windows"), (2, "posix")])
        self.assertEqual(self.query(path, "SELECT path_key FROM files WHERE scan_run_id = 2"),
                         [("/mnt/d/Report.txt",)])

    def test_duplicate_volume_identity_aborts_and_rolls_back(self):
        path = self.build()
        self.execute(
            path,
            ("DROP INDEX ux_files_volume_rel_path", ()),
            (("INSERT INTO files (drive_serial, rel_path, abs_path, parent_dir, filename,"
              " size_bytes, mtime_utc, ctime_utc, scan_run_id) VALUES ('FAKE-D', 'Other.bin',"
              " 'D:\\Elsewhere\\Other.bin', 'D:\\Elsewhere', 'Other.bin', 20, ?, ?, 1)"),
             (STAMP, STAMP)),
        )
        original = dump(path)
        backup = self.root / "backup.sqlite3"
        with self.assertRaises(v5.SchemaMigrationError) as caught:
            self.migrate(path, backup_path=backup)
        # The copy survives the failed rebuild, so the message has to name it (review N2).
        self.assertIn(str(backup), str(caught.exception))
        self.assertTrue(backup.is_file())
        self.assertEqual(dump(path), original)

    def test_empty_database_migrates_to_a_complete_v5(self):
        path = self.path("empty.sqlite3")
        connection = sqlite3.connect(str(path))
        connection.execute("PRAGMA journal_mode = WAL")
        try:
            report = v5.migrate_v4_to_v5(connection)
            self.assertEqual((report["migrated"], report["backup_path"]), (True, None))
            self.assertEqual(v5.structure_problems(connection), [])
        finally:
            connection.close()

    def test_unknown_roots_json_platform_is_refused(self):
        path = self.build()
        self.execute(path, ("UPDATE scan_runs SET roots_json = ?",
                            ('[{"path": "D:", "platform": "darwin"}]',)))
        original = dump(path)
        with self.assertRaises(v5.SchemaMigrationError):
            self.migrate(path, backup_path=self.root / "backup.sqlite3")
        self.assertEqual(dump(path), original)


class SchemaV5BackupTest(SchemaCase):
    def test_backup_source_is_a_separate_read_only_connection(self):
        path = self.build()
        holder, real_source = {}, v5._backup_source

        def spy(source_path):
            reader = real_source(source_path)
            self.assertIsNot(reader, holder["connection"])
            with self.assertRaises(sqlite3.OperationalError):
                reader.execute("INSERT INTO scan_runs (started_at) VALUES ('x')")
            return reader

        connection = open_database(path)
        holder["connection"] = connection
        try:
            with mock.patch.object(v5, "_backup_source", spy):
                report = v5.migrate_v4_to_v5(connection, backup_path=self.root / "backup.sqlite3")
        finally:
            connection.close()
        self.assertTrue(report["migrated"])
        self.assertTrue(Path(report["backup_path"]).is_file())

    def test_backup_is_an_intact_copy_of_the_old_version(self):
        path = self.build()
        counts = {table: self.query(path, f"SELECT COUNT(*) FROM {table}")[0][0]
                  for table in FILES["files"]}
        backup = Path(self.migrate(path, backup_path=self.root / "old.sqlite3")["backup_path"])
        copy = open_database(backup, writable=False)
        try:
            self.assertEqual((one(copy, "PRAGMA user_version"), one(copy, "PRAGMA quick_check")), (4, "ok"))
            self.assertNotIn("platform", describe(copy)["columns"]["scan_runs"])
            self.assertEqual({table: one(copy, f"SELECT COUNT(*) FROM {table}") for table in counts},
                             counts)
        finally:
            copy.close()

    def test_stalled_backup_aborts_with_the_database_unchanged(self):
        path = self.build()
        original = dump(path)

        class Clock:
            value = 0.0

            def __call__(self):
                Clock.value += 45.0
                return Clock.value

        class StalledSource:
            def backup(self, target, **kwargs):
                for _ in range(4):
                    kwargs["progress"](1, 5, 5)

            def close(self):
                return None

        connection = open_database(path)
        try:
            with mock.patch.object(v5, "_backup_source", lambda _: StalledSource()), mock.patch.object(
                    v5, "_MONOTONIC", Clock()), self.assertRaises(v5.SchemaMigrationError) as caught:
                v5.migrate_v4_to_v5(connection, backup_path=self.root / "backup.sqlite3")
            self.assertEqual(one(connection, "PRAGMA foreign_keys"), 1)
        finally:
            connection.close()
        self.assertIn("no progress", str(caught.exception))
        self.assertEqual(dump(path), original)

    def test_failed_backup_aborts_with_the_database_unchanged(self):
        path = self.build()
        original = dump(path)

        def failing_source(_):
            raise OSError(errno.ENOSPC, "No space left on device")

        connection = open_database(path)
        try:
            with mock.patch.object(v5, "_backup_source", failing_source), \
                    self.assertRaises(v5.SchemaMigrationError) as caught:
                v5.migrate_v4_to_v5(connection, backup_path=self.root / "backup.sqlite3")
        finally:
            connection.close()
        self.assertIn("No space left", str(caught.exception))
        self.assertEqual(dump(path), original)

    def test_a_second_writer_cannot_write_while_the_backup_runs(self):
        path = self.build()
        real_source, attempts = v5._backup_source, []

        def spy(source_path):
            other = sqlite3.connect(str(path), timeout=0.2)
            try:
                other.execute("INSERT INTO scan_runs (started_at) VALUES ('blocked')")
                attempts.append("succeeded")
            except sqlite3.OperationalError as error:
                attempts.append(str(error))
            finally:
                other.close()
            return real_source(source_path)

        connection = open_database(path)
        try:
            with mock.patch.object(v5, "_backup_source", spy):
                v5.migrate_v4_to_v5(connection, backup_path=self.root / "backup.sqlite3")
        finally:
            connection.close()
        self.assertEqual(len(attempts), 1)
        self.assertIn("locked", attempts[0])


class QuarantineKeyEnforcementTest(SchemaCase):
    def setUp(self):
        super().setUp()
        self.path = self.migrated()
        self.connection = open_database(self.path)
        self.addCleanup(self.connection.close)
        self.posix_run = int(self.connection.execute(
            "INSERT INTO scan_runs (started_at, platform) VALUES (?, 'posix')", (STAMP,)).lastrowid)
        self.posix_file = add_file(self.connection, self.posix_run, "Report.txt",
                                  "/mnt/d/Report.txt", "posix")

    def add_action(self, file_id, original_path, key):
        return int(self.connection.execute(
            "INSERT INTO quarantine_actions (batch_id, file_id, original_path, quarantine_path,"
            " size_bytes, decision_source, confidence, moved_at, original_path_key)"
            " VALUES ('B2', ?, ?, ?, 1, 'operator', 1.0, ?, ?)",
            (file_id, original_path, original_path, STAMP, key)).lastrowid)

    def test_insert_accepts_every_rule_row(self):
        self.add_action(1, WINDOWS_PATH, "d:\\loose\\extra.txt")
        self.add_action(self.posix_file, "/mnt/d/Report.txt", "/mnt/d/Report.txt")
        self.add_action(None, "/mnt/d/Mixed.txt", "/mnt/d/mixed.txt")
        self.add_action(None, "/mnt/d/Mixed.txt", "/mnt/d/Mixed.txt")
        self.connection.commit()
        self.assertEqual(one(self.connection, "SELECT COUNT(*) FROM quarantine_actions"), 5)

    def test_insert_refuses_each_violation(self):
        cases = {
            "windows needs the folded key": (1, WINDOWS_PATH, WINDOWS_PATH),
            "empty key": (1, WINDOWS_PATH, ""),
            "posix needs the exact key": (self.posix_file, "/mnt/d/Report.txt", "/mnt/d/report.txt"),
            "unrelated key": (self.posix_file, "/mnt/d/Report.txt", "/mnt/d/Other.txt"),
            "no file needs one of the two forms": (None, "/mnt/d/x.txt", "/mnt/d/y.txt"),
        }
        for name, (file_id, original_path, key) in cases.items():
            with self.subTest(name), self.assertRaises(sqlite3.IntegrityError):
                self.add_action(file_id, original_path, key)
                self.connection.commit()
            self.connection.rollback()

    def test_null_key_is_refused(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.add_action(1, WINDOWS_PATH, None)

    def test_update_refuses_a_stale_or_wrong_key(self):
        action = self.add_action(1, WINDOWS_PATH, "d:\\loose\\extra.txt")
        self.connection.commit()
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute("UPDATE quarantine_actions SET original_path = ?"
                                    " WHERE action_id = ?", ("D:\\Loose\\Other.txt", action))
        self.connection.rollback()
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute("UPDATE quarantine_actions SET original_path_key = 'nope'"
                                    " WHERE action_id = ?", (action,))

    def test_unknown_recorded_platform_is_refused(self):
        # Only a database upgraded before R3a can hold this value: its platform column had
        # no CHECK and no trigger (roadmap §2.3.1, R3a).  The action insert must still refuse.
        self.connection.execute("PRAGMA ignore_check_constraints = ON")
        for name in ("trg_scan_runs_platform_insert", "trg_scan_runs_platform_update"):
            self.connection.execute(f"DROP TRIGGER {name}")
        self.connection.execute("UPDATE scan_runs SET platform = 'darwin' WHERE run_id = ?",
                                (self.posix_run,))
        with self.assertRaises(sqlite3.IntegrityError):
            self.add_action(self.posix_file, "/mnt/d/Report.txt", "/mnt/d/Report.txt")

    def test_status_change_and_file_delete_still_work(self):
        action = self.add_action(1, WINDOWS_PATH, "d:\\loose\\extra.txt")
        self.connection.commit()
        self.connection.execute("UPDATE quarantine_actions SET status = 'restored', restored_at = ?"
                                " WHERE action_id = ?", (STAMP, action))
        self.connection.execute("DELETE FROM files WHERE file_id = 1")
        row = self.connection.execute("SELECT file_id, status FROM quarantine_actions"
                                      " WHERE action_id = ?", (action,)).fetchone()
        self.assertEqual(tuple(row), (None, "restored"))

    def test_a_file_id_change_alone_is_revalidated(self):
        action = self.add_action(1, WINDOWS_PATH, "d:\\loose\\extra.txt")
        self.connection.commit()
        # ``original_path`` is unchanged and still needs the Windows key, but the new
        # file's run is POSIX, which demands the exact path (review N3).
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute("UPDATE quarantine_actions SET file_id = ? WHERE action_id = ?",
                                    (self.posix_file, action))
        self.connection.rollback()
        self.connection.execute("UPDATE quarantine_actions SET file_id = NULL WHERE action_id = ?",
                                (action,))
        self.assertEqual(one(self.connection, "SELECT file_id FROM quarantine_actions WHERE action_id = ?", (action,)), None)

    def test_sqlite_lower_matches_ascii_fold(self):
        for sample in ("A-Z a-z", "Ä.txt", "ä.txt", "Report.TXT", ""):
            with self.subTest(sample):
                self.assertEqual(one(self.connection, "SELECT lower(?)", (sample,)),
                                 triage_platform.ascii_fold(sample))


class FilesOnlyLiveIndexTest(SchemaCase):
    """N1: the files-only shape keeps v4's live-path uniqueness until Slice 4f."""

    INSERT = ("INSERT INTO quarantine_actions (batch_id, file_id, original_path, quarantine_path,"
              " size_bytes, decision_source, confidence, moved_at) VALUES ('L1', NULL, ?, ?, 1,"
              " 'operator', 1.0, ?)")

    def add_live(self, connection, original_path):
        connection.execute(self.INSERT, (original_path, "Q" + original_path, STAMP))

    def test_a_new_files_only_database_is_live_path_unique(self):
        connection = sqlite3.connect(":memory:")
        self.addCleanup(connection.close)
        v5.create_v5_schema(connection, include_quarantine=False)
        self.assertEqual(v5.structure_problems(connection, include_quarantine=False), [])
        self.assertIn("ux_quarantine_actions_live_path",
                      {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'index'")})
        self.add_live(connection, "D:\\Q\\Both.txt")
        with self.assertRaises(sqlite3.IntegrityError):
            self.add_live(connection, "d:\\q\\both.txt")
        self.assertEqual(one(connection, "SELECT COUNT(*) FROM quarantine_actions"), 1)

    def test_a_v4_database_that_lost_the_index_gets_it_back_then_upgrades(self):
        path = self.build()
        self.execute(path, ("DROP INDEX ux_quarantine_actions_live_path", ()))
        report = self.migrate(path, backup_path=self.root / "lost.backup", include_quarantine=False)
        self.assertTrue(report["migrated"])
        connection = open_database(path)
        try:
            self.assertIn("ux_quarantine_actions_live_path", describe(connection)["indexes"])
            self.assertNotIn("original_path_key", describe(connection)["columns"]["quarantine_actions"])
            self.assertEqual(v5.structure_problems(connection, include_quarantine=False), [])
            self.add_live(connection, "D:\\Q\\Dup.txt")
            with self.assertRaises(sqlite3.IntegrityError):
                self.add_live(connection, "d:\\q\\dup.txt")
            connection.rollback()
        finally:
            connection.close()
        self.assertTrue(self.migrate(path, include_quarantine=True)["migrated"])
        self.assertEqual(self.query(path, "SELECT COUNT(*) FROM quarantine_actions"), [(1,)])
        connection = open_database(path)
        try:
            self.assertEqual(v5.structure_problems(connection), [])
            self.assertNotIn("ux_quarantine_actions_live_path", describe(connection)["indexes"])
        finally:
            connection.close()

    def test_a_files_only_open_of_a_full_v5_database_keeps_the_key_index(self):
        path = self.migrated()
        self.assertFalse(self.migrate(path, include_quarantine=False)["migrated"])
        connection = open_database(path)
        try:
            v5.create_v5_schema(connection, include_quarantine=False)
            shape = describe(connection)
            self.assertNotIn("ux_quarantine_actions_live_path", shape["indexes"])
            self.assertIn("ux_quarantine_actions_live_path_key", shape["indexes"])
            # Two POSIX case variants still coexist, so the NOCASE index did not return.
            for original_path in ("/mnt/d/Mixed.txt", "/mnt/d/mixed.txt"):
                connection.execute("INSERT INTO quarantine_actions (batch_id, file_id, original_path,"
                                   " quarantine_path, size_bytes, decision_source, confidence,"
                                   " moved_at, original_path_key) VALUES ('L2', NULL, ?, ?, 1,"
                                   " 'operator', 1.0, ?, ?)",
                                   (original_path, "Q" + original_path, STAMP, original_path))
            connection.commit()
            self.assertEqual(v5.structure_problems(connection, include_quarantine=False), [])
            self.assertEqual(v5.structure_problems(connection), [])
        finally:
            connection.close()


class SchemaDowngradeGuardTest(SchemaCase):
    def test_lowering_the_version_stamp_raises(self):
        connection = open_database(self.fresh_v5())
        try:
            with self.assertRaises(sqlite3.IntegrityError) as caught:
                connection.execute("UPDATE schema_meta SET value = '4' WHERE key = 'schema_version'")
            self.assertIn("newer triage version", str(caught.exception))
        finally:
            connection.close()

    def test_legacy_indexes_are_removed_on_the_next_open(self):
        path = self.migrated()
        connection = open_database(path)
        try:
            connection.execute("CREATE UNIQUE INDEX ux_quarantine_actions_live_path"
                               " ON quarantine_actions(original_path) WHERE status = 'quarantined'")
            connection.commit()
            self.assertTrue(any("ux_quarantine_actions_live_path" in problem
                                for problem in v5.structure_problems(connection)))
            v5.migrate_v4_to_v5(connection)
            self.assertEqual(v5.structure_problems(connection), [])
        finally:
            connection.close()

    def test_newer_database_is_refused(self):
        connection = open_database(self.fresh_v5())
        try:
            connection.execute("UPDATE schema_meta SET value = '6' WHERE key = 'schema_version'")
            connection.execute("PRAGMA user_version = 6")
            connection.commit()
            with self.assertRaises(v5.SchemaMigrationError) as caught:
                v5.migrate_v4_to_v5(connection)
            self.assertIn("newer", str(caught.exception))
        finally:
            connection.close()


class SchemaSurfaceTest(unittest.TestCase):
    def test_line_budgets(self):
        for name in BUDGETED:
            with self.subTest(name):
                self.assertLess(len((REPO_ROOT / name).read_text(encoding="utf-8").splitlines()),
                                800, name)

    def test_contract_signatures(self):
        migrate = inspect.signature(v5.migrate_v4_to_v5)
        self.assertEqual(list(migrate.parameters),
                         ["connection", "backup_path", "default_platform", "include_quarantine"])
        self.assertIsNone(migrate.parameters["backup_path"].default)
        self.assertEqual(migrate.parameters["default_platform"].default, "windows")
        self.assertIs(migrate.parameters["include_quarantine"].default, True)
        self.assertEqual(list(inspect.signature(v5.compute_path_key).parameters),
                         ["raw_path", "platform_kind"])
        self.assertEqual(list(inspect.signature(v5.compute_rel_path_key).parameters),
                         ["raw_rel_path", "platform_kind"])
        for name in ("structure_problems", "verify_v5_schema", "create_v5_schema"):
            self.assertEqual(list(inspect.signature(getattr(v5, name)).parameters),
                             ["connection", "include_quarantine"], name)
        self.assertTrue(issubclass(v5.SchemaMigrationError, RuntimeError))
        self.assertEqual(v5.TARGET_SCHEMA_VERSION, 5)

    def test_module_imports_only_the_stdlib_and_the_platform_helper(self):
        def imports(path):
            found = set()
            for node in ast.parse(path.read_text(encoding="utf-8")).body:
                if isinstance(node, ast.Import):
                    found.update(alias.name.split(".")[0] for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    found.add(node.module.split(".")[0])
            return found

        # Both first-party helpers are themselves stdlib-only: no new dependency.
        self.assertEqual(imports(MODULE_PATH),
                         {"__future__", "json", "os", "sqlite3", "time", "collections",
                          "datetime", "pathlib", "typing", "triage_path_kind",
                          "triage_platform", "triage_schema_v5_ddl"})
        self.assertEqual(imports(DDL_PATH), {"__future__", "sqlite3"})


if __name__ == "__main__":
    unittest.main()

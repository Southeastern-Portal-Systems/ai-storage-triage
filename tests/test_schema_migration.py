"""Slice 4c remediation: phased migration, platform precedence, DDL drift, backup hygiene.

Companion to ``tests/test_schema.py`` (split to stay inside the 800-line budget).  Every
case runs against a throwaway file or an in-memory database; no real inventory is opened.

Each case pins one Opus review finding: ``H1`` (phased quarantine migration), ``M1``
(stored platform wins), ``M2`` (SQL-level structure check), ``M3`` (dual version stamps),
``M4``/``M5`` (backup hygiene and durability), ``M6`` (DDL drift matrix), and the round-2
delta: ``N1`` in ``tests/test_schema.py``, ``N2`` (a failure names the copy), ``N3`` (the
faults that used to slip through), ``N4``-``N7`` (small remainders).
"""

from __future__ import annotations

import errno
import os
import sqlite3
import subprocess
import sys
import textwrap
import unittest
from pathlib import Path
from unittest import mock

import tests.test_schema as base
import triage_schema_v5 as v5

STAMP = base.STAMP


def column_definitions(connection, table):
    """``{column: normalized definition}`` from the stored ``CREATE TABLE`` text.

    ``PRAGMA table_info`` cannot see ``COLLATE`` or ``CHECK``, so the drift test reads the
    DDL itself (review M6) and splits the body on top-level commas.
    """

    sql = connection.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
    ).fetchone()[0]
    body, parts, buffer, depth = sql[sql.index("(") + 1: sql.rindex(")")], [], [], 0
    for character in body:
        if character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
        if character == "," and depth == 0:
            parts.append("".join(buffer))
            buffer = []
        else:
            buffer.append(character)
    parts.append("".join(buffer))
    definitions = {}
    for part in parts:
        text = canonical_sql(part)
        definitions[text.split()[0].strip('"`[]')] = text
    return definitions


def canonical_sql(text):
    """Lower-case, collapse whitespace, and drop the space beside ``(``, ``)`` and ``,``.

    The v5 text is grouped onto one line per table and v4's is multi-line, so the two are
    only comparable after this (review M6).
    """

    text = " ".join(text.lower().split())
    for punctuation in ("(", ")", ","):
        text = text.replace(f" {punctuation}", punctuation).replace(f"{punctuation} ", punctuation)
    return text


class MigrationCase(base.SchemaCase):
    def problems(self, path, include_quarantine=True):
        connection = base.open_database(path)
        try:
            return v5.structure_problems(connection, include_quarantine=include_quarantine)
        finally:
            connection.close()

    def keys(self, path):
        return self.query(path, "SELECT file_id, path_key, rel_path_key FROM files ORDER BY file_id")

    def add_run(self, path, platform=None, roots="[]"):
        self.execute(path, ((
            "INSERT INTO scan_runs (started_at, roots_json, status, platform)"
            " VALUES (?, ?, 'completed', ?)"), (STAMP, roots, platform)))
        return int(self.query(path, "SELECT MAX(run_id) FROM scan_runs")[0][0])

    def add_platform_column(self, path):
        """A database that already records the platform, as a later build would."""

        self.execute(path, ("ALTER TABLE scan_runs ADD COLUMN platform TEXT", ()))


class PhasedMigrationTest(MigrationCase):
    """H1: 4d migrates ``files`` and the platform; 4f adds the quarantine keys later."""

    def test_files_only_migration_keeps_v4_quarantine_writers_working(self):
        path = self.build(1, "phased-v1.sqlite3")
        report = self.migrate(path, backup_path=self.root / "phased.backup",
                              include_quarantine=False)
        self.assertTrue(report["migrated"])
        self.assertEqual(self.problems(path, False), [])
        self.assertTrue(self.problems(path, True))
        connection = base.open_database(path)
        try:
            shape = base.describe(connection)
            self.assertNotIn("original_path_key", shape["columns"]["quarantine_actions"])
            self.assertNotIn("ux_quarantine_actions_live_path_key", shape["indexes"])
            self.assertIn("ux_files_path_key", shape["indexes"])
            self.assertNotIn("trg_quarantine_actions_key_insert", shape["triggers"])
            self.assertIn("trg_files_path_key_insert", shape["triggers"])
            connection.execute(
                "INSERT INTO quarantine_actions (batch_id, file_id, original_path,"
                " quarantine_path, size_bytes, decision_source, confidence, moved_at)"
                " VALUES ('B9', 1, 'D:\\Loose\\Extra.txt', 'D:\\_Q\\B9\\Extra.txt',"
                " 1, 'operator', 1.0, ?)", (STAMP,))
            connection.commit()
            self.assertEqual(base.one(connection, "SELECT COUNT(*) FROM quarantine_actions"), 2)
        finally:
            connection.close()

    def test_files_only_phase_keeps_the_legacy_live_index_on_a_v4_database(self):
        path = self.build(4, "phased-v4.sqlite3")
        self.migrate(path, backup_path=self.root / "phased.backup", include_quarantine=False)
        connection = base.open_database(path)
        try:
            shape = base.describe(connection)
            # The key column is not added, so every v4 writer keeps working unchanged.
            self.assertNotIn("original_path_key", shape["columns"]["quarantine_actions"])
            self.assertIn("ux_quarantine_actions_live_path", shape["indexes"])
            self.assertNotIn("ux_quarantine_actions_live_path_key", shape["indexes"])
            self.assertEqual(v5.structure_problems(connection, include_quarantine=False), [])
            connection.execute(
                "INSERT INTO quarantine_actions (batch_id, file_id, original_path,"
                " quarantine_path, size_bytes, decision_source, confidence, moved_at)"
                " VALUES ('B8', 1, 'D:\\Loose\\Extra.txt', 'D:\\_Q\\B8\\Extra.txt',"
                " 1, 'operator', 1.0, ?)", (STAMP,))
            connection.execute("UPDATE quarantine_actions SET original_path ="
                               " 'D:\\Loose\\Renamed.txt' WHERE batch_id = 'B8'")
            connection.commit()
        finally:
            connection.close()

    def test_an_empty_database_migrated_files_only_gets_the_live_index(self):
        path = self.path("empty-phased.sqlite3")
        connection = sqlite3.connect(str(path))
        try:
            self.assertTrue(v5.migrate_v4_to_v5(connection, include_quarantine=False)["migrated"])
            self.assertIn("ux_quarantine_actions_live_path", base.describe(connection)["indexes"])
            self.assertEqual(v5.structure_problems(connection, include_quarantine=False), [])
        finally:
            connection.close()

    def test_quarantine_phase_completes_a_files_only_database_and_keeps_files_keys(self):
        path = self.build(4, "upgrade.sqlite3")
        self.migrate(path, backup_path=self.root / "upgrade.backup", include_quarantine=False)
        before = self.keys(path)
        report = self.migrate(path, include_quarantine=True)
        self.assertEqual((report["migrated"], report["backup_path"], report["files_rebuilt"]),
                         (True, None, False))
        connection = base.open_database(path)
        try:
            shape = base.describe(connection)
            self.assertIn("ux_quarantine_actions_live_path_key", shape["indexes"])
            self.assertNotIn("ux_quarantine_actions_live_path", shape["indexes"])
            for trigger in ("trg_quarantine_actions_key_insert", "trg_quarantine_actions_key_update"):
                self.assertIn(trigger, shape["triggers"])
            self.assertEqual(v5.structure_problems(connection), [])
            self.assertEqual(
                base.rows(connection, "SELECT file_id, path_key, rel_path_key FROM files"
                                      " ORDER BY file_id"), before)
            self.assertEqual(
                base.one(connection, "SELECT original_path_key FROM quarantine_actions"),
                "d:\\loose\\report.txt")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "INSERT INTO quarantine_actions (batch_id, file_id, original_path,"
                    " quarantine_path, size_bytes, decision_source, confidence, moved_at)"
                    " VALUES ('B7', 1, 'D:\\Loose\\Extra.txt', 'D:\\_Q\\B7\\Extra.txt',"
                    " 1, 'operator', 1.0, ?)", (STAMP,))
        finally:
            connection.close()


class PlatformPrecedenceTest(MigrationCase):
    """M1: the stored column decides before any key is computed."""

    def test_stored_column_wins_and_malformed_roots_do_not_block_repair(self):
        path = self.build(4, "precedence.sqlite3")
        self.add_platform_column(path)
        self.execute(path, ("UPDATE scan_runs SET platform = 'posix', roots_json = '[]'", ()))
        report = self.migrate(path, backup_path=self.root / "precedence.backup")
        self.assertEqual((report["platforms"], report["platform_conflicts"]),
                         ({1: "posix"}, []))
        self.assertEqual(self.keys(path),
                         [(1, "D:\\Loose\\Report.txt", "Report.txt"),
                          (2, "D:\\Loose\\Other.bin", "Other.bin")])
        # A valid column must still allow a repair when roots_json is unreadable.
        self.execute(path, ("UPDATE scan_runs SET roots_json = 'not json'", ()),
                     ("DROP TRIGGER trg_files_path_key_insert", ()))
        self.assertTrue(self.problems(path))
        self.assertTrue(self.migrate(path)["migrated"])
        self.assertEqual(self.problems(path), [])

    def test_conflict_between_column_and_roots_is_reported_and_the_column_wins(self):
        path = self.build(4, "conflict.sqlite3")
        self.add_platform_column(path)
        self.execute(path, ("UPDATE scan_runs SET platform = 'posix', roots_json = ?",
                            ('[{"path": "/mnt/d", "platform": "windows"}]',)))
        report = self.migrate(path, backup_path=self.root / "conflict.backup")
        self.assertEqual(report["platform_conflicts"], [1])
        self.assertEqual(self.query(path, "SELECT platform FROM scan_runs"), [("posix",)])
        self.assertEqual(self.query(path, "SELECT path_key FROM files WHERE file_id = 1"),
                         [("D:\\Loose\\Report.txt",)])


class StructureDriftTest(MigrationCase):
    """M2 and M6: the shape is compared as DDL, not as a list of names."""

    def test_every_table_definition_matches_v4_column_by_column(self):
        v4_file = self.build(4, "drift-v4.sqlite3")
        connection = base.open_database(v4_file)
        try:
            v4_tables = base.describe(connection)["tables"]
            v4_definitions = {table: column_definitions(connection, table) for table in v4_tables}
        finally:
            connection.close()
        fresh = sqlite3.connect(":memory:")
        self.addCleanup(fresh.close)
        v5.create_v5_schema(fresh)
        self.assertEqual(set(v4_definitions),
                         {table for table in base.describe(fresh)["tables"]})
        added = {"files": {"path_key", "rel_path_key"}, "scan_runs": {"platform"},
                 "scan_checkpoints": {"skipped_mount"},
                 "quarantine_actions": {"original_path_key"}}
        for table, definitions in v4_definitions.items():
            with self.subTest(table):
                current = column_definitions(fresh, table)
                self.assertEqual(set(current) - set(definitions), added.get(table, set()))
                self.assertEqual(set(definitions) - set(current), set())
                # Only ``files.abs_path`` may differ: its inline UNIQUE moved to the keys.
                shared = {name: text for name, text in definitions.items()
                          if not (table == "files" and name == "abs_path")}
                self.assertEqual({name: current[name] for name in shared}, shared)
        files = column_definitions(fresh, "files")
        self.assertNotIn("unique", files["abs_path"])
        for name in ("rel_path", "abs_path", "parent_dir"):
            self.assertIn("collate nocase", files[name])
        self.assertIn("check(size_bytes >= 0)", files["size_bytes"])
        self.assertIn("check(content_generation >= 1)", files["content_generation"])

    def test_guarded_definitions_are_compared_after_normalization(self):
        path = self.migrated()
        statement = v5.split_sql_statements(
            "CREATE TRIGGER IF NOT EXISTS trg_files_path_key_insert BEFORE INSERT ON files\n"
            "WHEN NEW.path_key IS NULL OR NEW.path_key = ''\n"
            "  OR NEW.rel_path_key IS NULL OR NEW.rel_path_key = ''\n"
            "BEGIN\n"
            "    SELECT RAISE(ABORT, 'files path identity key is missing or invalid');\n"
            "END")[0]
        reflowed = statement.replace("BEFORE INSERT ON", "before   insert   on").replace(
            "\n  ", "\n\t\t")
        self.execute(path, ("DROP TRIGGER trg_files_path_key_insert", ()), (reflowed, ()))
        self.assertEqual(self.problems(path), [])

    def test_non_key_indexes_match_v4_and_key_indexes_are_pinned(self):
        connection = base.open_database(self.build(4, "index-v4.sqlite3"))
        try:
            v4_indexes = {str(row[0]): v5._normalize_sql(row[1]) for row in connection.execute(
                "SELECT name, sql FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL")}
        finally:
            connection.close()
        fresh = sqlite3.connect(":memory:")
        self.addCleanup(fresh.close)
        v5.create_v5_schema(fresh)
        v5_indexes = {str(row[0]): v5._normalize_sql(row[1]) for row in fresh.execute(
            "SELECT name, sql FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL")}
        shared = sorted(name for name in v4_indexes if name in v5_indexes)
        self.assertIn("idx_files_size_bytes", shared)
        self.assertIn("idx_quarantine_actions_moved", shared)
        for name in shared:
            with self.subTest(name):
                self.assertEqual(v5_indexes[name], v4_indexes[name])
        self.assertEqual(v5_indexes["idx_files_filename"], "create index idx_files_filename on files(filename collate nocase)")
        self.assertEqual(v5_indexes["ux_files_path_key"], "create unique index ux_files_path_key on files(path_key)")
        self.assertEqual(v5_indexes["ux_files_volume_rel_path_key"], "create unique index ux_files_volume_rel_path_key on files(drive_serial, rel_path_key) where drive_serial is not null")
        self.assertEqual(v5_indexes["ux_quarantine_actions_live_path_key"], "create unique index ux_quarantine_actions_live_path_key on quarantine_actions(original_path_key) where status = 'quarantined'")

    def test_files_only_live_index_and_abs_path_index_are_pinned(self):
        fresh = sqlite3.connect(":memory:")
        self.addCleanup(fresh.close)
        v5.create_v5_schema(fresh, include_quarantine=False)
        indexes = {str(row[0]): v5._normalize_sql(row[1]) for row in fresh.execute(
            "SELECT name, sql FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL")}
        self.assertEqual(
            indexes["ux_quarantine_actions_live_path"],
            "create unique index ux_quarantine_actions_live_path on "
            "quarantine_actions(original_path) where status = 'quarantined'")
        self.assertEqual(indexes["idx_files_abs_path"],
                         "create index idx_files_abs_path on files(abs_path)")

    def test_a_trigger_with_the_wrong_literal_case_is_drift(self):
        path = self.migrated()
        script = v5._ddl._QUARANTINE_TRIGGER_SQL.replace("WHEN 'windows'", "WHEN 'WINDOWS'")
        create = next(text for text in v5.split_sql_statements(script)
                      if "trg_quarantine_actions_key_update" in text)
        self.execute(path, ("DROP TRIGGER trg_quarantine_actions_key_update", ()), (create, ()))
        self.assertTrue(self.problems(path))
        self.assertTrue(self.migrate(path)["migrated"])
        self.assertEqual(self.problems(path), [])

    def test_sql_level_damage_is_detected_and_repaired(self):
        path = self.migrated()
        before = self.keys(path)
        damage = {
            "gutted trigger": (
                "DROP TRIGGER trg_quarantine_actions_key_update",
                ("CREATE TRIGGER trg_quarantine_actions_key_update"
                 " BEFORE UPDATE OF original_path ON quarantine_actions WHEN 0 BEGIN SELECT 1; END")),
            "key index on the wrong column": (
                "DROP INDEX ux_files_path_key",
                "CREATE UNIQUE INDEX ux_files_path_key ON files(file_id)"),
            "unique index over NOCASE abs_path": (
                "CREATE UNIQUE INDEX ux_files_abs_path_nocase ON files(abs_path)", None),
            "live key index without its WHERE": (
                "DROP INDEX ux_quarantine_actions_live_path_key",
                ("CREATE UNIQUE INDEX ux_quarantine_actions_live_path_key"
                 " ON quarantine_actions(original_path_key)")),
        }
        for name, statements in damage.items():
            with self.subTest(name):
                self.execute(path, *[(sql, ()) for sql in statements if sql])
                self.assertTrue(self.problems(path), name)
                self.assertTrue(self.migrate(path)["migrated"], name)
                self.assertEqual(self.problems(path), [], name)
                self.assertEqual(self.keys(path), before, name)


class StampRefusalTest(MigrationCase):
    """M3: either version stamp above 5 refuses the migration, before anything is written."""

    def assert_refused(self, statements, label):
        path = self.build(4, f"stamp-{label}.sqlite3")
        self.execute(path, *[(sql, ()) for sql in statements])
        original = base.dump(path)
        backup = self.root / f"stamp-{label}.backup"
        with self.assertRaises(v5.SchemaMigrationError) as caught:
            self.migrate(path, backup_path=backup)
        self.assertIn("newer", str(caught.exception))
        self.assertEqual(base.dump(path), original)
        self.assertFalse(backup.exists())
        self.assertEqual(list(self.root.glob(f"stamp-{label}.backup*")), [])

    def test_newer_user_version_without_a_schema_row_is_refused(self):
        self.assert_refused(("DELETE FROM schema_meta", "PRAGMA user_version = 6"),
                            "user-version")

    def test_newer_schema_meta_version_is_refused(self):
        self.assert_refused(("UPDATE schema_meta SET value = '6' WHERE key = 'schema_version'",),
                            "schema-meta")

    def test_a_stamp_bumped_under_the_lock_is_refused(self):
        path = self.build(4, "mid-lock.sqlite3")
        original = base.dump(path)
        backup = self.root / "mid-lock.backup"
        connection = base.open_database(path)

        def hook(count, label):
            if label == "begin":
                connection.execute("UPDATE schema_meta SET value = '6' WHERE key = 'schema_version'")

        try:
            with mock.patch.object(v5, "_FAILURE_HOOK", hook), \
                    self.assertRaises(v5.SchemaMigrationError) as caught:
                v5.migrate_v4_to_v5(connection, backup_path=backup)
            self.assertIn("newer", str(caught.exception))
            self.assertEqual(base.one(connection, "PRAGMA foreign_keys"), 1)
        finally:
            connection.close()
        self.assertEqual(base.dump(path), original)
        self.assertFalse(backup.exists())


class BackupHygieneTest(MigrationCase):
    """M4 and M5: refusals precede the backup, repairs skip it, failures name the copy."""

    def test_orphaned_row_fails_before_the_backup_is_written(self):
        path = self.build(4, "orphan.sqlite3")
        connection = sqlite3.connect(str(path))
        try:
            connection.execute("PRAGMA foreign_keys = OFF")
            connection.execute(
                "INSERT INTO files (rel_path, abs_path, parent_dir, filename, size_bytes,"
                " mtime_utc, ctime_utc, scan_run_id)"
                " VALUES ('Orphan.txt', 'D:\\Loose\\Orphan.txt', 'D:\\Loose', 'Orphan.txt',"
                " 1, ?, ?, 99)", (STAMP, STAMP))
            connection.commit()
        finally:
            connection.close()
        original = base.dump(path)
        backup = self.root / "orphan.backup"
        with self.assertRaises(v5.SchemaMigrationError) as caught:
            self.migrate(path, backup_path=backup)
        self.assertIn("orphaned rows", str(caught.exception))
        self.assertFalse(backup.exists())
        self.assertEqual(list(self.root.glob("orphan.backup*")), [])
        self.assertEqual(base.dump(path), original)

    def test_repair_writes_no_backup(self):
        path = self.migrated()
        self.execute(path, ("DROP TRIGGER trg_files_path_key_insert", ()))
        report = self.migrate(path)
        self.assertEqual((report["migrated"], report["backup_path"]), (True, None))
        self.assertEqual(list(self.root.glob("*.pre-v5-*")), [])

    def test_backup_error_names_the_partial_copy_and_keeps_it(self):
        path = self.build(4, "disk-full.sqlite3")
        original = base.dump(path)
        reader = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)

        class FullDisk:
            def backup(self, target, **kwargs):
                raise OSError(errno.ENOSPC, "No space left on device")

            def close(self):
                reader.close()

        backup = self.root / "disk-full.backup"
        with mock.patch.object(v5, "_backup_source", lambda _: FullDisk()), \
                self.assertRaises(v5.SchemaMigrationError) as caught:
            self.migrate(path, backup_path=backup)
        message = str(caught.exception)
        self.assertIn(str(backup) + ".partial", message)
        self.assertIn("No space left", message)
        self.assertTrue(Path(str(backup) + ".partial").exists())
        self.assertFalse(backup.exists())
        self.assertEqual(base.dump(path), original)

    def test_backup_is_flushed_before_it_replaces_the_target(self):
        path = self.build(4, "fsync.sqlite3")
        events = []
        real_fsync, real_replace = os.fsync, os.replace

        def fsync(descriptor):
            events.append("fsync")
            return real_fsync(descriptor)

        def replace(source, target):
            events.append(("replace", str(source)))
            return real_replace(source, target)

        backup = self.root / "fsync.backup"
        with mock.patch.object(v5.os, "fsync", fsync), mock.patch.object(v5.os, "replace", replace):
            self.migrate(path, backup_path=backup)
        self.assertEqual([event if isinstance(event, str) else event[0] for event in events],
                         ["fsync", "replace"])
        self.assertTrue(events[1][1].endswith(".partial"))
        self.assertTrue(backup.is_file())

    def test_backup_row_count_mismatch_is_refused(self):
        path = self.build(4, "lossy.sqlite3")
        original = base.dump(path)
        real_source = v5._backup_source

        class Lossy:
            def __init__(self, inner):
                self.inner = inner

            def backup(self, target, **kwargs):
                self.inner.backup(target, **kwargs)
                target.execute("DELETE FROM llm_batches")
                target.commit()

            def close(self):
                self.inner.close()

        with mock.patch.object(v5, "_backup_source",
                                lambda source: Lossy(real_source(source))), \
                self.assertRaises(v5.SchemaMigrationError) as caught:
            self.migrate(path, backup_path=self.root / "lossy.backup")
        self.assertIn("row count", str(caught.exception))
        self.assertEqual(base.dump(path), original)


class AtomicityTest(MigrationCase):
    """Steps 1-15 stay inside one transaction; a crash leaves the original untouched."""

    def labels_for(self, path, name):
        labels = []
        connection = base.open_database(path)
        try:
            with mock.patch.object(v5, "_FAILURE_HOOK", lambda count, label: labels.append(label)):
                v5.migrate_v4_to_v5(connection, backup_path=self.root / f"probe-{name}.backup")
        finally:
            connection.close()
        return labels

    def test_every_action_runs_inside_the_transaction(self):
        for version in (1, 2, 4):
            path = self.build(version, f"inside-{version}.sqlite3")
            outside = []
            connection = base.open_database(path)

            def hook(count, label, connection=connection, outside=outside):
                if not connection.in_transaction:
                    outside.append((count, label))

            try:
                with mock.patch.object(v5, "_FAILURE_HOOK", hook):
                    v5.migrate_v4_to_v5(connection, backup_path=self.root / f"inside-{version}.backup")
            finally:
                connection.close()
            self.assertEqual(outside, [], f"v{version}")

    def test_failure_after_every_action_rolls_back(self):
        for version in (1, 2, 4):
            source = self.build(version, f"base-{version}.sqlite3")
            original = base.dump(source)
            labels = self.labels_for(self.copy(source, f"probe-{version}.sqlite3"), version)
            self.assertGreater(len(labels), 40, f"v{version}")
            self.assertEqual(labels[-1], "pre-commit")
            self.assertIn("user-version", labels)
            for index in range(1, len(labels) + 1):
                working = self.copy(source, f"fail-{version}-{index}.sqlite3")
                connection = base.open_database(working)
                try:
                    with mock.patch.object(v5, "_FAILURE_HOOK", base._fail_at(index)), \
                            self.assertRaises(base.InjectedFailure):
                        v5.migrate_v4_to_v5(connection, backup_path=self.root / f"fail-{version}-{index}.backup")
                    self.assertEqual(base.one(connection, "PRAGMA user_version"), version,
                                     f"v{version} after action {index}")
                    self.assertEqual(base.one(connection, "PRAGMA foreign_keys"), 1)
                finally:
                    connection.close()
                self.assertEqual(base.dump(working), original, f"v{version} after action {index}")
                self.assertTrue(self.migrate(
                    working, backup_path=self.root / f"retry-{version}-{index}.backup")["migrated"])

    def test_killed_process_just_before_commit_leaves_the_original_intact(self):
        path = self.build(4, "kill.sqlite3")
        original = base.dump(path)
        script = self.path("kill_migration.py")
        script.write_text(textwrap.dedent(f"""
            import os, sqlite3, sys
            sys.path.insert(0, {str(base.REPO_ROOT)!r})
            import triage_schema_v5 as v5
            v5._FAILURE_HOOK = lambda n, label: os._exit(86) if label == "pre-commit" else None
            connection = sqlite3.connect(sys.argv[1])
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("PRAGMA foreign_keys = ON")
            v5.migrate_v4_to_v5(connection, backup_path=sys.argv[2])
            print("child was not killed")
            """), encoding="utf-8")
        result = subprocess.run(
            [sys.executable, str(script), str(path), str(self.path("kill.backup"))],
            capture_output=True, text=True, timeout=120, cwd=str(base.REPO_ROOT), check=False)
        self.assertEqual(result.returncode, 86, result.stderr)
        self.assertNotIn("child was not killed", result.stdout)
        self.assertEqual(base.dump(path), original)
        self.assertEqual(self.query(path, "PRAGMA user_version"), [(4,)])
        self.assertTrue(self.migrate(path, backup_path=self.path("retry.backup"))["migrated"])

    def test_repair_keeps_existing_keys_untouched(self):
        path = self.migrated()
        before = self.keys(path)
        self.execute(
            path,
            ("CREATE UNIQUE INDEX ux_files_volume_rel_path ON files(drive_serial, rel_path)", ()),
            ("DROP TRIGGER trg_files_path_key_insert", ()),
        )
        self.assertTrue(self.problems(path))
        report = self.migrate(path)
        self.assertEqual((report["migrated"], report["files_rebuilt"]), (True, False))
        self.assertEqual(self.problems(path), [])
        self.assertEqual(self.keys(path), before)
        connection = base.open_database(path)
        try:
            self.assertNotIn("ux_files_volume_rel_path", base.describe(connection)["indexes"])
        finally:
            connection.close()

    def test_a_sequence_gap_survives_the_rebuild(self):
        path = self.build(4, "sequence.sqlite3")
        self.execute(path, ("DELETE FROM sqlite_sequence WHERE name = 'files'", ()),
                     ("INSERT INTO sqlite_sequence (name, seq) VALUES ('files', 500)", ()))
        self.assertTrue(self.migrate(path, backup_path=self.root / "sequence.backup")["files_rebuilt"])
        self.assertEqual(self.query(path, "SELECT seq FROM sqlite_sequence WHERE name = 'files'"), [(500,)])
        connection = base.open_database(path)
        try:
            new_id = int(connection.execute(
                "INSERT INTO files (rel_path, abs_path, parent_dir, filename, size_bytes, mtime_utc, ctime_utc, scan_run_id, path_key, rel_path_key) VALUES ('New.txt', 'D:\\Loose\\New.txt', 'D:\\Loose', 'New.txt', 1, ?, ?, 1, 'd:\\loose\\new.txt', 'new.txt')",
                (STAMP, STAMP)).lastrowid)
            connection.commit()
        finally:
            connection.close()
        self.assertEqual(new_id, 501)

    def test_a_post_rebuild_orphan_is_refused(self):
        path = self.build(4, "post-orphan.sqlite3")
        original = base.dump(path)
        backup = self.root / "post-orphan.backup"
        connection = base.open_database(path)

        def hook(count, label):
            if label == "snapshot-verify":
                connection.execute(
                    "INSERT INTO files (rel_path, abs_path, parent_dir, filename, size_bytes, mtime_utc, ctime_utc, scan_run_id, path_key, rel_path_key) VALUES ('Orphan.txt', 'D:\\Loose\\Orphan.txt', 'D:\\Loose', 'Orphan.txt', 1, ?, ?, 99, 'd:\\loose\\orphan.txt', 'orphan.txt')",
                    (STAMP, STAMP))

        try:
            with mock.patch.object(v5, "_FAILURE_HOOK", hook), \
                    self.assertRaises(v5.SchemaMigrationError) as caught:
                v5.migrate_v4_to_v5(connection, backup_path=backup)
            self.assertIn("orphaned rows", str(caught.exception))
            self.assertIn(str(backup), str(caught.exception))
        finally:
            connection.close()
        self.assertEqual(base.dump(path), original)

    def test_a_dependent_row_change_is_refused(self):
        path = self.build(4, "dependent.sqlite3")
        original = base.dump(path)
        backup = self.root / "dependent.backup"
        real, calls = v5._snapshot, []

        def snapshot(connection):
            calls.append(1)
            result = real(connection)
            return {**result, "actions": [(99, 99)]} if len(calls) == 2 else result

        with mock.patch.object(v5, "_snapshot", snapshot), \
                self.assertRaises(v5.SchemaMigrationError) as caught:
            self.migrate(path, backup_path=backup)
        self.assertIn("dependent rows changed", str(caught.exception))
        self.assertIn(str(backup), str(caught.exception))
        self.assertEqual(base.dump(path), original)

    def test_repair_keeps_an_exact_mixed_case_quarantine_key(self):
        path = self.fresh_v5("mixed-key.sqlite3")
        connection = base.open_database(path)
        try:
            connection.execute(
                "INSERT INTO quarantine_actions (batch_id, file_id, original_path, quarantine_path, size_bytes, decision_source, confidence, moved_at, original_path_key) VALUES ('M1', NULL, '/mnt/d/Mixed.txt', '/mnt/q/Mixed.txt', 1, 'operator', 1.0, ?, '/mnt/d/Mixed.txt')",
                (STAMP,))
            connection.commit()
            connection.execute("DROP TRIGGER trg_files_path_key_insert")
            connection.commit()
            self.assertTrue(v5.structure_problems(connection))
            v5.migrate_v4_to_v5(connection)
            self.assertEqual(v5.structure_problems(connection), [])
            # A recomputed key would be '/mnt/d/mixed.txt' (review N3).
            self.assertEqual(base.one(connection, "SELECT original_path_key FROM quarantine_actions"),
                             "/mnt/d/Mixed.txt")
        finally:
            connection.close()

    def test_both_posix_case_variants_survive_a_repair(self):
        path = self.fresh_v5("variants.sqlite3")
        connection = base.open_database(path)
        try:
            run = int(connection.execute(
                "INSERT INTO scan_runs (started_at, platform) VALUES (?, 'posix')",
                (STAMP,)).lastrowid)
            base.add_file(connection, run, "Report.txt", "/mnt/d/Report.txt", "posix")
            base.add_file(connection, run, "report.txt", "/mnt/d/report.txt", "posix")
            connection.execute(
                "INSERT INTO quarantine_actions (batch_id, file_id, original_path,"
                " quarantine_path, size_bytes, decision_source, confidence, moved_at,"
                " original_path_key) VALUES ('P1', 1, '/mnt/d/Report.txt', '/mnt/q/Report.txt',"
                " 1, 'operator', 1.0, ?, '/mnt/d/Report.txt')", (STAMP,))
            connection.execute(
                "INSERT INTO quarantine_actions (batch_id, file_id, original_path,"
                " quarantine_path, size_bytes, decision_source, confidence, moved_at,"
                " original_path_key) VALUES ('P2', 2, '/mnt/d/report.txt', '/mnt/q/report.txt',"
                " 1, 'operator', 1.0, ?, '/mnt/d/report.txt')", (STAMP,))
            connection.commit()
            files_before = [tuple(row) for row in connection.execute(
                "SELECT file_id, path_key, rel_path_key FROM files ORDER BY file_id")]
            actions_before = [tuple(row) for row in connection.execute(
                "SELECT action_id, original_path_key FROM quarantine_actions ORDER BY action_id")]
            connection.execute("DROP TRIGGER trg_files_path_key_insert")
            connection.commit()
            self.assertTrue(v5.structure_problems(connection))
            v5.migrate_v4_to_v5(connection)
            self.assertEqual(v5.structure_problems(connection), [])
            self.assertEqual([tuple(row) for row in connection.execute(
                "SELECT file_id, path_key, rel_path_key FROM files ORDER BY file_id")],
                files_before)
            self.assertEqual([tuple(row) for row in connection.execute(
                "SELECT action_id, original_path_key FROM quarantine_actions ORDER BY action_id")],
                actions_before)
        finally:
            connection.close()


class BackupFaultTest(MigrationCase):
    """N2-N4: a failure after the copy names it, and only ``Exception`` is wrapped."""

    def test_post_backup_sqlite_error_names_the_backup(self):
        path = self.build(4, "post-backup.sqlite3")
        original = base.dump(path)
        backup = self.root / "post-backup.backup"
        with mock.patch.object(v5, "_snapshot",
                               side_effect=sqlite3.OperationalError("disk I/O error")), \
                self.assertRaises(v5.SchemaMigrationError) as caught:
            self.migrate(path, backup_path=backup)
        self.assertIn(str(backup), str(caught.exception))
        self.assertIn("disk I/O error", str(caught.exception))
        self.assertTrue(backup.is_file())
        self.assertEqual(base.dump(path), original)

    def test_backup_quick_check_is_enforced(self):
        path = self.build(4, "quick-check.sqlite3")
        original = base.dump(path)
        backup = self.root / "quick-check.backup"
        with mock.patch.object(v5, "_quick_check", lambda _: "*** in database main ***"), \
                self.assertRaises(v5.SchemaMigrationError) as caught:
            self.migrate(path, backup_path=backup)
        self.assertIn("quick_check failed", str(caught.exception))
        self.assertFalse(backup.exists())
        self.assertEqual(base.dump(path), original)

    def test_backup_version_stamp_mismatch_is_refused(self):
        path = self.build(4, "restamped.sqlite3")
        original = base.dump(path)
        real_source = v5._backup_source

        class Restamped:
            def __init__(self, inner):
                self.inner = inner

            def backup(self, target, **kwargs):
                self.inner.backup(target, **kwargs)
                target.execute("PRAGMA user_version = 99")

            def close(self):
                self.inner.close()

        with mock.patch.object(v5, "_backup_source",
                               lambda source: Restamped(real_source(source))), \
                self.assertRaises(v5.SchemaMigrationError) as caught:
            self.migrate(path, backup_path=self.root / "restamped.backup")
        self.assertIn("version stamps do not match", str(caught.exception))
        self.assertEqual(base.dump(path), original)

    def test_an_interrupt_during_the_backup_propagates_unwrapped(self):
        path = self.build(4, "interrupt.sqlite3")
        original = base.dump(path)

        class Interrupted:
            def backup(self, target, **kwargs):
                raise KeyboardInterrupt("operator cancelled")

            def close(self):
                return None

        connection = base.open_database(path)
        try:
            with mock.patch.object(v5, "_backup_source", lambda _: Interrupted()), \
                    self.assertRaises(KeyboardInterrupt):
                v5.migrate_v4_to_v5(connection, backup_path=self.root / "interrupt.backup")
            self.assertEqual(base.one(connection, "PRAGMA foreign_keys"), 1)
        finally:
            connection.close()
        self.assertEqual(base.dump(path), original)


class InspectionTest(MigrationCase):
    """N5 and N7: a corrupt file is a ``SchemaMigrationError``, and every report is shaped."""

    def test_a_file_that_is_not_a_database_is_refused(self):
        path = self.path("not-a-database.sqlite3")
        path.write_bytes(b"this is not a sqlite database\n" * 200)
        connection = sqlite3.connect(str(path))
        try:
            with self.assertRaises(v5.SchemaMigrationError) as caught:
                v5.migrate_v4_to_v5(connection)
        finally:
            connection.close()
        self.assertIn("inspection failed", str(caught.exception))

    def test_a_no_op_migration_reports_zero_platforms_written(self):
        path = self.migrated()
        report = self.migrate(path)
        self.assertEqual((report["migrated"], report["platforms_written"], report["backup_path"]),
                         (False, 0, None))


if __name__ == "__main__":
    unittest.main()

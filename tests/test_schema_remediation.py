"""R3a: the ``scan_runs.platform`` rule is enforced on fresh and upgraded databases.

Slice R3a of the M2 remediation order (roadmap §2.3.1, issue #9).  A fresh v5 database was
born with ``platform TEXT CHECK (platform IS NULL OR platform IN ('windows', 'posix'))``,
but a v4 database upgraded in place got plain ``TEXT`` and accepted ``'linux'``.  The
column definition now comes from one shared constant, and two triggers guard both shapes,
so a database that already got the column without the ``CHECK`` is covered as well.

Every case runs against a throwaway file or an in-memory database; no real inventory is
opened.
"""

from __future__ import annotations

import sqlite3
import unittest

import tests.test_schema as base
import tests.test_schema_migration as migration
import triage_path_kind as path_kind
import triage_schema_v5 as v5

STAMP = base.STAMP
BAD_VALUES = ("linux", "", "Windows")
GOOD_VALUES = ("windows", "posix")
TRIGGERS = ("trg_scan_runs_platform_insert", "trg_scan_runs_platform_update")
REASON = "scan run platform is not supported"
POSIX_SERIAL = "12345678-1234-4234-8234-123456789abc"
# ``canonical_sql`` lower-cases and drops the spaces beside ``(``, ``)`` and ``,``.
FRESH_DEFINITION = "platform text check(platform is null or platform in('windows','posix'))"


def platform_definition(connection):
    """The stored ``scan_runs.platform`` definition, normalized, ``CHECK`` included."""

    return migration.column_definitions(connection, "scan_runs")["platform"]


class PlatformCase(base.SchemaCase):
    def triggers(self, connection):
        return {
            str(row[0])
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'trigger'"
            )
        }

    def assert_refused(self, connection, sql, params=()):
        with self.assertRaises(sqlite3.IntegrityError) as caught:
            connection.execute(sql, params)
        connection.rollback()
        self.assertIn(REASON, str(caught.exception))

    def plain_column_database(self, name):
        """A v4 database an older upgrade left with ``platform`` as plain ``TEXT`` and
        every run already filled, as that upgrade did (roadmap §2.3.1)."""

        path = self.build(4, name)
        self.execute(
            path,
            ("ALTER TABLE scan_runs ADD COLUMN platform TEXT", ()),
            ("UPDATE scan_runs SET platform = 'windows' WHERE run_id = 1", ()),
        )
        return path


class FreshPlatformCheckTest(PlatformCase):
    def setUp(self):
        super().setUp()
        self.connection = sqlite3.connect(":memory:")
        self.addCleanup(self.connection.close)
        v5.create_v5_schema(self.connection)
        self.connection.execute(
            "INSERT INTO scan_runs (started_at) VALUES (?)", (STAMP,)
        )
        self.connection.commit()

    def test_fresh_table_carries_the_shared_check_text(self):
        self.assertEqual(platform_definition(self.connection), FRESH_DEFINITION)
        self.assertTrue(set(TRIGGERS) <= self.triggers(self.connection))

    def test_fresh_database_refuses_every_other_value_on_insert_and_update(self):
        for value in BAD_VALUES:
            with self.subTest(value=value):
                self.assert_refused(
                    self.connection,
                    "INSERT INTO scan_runs (started_at, platform) VALUES (?, ?)",
                    (STAMP, value),
                )
        for value in BAD_VALUES:
            with self.subTest(update=value):
                self.assert_refused(
                    self.connection,
                    "UPDATE scan_runs SET platform = ? WHERE run_id = 1",
                    (value,),
                )
        self.assertIsNone(
            self.connection.execute("SELECT platform FROM scan_runs").fetchone()[0]
        )

    def test_fresh_database_keeps_null_windows_and_posix(self):
        # The run inserted in ``setUp`` has no platform: ``NULL`` stays unknown, never 0.
        self.assertIsNone(
            self.connection.execute("SELECT platform FROM scan_runs").fetchone()[0]
        )
        for value in GOOD_VALUES:
            with self.subTest(value=value):
                self.connection.execute(
                    "INSERT INTO scan_runs (started_at, platform) VALUES (?, ?)",
                    (STAMP, value),
                )
                self.connection.execute(
                    "UPDATE scan_runs SET platform = ? WHERE run_id = 1", (value,)
                )
        self.connection.commit()
        self.assertEqual(
            [
                str(row[0])
                for row in self.connection.execute(
                    "SELECT platform FROM scan_runs ORDER BY run_id"
                )
            ],
            # Run 1 was updated last, then one row was inserted for each good value.
            ["posix", "windows", "posix"],
        )


class UpgradedPlatformCheckTest(PlatformCase):
    def test_migration_adds_the_same_definition_as_a_fresh_table(self):
        path = self.build(4, "upgraded-platform.sqlite3")
        self.assertTrue(
            self.migrate(path, backup_path=self.root / "upgraded.backup")["migrated"]
        )
        reference = self.fresh_v5("reference.sqlite3")
        upgraded, fresh = base.open_database(path), base.open_database(reference)
        try:
            self.assertEqual(platform_definition(upgraded), FRESH_DEFINITION)
            self.assertEqual(platform_definition(upgraded), platform_definition(fresh))
        finally:
            upgraded.close()
            fresh.close()

    def test_a_plain_column_is_guarded_by_the_triggers_and_the_rows_survive(self):
        path = self.plain_column_database("plain-platform.sqlite3")
        report = self.migrate(path, backup_path=self.root / "plain.backup")
        self.assertTrue(report["migrated"])
        connection = base.open_database(path)
        try:
            # The column was added before R3a, so only the triggers can refuse a value.
            self.assertEqual(platform_definition(connection), "platform text")
            self.assertTrue(set(TRIGGERS) <= self.triggers(connection))
            self.assertEqual(v5.structure_problems(connection), [])
            rows_before = [
                tuple(row)
                for row in connection.execute(
                    "SELECT run_id, started_at, platform FROM scan_runs ORDER BY run_id"
                )
            ]
            self.assertEqual(rows_before, [(1, STAMP, "windows")])
            for value in BAD_VALUES:
                with self.subTest(value=value):
                    self.assert_refused(
                        connection,
                        "INSERT INTO scan_runs (started_at, platform) VALUES (?, ?)",
                        (STAMP, value),
                    )
            connection.execute(
                "UPDATE scan_runs SET platform = 'posix' WHERE run_id = 1"
            )
            connection.commit()
            for value in BAD_VALUES:
                with self.subTest(update=value):
                    self.assert_refused(
                        connection,
                        "UPDATE scan_runs SET platform = ? WHERE run_id = 1",
                        (value,),
                    )
            self.assertEqual(
                [
                    tuple(row)
                    for row in connection.execute(
                        "SELECT run_id, started_at FROM scan_runs ORDER BY run_id"
                    )
                ],
                [(1, STAMP)],
            )
        finally:
            connection.close()

    def test_a_v5_database_missing_the_triggers_is_repaired_without_a_backup(self):
        path = self.plain_column_database("repair-platform.sqlite3")
        self.migrate(path, backup_path=self.root / "repair.backup")
        for name in TRIGGERS:
            self.execute(path, (f"DROP TRIGGER {name}", ()))
        connection = base.open_database(path)
        try:
            self.assertTrue(v5.structure_problems(connection))
        finally:
            connection.close()
        rows_before = self.query(
            path, "SELECT run_id, started_at, platform FROM scan_runs ORDER BY run_id"
        )
        report = self.migrate(path)
        self.assertEqual(
            (report["migrated"], report["backup_path"], report["files_rebuilt"],
             report["platforms_written"]),
            (True, None, False, 0),
        )
        # A repair writes no pre-v5 copy: nothing beyond what already existed appears.
        self.assertEqual(sorted(self.root.glob("*.pre-v5-*")), [])
        connection = base.open_database(path)
        try:
            self.assertEqual(v5.structure_problems(connection), [])
            self.assertTrue(set(TRIGGERS) <= self.triggers(connection))
            self.assertEqual(
                self.query(
                    path,
                    "SELECT run_id, started_at, platform FROM scan_runs ORDER BY run_id",
                ),
                rows_before,
            )
            self.assert_refused(
                connection,
                "INSERT INTO scan_runs (started_at, platform) VALUES (?, 'linux')",
                (STAMP,),
            )
        finally:
            connection.close()


def insert_v5_run(connection, *, platform_value=None, roots_json="[]"):
    """A v5 run whose ``platform`` is unset and whose roots declare no platform."""

    cursor = connection.execute(
        "INSERT INTO scan_runs (started_at, finished_at, roots_json, status, platform)"
        " VALUES (?, ?, ?, 'completed', ?)",
        (STAMP, STAMP, roots_json, platform_value),
    )
    return int(cursor.lastrowid)


def insert_v5_file(connection, run_id, abs_path):
    """A ``files`` row with the identity keys a POSIX run writes (keys are exact)."""

    name = abs_path.rpartition("/")[2]
    cursor = connection.execute(
        "INSERT INTO files (drive_serial, rel_path, abs_path, path_key, rel_path_key,"
        " parent_dir, filename, ext, size_bytes, mtime_utc, ctime_utc, nlink, is_reparse,"
        " scan_run_id, status)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, '', 100, ?, ?, 1, 0, ?, 'active')",
        (
            POSIX_SERIAL, name, abs_path, abs_path, name,
            abs_path.rpartition("/")[0], name, STAMP, STAMP, run_id,
        ),
    )
    return int(cursor.lastrowid)


class RepairKeepsStoredPlatformTest(PlatformCase):
    """A repaired v5 database installs the guards and writes no platform (review R3a).

    The database is complete v5 apart from the two triggers, as a database upgraded
    before R3a is, and one run has no platform while its paths are POSIX.  The repair
    must not resolve that run to the Windows default: ``triage_path_kind`` reads it
    through path evidence, and a write here would contradict every reader.
    """

    def setUp(self):
        super().setUp()
        self.path = self.fresh_v5("repair-posix.sqlite3")
        self.connection = base.open_database(self.path)
        self.addCleanup(self.connection.close)
        self.run_id = insert_v5_run(self.connection)
        insert_v5_file(self.connection, self.run_id, "/mnt/x/B.txt")
        insert_v5_file(self.connection, self.run_id, "/mnt/x/a.txt")
        self.connection.commit()
        for name in TRIGGERS:
            self.connection.execute(f"DROP TRIGGER {name}")
        self.connection.commit()

    def test_the_repair_installs_the_triggers_and_writes_no_platform(self):
        self.assertTrue(v5.structure_problems(self.connection))
        report = self.migrate(self.path)
        self.assertEqual(
            (
                report["migrated"], report["platforms_written"], report["backup_path"],
                report["files_rebuilt"],
            ),
            (True, 0, None, False),
        )
        # The report shows what the readers see; none of it is stored.
        self.assertEqual(report["platforms"], {self.run_id: "posix"})
        self.assertEqual(
            base.rows(
                self.connection,
                "SELECT run_id, started_at, platform FROM scan_runs ORDER BY run_id",
            ),
            [(self.run_id, STAMP, None)],
        )
        self.assertTrue(set(TRIGGERS) <= self.triggers(self.connection))
        self.assertEqual(v5.structure_problems(self.connection), [])
        self.assertEqual(
            path_kind.resolve_run_platform(self.connection, self.run_id),
            path_kind.RunPlatform("posix", "paths", False),
        )
        self.assert_refused(
            self.connection,
            "INSERT INTO scan_runs (started_at, platform) VALUES (?, 'linux')",
            (STAMP,),
        )


if __name__ == "__main__":
    unittest.main()

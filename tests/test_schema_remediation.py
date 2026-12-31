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
import triage_schema_v5 as v5

STAMP = base.STAMP
BAD_VALUES = ("linux", "", "Windows")
GOOD_VALUES = ("windows", "posix")
TRIGGERS = ("trg_scan_runs_platform_insert", "trg_scan_runs_platform_update")
REASON = "scan run platform is not supported"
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
        """A v4 database that already got ``platform`` as plain ``TEXT``, as an older
        upgrade left it (roadmap §2.3.1)."""

        path = self.build(4, name)
        self.execute(path, ("ALTER TABLE scan_runs ADD COLUMN platform TEXT", ()))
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
            (report["migrated"], report["backup_path"], report["files_rebuilt"]),
            (True, None, False),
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


if __name__ == "__main__":
    unittest.main()

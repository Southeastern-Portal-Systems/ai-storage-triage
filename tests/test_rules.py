"""Phase 2 tests: canonical archive rule, ephemeral caches, ambiguity handling.

Fixtures are synthetic trees or synthetic inventory rows under
``.runtime/test-tmp``.  No live volume is scanned and no real file is moved.
"""

from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path

import triage_dedupe as dedupe
import triage_identity as identity
import triage_rules as rules
import triage_scanner as scanner
import triage_schema as schema
from tests.helpers import (
    insert_file_row,
    insert_scan_run,
    synthetic_drives,
    utc_days_ago,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = REPO_ROOT / "config" / "triage.config.json"
FIXTURE_PARENT = REPO_ROOT / ".runtime" / "test-tmp"


def resolver_for(volumes: dict[str, str]) -> Callable[[str], scanner.VolumeIdentity]:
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


class PhaseTwoRulesTestCase(unittest.TestCase):
    def setUp(self) -> None:
        FIXTURE_PARENT.mkdir(parents=True, exist_ok=True)
        self._temp = tempfile.TemporaryDirectory(
            prefix="triage-rules-", dir=FIXTURE_PARENT
        )
        self.addCleanup(self._temp.cleanup)
        self.root = Path(self._temp.name)
        self.connection = schema.connect_database(self.root / "triage.sqlite3")
        self.addCleanup(self.connection.close)
        self.run_id = insert_scan_run(self.connection)

    def rows(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        return self.connection.execute(sql, params).fetchall()

    def write(self, name: str, payload: bytes) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        return path

    def add_file(
        self,
        path: Path,
        *,
        size: int | None = None,
        inode: str | None = None,
        mtime: str | None = None,
        filename: str | None = None,
        absolute: str | None = None,
    ) -> int:
        return insert_file_row(
            self.connection,
            absolute or path,
            run_id=self.run_id,
            size_bytes=size,
            inode_id=inode,
            mtime_utc=mtime,
            filename=filename,
        )

    def scan_fixtures(self, fixtures) -> scanner.ScanStats:
        volumes = {
            str(drive): f"FAKE-{letter}" for letter, drive in fixtures.drives.items()
        }
        inventory = scanner.InventoryScanner(
            self.connection, volume_resolver=resolver_for(volumes)
        )
        return inventory.scan(
            [fixtures.c_mock, fixtures.d_mock, fixtures.e_mock]
        )

    def fixture_settings(self, fixtures) -> rules.RuleSettings:
        return rules.RuleSettings(
            drive_priority=(
                rules.DrivePriority(str(fixtures.d_mock / "Archive"), 10),
                rules.DrivePriority(str(fixtures.c_mock / "Users"), 20),
                rules.DrivePriority(str(fixtures.e_mock / "Old_Backup"), 90),
            ),
            stale_days=365,
        )

    def decision_rows(self) -> dict[str, sqlite3.Row]:
        rows = self.rows(
            "SELECT d.*, f.abs_path, f.filename FROM triage_decisions d "
            "JOIN files f ON f.file_id = d.file_id"
        )
        return {os.path.normcase(row["abs_path"]): row for row in rows}

    def decision_for(self, path: Path) -> sqlite3.Row | None:
        return self.decision_rows().get(os.path.normcase(os.path.abspath(path)))


class CanonicalArchiveRuleTests(PhaseTwoRulesTestCase):
    def test_cross_drive_duplicates_keep_archive_and_quarantine_clones(self) -> None:
        with synthetic_drives() as fixtures:
            self.scan_fixtures(fixtures)
            dedupe.Deduplicator(self.connection).run()
            stats = rules.apply_rules(
                self.connection, settings=self.fixture_settings(fixtures)
            )

            c_copy = self.decision_for(fixtures.duplicate_files[0])
            archive = self.decision_for(fixtures.duplicate_files[1])
            backup = self.decision_for(fixtures.duplicate_files[2])

            self.assertIsNotNone(archive)
            self.assertEqual(archive["verdict"], "keep")
            self.assertEqual(archive["confidence"], 1.0)
            self.assertEqual(archive["decision_source"], "rule")
            self.assertIsNotNone(archive["group_id"])

            for row in (c_copy, backup):
                self.assertIsNotNone(row)
                self.assertEqual(row["verdict"], "quarantine")
                self.assertEqual(row["confidence"], 1.0)
                self.assertEqual(row["decision_source"], "rule")

            self.assertEqual(stats.duplicate_groups, 1)
            self.assertEqual(stats.canonical_groups, 1)
            self.assertEqual(stats.duplicate_kept, 1)
            self.assertEqual(stats.duplicate_quarantined, 2)
            self.assertEqual(stats.ambiguous_groups, 0)

    def test_ambiguous_duplicates_stay_unassigned(self) -> None:
        first = self.write("project-a/report.txt", b"same report payload\n")
        second = self.write("project-b/report.txt", b"same report payload\n")
        self.add_file(first, inode="dev:1")
        self.add_file(second, inode="dev:2")
        dedupe.Deduplicator(self.connection).run()

        stats = rules.apply_rules(self.connection, settings=rules.RuleSettings())

        for path in (first, second):
            row = self.decision_for(path)
            self.assertIsNotNone(row)
            self.assertEqual(row["verdict"], "unassigned")
            self.assertEqual(row["confidence"], 0.0)
            self.assertEqual(row["decision_source"], "rule")
            self.assertTrue(row["reason"].startswith("ambiguous duplicate"))

        self.assertEqual(stats.ambiguous_groups, 1)
        self.assertEqual(stats.ambiguous_files, 2)
        self.assertEqual(stats.duplicate_kept, 0)
        self.assertEqual(stats.duplicate_quarantined, 0)

    def test_hardlinked_group_is_left_unassigned(self) -> None:
        source = self.write("hard/source.bin", b"E" * 1500)
        alias = self.root / "hard" / "alias.bin"
        try:
            os.link(source, alias)
        except OSError as exc:
            self.skipTest(f"host cannot create hardlinks: {exc}")
        separate = self.write("hard/separate.bin", b"E" * 1500)

        self.add_file(source, inode="dev:5", size=1500)
        self.add_file(alias, inode="dev:5", size=1500)
        self.add_file(separate, inode="dev:6", size=1500)
        dedupe.Deduplicator(self.connection).run()

        stats = rules.apply_rules(self.connection, settings=rules.RuleSettings())

        for path in (source, alias, separate):
            row = self.decision_for(path)
            self.assertIsNotNone(row)
            self.assertEqual(row["verdict"], "unassigned")
            self.assertIn("hardlinked", row["reason"])
        self.assertEqual(stats.hardlink_groups, 1)
        self.assertEqual(stats.duplicate_quarantined, 0)

    def test_filename_penalty_prefers_descriptive_name(self) -> None:
        canonical = self.write("documents/report.txt", b"F" * 900)
        duplicate = self.write("documents/Copy of report.txt", b"F" * 900)
        self.add_file(canonical, inode="dev:1", size=900)
        self.add_file(duplicate, inode="dev:2", size=900)
        dedupe.Deduplicator(self.connection).run()

        rules.apply_rules(self.connection, settings=rules.RuleSettings())

        self.assertEqual(self.decision_for(canonical)["verdict"], "keep")
        self.assertEqual(self.decision_for(duplicate)["verdict"], "quarantine")


class EphemeralRuleTests(PhaseTwoRulesTestCase):
    def test_known_caches_are_quarantined_with_rule_source(self) -> None:
        targets = {
            "__pycache__/module.cpython-315.pyc": b"pyc",
            "Thumbs.db": b"thumbs",
            ".DS_Store": b"ds",
            ".pytest_cache/v/cache": b"cache",
            ".mypy_cache/3.15/data.json": b"mypy",
        }
        paths = {name: self.write(name, payload) for name, payload in targets.items()}
        for index, path in enumerate(paths.values()):
            self.add_file(path, inode=f"dev:{index}")

        fresh = self.write("normal.py", b"print('ok')\n")
        self.add_file(fresh, inode="dev:99", mtime=utc_days_ago(1))

        stats = rules.apply_rules(self.connection, settings=rules.RuleSettings())

        for path in paths.values():
            row = self.decision_for(path)
            self.assertIsNotNone(row)
            self.assertEqual(row["verdict"], "quarantine")
            self.assertEqual(row["confidence"], 0.99)
            self.assertEqual(row["decision_source"], "rule")
            self.assertEqual(row["category"], "regenerable_build_artifact")
        self.assertIsNone(self.decision_for(fresh))
        self.assertEqual(stats.ephemeral_quarantined, len(paths))

    def test_protected_ephemeral_path_is_never_quarantined(self) -> None:
        file_id = self.add_file(
            self.root / "forged-thumbs.db",
            size=5,
            inode="dev:1",
            filename="Thumbs.db",
            absolute="C:\\Windows\\Temp\\Thumbs.db",
        )
        rules.apply_rules(self.connection, settings=rules.RuleSettings())

        row = self.connection.execute(
            "SELECT * FROM triage_decisions WHERE file_id = ?", (file_id,)
        ).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row["verdict"], "unassigned")
        self.assertIn("protected location", row["reason"])


class StaleRuleTests(PhaseTwoRulesTestCase):
    def test_standalone_stale_file_is_unassigned_and_fresh_file_untouched(self) -> None:
        stale = self.write("stale-notes.txt", b"old\n")
        fresh = self.write("fresh.txt", b"new\n")
        self.add_file(stale, inode="dev:1", mtime=utc_days_ago(900))
        self.add_file(fresh, inode="dev:2", mtime=utc_days_ago(10))

        stats = rules.apply_rules(
            self.connection, settings=rules.RuleSettings(stale_days=365)
        )

        row = self.decision_for(stale)
        self.assertIsNotNone(row)
        self.assertEqual(row["verdict"], "unassigned")
        self.assertEqual(row["decision_source"], "rule")
        self.assertTrue(row["reason"].startswith("standalone item"))
        self.assertIsNone(self.decision_for(fresh))
        self.assertEqual(stats.stale_unassigned, 1)

    def test_obsolete_rule_decisions_are_cleared(self) -> None:
        stale = self.write("old-note.txt", b"old\n")
        self.add_file(stale, inode="dev:1", mtime=utc_days_ago(900))
        rules.apply_rules(self.connection, settings=rules.RuleSettings(stale_days=365))
        self.assertIsNotNone(self.decision_for(stale))

        self.connection.execute(
            "UPDATE files SET mtime_utc = ? WHERE abs_path = ?",
            (utc_days_ago(1), os.path.abspath(stale)),
        )
        self.connection.commit()
        stats = rules.apply_rules(
            self.connection, settings=rules.RuleSettings(stale_days=365)
        )

        self.assertIsNone(self.decision_for(stale))
        self.assertEqual(stats.decisions_cleared, 1)

    def test_stale_duplicate_keeps_canonical_decision(self) -> None:
        canonical = self.write("archive/report.txt", b"G" * 700)
        stale_copy = self.write("backup/report.txt", b"G" * 700)
        stale_mtime = utc_days_ago(900)
        parsed = schema.parse_utc_iso(stale_mtime)
        assert parsed is not None
        stale_timestamp = parsed.timestamp()
        os.utime(stale_copy, (stale_timestamp, stale_timestamp))
        self.add_file(canonical, inode="dev:1", size=700)
        self.add_file(stale_copy, inode="dev:2", size=700, mtime=stale_mtime)
        dedupe.Deduplicator(self.connection).run()

        stats = rules.apply_rules(
            self.connection,
            settings=rules.RuleSettings(
                drive_priority=(
                    rules.DrivePriority(str(self.root / "archive"), 10),
                    rules.DrivePriority(str(self.root / "backup"), 90),
                ),
                stale_days=365,
            ),
        )

        self.assertEqual(self.decision_for(canonical)["verdict"], "keep")
        self.assertEqual(self.decision_for(stale_copy)["verdict"], "quarantine")
        self.assertEqual(stats.stale_unassigned, 0)


class DecisionSafetyTests(PhaseTwoRulesTestCase):
    def test_llm_or_operator_decisions_are_not_overwritten(self) -> None:
        with synthetic_drives() as fixtures:
            self.scan_fixtures(fixtures)
            dedupe.Deduplicator(self.connection).run()
            backup = fixtures.duplicate_files[2]
            backup_id = self.connection.execute(
                "SELECT file_id FROM files WHERE abs_path = ?",
                (os.path.abspath(backup),),
            ).fetchone()["file_id"]
            self.connection.execute(
                "INSERT INTO triage_decisions ("
                "file_id, verdict, confidence, reason, decision_source, status, "
                "created_at, updated_at) VALUES (?, 'keep', 0.8, 'operator applied', "
                "'operator', 'pending', ?, ?)",
                (backup_id, schema.utc_now_iso(), schema.utc_now_iso()),
            )
            self.connection.commit()

            stats = rules.apply_rules(
                self.connection, settings=self.fixture_settings(fixtures)
            )

            row = self.decision_for(backup)
            self.assertEqual(row["verdict"], "keep")
            self.assertEqual(row["decision_source"], "operator")
            self.assertEqual(row["reason"], "operator applied")
            self.assertEqual(stats.skipped_existing, 1)

    def test_rules_are_idempotent(self) -> None:
        with synthetic_drives() as fixtures:
            self.scan_fixtures(fixtures)
            dedupe.Deduplicator(self.connection).run()
            settings = self.fixture_settings(fixtures)
            rules.apply_rules(self.connection, settings=settings)
            first = {
                row["file_id"]: (row["verdict"], row["confidence"], row["group_id"])
                for row in self.rows("SELECT * FROM triage_decisions")
            }
            rules.apply_rules(self.connection, settings=settings)
            second = {
                row["file_id"]: (row["verdict"], row["confidence"], row["group_id"])
                for row in self.rows("SELECT * FROM triage_decisions")
            }
            self.assertEqual(first, second)

    def test_rule_decisions_record_content_identity_binding(self) -> None:
        with synthetic_drives() as fixtures:
            self.scan_fixtures(fixtures)
            dedupe.Deduplicator(self.connection).run()
            rules.apply_rules(
                self.connection, settings=self.fixture_settings(fixtures)
            )

            backup = fixtures.duplicate_files[2]
            decision = self.decision_for(backup)
            self.assertIsNotNone(decision)
            file_row = self.connection.execute(
                "SELECT * FROM files WHERE file_id = ?", (decision["file_id"],)
            ).fetchone()
            self.assertEqual(file_row["content_generation"], 1)
            self.assertEqual(decision["source_content_generation"], 1)
            snapshot = identity.parse_content_identity(
                decision["source_content_identity"]
            )
            self.assertIsNotNone(snapshot)
            assert snapshot is not None
            self.assertEqual(snapshot["drive_serial"], file_row["drive_serial"])
            self.assertEqual(snapshot["rel_path"], file_row["rel_path"])
            self.assertEqual(snapshot["size_bytes"], file_row["size_bytes"])
            self.assertEqual(snapshot["mtime_utc"], file_row["mtime_utc"])
            self.assertEqual(snapshot["inode_id"], file_row["inode_id"])
            self.assertEqual(snapshot["full_hash"], file_row["full_hash"])
            self.assertEqual(snapshot["content_generation"], 1)


class RankingHelperTests(unittest.TestCase):
    def test_filename_penalty(self) -> None:
        self.assertEqual(rules.filename_penalty("report.txt"), 0)
        self.assertEqual(rules.filename_penalty("Copy of IMG_0001.jpg"), 30)
        self.assertEqual(rules.filename_penalty("report (1).txt"), 10)
        self.assertEqual(rules.filename_penalty("IMG_0001.jpg"), 5)
        self.assertEqual(rules.filename_penalty("report copy.txt"), 25)

    def test_drive_rank_uses_prefix_boundaries(self) -> None:
        priorities = (rules.DrivePriority("D:\\Archive", 10),)
        self.assertEqual(rules.drive_rank("D:\\Archive\\x.bin", priorities), 10)
        self.assertEqual(
            rules.drive_rank("D:\\Archive2\\x.bin", priorities),
            rules.UNRANKED_DRIVE,
        )
        self.assertEqual(
            rules.drive_rank("D:\\Other\\x.bin", priorities), rules.UNRANKED_DRIVE
        )

    def test_config_settings_are_validated(self) -> None:
        with tempfile.TemporaryDirectory(prefix="triage-rules-config-") as tmp:
            config_path = Path(tmp) / "triage.config.json"
            config_path.write_text(
                CONFIG_PATH.read_text(encoding="utf-8"), encoding="utf-8"
            )
            settings = rules.load_rule_settings(config_path)
            self.assertEqual(settings.stale_days, 365)
            self.assertEqual(len(settings.drive_priority), 3)
            dedupe_settings = dedupe.load_dedupe_settings(config_path)
            self.assertEqual(dedupe_settings.partial_chunk_bytes, 65536)


if __name__ == "__main__":
    unittest.main()

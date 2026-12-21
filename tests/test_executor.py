"""Phase 5 tests: confidence gate, guardrail re-check, atomic move, rollback, purge.

All files live in synthetic trees under ``.runtime/test-tmp``.  The forged
protected-path test inserts a fake ``C:\\Windows\\win.ini`` row but the executor
must block it before any filesystem call, so the real file is never inspected.
"""

from __future__ import annotations

import contextlib
import inspect
import io
import os
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import triage_cli as cli
import triage_executor as executor
import triage_guardrails as guardrails
import triage_schema as schema
from tests.helpers import (
    create_junction,
    insert_file_row,
    insert_scan_run,
    remove_junction,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURE_PARENT = REPO_ROOT / ".runtime" / "test-tmp"
NOW = datetime(2026, 11, 30, 12, 0, 0, tzinfo=timezone.utc)


class ExecutorTestCase(unittest.TestCase):
    def setUp(self) -> None:
        FIXTURE_PARENT.mkdir(parents=True, exist_ok=True)
        self._temp = tempfile.TemporaryDirectory(
            prefix="triage-executor-", dir=FIXTURE_PARENT
        )
        self.addCleanup(self._temp.cleanup)
        self.root = Path(self._temp.name)
        self.drive = self.root / "D_mock"
        self.drive.mkdir(parents=True, exist_ok=True)
        self.db_path = self.root / "triage.sqlite3"
        self.connection = schema.connect_database(self.db_path)
        self.addCleanup(self.connection.close)
        self.run_id = insert_scan_run(self.connection)

    # -- fixture helpers -------------------------------------------------

    def write(self, relative: str, payload: bytes) -> Path:
        path = self.drive / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        return path

    def add_decision(
        self,
        path: Path | str,
        *,
        confidence: float = 0.95,
        verdict: str = "quarantine",
        source: str = "llm",
        status: str = "pending",
        size_bytes: int | None = None,
        absolute: bool = False,
    ) -> int:
        file_id = insert_file_row(
            self.connection,
            str(path) if absolute else path,
            run_id=self.run_id,
            size_bytes=size_bytes,
        )
        self.connection.execute(
            "INSERT INTO triage_decisions ("
            "file_id, verdict, confidence, category, reason, decision_source, "
            "status, created_at, updated_at"
            ") VALUES (?, ?, ?, 'stale_installer_or_download', ?, ?, ?, ?, ?)",
            (
                file_id,
                verdict,
                confidence,
                "synthetic executor fixture",
                source,
                status,
                schema.utc_now_iso(),
                schema.utc_now_iso(),
            ),
        )
        self.connection.commit()
        return file_id

    def actions(self, batch_id: str | None = None) -> list[sqlite3.Row]:
        if batch_id is None:
            return self.connection.execute(
                "SELECT * FROM quarantine_actions ORDER BY action_id"
            ).fetchall()
        return self.connection.execute(
            "SELECT * FROM quarantine_actions WHERE batch_id = ? ORDER BY action_id",
            (batch_id,),
        ).fetchall()

    def decision(self, file_id: int) -> sqlite3.Row:
        return self.connection.execute(
            "SELECT * FROM triage_decisions WHERE file_id = ?", (file_id,)
        ).fetchone()

    def file_status(self, file_id: int) -> str:
        return self.connection.execute(
            "SELECT status FROM files WHERE file_id = ?", (file_id,)
        ).fetchone()["status"]

    def add_action(
        self,
        *,
        batch_id: str,
        original_path: str,
        quarantine_path: str,
        size_bytes: int = 0,
        moved_at: str | None = None,
        status: str = "quarantined",
    ) -> int:
        cursor = self.connection.execute(
            "INSERT INTO quarantine_actions ("
            "batch_id, file_id, original_path, quarantine_path, size_bytes, "
            "decision_source, confidence, reason, status, moved_at"
            ") VALUES (?, NULL, ?, ?, ?, 'operator', 1.0, 'fixture', ?, ?)",
            (
                batch_id,
                original_path,
                quarantine_path,
                size_bytes,
                status,
                moved_at
                or (
                    schema.to_utc_iso(NOW.timestamp())
                    or schema.utc_now_iso()
                ),
            ),
        )
        self.connection.commit()
        action_id = cursor.lastrowid
        if action_id is None:
            raise RuntimeError("SQLite did not return an action id")
        return int(action_id)

    # -- tests -----------------------------------------------------------

    def test_batch_id_validator_rejects_unsafe_ids(self) -> None:
        for valid in ("batch-1", "A", "a.b_c-9", "x" * 64, "batch-20261130T120000Z"):
            with self.subTest(valid=valid):
                self.assertEqual(executor.validate_batch_id(valid), valid)
        invalid_ids = (
            "",
            ".",
            "..",
            "a..b",
            "-leading",
            ".leading",
            "has space",
            "has/slash",
            "has\\backslash",
            "C:batch",
            "\\\\server\\share",
            "batch.",
            "batch ",
            "CON",
            "con.txt",
            "NUL",
            "COM1",
            "lpt9.txt",
            "b\u00e4tch",
            "x" * 65,
            "bad\x00id",
        )
        for invalid in invalid_ids:
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    executor.validate_batch_id(invalid)
        generated = executor.new_batch_id(self.connection, now=NOW)
        self.assertEqual(executor.validate_batch_id(generated), generated)

    def test_invalid_batch_id_fails_before_any_mutation(self) -> None:
        path = self.write("Archive/unsafe-batch.bin", b"payload")
        file_id = self.add_decision(path)

        for bad_batch in ("..", "CON", "bad/id"):
            for dry_run in (True, False):
                with self.subTest(batch=bad_batch, dry_run=dry_run):
                    with self.assertRaises(ValueError):
                        executor.execute_quarantine(
                            self.connection,
                            dry_run=dry_run,
                            drive_root=self.drive,
                            batch_id=bad_batch,
                            now=NOW,
                        )
                    self.assertTrue(path.exists())
                    self.assertEqual(self.actions(), [])
                    self.assertEqual(self.decision(file_id)["status"], "pending")
                    self.assertFalse((self.drive / "_QUARANTINE").exists())

    def test_quarantine_root_requires_canonical_drive_root(self) -> None:
        path = self.write("Archive/root-check.bin", b"payload")
        self.add_decision(path)

        with self.assertRaises(ValueError):
            executor.execute_quarantine(
                self.connection,
                dry_run=False,
                batch_id="batch-root",
                quarantine_root=self.drive / "_QUARANTINE",
                now=NOW,
            )
        with self.assertRaises(ValueError):
            executor.execute_quarantine(
                self.connection,
                dry_run=False,
                drive_root=self.drive,
                quarantine_root=self.drive / "Elsewhere",
                batch_id="batch-root",
                now=NOW,
            )
        traversal_root = os.path.join(
            str(self.drive / "_QUARANTINE"), "..", "_QUARANTINE"
        )
        with self.assertRaises(ValueError):
            executor.execute_quarantine(
                self.connection,
                dry_run=False,
                drive_root=self.drive,
                quarantine_root=traversal_root,
                batch_id="batch-root",
                now=NOW,
            )
        self.assertTrue(path.exists())
        self.assertFalse((self.drive / "_QUARANTINE").exists())

        result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            quarantine_root=self.drive / "_QUARANTINE",
            batch_id="batch-root",
            now=NOW,
        )
        self.assertEqual(result.moved, 1)
        expected = (
            self.drive / "_QUARANTINE" / "batch-root" / "Archive" / "root-check.bin"
        )
        self.assertFalse(path.exists())
        self.assertEqual(expected.read_bytes(), b"payload")

    def test_quarantine_root_without_drive_root_uses_volume_root(self) -> None:
        path = self.write("Archive/volume-root.bin", b"payload")
        self.add_decision(path)
        with mock.patch.object(executor, "_volume_root", return_value=self.drive):
            result = executor.execute_quarantine(
                self.connection,
                batch_id="batch-volume",
                now=NOW,
            )
        self.assertEqual(result.planned, 1)
        expected = (
            self.drive / "_QUARANTINE" / "batch-volume" / "Archive" / "volume-root.bin"
        )
        self.assertEqual(Path(result.items[0].quarantine_path), expected)

    def test_unsafe_source_path_forms_block_without_moving(self) -> None:
        path = self.write("Archive/victim.txt", b"victim")
        traversal_id = self.add_decision(path)
        raw_traversal = os.path.join(
            str(self.drive), "Archive", "nested", "..", "victim.txt"
        )
        self.connection.execute(
            "UPDATE files SET abs_path = ? WHERE file_id = ?",
            (raw_traversal, traversal_id),
        )
        self.connection.commit()

        reserved_id = self.add_decision(
            str(self.drive / "Archive" / "CON" / "victim.txt"), absolute=True
        )
        result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-unsafe-source",
            now=NOW,
        )
        self.assertEqual(result.blocked, 2)
        self.assertEqual(result.moved, 0)
        self.assertTrue(path.exists())
        self.assertEqual(self.decision(traversal_id)["status"], "blocked_by_guardrail")
        self.assertEqual(self.decision(reserved_id)["status"], "blocked_by_guardrail")
        self.assertEqual(self.actions(), [])
        self.assertFalse((self.drive / "_QUARANTINE").exists())

    def test_shared_path_validator_blocks_ads_and_destination_forms(self) -> None:
        path = self.write("Archive/validator-victim.txt", b"victim")
        ads_id = self.add_decision(path)
        self.connection.execute(
            "UPDATE files SET abs_path = ? WHERE file_id = ?",
            (str(path) + ":stream", ads_id),
        )
        trailing_id = self.add_decision(path, absolute=True)
        trailing_path = os.path.join(
            str(self.drive), "Archive", "trailing.", "victim.txt"
        )
        self.connection.execute(
            "UPDATE files SET abs_path = ? WHERE file_id = ?",
            (trailing_path, trailing_id),
        )
        self.connection.commit()

        source_result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-validator",
            now=NOW,
        )
        self.assertEqual(source_result.blocked, 2)
        self.assertEqual(source_result.moved, 0)
        self.assertTrue(path.exists())
        self.assertEqual(self.actions(), [])

        source = (
            self.drive / "_QUARANTINE" / "batch-validator" / "Archive" / "restore.txt"
        )
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(b"quarantined")
        action_id = self.add_action(
            batch_id="batch-validator",
            original_path=str(self.drive / "Archive" / "restore.txt") + ":stream",
            quarantine_path=str(source),
            size_bytes=len(b"quarantined"),
        )
        destination_result = executor.rollback_batch(
            self.connection, "batch-validator", dry_run=False, now=NOW
        )
        self.assertEqual(destination_result.blocked, 1)
        self.assertEqual(destination_result.restored, 0)
        self.assertTrue(source.exists())
        row = self.connection.execute(
            "SELECT status FROM quarantine_actions WHERE action_id = ?", (action_id,)
        ).fetchone()
        self.assertEqual(row["status"], "quarantined")

    def test_ancestor_junction_blocks_execute_source(self) -> None:
        target = self.root / "JunctionSourceTarget"
        target.mkdir(parents=True, exist_ok=True)
        payload = target / "victim.bin"
        payload.write_bytes(b"victim payload")
        junction = create_junction(self.drive / "LinkedArchive", target)
        if junction is None:
            self.skipTest("host could not create a junction")
        self.addCleanup(remove_junction, junction)
        file_id = self.add_decision(junction / "victim.bin")

        result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-source-junction",
            now=NOW,
        )
        self.assertEqual(result.blocked, 1)
        self.assertEqual(result.moved, 0)
        self.assertTrue(payload.exists())
        self.assertEqual(self.decision(file_id)["status"], "blocked_by_guardrail")
        self.assertEqual(self.actions(), [])
        self.assertFalse((self.drive / "_QUARANTINE").exists())

    def test_destination_parent_junction_blocks_execute(self) -> None:
        source = self.write("Archive/linked-dest.bin", b"payload")
        outside = self.root / "OutsideQuarantine"
        outside.mkdir(parents=True, exist_ok=True)
        batch_root = self.drive / "_QUARANTINE" / "batch-dest-junction"
        batch_root.mkdir(parents=True, exist_ok=True)
        junction = create_junction(batch_root / "Archive", outside)
        if junction is None:
            self.skipTest("host could not create a junction")
        self.addCleanup(remove_junction, junction)
        file_id = self.add_decision(source)

        result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-dest-junction",
            now=NOW,
        )
        self.assertEqual(result.blocked, 1)
        self.assertEqual(result.moved, 0)
        self.assertTrue(source.exists())
        self.assertFalse((outside / "linked-dest.bin").exists())
        self.assertEqual(self.decision(file_id)["status"], "blocked_by_guardrail")
        self.assertEqual(self.actions(), [])

    def test_custom_policy_from_config_blocks_paths_and_keeps_floor(self) -> None:
        config = guardrails.load_config(REPO_ROOT / "config" / "triage.config.json")
        config["scan"]["extra_deny"] = [str(self.drive / "CustomKeep")]
        policy = guardrails.policy_from_config(config)
        kept = self.write("CustomKeep/kept.bin", b"kept")
        kept_id = self.add_decision(kept)
        floor = self.write("Windows/floor.bin", b"floor")
        floor_id = self.add_decision(floor)

        result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-config-policy",
            policy=policy,
            now=NOW,
        )
        self.assertEqual(result.blocked, 2)
        self.assertEqual(result.moved, 0)
        self.assertTrue(kept.exists())
        self.assertTrue(floor.exists())
        self.assertEqual(self.decision(kept_id)["status"], "blocked_by_guardrail")
        self.assertEqual(self.decision(floor_id)["status"], "blocked_by_guardrail")
        self.assertEqual(self.actions(), [])
        self.assertFalse((self.drive / "_QUARANTINE").exists())

    def test_custom_policy_prefix_blocks_execute_destination_before_creation(
        self,
    ) -> None:
        source = self.write("Archive/custom-dest.bin", b"payload")
        file_id = self.add_decision(source)
        policy = guardrails.GuardrailPolicy(
            extra_deny=(str(self.drive / "_QUARANTINE"),)
        )

        result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-policy-dest",
            policy=policy,
            now=NOW,
        )
        self.assertEqual(result.blocked, 1)
        self.assertEqual(result.moved, 0)
        self.assertTrue(source.exists())
        self.assertFalse((self.drive / "_QUARANTINE").exists())
        self.assertEqual(self.decision(file_id)["status"], "blocked_by_guardrail")
        self.assertEqual(self.actions(), [])

    def test_rollback_blocks_source_ancestor_junction(self) -> None:
        outside = self.root / "OutsideRollbackSource"
        outside.mkdir(parents=True, exist_ok=True)
        payload = outside / "restore.bin"
        payload.write_bytes(b"quarantined")
        batch_root = self.drive / "_QUARANTINE" / "batch-rb-source-junction"
        batch_root.mkdir(parents=True, exist_ok=True)
        junction = create_junction(batch_root / "Archive", outside)
        if junction is None:
            self.skipTest("host could not create a junction")
        self.addCleanup(remove_junction, junction)
        original = self.drive / "Archive" / "restore.bin"
        action_id = self.add_action(
            batch_id="batch-rb-source-junction",
            original_path=str(original),
            quarantine_path=str(junction / "restore.bin"),
            size_bytes=len(b"quarantined"),
        )

        result = executor.rollback_batch(
            self.connection,
            "batch-rb-source-junction",
            dry_run=False,
            now=NOW,
        )
        self.assertEqual(result.blocked, 1)
        self.assertEqual(result.restored, 0)
        self.assertTrue(payload.exists())
        self.assertFalse(original.exists())
        row = self.connection.execute(
            "SELECT status FROM quarantine_actions WHERE action_id = ?", (action_id,)
        ).fetchone()
        self.assertEqual(row["status"], "quarantined")

    def test_rollback_blocks_destination_parent_junction(self) -> None:
        source = (
            self.drive
            / "_QUARANTINE"
            / "batch-rb-dest-link"
            / "Archive"
            / "restore.bin"
        )
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(b"quarantined")
        outside = self.root / "OutsideRestore"
        outside.mkdir(parents=True, exist_ok=True)
        junction = create_junction(self.drive / "LinkedRestore", outside)
        if junction is None:
            self.skipTest("host could not create a junction")
        self.addCleanup(remove_junction, junction)
        original = junction / "restore.bin"
        action_id = self.add_action(
            batch_id="batch-rb-dest-link",
            original_path=str(original),
            quarantine_path=str(source),
            size_bytes=len(b"quarantined"),
        )

        result = executor.rollback_batch(
            self.connection, "batch-rb-dest-link", dry_run=False, now=NOW
        )
        self.assertEqual(result.blocked, 1)
        self.assertEqual(result.restored, 0)
        self.assertTrue(source.exists())
        self.assertFalse((outside / "restore.bin").exists())
        row = self.connection.execute(
            "SELECT status FROM quarantine_actions WHERE action_id = ?", (action_id,)
        ).fetchone()
        self.assertEqual(row["status"], "quarantined")

    def test_custom_policy_prefix_blocks_rollback_destination(self) -> None:
        source = (
            self.drive
            / "_QUARANTINE"
            / "batch-rb-policy"
            / "Archive"
            / "kept.bin"
        )
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(b"quarantined")
        original = self.drive / "CustomKeep" / "kept.bin"
        action_id = self.add_action(
            batch_id="batch-rb-policy",
            original_path=str(original),
            quarantine_path=str(source),
            size_bytes=len(b"quarantined"),
        )
        policy = guardrails.GuardrailPolicy(
            extra_deny=(str(self.drive / "CustomKeep"),)
        )

        result = executor.rollback_batch(
            self.connection,
            "batch-rb-policy",
            dry_run=False,
            policy=policy,
            now=NOW,
        )
        self.assertEqual(result.blocked, 1)
        self.assertEqual(result.restored, 0)
        self.assertTrue(source.exists())
        self.assertFalse(original.exists())
        self.assertFalse((self.drive / "CustomKeep").exists())
        row = self.connection.execute(
            "SELECT status FROM quarantine_actions WHERE action_id = ?", (action_id,)
        ).fetchone()
        self.assertEqual(row["status"], "quarantined")

    def test_purge_blocks_source_ancestor_junction(self) -> None:
        outside = self.root / "OutsidePurge"
        outside.mkdir(parents=True, exist_ok=True)
        payload = outside / "aged.iso"
        payload.write_bytes(b"aged payload")
        batch_root = self.drive / "_QUARANTINE" / "batch-purge-junction"
        batch_root.mkdir(parents=True, exist_ok=True)
        junction = create_junction(batch_root / "Archive", outside)
        if junction is None:
            self.skipTest("host could not create a junction")
        self.addCleanup(remove_junction, junction)
        aged = schema.to_utc_iso((NOW - timedelta(days=31)).timestamp())
        action_id = self.add_action(
            batch_id="batch-purge-junction",
            original_path=str(self.drive / "Archive" / "aged.iso"),
            quarantine_path=str(junction / "aged.iso"),
            size_bytes=len(b"aged payload"),
            moved_at=aged,
        )

        result = executor.purge_quarantine(
            self.connection,
            batch_id="batch-purge-junction",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            now=NOW,
        )
        self.assertEqual(result.blocked, 1)
        self.assertEqual(result.purged, 0)
        self.assertTrue(payload.exists())
        row = self.connection.execute(
            "SELECT status FROM quarantine_actions WHERE action_id = ?", (action_id,)
        ).fetchone()
        self.assertEqual(row["status"], "quarantined")

    def test_custom_policy_prefix_blocks_purge_source(self) -> None:
        source = (
            self.drive
            / "_QUARANTINE"
            / "batch-purge-policy"
            / "aged.iso"
        )
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(b"aged payload")
        aged = schema.to_utc_iso((NOW - timedelta(days=31)).timestamp())
        action_id = self.add_action(
            batch_id="batch-purge-policy",
            original_path=str(self.drive / "Archive" / "aged.iso"),
            quarantine_path=str(source),
            size_bytes=len(b"aged payload"),
            moved_at=aged,
        )
        policy = guardrails.GuardrailPolicy(
            extra_deny=(
                str(self.drive / "_QUARANTINE" / "batch-purge-policy"),
            )
        )

        result = executor.purge_quarantine(
            self.connection,
            batch_id="batch-purge-policy",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            policy=policy,
            now=NOW,
        )
        self.assertEqual(result.blocked, 1)
        self.assertEqual(result.purged, 0)
        self.assertTrue(source.exists())
        row = self.connection.execute(
            "SELECT status FROM quarantine_actions WHERE action_id = ?", (action_id,)
        ).fetchone()
        self.assertEqual(row["status"], "quarantined")

    def test_rollback_blocks_quarantine_path_outside_recorded_batch(self) -> None:
        source = self.drive / "_QUARANTINE" / "other-batch" / "Archive" / "restore.txt"
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(b"forged")
        original = self.drive / "Archive" / "restore.txt"
        action_id = self.add_action(
            batch_id="batch-rb",
            original_path=str(original),
            quarantine_path=str(source),
            size_bytes=len(b"forged"),
        )

        result = executor.rollback_batch(
            self.connection, "batch-rb", dry_run=False, now=NOW
        )
        self.assertEqual(result.blocked, 1)
        self.assertEqual(result.restored, 0)
        self.assertTrue(source.exists())
        self.assertFalse(original.exists())
        row = self.connection.execute(
            "SELECT status FROM quarantine_actions WHERE action_id = ?", (action_id,)
        ).fetchone()
        self.assertEqual(row["status"], "quarantined")

    def test_rollback_blocks_relative_or_unbatched_quarantine_path(self) -> None:
        relative_action = self.add_action(
            batch_id="batch-rb",
            original_path=str(self.drive / "Archive" / "relative.txt"),
            quarantine_path="_QUARANTINE/batch-rb/Archive/relative.txt",
        )
        unbatched = self.drive / "_QUARANTINE" / "unbatched.txt"
        unbatched.parent.mkdir(parents=True, exist_ok=True)
        unbatched.write_bytes(b"unbatched")
        unbatched_action = self.add_action(
            batch_id="batch-rb",
            original_path=str(self.drive / "Archive" / "unbatched.txt"),
            quarantine_path=str(unbatched),
        )

        result = executor.rollback_batch(
            self.connection, "batch-rb", dry_run=False, now=NOW
        )
        self.assertEqual(result.blocked, 2)
        self.assertEqual(result.restored, 0)
        self.assertTrue(unbatched.exists())
        for action_id in (relative_action, unbatched_action):
            row = self.connection.execute(
                "SELECT status FROM quarantine_actions WHERE action_id = ?",
                (action_id,),
            ).fetchone()
            self.assertEqual(row["status"], "quarantined")

    def test_purge_blocks_quarantine_path_outside_recorded_batch(self) -> None:
        source = self.drive / "_QUARANTINE" / "other-batch" / "aged.iso"
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(b"aged payload")
        original = self.drive / "Archive" / "aged.iso"
        aged = schema.to_utc_iso((NOW - timedelta(days=31)).timestamp())
        action_id = self.add_action(
            batch_id="batch-purge",
            original_path=str(original),
            quarantine_path=str(source),
            size_bytes=len(b"aged payload"),
            moved_at=aged,
        )

        with self.assertRaises(ValueError):
            executor.purge_quarantine(
                self.connection,
                batch_id="CON",
                older_than_days=30,
                confirm=True,
                dry_run=False,
                now=NOW,
            )
        result = executor.purge_quarantine(
            self.connection,
            batch_id="batch-purge",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            now=NOW,
        )
        self.assertEqual(result.blocked, 1)
        self.assertEqual(result.purged, 0)
        self.assertTrue(source.exists())
        row = self.connection.execute(
            "SELECT status FROM quarantine_actions WHERE action_id = ?", (action_id,)
        ).fetchone()
        self.assertEqual(row["status"], "quarantined")

    def test_cli_rejects_invalid_ids_and_roots_before_creating_database(self) -> None:
        missing_db = self.root / "never-created.sqlite3"
        commands = (
            [
                "execute",
                "--db",
                str(missing_db),
                "--drive-root",
                str(self.drive),
                "--batch-id",
                "..",
                "--apply",
            ],
            [
                "rollback",
                "--db",
                str(missing_db),
                "--batch",
                "bad/id",
            ],
            [
                "purge-quarantine",
                "--db",
                str(missing_db),
                "--batch",
                "CON",
            ],
            [
                "execute",
                "--db",
                str(missing_db),
                "--quarantine-root",
                str(self.drive / "_QUARANTINE"),
                "--batch-id",
                "batch-cli",
            ],
        )
        for argv in commands:
            with self.subTest(argv=argv[0]):
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    code = cli.main(argv)
                self.assertEqual(code, 1)
                self.assertFalse(missing_db.exists())
                self.assertTrue(stderr.getvalue().strip())

    def test_execute_defaults_to_dry_run_and_moves_nothing(self) -> None:
        signature = inspect.signature(executor.execute_quarantine)
        self.assertIs(signature.parameters["dry_run"].default, True)

        path = self.write("Archive/old.iso", b"dry-run payload")
        file_id = self.add_decision(path)

        result = executor.execute_quarantine(
            self.connection, drive_root=self.drive, batch_id="batch-dry", now=NOW
        )

        self.assertTrue(result.dry_run)
        self.assertEqual(result.planned, 1)
        self.assertEqual(result.moved, 0)
        self.assertTrue(path.exists())
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.decision(file_id)["status"], "pending")
        self.assertFalse((self.drive / "_QUARANTINE").exists())

    def test_confidence_gate_moves_high_and_leaves_low_untouched(self) -> None:
        high = self.write("Archive/high-confidence.iso", b"high payload")
        low = self.write("Downloads/low-confidence.bin", b"low payload")
        high_id = self.add_decision(high, confidence=0.95)
        low_id = self.add_decision(low, confidence=0.85)

        result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-conf",
            now=NOW,
        )

        self.assertEqual(result.moved, 1)
        expected = (
            self.drive
            / "_QUARANTINE"
            / "batch-conf"
            / "Archive"
            / "high-confidence.iso"
        )
        self.assertFalse(high.exists())
        self.assertEqual(expected.read_bytes(), b"high payload")
        self.assertTrue(low.exists())
        self.assertEqual(low.read_bytes(), b"low payload")

        self.assertEqual(self.decision(high_id)["status"], "applied")
        self.assertEqual(self.decision(low_id)["status"], "pending")
        self.assertEqual(self.file_status(high_id), "quarantined")
        self.assertEqual(self.file_status(low_id), "active")

        rows = self.actions("batch-conf")
        self.assertEqual(len(rows), 1)
        self.assertEqual(Path(rows[0]["original_path"]), high)
        self.assertEqual(Path(rows[0]["quarantine_path"]), expected)
        self.assertEqual(rows[0]["size_bytes"], len(b"high payload"))
        self.assertEqual(rows[0]["confidence"], 0.95)
        self.assertEqual(rows[0]["status"], "quarantined")
        self.assertIsNotNone(rows[0]["moved_at"])

    def test_forged_protected_path_is_blocked_at_execution_time(self) -> None:
        windows_root = os.path.splitdrive(os.getcwd())[0] + os.sep
        forged = os.path.join(windows_root, "Windows", "win.ini")
        file_id = self.add_decision(forged, confidence=0.99, absolute=True)

        result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            batch_id="batch-forged",
            now=NOW,
        )

        self.assertEqual(result.blocked, 1)
        self.assertEqual(result.moved, 0)
        self.assertEqual(self.decision(file_id)["status"], "blocked_by_guardrail")
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.file_status(file_id), "active")

    def test_dry_run_guardrail_block_does_not_mutate_database(self) -> None:
        windows_root = os.path.splitdrive(os.getcwd())[0] + os.sep
        forged = os.path.join(windows_root, "Windows", "win.ini")
        file_id = self.add_decision(forged, confidence=0.99, absolute=True)

        result = executor.execute_quarantine(
            self.connection, drive_root=self.drive, batch_id="batch-forged-dry"
        )

        self.assertEqual(result.blocked, 1)
        self.assertEqual(self.decision(file_id)["status"], "pending")
        self.assertEqual(self.actions(), [])

    def test_rollback_restores_exact_original_paths(self) -> None:
        first = self.write("Archive/one.txt", b"one")
        second = self.write("Archive/nested/two.txt", b"two")
        first_id = self.add_decision(first)
        second_id = self.add_decision(second)

        move = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-rb",
            now=NOW,
        )
        self.assertEqual(move.moved, 2)
        self.assertFalse(first.exists())
        self.assertFalse(second.exists())

        preview = executor.rollback_batch(self.connection, "batch-rb", now=NOW)
        self.assertTrue(preview.dry_run)
        self.assertEqual(preview.planned, 2)
        self.assertFalse(first.exists())

        restored = executor.rollback_batch(
            self.connection, "batch-rb", dry_run=False, now=NOW
        )
        self.assertEqual(restored.restored, 2)
        self.assertEqual(first.read_bytes(), b"one")
        self.assertEqual(second.read_bytes(), b"two")
        self.assertFalse((self.drive / "_QUARANTINE" / "batch-rb").exists())
        self.assertEqual(self.file_status(first_id), "restored")
        self.assertEqual(self.file_status(second_id), "restored")

        rows = self.actions("batch-rb")
        self.assertTrue(all(row["status"] == "restored" for row in rows))
        self.assertTrue(all(row["restored_at"] for row in rows))

    def test_rollback_path_and_refuses_to_overwrite(self) -> None:
        original = self.write("Downloads/single.bin", b"single")
        file_id = self.add_decision(original)
        executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-path",
            now=NOW,
        )

        original.write_bytes(b"operator replacement")
        blocked = executor.rollback_path(
            self.connection, original, dry_run=False, now=NOW
        )
        self.assertEqual(blocked.blocked, 1)
        self.assertEqual(original.read_bytes(), b"operator replacement")
        self.assertEqual(self.file_status(file_id), "quarantined")

        original.unlink()
        restored = executor.rollback_path(
            self.connection, original, dry_run=False, now=NOW
        )
        self.assertEqual(restored.restored, 1)
        self.assertEqual(original.read_bytes(), b"single")

    def test_cross_device_fallback_verifies_and_removes_source(self) -> None:
        path = self.write("Archive/cross-device.bin", b"cross-device payload")
        self.add_decision(path)

        with mock.patch.object(executor, "_same_device", return_value=False):
            result = executor.execute_quarantine(
                self.connection,
                dry_run=False,
                drive_root=self.drive,
                batch_id="batch-copy",
                now=NOW,
            )

        self.assertEqual(result.moved, 1)
        destination = (
            self.drive / "_QUARANTINE" / "batch-copy" / "Archive" / "cross-device.bin"
        )
        self.assertEqual(destination.read_bytes(), b"cross-device payload")
        self.assertFalse(path.exists())
        leftovers = list(destination.parent.glob(".triage-part-*"))
        self.assertEqual(leftovers, [])

    def test_purge_requires_confirmation_and_apply(self) -> None:
        path = self.write("Archive/aged.iso", b"aged payload")
        file_id = self.add_decision(path)
        executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-purge",
            now=NOW,
        )
        aged = schema.to_utc_iso((NOW - timedelta(days=31)).timestamp())
        self.connection.execute(
            "UPDATE quarantine_actions SET moved_at = ? WHERE batch_id = ?",
            (aged, "batch-purge"),
        )
        self.connection.commit()
        quarantined = self.actions("batch-purge")[0]["quarantine_path"]

        no_approval = executor.purge_quarantine(
            self.connection,
            batch_id="batch-purge",
            older_than_days=30,
            confirm=False,
            dry_run=False,
            now=NOW,
        )
        self.assertTrue(no_approval.approval_required)
        self.assertEqual(no_approval.purged, 0)
        self.assertTrue(Path(quarantined).exists())

        preview = executor.purge_quarantine(
            self.connection,
            batch_id="batch-purge",
            older_than_days=30,
            confirm=True,
            dry_run=True,
            now=NOW,
        )
        self.assertTrue(preview.approval_required)
        self.assertEqual(preview.purged, 0)
        self.assertTrue(Path(quarantined).exists())

        approved = executor.purge_quarantine(
            self.connection,
            batch_id="batch-purge",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            now=NOW,
        )
        self.assertEqual(approved.purged, 1)
        self.assertFalse(approved.approval_required)
        self.assertFalse(Path(quarantined).exists())
        row = self.actions("batch-purge")[0]
        self.assertEqual(row["status"], "purged")
        self.assertIsNotNone(row["purged_at"])
        self.assertEqual(self.file_status(file_id), "missing")

    def test_purge_respects_cooling_off_period(self) -> None:
        path = self.write("Archive/fresh.iso", b"fresh payload")
        self.add_decision(path)
        executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-fresh",
            now=NOW,
        )
        quarantined = self.actions("batch-fresh")[0]["quarantine_path"]

        result = executor.purge_quarantine(
            self.connection,
            batch_id="batch-fresh",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            now=NOW,
        )

        self.assertEqual(result.items, ())
        self.assertEqual(result.purged, 0)
        self.assertTrue(Path(quarantined).exists())

    def test_cli_execute_is_dry_run_by_default(self) -> None:
        path = self.write("Archive/cli.bin", b"cli payload")
        self.add_decision(path)

        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = cli.main(
                [
                    "execute",
                    "--db",
                    str(self.db_path),
                    "--drive-root",
                    str(self.drive),
                    "--batch-id",
                    "batch-cli",
                ]
            )

        self.assertEqual(code, 0)
        self.assertIn('"dry_run": true', stdout.getvalue())
        self.assertTrue(path.exists())
        self.assertEqual(self.actions(), [])

    def test_schema_exposes_quarantine_actions_and_constraints(self) -> None:
        schema.verify_schema(self.connection)
        indexes = {
            row["name"]
            for row in self.connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index'"
            ).fetchall()
        }
        self.assertIn("ux_quarantine_actions_live_path", indexes)
        self.assertEqual(
            self.connection.execute("PRAGMA foreign_keys").fetchone()[0], 1
        )

    def test_invalid_confidence_gate_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            executor.execute_quarantine(self.connection, min_confidence=1.5)


if __name__ == "__main__":
    unittest.main()

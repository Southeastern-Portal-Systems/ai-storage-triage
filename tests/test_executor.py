"""Phase 5 tests: confidence gate, guardrail re-check, atomic move, rollback, purge.

All files live in synthetic trees under ``.runtime/test-tmp``.  The forged
protected-path test inserts a fake ``C:\\Windows\\win.ini`` row but the executor
must block it before any filesystem call, so the real file is never inspected.
"""

from __future__ import annotations

import contextlib
import hashlib
import inspect
import io
import os
import sqlite3
import subprocess
import sys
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
        group_id: int | None = None,
        full_hash: str | None = None,
        mtime_utc: str | None = None,
        inode_id: str | None = None,
        nlink: int = 1,
    ) -> int:
        file_id = insert_file_row(
            self.connection,
            str(path) if absolute else path,
            run_id=self.run_id,
            size_bytes=size_bytes,
            full_hash=full_hash,
            mtime_utc=mtime_utc,
            inode_id=inode_id,
            nlink=nlink,
        )
        self.connection.execute(
            "INSERT INTO triage_decisions ("
            "file_id, group_id, verdict, confidence, category, reason, "
            "decision_source, status, created_at, updated_at"
            ") VALUES (?, ?, ?, ?, 'stale_installer_or_download', ?, ?, ?, ?, ?)",
            (
                file_id,
                group_id,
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

    def add_group(self, full_hash: str, *, size_bytes: int, file_count: int) -> int:
        cursor = self.connection.execute(
            "INSERT INTO duplicate_groups ("
            "full_hash, size_bytes, file_count, reclaimable_bytes, "
            "created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                full_hash,
                size_bytes,
                file_count,
                size_bytes * max(0, file_count - 1),
                schema.utc_now_iso(),
                schema.utc_now_iso(),
            ),
        )
        self.connection.commit()
        group_id = cursor.lastrowid
        if group_id is None:
            raise RuntimeError("SQLite did not return a group id")
        return int(group_id)

    @staticmethod
    def digest(payload: bytes) -> str:
        return hashlib.sha256(payload).hexdigest()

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

    def test_changed_source_is_blocked_and_returned_to_review(self) -> None:
        size_path = self.write("Archive/changed-size.bin", b"original payload")
        size_id = self.add_decision(
            size_path, full_hash=self.digest(b"original payload")
        )
        size_path.write_bytes(b"changed payload that is much longer")

        mtime_path = self.write("Archive/changed-mtime.bin", b"mtime payload")
        mtime_id = self.add_decision(mtime_path)
        info = os.lstat(mtime_path)
        os.utime(mtime_path, (info.st_atime + 30, info.st_mtime + 30))

        hash_path = self.write("Archive/changed-hash.bin", b"AAAA")
        hash_id = self.add_decision(hash_path, full_hash=self.digest(b"AAAA"))
        before_hash_edit = os.lstat(hash_path)
        hash_path.write_bytes(b"BBBB")
        os.utime(
            hash_path,
            ns=(before_hash_edit.st_atime_ns, before_hash_edit.st_mtime_ns),
        )

        result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-stale",
            now=NOW,
        )

        self.assertEqual(result.blocked, 3)
        self.assertEqual(result.moved, 0)
        self.assertEqual(result.planned, 0)
        self.assertTrue(size_path.exists())
        self.assertTrue(mtime_path.exists())
        self.assertEqual(hash_path.read_bytes(), b"BBBB")
        self.assertEqual(self.actions(), [])
        self.assertFalse((self.drive / "_QUARANTINE").exists())
        for file_id in (size_id, mtime_id, hash_id):
            row = self.decision(file_id)
            self.assertEqual(row["verdict"], "review")
            self.assertEqual(row["status"], "pending")
            self.assertEqual(self.file_status(file_id), "active")

        second = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-stale-again",
            now=NOW,
        )
        self.assertEqual(second.items, ())

    def test_stale_dry_run_does_not_mutate_database(self) -> None:
        path = self.write("Archive/stale-dry.bin", b"dry stale payload")
        file_id = self.add_decision(path)
        path.write_bytes(b"changed after scan")

        result = executor.execute_quarantine(
            self.connection,
            dry_run=True,
            drive_root=self.drive,
            batch_id="batch-stale-dry",
            now=NOW,
        )

        self.assertEqual(result.blocked, 1)
        self.assertEqual(result.moved, 0)
        self.assertEqual(self.decision(file_id)["verdict"], "quarantine")
        self.assertEqual(self.decision(file_id)["status"], "pending")
        self.assertEqual(self.actions(), [])

    def test_duplicate_group_moves_copy_only_with_surviving_keeper(self) -> None:
        payload = b"duplicate payload v1"
        digest = self.digest(payload)
        keeper = self.write("Archive/keeper.bin", payload)
        copy = self.write("Downloads/copy.bin", payload)
        group_id = self.add_group(digest, size_bytes=len(payload), file_count=2)
        self.add_decision(
            keeper,
            verdict="keep",
            confidence=1.0,
            source="rule",
            group_id=group_id,
            full_hash=digest,
        )
        copy_id = self.add_decision(
            copy,
            confidence=0.95,
            source="rule",
            group_id=group_id,
            full_hash=digest,
        )

        result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-group-ok",
            now=NOW,
        )

        self.assertEqual(result.moved, 1)
        self.assertEqual(result.blocked, 0)
        self.assertTrue(keeper.exists())
        self.assertFalse(copy.exists())
        self.assertEqual(self.decision(copy_id)["status"], "applied")
        self.assertEqual(len(self.actions("batch-group-ok")), 1)

    def test_duplicate_group_blocks_when_all_copies_are_targeted(self) -> None:
        payload = b"all targeted duplicate payload"
        digest = self.digest(payload)
        paths = [
            self.write("Archive/dup-a.bin", payload),
            self.write("Downloads/dup-b.bin", payload),
            self.write("Old/dup-c.bin", payload),
        ]
        group_id = self.add_group(digest, size_bytes=len(payload), file_count=3)
        file_ids = [
            self.add_decision(
                path,
                confidence=0.95,
                source="rule",
                group_id=group_id,
                full_hash=digest,
            )
            for path in paths
        ]

        result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-group-all",
            now=NOW,
        )

        self.assertEqual(result.blocked, 3)
        self.assertEqual(result.moved, 0)
        self.assertFalse((self.drive / "_QUARANTINE").exists())
        self.assertEqual(self.actions(), [])
        for path, file_id in zip(paths, file_ids):
            self.assertTrue(path.exists())
            row = self.decision(file_id)
            self.assertEqual(row["verdict"], "quarantine")
            self.assertEqual(row["status"], "pending")
            self.assertEqual(self.file_status(file_id), "active")

    def test_duplicate_group_moves_subset_and_keeps_one_copy(self) -> None:
        payload = b"partially targeted duplicate payload"
        digest = self.digest(payload)
        keeper = self.write("Archive/keep.bin", payload)
        first = self.write("Downloads/move-one.bin", payload)
        second = self.write("Old/move-two.bin", payload)
        group_id = self.add_group(digest, size_bytes=len(payload), file_count=3)
        self.add_decision(
            keeper,
            verdict="keep",
            confidence=1.0,
            source="rule",
            group_id=group_id,
            full_hash=digest,
        )
        for path in (first, second):
            self.add_decision(
                path,
                confidence=0.95,
                source="rule",
                group_id=group_id,
                full_hash=digest,
            )

        result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-group-subset",
            now=NOW,
        )

        self.assertEqual(result.moved, 2)
        self.assertEqual(result.blocked, 0)
        self.assertTrue(keeper.exists())
        self.assertFalse(first.exists())
        self.assertFalse(second.exists())

    def test_hardlinked_aliases_never_move_last_physical_copy(self) -> None:
        payload = b"hardlinked duplicate payload"
        digest = self.digest(payload)
        original = self.write("Archive/hardlink-a.bin", payload)
        alias = self.drive / "Archive" / "hardlink-b.bin"
        try:
            os.link(original, alias)
        except OSError:
            self.skipTest("host could not create a hardlink")
        info = os.lstat(original)
        inode_id = f"{info.st_dev}:{info.st_ino}"
        group_id = self.add_group(digest, size_bytes=len(payload), file_count=2)
        ids = [
            self.add_decision(
                path,
                confidence=0.95,
                source="rule",
                group_id=group_id,
                full_hash=digest,
                inode_id=inode_id,
                nlink=2,
            )
            for path in (original, alias)
        ]

        result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-hardlinks",
            now=NOW,
        )

        self.assertEqual(result.blocked, 2)
        self.assertEqual(result.moved, 0)
        self.assertEqual(original.read_bytes(), payload)
        self.assertEqual(alias.read_bytes(), payload)
        self.assertEqual(self.actions(), [])
        for file_id in ids:
            self.assertEqual(self.decision(file_id)["status"], "pending")

    def test_hardlinked_alias_counts_as_surviving_copy(self) -> None:
        payload = b"hardlinked alias keeper payload"
        digest = self.digest(payload)
        original = self.write("Archive/hardlink-target.bin", payload)
        alias = self.drive / "Archive" / "hardlink-keeper.bin"
        try:
            os.link(original, alias)
        except OSError:
            self.skipTest("host could not create a hardlink")
        info = os.lstat(original)
        inode_id = f"{info.st_dev}:{info.st_ino}"
        group_id = self.add_group(digest, size_bytes=len(payload), file_count=2)
        self.add_decision(
            alias,
            verdict="keep",
            confidence=1.0,
            source="rule",
            group_id=group_id,
            full_hash=digest,
            inode_id=inode_id,
            nlink=2,
        )
        target_id = self.add_decision(
            original,
            confidence=0.95,
            source="rule",
            group_id=group_id,
            full_hash=digest,
            inode_id=inode_id,
            nlink=2,
        )

        result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-hardlink-keeper",
            now=NOW,
        )

        self.assertEqual(result.moved, 1)
        self.assertEqual(result.blocked, 0)
        self.assertEqual(self.decision(target_id)["status"], "applied")
        self.assertTrue(alias.exists())
        self.assertEqual(alias.read_bytes(), payload)

    def test_missing_keeper_blocks_group_move_and_keeps_decision_pending(self) -> None:
        payload = b"missing keeper payload"
        digest = self.digest(payload)
        keeper = self.write("Archive/missing-keeper.bin", payload)
        copy = self.write("Downloads/copy.bin", payload)
        group_id = self.add_group(digest, size_bytes=len(payload), file_count=2)
        self.add_decision(
            keeper,
            verdict="keep",
            confidence=1.0,
            source="rule",
            group_id=group_id,
            full_hash=digest,
        )
        copy_id = self.add_decision(
            copy,
            confidence=0.95,
            source="rule",
            group_id=group_id,
            full_hash=digest,
        )
        keeper.unlink()

        result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-missing-keeper",
            now=NOW,
        )

        self.assertEqual(result.blocked, 1)
        self.assertEqual(result.moved, 0)
        self.assertTrue(copy.exists())
        self.assertEqual(self.actions(), [])
        item = result.items[0]
        self.assertIn("unavailable", item.reason)
        self.assertIn("missing", item.reason)
        row = self.decision(copy_id)
        self.assertEqual(row["verdict"], "quarantine")
        self.assertEqual(row["status"], "pending")
        self.assertEqual(self.file_status(copy_id), "active")

    def test_offline_keeper_blocks_group_move_with_explicit_reason(self) -> None:
        payload = b"offline keeper payload"
        digest = self.digest(payload)
        keeper = self.write("Archive/offline-keeper.bin", payload)
        copy = self.write("Downloads/offline-copy.bin", payload)
        group_id = self.add_group(digest, size_bytes=len(payload), file_count=2)
        self.add_decision(
            keeper,
            verdict="keep",
            confidence=1.0,
            source="rule",
            group_id=group_id,
            full_hash=digest,
        )
        copy_id = self.add_decision(
            copy,
            confidence=0.95,
            source="rule",
            group_id=group_id,
            full_hash=digest,
        )
        original_drive_available = executor._drive_available

        def fake_drive_available(path: object) -> bool:
            if guardrails.normalize_path(str(path)) == guardrails.normalize_path(
                str(keeper)
            ):
                return False
            return original_drive_available(path)

        with mock.patch.object(
            executor, "_drive_available", side_effect=fake_drive_available
        ):
            result = executor.execute_quarantine(
                self.connection,
                dry_run=False,
                drive_root=self.drive,
                batch_id="batch-offline-keeper",
                now=NOW,
            )

        self.assertEqual(result.blocked, 1)
        self.assertEqual(result.moved, 0)
        self.assertTrue(copy.exists())
        self.assertIn("offline", result.items[0].reason)
        self.assertEqual(self.decision(copy_id)["status"], "pending")
        self.assertEqual(self.actions(), [])

    def test_offline_source_blocks_without_changing_decision_status(self) -> None:
        path = self.write("Archive/offline-source.bin", b"offline source payload")
        file_id = self.add_decision(path)
        path.unlink()

        with mock.patch.object(executor, "_drive_available", return_value=False):
            result = executor.execute_quarantine(
                self.connection,
                dry_run=False,
                drive_root=self.drive,
                batch_id="batch-offline-source",
                now=NOW,
            )

        self.assertEqual(result.blocked, 1)
        self.assertEqual(result.moved, 0)
        self.assertIn("offline", result.items[0].reason)
        row = self.decision(file_id)
        self.assertEqual(row["verdict"], "quarantine")
        self.assertEqual(row["status"], "pending")
        self.assertEqual(self.actions(), [])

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
        action_columns = {
            row["name"]
            for row in self.connection.execute(
                "PRAGMA table_info('quarantine_actions')"
            ).fetchall()
        }
        self.assertTrue(
            {
                "sha256",
                "drive_root",
                "drive_serial",
                "quarantine_root",
                "batch_rel_path",
            }
            <= action_columns
        )
        decision_columns = {
            row["name"]
            for row in self.connection.execute(
                "PRAGMA table_info('triage_decisions')"
            ).fetchall()
        }
        self.assertIn("target_type", decision_columns)
        journal_tables = {
            row["name"]
            for row in self.connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        self.assertIn("quarantine_journal", journal_tables)

        action_id = self.add_action(
            batch_id="batch-schema",
            original_path=str(self.drive / "Archive" / "sha.bin"),
            quarantine_path=str(
                self.drive / "_QUARANTINE" / "batch-schema" / "Archive" / "sha.bin"
            ),
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute(
                "UPDATE quarantine_actions SET sha256 = '' WHERE action_id = ?",
                (action_id,),
            )
        self.connection.execute(
            "UPDATE quarantine_actions SET sha256 = ? WHERE action_id = ?",
            ("a" * 64, action_id),
        )
        self.connection.commit()
        self.assertEqual(
            self.connection.execute(
                "SELECT sha256 FROM quarantine_actions WHERE action_id = ?",
                (action_id,),
            ).fetchone()["sha256"],
            "a" * 64,
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute(
                "INSERT INTO quarantine_journal ("
                "batch_id, operation, phase, created_at, updated_at"
                ") VALUES ('batch-schema', 'move', 'bogus', 'now', 'now')"
            )
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute(
                "INSERT INTO quarantine_journal ("
                "batch_id, operation, phase, expected_sha256, created_at, updated_at"
                ") VALUES ('batch-schema', 'move', 'prepared', '', 'now', 'now')"
            )
        self.connection.rollback()

    def test_move_and_purge_use_full_synchronous_and_restore(self) -> None:
        path = self.write("Archive/durable.bin", b"durable payload")
        self.add_decision(path)
        observed: list[tuple[str, int]] = []
        original_move = executor._atomic_move
        original_delete = executor._delete_file

        def observing_move(source: str, destination: str) -> str:
            observed.append(
                (
                    "move",
                    int(
                        self.connection.execute("PRAGMA synchronous").fetchone()[0]
                    ),
                )
            )
            return original_move(source, destination)

        def observing_delete(target: str) -> None:
            observed.append(
                (
                    "purge",
                    int(
                        self.connection.execute("PRAGMA synchronous").fetchone()[0]
                    ),
                )
            )
            original_delete(target)

        self.assertEqual(
            int(self.connection.execute("PRAGMA synchronous").fetchone()[0]), 1
        )
        with mock.patch.object(executor, "_atomic_move", side_effect=observing_move):
            moved = executor.execute_quarantine(
                self.connection,
                dry_run=False,
                drive_root=self.drive,
                batch_id="batch-durable-move",
                now=NOW,
            )
        self.assertEqual(moved.moved, 1)
        self.assertEqual(observed, [("move", 2)])
        self.assertEqual(
            int(self.connection.execute("PRAGMA synchronous").fetchone()[0]), 1
        )

        observed.clear()
        with mock.patch.object(executor, "_delete_file", side_effect=observing_delete):
            purged = executor.purge_quarantine(
                self.connection,
                batch_id="batch-durable-move",
                older_than_days=0,
                confirm=True,
                dry_run=False,
                now=NOW,
            )
        self.assertEqual(purged.purged, 1)
        self.assertEqual(observed, [("purge", 2)])
        self.assertEqual(
            int(self.connection.execute("PRAGMA synchronous").fetchone()[0]), 1
        )

    def test_invalid_confidence_gate_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            executor.execute_quarantine(self.connection, min_confidence=1.5)

    def test_dry_run_operations_do_not_create_lock_file(self) -> None:
        path = self.write("Archive/preview-only.bin", b"preview payload")
        self.add_decision(path)
        lock_path = schema.writer_lock_path(self.connection)
        self.assertEqual(
            lock_path, self.db_path.with_name(self.db_path.name + ".lock")
        )
        self.assertEqual(lock_path.parent, self.db_path.parent)
        self.assertIn(".runtime", lock_path.parts)
        self.assertFalse(lock_path.exists())

        execute_preview = executor.execute_quarantine(
            self.connection,
            drive_root=self.drive,
            batch_id="batch-preview-lock",
            now=NOW,
        )
        self.assertEqual(execute_preview.planned, 1)
        self.assertFalse(lock_path.exists())

        source = (
            self.drive
            / "_QUARANTINE"
            / "batch-preview-lock"
            / "Archive"
            / "preview-restore.bin"
        )
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(b"quarantined preview")
        self.add_action(
            batch_id="batch-preview-lock",
            original_path=str(self.drive / "Archive" / "preview-restore.bin"),
            quarantine_path=str(source),
            size_bytes=len(b"quarantined preview"),
            moved_at=schema.to_utc_iso(NOW.timestamp()),
        )

        rollback_preview = executor.rollback_batch(
            self.connection, "batch-preview-lock", now=NOW
        )
        purge_preview = executor.purge_quarantine(
            self.connection,
            batch_id="batch-preview-lock",
            older_than_days=0,
            confirm=True,
            now=NOW,
        )
        self.assertEqual(rollback_preview.planned, 1)
        self.assertEqual(purge_preview.planned, 1)
        self.assertFalse(lock_path.exists())
        self.assertTrue(source.exists())

    def test_single_writer_lock_blocks_concurrent_apply_and_releases(self) -> None:
        path = self.write("Archive/locked-apply.bin", b"locked payload")
        file_id = self.add_decision(path)
        lock_path = schema.writer_lock_path(self.connection)

        with schema.writer_lock(self.connection):
            self.assertTrue(lock_path.exists())
            preview = executor.execute_quarantine(
                self.connection,
                drive_root=self.drive,
                batch_id="batch-lock",
                now=NOW,
            )
            self.assertEqual(preview.planned, 1)
            with self.assertRaises(schema.WriterLockBusy):
                executor.execute_quarantine(
                    self.connection,
                    dry_run=False,
                    drive_root=self.drive,
                    batch_id="batch-lock",
                    now=NOW,
                )
            self.assertTrue(path.exists())
            self.assertEqual(self.decision(file_id)["status"], "pending")
            self.assertEqual(self.actions(), [])
            self.assertFalse((self.drive / "_QUARANTINE").exists())

        moved = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-lock",
            now=NOW,
        )
        self.assertEqual(moved.moved, 1)
        with schema.writer_lock(self.connection):
            pass

    def test_lock_blocks_rollback_and_purge_apply(self) -> None:
        original = self.drive / "Archive" / "locked-restore.bin"
        source = (
            self.drive
            / "_QUARANTINE"
            / "batch-lock-restore"
            / "Archive"
            / "locked-restore.bin"
        )
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(b"quarantined locked content")
        action_id = self.add_action(
            batch_id="batch-lock-restore",
            original_path=str(original),
            quarantine_path=str(source),
            size_bytes=len(b"quarantined locked content"),
            moved_at=schema.to_utc_iso(NOW.timestamp()),
        )

        with schema.writer_lock(self.connection):
            with self.assertRaises(schema.WriterLockBusy):
                executor.rollback_batch(
                    self.connection,
                    "batch-lock-restore",
                    dry_run=False,
                    now=NOW,
                )
            with self.assertRaises(schema.WriterLockBusy):
                executor.rollback_path(
                    self.connection,
                    original,
                    dry_run=False,
                    now=NOW,
                )
            with self.assertRaises(schema.WriterLockBusy):
                executor.purge_quarantine(
                    self.connection,
                    batch_id="batch-lock-restore",
                    older_than_days=0,
                    confirm=True,
                    dry_run=False,
                    now=NOW,
                )
            self.assertTrue(source.exists())
            self.assertFalse(original.exists())
            row = self.connection.execute(
                "SELECT status FROM quarantine_actions WHERE action_id = ?",
                (action_id,),
            ).fetchone()
            self.assertEqual(row["status"], "quarantined")

        restored = executor.rollback_batch(
            self.connection,
            "batch-lock-restore",
            dry_run=False,
            now=NOW,
        )
        self.assertEqual(restored.restored, 1)
        self.assertEqual(original.read_bytes(), b"quarantined locked content")

    def test_writer_lock_releases_after_failure(self) -> None:
        path = self.write("Archive/failing-move.bin", b"failure payload")
        self.add_decision(path)

        with mock.patch.object(
            executor, "_atomic_move", side_effect=OSError("simulated move failure")
        ):
            failed_move = executor.execute_quarantine(
                self.connection,
                dry_run=False,
                drive_root=self.drive,
                batch_id="batch-lock-failure",
                now=NOW,
            )
        self.assertEqual(failed_move.failed, 1)
        self.assertEqual(failed_move.moved, 0)
        self.assertTrue(path.exists())
        with schema.writer_lock(self.connection):
            pass

        moved = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-lock-failure",
            now=NOW,
        )
        self.assertEqual(moved.moved, 1)

        with mock.patch.object(
            executor, "_delete_file", side_effect=OSError("simulated purge failure")
        ):
            failed_purge = executor.purge_quarantine(
                self.connection,
                batch_id="batch-lock-failure",
                older_than_days=0,
                confirm=True,
                dry_run=False,
                now=NOW,
            )
        self.assertEqual(failed_purge.failed, 1)
        self.assertEqual(failed_purge.purged, 0)
        with schema.writer_lock(self.connection):
            pass

    def test_writer_lock_blocks_other_process_and_releases_on_crash(self) -> None:
        holder_code = (
            "import sys\n"
            "import triage_schema as schema\n"
            "conn = schema.connect_database(sys.argv[1], initialize=False)\n"
            "with schema.writer_lock(conn):\n"
            "    print('LOCKED', flush=True)\n"
            "    sys.stdin.readline()\n"
            "conn.close()\n"
        )
        process = subprocess.Popen(
            [sys.executable, "-c", holder_code, str(self.db_path)],
            cwd=str(REPO_ROOT),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            line = process.stdout.readline().strip() if process.stdout else ""
            if line != "LOCKED":
                process.kill()
                _out, err = process.communicate(timeout=10)
                self.fail(f"holder process did not lock: {err}")
            with self.assertRaises(schema.WriterLockBusy):
                with schema.writer_lock(self.connection):
                    pass
            if process.stdin is not None:
                process.stdin.write("release\n")
                process.stdin.flush()
            _out, err = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 0, err)
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate(timeout=10)

        crash_code = (
            "import os, sys\n"
            "import triage_schema as schema\n"
            "conn = schema.connect_database(sys.argv[1], initialize=False)\n"
            "with schema.writer_lock(conn):\n"
            "    print('LOCKED', flush=True)\n"
            "    os._exit(9)\n"
        )
        crashed = subprocess.Popen(
            [sys.executable, "-c", crash_code, str(self.db_path)],
            cwd=str(REPO_ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            line = crashed.stdout.readline().strip() if crashed.stdout else ""
            if line != "LOCKED":
                crashed.kill()
                _out, err = crashed.communicate(timeout=10)
                self.fail(f"crash holder process did not lock: {err}")
            _out, _err = crashed.communicate(timeout=10)
            self.assertNotEqual(crashed.returncode, 0)
        finally:
            if crashed.poll() is None:
                crashed.kill()
                crashed.communicate(timeout=10)
        with schema.writer_lock(self.connection):
            pass

    def test_cli_execute_exits_nonzero_when_writer_lock_is_held(self) -> None:
        path = self.write("Archive/cli-locked.bin", b"cli locked payload")
        self.add_decision(path)

        with schema.writer_lock(self.connection):
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                code = cli.main(
                    [
                        "execute",
                        "--db",
                        str(self.db_path),
                        "--drive-root",
                        str(self.drive),
                        "--batch-id",
                        "batch-cli-lock",
                        "--apply",
                    ]
                )
            self.assertEqual(code, 1)
            self.assertIn("busy", stderr.getvalue().lower())
            self.assertTrue(path.exists())
            self.assertEqual(self.actions(), [])

        moved = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-cli-lock",
            now=NOW,
        )
        self.assertEqual(moved.moved, 1)


if __name__ == "__main__":
    unittest.main()

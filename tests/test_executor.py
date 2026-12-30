"""Phase 5 tests: confidence gate, guardrail re-check, atomic move, rollback, purge.

All files live in synthetic trees under ``.runtime/test-tmp``.  The forged
protected-path test inserts a fake ``C:\\Windows\\win.ini`` row but the executor
must block it before any filesystem call, so the real file is never inspected.
"""

from __future__ import annotations

import ast
import contextlib
import hashlib
import inspect
import io
import json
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
import triage_executor_journal as journal
import triage_guardrails as guardrails
import triage_identity as identity
import triage_platform as platform
import triage_preview as preview
import triage_scanner as scanner
import triage_schema as schema
from tests.helpers import (
    create_junction,
    insert_file_row,
    insert_quarantine_action_row,
    insert_scan_run,
    remove_junction,
    set_file_path,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURE_PARENT = REPO_ROOT / ".runtime" / "test-tmp"
NOW = datetime(2026, 11, 30, 12, 0, 0, tzinfo=timezone.utc)
_AUTO = object()


class CrashInjected(BaseException):
    """Simulate process loss between durable journal steps."""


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
        self._volume_patch = mock.patch.object(
            executor,
            "_resolve_volume",
            side_effect=self.resolve_synthetic_volume,
        )
        self._volume_patch.start()
        self.addCleanup(self._volume_patch.stop)

    # -- fixture helpers -------------------------------------------------

    def resolve_synthetic_volume(self, path: Path | str) -> scanner.VolumeIdentity:
        text = os.fspath(path)
        upper = text.upper()
        for letter in ("C", "D", "E"):
            if f"{letter}_MOCK" in upper:
                return scanner.VolumeIdentity(
                    root=str(path),
                    serial=f"FAKE-{letter}",
                    label=f"{letter}_mock",
                )
        return scanner.VolumeIdentity(
            root=str(path), serial="FAKE-D", label="D_mock"
        )

    def write(self, relative: str, payload: bytes) -> Path:
        path = self.drive / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        return path

    def add_decision_for_file(
        self,
        file_id: int,
        *,
        confidence: float = 0.95,
        verdict: str = "quarantine",
        source: str = "llm",
        status: str = "pending",
        group_id: int | None = None,
        category: str = "stale_installer_or_download",
        target_type: str | None = "file",
        bind: bool = True,
    ) -> int:
        file_row = self.connection.execute(
            "SELECT * FROM files WHERE file_id = ?", (int(file_id),)
        ).fetchone()
        if file_row is None:
            raise RuntimeError("decision file row is missing")
        if bind:
            source_generation, source_identity = identity.decision_binding(file_row)
        else:
            source_generation, source_identity = None, None
        self.connection.execute(
            "INSERT INTO triage_decisions ("
            "file_id, group_id, verdict, confidence, category, reason, "
            "decision_source, status, created_at, updated_at, target_type, "
            "source_content_generation, source_content_identity"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                file_id,
                group_id,
                verdict,
                confidence,
                category,
                "synthetic executor fixture",
                source,
                status,
                schema.utc_now_iso(),
                schema.utc_now_iso(),
                target_type,
                source_generation,
                source_identity,
            ),
        )
        self.connection.commit()
        return file_id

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
        category: str = "stale_installer_or_download",
        target_type: str | None = "file",
        bind: bool = True,
        drive_serial: object = _AUTO,
    ) -> int:
        resolved_inode = inode_id
        if resolved_inode is None and not absolute:
            try:
                info = os.lstat(path)
            except OSError:
                pass
            else:
                resolved_inode = identity.inode_identifier(info)
        resolved_serial = (
            "FAKE-D"
            if drive_serial is _AUTO
            else drive_serial
        )
        file_id = insert_file_row(
            self.connection,
            str(path) if absolute else path,
            run_id=self.run_id,
            size_bytes=size_bytes,
            full_hash=full_hash,
            mtime_utc=mtime_utc,
            inode_id=resolved_inode,
            nlink=nlink,
            drive_serial=resolved_serial,  # type: ignore[arg-type]
        )
        return self.add_decision_for_file(
            file_id,
            confidence=confidence,
            verdict=verdict,
            source=source,
            status=status,
            group_id=group_id,
            category=category,
            target_type=target_type,
            bind=bind,
        )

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

    def add_run_for_platform(self, platform: str) -> int:
        """Insert a completed run pinned to ``platform`` and return its id.

        Used to exercise cross-platform quarantine identity without depending on
        the host's own platform.
        """

        now = schema.utc_now_iso()
        cursor = self.connection.execute(
            "INSERT INTO scan_runs (started_at, finished_at, status, platform) "
            "VALUES (?, ?, 'completed', ?)",
            (now, now, platform),
        )
        self.connection.commit()
        run_id = cursor.lastrowid
        if run_id is None:
            raise RuntimeError("SQLite did not return a scan run id")
        return int(run_id)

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

    def journals(self, batch_id: str | None = None) -> list[sqlite3.Row]:
        if batch_id is None:
            return self.connection.execute(
                "SELECT * FROM quarantine_journal ORDER BY journal_id"
            ).fetchall()
        return self.connection.execute(
            "SELECT * FROM quarantine_journal WHERE batch_id = ? ORDER BY journal_id",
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
        sha256: str | None = None,
        drive_root: object = _AUTO,
        drive_serial: object = _AUTO,
        quarantine_root: object = _AUTO,
        batch_rel_path: object = _AUTO,
    ) -> int:
        if drive_root is _AUTO:
            resolved_root: str | None = str(self.drive)
        elif drive_root is None:
            resolved_root = None
        else:
            resolved_root = str(drive_root)
        if resolved_root is not None and quarantine_root is _AUTO:
            resolved_qroot: str | None = os.path.join(
                resolved_root, executor.QUARANTINE_FOLDER_NAME
            )
        else:
            resolved_qroot = (
                str(quarantine_root) if quarantine_root is not None else None
            )
        if resolved_root is not None and batch_rel_path is _AUTO:
            try:
                relative = os.path.relpath(
                    os.path.abspath(original_path), os.path.abspath(resolved_root)
                )
            except ValueError:
                relative = ""
            resolved_rel: str | None = relative.replace(os.sep, "/")
        else:
            resolved_rel = (
                str(batch_rel_path) if batch_rel_path is not None else None
            )
        resolved_serial = (
            "FAKE-D" if drive_serial is _AUTO else drive_serial
        )
        return insert_quarantine_action_row(
            self.connection,
            None,
            original_path=original_path,
            batch_id=batch_id,
            moved_at=moved_at
            or (schema.to_utc_iso(NOW.timestamp()) or schema.utc_now_iso()),
            quarantine_path=quarantine_path,
            status=status,
            size_bytes=size_bytes,
            source="operator",
            confidence=1.0,
            reason="fixture",
            sha256=sha256,
            drive_root=resolved_root,
            drive_serial=resolved_serial,
            quarantine_root=resolved_qroot,
            batch_rel_path=resolved_rel,
        )

    def add_move_journal(self, action_id: int) -> sqlite3.Row:
        """Give a directly inserted action the completed move entry purge needs."""
        action = self.connection.execute(
            "SELECT * FROM quarantine_actions WHERE action_id = ?", (int(action_id),)
        ).fetchone()
        now = schema.utc_now_iso()
        cursor = self.connection.execute(
            "INSERT INTO quarantine_journal ("
            "action_id, batch_id, decision_id, file_id, operation, phase, "
            "drive_root, drive_serial, quarantine_root, batch_rel_path, "
            "original_path, quarantine_path, size_bytes, expected_sha256, "
            "created_at, updated_at, completed_at"
            ") VALUES (?, ?, NULL, NULL, 'move', 'moved', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                int(action_id),
                action["batch_id"],
                action["drive_root"],
                action["drive_serial"],
                action["quarantine_root"],
                action["batch_rel_path"],
                action["original_path"],
                action["quarantine_path"],
                action["size_bytes"],
                action["sha256"],
                now,
                now,
                now,
            ),
        )
        self.connection.commit()
        return self.connection.execute(
            "SELECT * FROM quarantine_journal WHERE journal_id = ?",
            (int(cursor.lastrowid),),
        ).fetchone()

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
        set_file_path(
            self.connection,
            traversal_id,
            raw_traversal,
            rel_path=path,
        )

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
        set_file_path(
            self.connection,
            ads_id,
            str(path) + ":stream",
            rel_path=path,
        )
        trailing_id = self.add_decision(path, absolute=True, drive_serial=None)
        trailing_path = os.path.join(
            str(self.drive), "Archive", "trailing.", "victim.txt"
        )
        set_file_path(
            self.connection,
            trailing_id,
            trailing_path,
            rel_path=path,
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
            sha256=self.digest(b"quarantined"),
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
            sha256=self.digest(b"quarantined"),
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
            sha256=self.digest(b"quarantined"),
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
            sha256=self.digest(b"quarantined"),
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
            sha256=self.digest(b"aged payload"),
        )
        self.add_move_journal(action_id)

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
            sha256=self.digest(b"aged payload"),
        )
        self.add_move_journal(action_id)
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
            sha256=self.digest(b"forged"),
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
            size_bytes=len(b"unbatched"),
            sha256=self.digest(b"unbatched"),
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
            sha256=self.digest(b"aged payload"),
        )
        self.add_move_journal(action_id)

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

    def test_forged_ai_folder_and_high_risk_quarantine_is_refused(self) -> None:
        folder_member = self.write("Projects/Old/tool.bin", b"folder member")
        photo = self.write("Photos/family.jpg", b"family photo")
        personal = self.write("Archive/private.bin", b"private archive")
        folder_id = self.add_decision(
            folder_member,
            confidence=0.99,
            source="llm",
            target_type="folder",
            category="stale_installer_or_download",
        )
        photo_id = self.add_decision(
            photo,
            confidence=0.99,
            source="llm",
            target_type="file",
            category="stale_installer_or_download",
        )
        personal_id = self.add_decision(
            personal,
            confidence=0.99,
            source="llm",
            target_type="file",
            category="personal_archive",
        )

        dry_run = executor.execute_quarantine(
            self.connection,
            dry_run=True,
            drive_root=self.drive,
            batch_id="batch-ai-gate-dry",
            now=NOW,
        )
        self.assertEqual(dry_run.blocked, 3)
        self.assertEqual(dry_run.moved, 0)
        for file_id in (folder_id, photo_id, personal_id):
            self.assertEqual(self.decision(file_id)["status"], "pending")
            self.assertEqual(self.decision(file_id)["verdict"], "quarantine")
            self.assertEqual(self.decision(file_id)["decision_source"], "llm")

        applied = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-ai-gate",
            now=NOW,
        )
        self.assertEqual(applied.blocked, 3)
        self.assertEqual(applied.moved, 0)
        for path in (folder_member, photo, personal):
            self.assertTrue(path.exists())
        self.assertFalse((self.drive / "_QUARANTINE").exists())
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.journals(), [])
        for file_id in (folder_id, photo_id, personal_id):
            self.assertEqual(self.decision(file_id)["status"], "blocked_by_guardrail")
            self.assertEqual(self.decision(file_id)["verdict"], "quarantine")
            self.assertEqual(self.decision(file_id)["decision_source"], "llm")
            self.assertEqual(self.file_status(file_id), "active")

    def test_rule_and_operator_high_risk_or_folder_decisions_remain_eligible(self) -> None:
        rule_photo = self.write("Photos/rule-copy.jpg", b"rule approved")
        operator_folder = self.write("Projects/Operator/tool.bin", b"operator approved")
        rule_id = self.add_decision(
            rule_photo,
            confidence=0.99,
            source="rule",
            target_type="folder",
            category="personal_archive",
        )
        operator_id = self.add_decision(
            operator_folder,
            confidence=1.0,
            source="operator",
            target_type="folder",
            category="personal_archive",
        )

        result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-human-approved",
            now=NOW,
        )

        self.assertEqual(result.moved, 2)
        self.assertEqual(result.blocked, 0)
        self.assertFalse(rule_photo.exists())
        self.assertFalse(operator_folder.exists())
        self.assertEqual(self.decision(rule_id)["status"], "applied")
        self.assertEqual(self.decision(operator_id)["status"], "applied")
        self.assertEqual(self.file_status(rule_id), "quarantined")
        self.assertEqual(self.file_status(operator_id), "quarantined")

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

    def test_approve_replace_rescan_execute_refuses_stale_approval(self) -> None:
        target = self.write("Archive/rescan-replaced.bin", b"approved content")
        resolver = lambda path: scanner.VolumeIdentity(  # noqa: E731
            root=str(self.drive), serial="FAKE-D", label="D_mock"
        )
        inventory = scanner.InventoryScanner(
            self.connection, volume_resolver=resolver
        )
        first = inventory.scan([str(self.drive)])
        self.assertEqual(first.errors, 0)
        scanned = self.connection.execute(
            "SELECT * FROM files WHERE abs_path = ?", (str(target),)
        ).fetchone()
        self.assertIsNotNone(scanned)
        file_id = int(scanned["file_id"])
        self.add_decision_for_file(
            file_id,
            confidence=0.95,
            source="operator",
        )

        replacement = b"replacement content after approval"
        target.write_bytes(replacement)
        future = target.stat().st_mtime + 120
        os.utime(target, (future, future))
        second = inventory.scan([str(self.drive)])
        self.assertEqual(second.updated, 1)

        updated_file = self.connection.execute(
            "SELECT * FROM files WHERE file_id = ?", (file_id,)
        ).fetchone()
        self.assertEqual(updated_file["content_generation"], 2)
        invalidated = self.decision(file_id)
        self.assertEqual(invalidated["verdict"], "review")
        self.assertIn("invalidated: file content changed", invalidated["reason"])

        result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-rescan-replaced",
            now=NOW,
        )
        self.assertEqual(result.items, ())
        self.assertEqual(result.moved, 0)
        self.assertTrue(target.exists())
        self.assertEqual(target.read_bytes(), replacement)
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.journals(), [])
        decision = self.decision(file_id)
        self.assertEqual(decision["verdict"], "review")
        self.assertEqual(decision["status"], "pending")
        self.assertEqual(decision["source_content_generation"], 1)
        self.assertEqual(self.file_status(file_id), "active")

    def test_executor_refuses_stale_binding_after_refreshed_inventory(self) -> None:
        path = self.write("Archive/refreshed-inventory.bin", b"original approved")
        file_id = self.add_decision(
            path,
            full_hash=self.digest(b"original approved"),
        )
        self.assertEqual(self.decision(file_id)["source_content_generation"], 1)

        replacement = b"replacement content with refreshed inventory metadata"
        path.write_bytes(replacement)
        info = os.lstat(path)
        mtime_text = schema.to_utc_iso(info.st_mtime)
        ctime_text = schema.to_utc_iso(info.st_ctime)
        self.assertIsNotNone(mtime_text)
        self.assertIsNotNone(ctime_text)
        set_file_path(
            self.connection,
            file_id,
            path,
            rel_path="Archive/refreshed-inventory.bin",
        )
        self.connection.execute(
            "UPDATE files SET drive_serial = ?, size_bytes = ?, mtime_utc = ?, "
            "ctime_utc = ?, inode_id = ?, full_hash = ?, "
            "content_generation = 2 WHERE file_id = ?",
            (
                "FAKE-D",
                int(info.st_size),
                mtime_text,
                ctime_text,
                identity.inode_identifier(info),
                self.digest(replacement),
                file_id,
            ),
        )
        self.connection.commit()

        result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-refreshed-inventory",
            now=NOW,
        )
        self.assertEqual(result.blocked, 1)
        self.assertEqual(result.moved, 0)
        self.assertTrue(path.exists())
        self.assertEqual(path.read_bytes(), replacement)
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.journals(), [])
        file_row = self.connection.execute(
            "SELECT status FROM files WHERE file_id = ?", (file_id,)
        ).fetchone()
        self.assertEqual(file_row["status"], "active")
        decision = self.decision(file_id)
        self.assertEqual(decision["verdict"], "review")
        self.assertEqual(decision["confidence"], 0.0)
        self.assertEqual(decision["status"], "pending")
        self.assertEqual(decision["source_content_generation"], 1)
        self.assertIn("content", decision["reason"])
        self.assertIn("re-review required", decision["reason"])

    def test_executor_refuses_replacement_with_same_size_and_mtime_via_inode(
        self,
    ) -> None:
        payload = b"AAAA"
        replacement = b"BBBB"
        path = self.write("Archive/inode-swap.bin", payload)
        file_id = self.add_decision(path)
        before = os.lstat(path)

        replacement_path = path.with_name(path.name + ".replacement")
        replacement_path.write_bytes(replacement)
        os.utime(
            replacement_path,
            ns=(before.st_atime_ns, before.st_mtime_ns),
        )
        os.replace(replacement_path, path)
        after = os.lstat(path)
        self.assertEqual(int(after.st_size), len(payload))
        self.assertEqual(after.st_mtime_ns, before.st_mtime_ns)
        if identity.inode_identifier(after) == identity.inode_identifier(before):
            self.skipTest("host filesystem reused inode identity for replacement")

        result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-inode-swap",
            now=NOW,
        )
        self.assertEqual(result.blocked, 1)
        self.assertEqual(result.moved, 0)
        self.assertTrue(path.exists())
        self.assertEqual(path.read_bytes(), replacement)
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.journals(), [])
        decision = self.decision(file_id)
        self.assertEqual(decision["verdict"], "review")
        self.assertEqual(decision["status"], "pending")
        self.assertIn("file identity differs", decision["reason"])

    def test_legacy_unbound_decision_fails_closed(self) -> None:
        path = self.write("Archive/legacy-unbound.bin", b"legacy content")
        file_id = self.add_decision(path, bind=False)
        self.assertIsNone(self.decision(file_id)["source_content_generation"])
        self.assertIsNone(self.decision(file_id)["source_content_identity"])

        dry = executor.execute_quarantine(
            self.connection,
            dry_run=True,
            drive_root=self.drive,
            batch_id="batch-legacy-unbound-dry",
            now=NOW,
        )
        self.assertEqual(dry.blocked, 1)
        self.assertEqual(dry.moved, 0)
        self.assertEqual(self.decision(file_id)["verdict"], "quarantine")
        self.assertEqual(self.decision(file_id)["status"], "pending")

        result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-legacy-unbound",
            now=NOW,
        )
        self.assertEqual(result.blocked, 1)
        self.assertEqual(result.moved, 0)
        self.assertTrue(path.exists())
        self.assertEqual(path.read_bytes(), b"legacy content")
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.journals(), [])
        decision = self.decision(file_id)
        self.assertEqual(decision["verdict"], "review")
        self.assertEqual(decision["confidence"], 0.0)
        self.assertEqual(decision["status"], "pending")
        self.assertIsNone(decision["source_content_generation"])
        self.assertIsNone(decision["source_content_identity"])
        self.assertIn("no content identity binding", decision["reason"])
        self.assertEqual(self.file_status(file_id), "active")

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
        payload = json.loads(stdout.getvalue())
        self.assertIn("preview_id", payload)
        self.assertEqual(payload["buckets"]["move"]["count"], 1)
        self.assertIn("folder", payload["groups"])
        self.assertTrue(path.exists())
        self.assertEqual(self.actions(), [])

    def test_grouped_preview_reports_buckets_groups_and_zero_writes(self) -> None:
        duplicate_payload = b"duplicate preview payload"
        duplicate_hash = self.digest(duplicate_payload)
        move_path = self.write("Archive/move.iso", duplicate_payload)
        stay_path = self.write("Projects/keep.txt", duplicate_payload)
        stale_path = self.write("Archive/stale.iso", b"stale original")
        blocked_path = self.write("Projects/Old/tool.bin", b"folder member")
        applied_path = self.write("Archive/applied.iso", b"applied payload")
        group_id = self.add_group(
            duplicate_hash,
            size_bytes=len(duplicate_payload),
            file_count=2,
        )
        move_file = self.add_decision(
            move_path,
            confidence=0.95,
            source="llm",
            group_id=group_id,
            category="stale_installer_or_download",
            full_hash=duplicate_hash,
        )
        stay_file = self.add_decision(
            stay_path,
            verdict="keep",
            confidence=1.0,
            source="rule",
            group_id=group_id,
            category="active_project",
            full_hash=duplicate_hash,
        )
        stale_file = self.add_decision(
            stale_path,
            confidence=0.95,
            source="rule",
            category="regenerable_build_artifact",
        )
        stale_path.write_bytes(b"changed payload after analysis")
        blocked_file = self.add_decision(
            blocked_path,
            confidence=0.99,
            source="llm",
            target_type="folder",
            category="stale_installer_or_download",
        )
        applied_file = self.add_decision(
            applied_path,
            confidence=0.95,
            source="llm",
            status="applied",
            category="personal_archive",
        )
        tables = (
            "files",
            "triage_decisions",
            "quarantine_actions",
            "quarantine_journal",
        )
        before_counts = {
            table: int(
                self.connection.execute(
                    f"SELECT COUNT(*) AS n FROM {table}"
                ).fetchone()["n"]
            )
            for table in tables
        }
        before_changes = self.connection.total_changes
        lock_path = schema.writer_lock_path(self.connection)

        payload = preview.build_cleanup_preview(
            self.connection, drive_root=self.drive, now=NOW
        )

        self.assertTrue(payload["dry_run"])
        self.assertEqual(len(payload["preview_id"]), 64)
        self.assertEqual(payload["buckets"]["move"]["count"], 1)
        self.assertEqual(payload["buckets"]["move"]["bytes"], len(duplicate_payload))
        self.assertEqual(payload["buckets"]["stay"]["count"], 1)
        self.assertEqual(payload["buckets"]["stale"]["count"], 1)
        self.assertEqual(payload["buckets"]["already_applied"]["count"], 1)
        self.assertEqual(payload["buckets"]["blocked"]["count"], 1)
        self.assertEqual(payload["total"]["decisions"], 5)

        by_file = {item["file_id"]: item for item in payload["items"]}
        self.assertEqual(by_file[move_file]["bucket"], "move")
        self.assertEqual(by_file[stay_file]["bucket"], "stay")
        self.assertEqual(by_file[stale_file]["bucket"], "stale")
        self.assertIn(
            "source changed since analysis", by_file[stale_file]["reason"]
        )
        self.assertEqual(by_file[blocked_file]["bucket"], "blocked")
        self.assertEqual(by_file[applied_file]["bucket"], "already_applied")

        folders = {group["key"]: group for group in payload["groups"]["folder"]}
        archive_key = str(move_path.parent)
        self.assertEqual(folders[archive_key]["counts"]["move"], 1)
        self.assertEqual(folders[archive_key]["counts"]["stale"], 1)
        self.assertEqual(folders[archive_key]["counts"]["already_applied"], 1)
        categories = {
            group["key"]: group for group in payload["groups"]["category"]
        }
        self.assertEqual(categories["active_project"]["counts"]["stay"], 1)
        sources = {
            group["key"]: group
            for group in payload["groups"]["decision_source"]
        }
        self.assertEqual(sources["llm"]["counts"]["move"], 1)
        groups = {
            group["key"]: group
            for group in payload["groups"]["duplicate_group"]
        }
        group_entry = groups[f"group:{group_id}"]
        self.assertEqual(group_entry["counts"]["move"], 1)
        self.assertEqual(group_entry["counts"]["stay"], 1)
        self.assertIn("ungrouped", groups)

        self.assertEqual(self.connection.total_changes, before_changes)
        for table in tables:
            after = int(
                self.connection.execute(
                    f"SELECT COUNT(*) AS n FROM {table}"
                ).fetchone()["n"]
            )
            self.assertEqual(after, before_counts[table])
        self.assertFalse(lock_path.exists())
        self.assertFalse((self.drive / "_QUARANTINE").exists())
        self.assertTrue(move_path.exists())
        self.assertEqual(stale_path.read_bytes(), b"changed payload after analysis")

        narrow = preview.build_cleanup_preview(
            self.connection,
            drive_root=self.drive,
            now=NOW,
            group_by="folder",
        )
        self.assertEqual(narrow["preview_id"], payload["preview_id"])
        self.assertEqual(list(narrow["groups"]), ["folder"])
        with self.assertRaises(ValueError):
            preview.build_cleanup_preview(
                self.connection, drive_root=self.drive, group_by="bad"
            )

    def test_preview_bound_apply_refuses_stale_snapshot_and_allows_matching(
        self,
    ) -> None:
        changed_path = self.write("Archive/preview-bound.bin", b"approved payload")
        changed_file = self.add_decision(changed_path, confidence=0.95)
        decision_id = int(
            self.connection.execute(
                "SELECT decision_id FROM triage_decisions WHERE file_id = ?",
                (changed_file,),
            ).fetchone()["decision_id"]
        )
        first = preview.build_cleanup_preview(
            self.connection, drive_root=self.drive, now=NOW
        )
        self.assertEqual(first["buckets"]["move"]["count"], 1)

        with self.connection:
            self.connection.execute(
                "UPDATE triage_decisions SET verdict = 'keep', confidence = 1.0, "
                "updated_at = ? WHERE decision_id = ?",
                (schema.utc_now_iso(), decision_id),
            )
        with self.assertRaises(preview.StalePreviewError) as raised:
            executor.execute_quarantine(
                self.connection,
                dry_run=False,
                drive_root=self.drive,
                batch_id="batch-preview-stale",
                now=NOW,
                expected_preview_id=first["preview_id"],
            )
        self.assertIn("re-run preview", str(raised.exception))
        self.assertTrue(changed_path.exists())
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.journals(), [])

        refreshed = preview.build_cleanup_preview(
            self.connection, drive_root=self.drive, now=NOW
        )
        self.assertNotEqual(refreshed["preview_id"], first["preview_id"])
        self.assertEqual(refreshed["buckets"]["stay"]["count"], 1)
        unchanged_apply = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-preview-unchanged",
            now=NOW,
            expected_preview_id=refreshed["preview_id"],
        )
        self.assertEqual(unchanged_apply.moved, 0)
        self.assertEqual(self.actions(), [])

        ok_path = self.write("Archive/preview-ok.bin", b"fresh preview payload")
        self.add_decision(ok_path, confidence=0.95)
        matched = preview.build_cleanup_preview(
            self.connection, drive_root=self.drive, now=NOW
        )
        moved = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-preview-matched",
            now=NOW,
            expected_preview_id=matched["preview_id"],
        )
        self.assertEqual(moved.moved, 1)
        self.assertFalse(ok_path.exists())
        self.assertEqual(len(self.actions("batch-preview-matched")), 1)

        disk_path = self.write("Archive/preview-disk.bin", b"disk preview payload")
        self.add_decision(disk_path, confidence=0.95)
        disk_preview = preview.build_cleanup_preview(
            self.connection, drive_root=self.drive, now=NOW
        )
        disk_path.write_bytes(b"disk content changed after preview")
        with self.assertRaises(preview.StalePreviewError):
            executor.execute_quarantine(
                self.connection,
                dry_run=False,
                drive_root=self.drive,
                batch_id="batch-preview-disk-stale",
                now=NOW,
                expected_preview_id=disk_preview["preview_id"],
            )
        self.assertEqual(disk_path.read_bytes(), b"disk content changed after preview")
        self.assertEqual(self.actions("batch-preview-disk-stale"), [])

    def test_cli_preview_is_read_only_and_rejects_stale_preview_id(self) -> None:
        missing_db = self.root / "preview-never-created.sqlite3"
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = cli.main(["preview", "--db", str(missing_db)])
        self.assertEqual(code, 1)
        self.assertFalse(missing_db.exists())
        self.assertTrue(stderr.getvalue().strip())

        path = self.write("Archive/cli-preview.bin", b"cli preview payload")
        self.add_decision(path, confidence=0.95)
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = cli.main(
                [
                    "preview",
                    "--db",
                    str(self.db_path),
                    "--drive-root",
                    str(self.drive),
                    "--group-by",
                    "folder",
                ]
            )
        self.assertEqual(code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertTrue(payload["dry_run"])
        self.assertEqual(payload["buckets"]["move"]["count"], 1)
        self.assertEqual(list(payload["groups"]), ["folder"])
        preview_id = payload["preview_id"]
        self.assertEqual(len(preview_id), 64)
        self.assertFalse((self.drive / "_QUARANTINE").exists())
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.journals(), [])

        path.write_bytes(b"cli content changed after preview")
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
                    "batch-cli-preview",
                    "--apply",
                    "--preview-id",
                    preview_id,
                ]
            )
        self.assertEqual(code, 1)
        self.assertIn("preview is stale", stderr.getvalue())
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.journals(), [])
        self.assertEqual(path.read_bytes(), b"cli content changed after preview")

        with self.assertRaises(ValueError):
            executor.execute_quarantine(
                self.connection,
                dry_run=True,
                expected_preview_id=123,  # type: ignore[arg-type]
            )

    def test_cli_dry_run_keeps_healthy_rows_and_blocks_malformed_sizes(self) -> None:
        healthy_payload = b"healthy preview payload"
        healthy_path = self.write("Archive/healthy-preview.bin", healthy_payload)
        healthy_file = self.add_decision(healthy_path, confidence=0.95)
        malformed_payload = b"malformed preview payload"
        malformed_path = self.write("Archive/malformed-preview.bin", malformed_payload)
        malformed_file = self.add_decision(malformed_path, confidence=0.95)
        self.connection.execute(
            "UPDATE files SET size_bytes = ? WHERE file_id = ?",
            ("not-a-size", malformed_file),
        )
        self.connection.commit()
        lock_path = schema.writer_lock_path(self.connection)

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
                    "batch-cli-mixed-size",
                ]
            )

        self.assertEqual(code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertTrue(payload["dry_run"])
        self.assertEqual(payload["buckets"]["move"]["count"], 1)
        self.assertEqual(payload["buckets"]["blocked"]["count"], 1)
        self.assertEqual(
            payload["buckets"]["move"]["bytes"], len(healthy_payload)
        )
        self.assertEqual(payload["buckets"]["blocked"]["unknown_sizes"], 1)
        by_file = {item["file_id"]: item for item in payload["items"]}
        self.assertEqual(by_file[healthy_file]["status"], "planned")
        self.assertEqual(by_file[malformed_file]["status"], "blocked")
        self.assertIsNone(by_file[malformed_file]["size_bytes"])
        self.assertIn(
            "inventory size is malformed", by_file[malformed_file]["reason"]
        )

        # A dry run is read-only, even with one unreadable stored size.
        self.assertTrue(healthy_path.exists())
        self.assertTrue(malformed_path.exists())
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.journals(), [])
        self.assertFalse(lock_path.exists())
        self.assertEqual(self.decision(healthy_file)["status"], "pending")
        self.assertEqual(self.decision(malformed_file)["status"], "pending")

    def test_preview_bound_apply_moves_healthy_rows_and_keeps_malformed_blocked(
        self,
    ) -> None:
        healthy_payload = b"bound preview payload"
        healthy_path = self.write("Archive/bound-healthy.bin", healthy_payload)
        healthy_file = self.add_decision(healthy_path, confidence=0.95)
        malformed_payload = b"bound malformed payload"
        malformed_path = self.write("Archive/bound-malformed.bin", malformed_payload)
        malformed_file = self.add_decision(malformed_path, confidence=0.95)
        self.connection.execute(
            "UPDATE files SET size_bytes = ? WHERE file_id = ?",
            (float("inf"), malformed_file),
        )
        self.connection.commit()

        first = preview.build_cleanup_preview(
            self.connection, drive_root=self.drive, now=NOW
        )
        self.assertEqual(first["buckets"]["move"]["count"], 1)
        self.assertEqual(first["buckets"]["blocked"]["count"], 1)
        self.assertEqual(first["total"]["bytes"], len(healthy_payload))
        self.assertEqual(first["total"]["unknown_sizes"], 1)
        by_file = {item["file_id"]: item for item in first["items"]}
        self.assertEqual(by_file[healthy_file]["bucket"], "move")
        self.assertEqual(by_file[malformed_file]["bucket"], "blocked")
        self.assertIsNone(by_file[malformed_file]["size_bytes"])
        self.assertEqual(
            preview.preview_fingerprint(
                self.connection, drive_root=self.drive, now=NOW
            ),
            first["preview_id"],
        )

        applied = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-bound-mixed-size",
            now=NOW,
            expected_preview_id=first["preview_id"],
        )

        self.assertEqual(applied.moved, 1)
        self.assertEqual(applied.blocked, 1)
        self.assertFalse(healthy_path.exists())
        self.assertTrue(malformed_path.exists())
        self.assertEqual(malformed_path.read_bytes(), malformed_payload)
        self.assertEqual(len(self.actions("batch-bound-mixed-size")), 1)
        self.assertEqual(self.decision(healthy_file)["status"], "applied")
        self.assertEqual(
            self.decision(malformed_file)["status"], "blocked_by_guardrail"
        )

    def test_preview_bound_apply_rejects_changed_malformed_size_before_writes(
        self,
    ) -> None:
        healthy_payload = b"stale fingerprint healthy payload"
        healthy_path = self.write("Archive/stale-healthy.bin", healthy_payload)
        healthy_file = self.add_decision(healthy_path, confidence=0.95)
        malformed_payload = b"stale fingerprint malformed payload"
        malformed_path = self.write("Archive/stale-malformed.bin", malformed_payload)
        malformed_file = self.add_decision(malformed_path, confidence=0.95)
        self.connection.execute(
            "UPDATE files SET size_bytes = ? WHERE file_id = ?",
            ("not-a-size", malformed_file),
        )
        self.connection.commit()

        first = preview.build_cleanup_preview(
            self.connection, drive_root=self.drive, now=NOW
        )
        first_item = next(
            item for item in first["items"] if item["file_id"] == malformed_file
        )
        self.assertIsNone(first_item["size_bytes"])

        # Same row, a different unreadable value: both display as NULL, so the
        # fingerprint has to separate them or a bound apply would ride a
        # preview that no longer describes the store.
        self.connection.execute(
            "UPDATE files SET size_bytes = ? WHERE file_id = ?",
            (4.5, malformed_file),
        )
        self.connection.commit()

        self.assertNotEqual(
            preview.preview_fingerprint(
                self.connection, drive_root=self.drive, now=NOW
            ),
            first["preview_id"],
        )
        with self.assertRaises(preview.StalePreviewError) as raised:
            executor.execute_quarantine(
                self.connection,
                dry_run=False,
                drive_root=self.drive,
                batch_id="batch-stale-malformed-size",
                now=NOW,
                expected_preview_id=first["preview_id"],
            )
        self.assertIn("re-run preview", str(raised.exception))

        # Refused before reconciliation, moves, actions and journals.
        self.assertTrue(healthy_path.exists())
        self.assertEqual(healthy_path.read_bytes(), healthy_payload)
        self.assertTrue(malformed_path.exists())
        self.assertEqual(malformed_path.read_bytes(), malformed_payload)
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.journals(), [])
        self.assertEqual(self.decision(healthy_file)["status"], "pending")
        self.assertEqual(self.decision(malformed_file)["status"], "pending")

        # A fresh preview of the new value is still usable and still reports
        # an unknown size in the public output.
        refreshed = preview.build_cleanup_preview(
            self.connection, drive_root=self.drive, now=NOW
        )
        self.assertNotEqual(refreshed["preview_id"], first["preview_id"])
        refreshed_item = next(
            item for item in refreshed["items"] if item["file_id"] == malformed_file
        )
        self.assertIsNone(refreshed_item["size_bytes"])
        applied = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-stale-malformed-size-refreshed",
            now=NOW,
            expected_preview_id=refreshed["preview_id"],
        )
        self.assertEqual(applied.moved, 1)
        self.assertEqual(applied.blocked, 1)
        self.assertFalse(healthy_path.exists())
        self.assertTrue(malformed_path.exists())
        self.assertEqual(malformed_path.read_bytes(), malformed_payload)

    def test_schema_exposes_quarantine_actions_and_constraints(self) -> None:
        schema.verify_schema(self.connection)
        indexes = {
            row["name"]
            for row in self.connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index'"
            ).fetchall()
        }
        self.assertIn("ux_quarantine_actions_live_path_key", indexes)
        self.assertNotIn("ux_quarantine_actions_live_path", indexes)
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

    def test_live_move_writes_a_valid_original_path_key(self) -> None:
        path = self.write("Archive/keyed-move.bin", b"keyed move payload")
        self.add_decision(path)

        result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-keyed-move",
            now=NOW,
        )

        self.assertEqual(result.moved, 1)
        action = self.actions("batch-keyed-move")[0]
        platform = self.connection.execute(
            "SELECT platform FROM scan_runs WHERE run_id = ?", (self.run_id,)
        ).fetchone()["platform"]
        self.assertTrue(action["original_path_key"])
        self.assertEqual(
            action["original_path_key"],
            schema.compute_path_key(action["original_path"], platform),
        )
        schema.verify_schema(self.connection)

    def test_crash_recovery_reconcile_binds_original_path_key(self) -> None:
        path = self.write("Archive/reconcile-key.bin", b"reconcile key payload")
        self.add_decision(path)

        with mock.patch.object(
            executor,
            "_finalize_move_audit",
            side_effect=CrashInjected("before finalize"),
        ):
            with self.assertRaises(CrashInjected):
                executor.execute_quarantine(
                    self.connection,
                    dry_run=False,
                    drive_root=self.drive,
                    batch_id="batch-keyed-recovery",
                    now=NOW,
                )
        self.assertEqual(self.actions("batch-keyed-recovery"), [])

        reconciled = executor.reconcile_quarantine_journal(self.connection, now=NOW)
        self.assertEqual(reconciled.items[0].phase, "moved")
        action = self.actions("batch-keyed-recovery")[0]
        platform = self.connection.execute(
            "SELECT platform FROM scan_runs WHERE run_id = ?", (self.run_id,)
        ).fetchone()["platform"]
        self.assertTrue(action["original_path_key"])
        self.assertEqual(
            action["original_path_key"],
            schema.compute_path_key(action["original_path"], platform),
        )
        schema.verify_schema(self.connection)

    def test_posix_case_variants_quarantine_together_windows_folds(self) -> None:
        posix_run = self.add_run_for_platform("posix")
        upper_path = "/mnt/d/Report.txt"
        lower_path = "/mnt/d/report.txt"
        upper_id = insert_file_row(self.connection, upper_path, run_id=posix_run)
        lower_id = insert_file_row(self.connection, lower_path, run_id=posix_run)
        for file_id, original, batch in (
            (upper_id, upper_path, "batch-posix-upper"),
            (lower_id, lower_path, "batch-posix-lower"),
        ):
            insert_quarantine_action_row(
                self.connection,
                file_id,
                original_path=original,
                batch_id=batch,
                moved_at=schema.utc_now_iso(),
                quarantine_path=original.replace("/mnt/d/", "/mnt/q/"),
                status="quarantined",
            )
        self.assertEqual(
            self.connection.execute(
                "SELECT COUNT(*) FROM quarantine_actions WHERE status = 'quarantined' "
                "AND original_path IN (?, ?)",
                (upper_path, lower_path),
            ).fetchone()[0],
            2,
        )

        windows_run = self.add_run_for_platform("windows")
        windows_file = insert_file_row(
            self.connection, "D:\\Loose\\Report.txt", run_id=windows_run
        )
        insert_quarantine_action_row(
            self.connection,
            windows_file,
            original_path="D:\\Loose\\Report.txt",
            batch_id="batch-win-upper",
            moved_at=schema.utc_now_iso(),
            quarantine_path="D:\\_QUARANTINE\\batch-win-upper\\Loose\\Report.txt",
            status="quarantined",
        )
        with self.assertRaises(sqlite3.IntegrityError):
            insert_quarantine_action_row(
                self.connection,
                windows_file,
                original_path="D:\\Loose\\report.txt",
                batch_id="batch-win-lower",
                moved_at=schema.utc_now_iso(),
                quarantine_path="D:\\_QUARANTINE\\batch-win-lower\\Loose\\report.txt",
                status="quarantined",
            )

    def test_move_and_purge_use_full_synchronous_and_restore(self) -> None:
        path = self.write("Archive/durable.bin", b"durable payload")
        self.add_decision(path)
        observed: list[tuple[str, int]] = []
        original_move = executor._atomic_move
        original_delete = executor._delete_file

        def observing_move(source: str, destination: str, **kwargs: object) -> str:
            observed.append(
                (
                    "move",
                    int(
                        self.connection.execute("PRAGMA synchronous").fetchone()[0]
                    ),
                )
            )
            return original_move(source, destination, **kwargs)

        def observing_delete(target: str, **kwargs: object) -> None:
            observed.append(
                (
                    "purge",
                    int(
                        self.connection.execute("PRAGMA synchronous").fetchone()[0]
                    ),
                )
            )
            original_delete(target, **kwargs)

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

    def test_confidence_floor_rejects_below_090_before_mutation(self) -> None:
        path = self.write("Archive/floor-rejected.bin", b"floor payload")
        file_id = self.add_decision(path, confidence=0.99)
        lock_path = schema.writer_lock_path(self.connection)

        for value in (
            0.0,
            0.5,
            0.899,
            -0.1,
            True,
            "0.5",
            None,
            float("nan"),
            float("inf"),
        ):
            for dry_run in (True, False):
                with self.subTest(value=value, dry_run=dry_run):
                    with (
                        mock.patch.object(
                            executor,
                            "_execute_quarantine_locked",
                            side_effect=AssertionError("locked executor must not run"),
                        ),
                        mock.patch.object(
                            schema,
                            "writer_lock",
                            side_effect=AssertionError("writer lock must not run"),
                        ),
                    ):
                        with self.assertRaises(ValueError) as raised:
                            executor.execute_quarantine(
                                self.connection,
                                min_confidence=value,  # type: ignore[arg-type]
                                dry_run=dry_run,
                                drive_root=self.drive,
                                batch_id="batch-floor-rejected",
                                now=NOW,
                            )
                    self.assertIn("0.90", str(raised.exception))

        self.assertTrue(path.exists())
        self.assertEqual(path.read_bytes(), b"floor payload")
        self.assertFalse((self.drive / "_QUARANTINE").exists())
        self.assertFalse(lock_path.exists())
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.journals(), [])
        self.assertEqual(self.decision(file_id)["status"], "pending")
        self.assertEqual(self.file_status(file_id), "active")

    def test_confidence_floor_allows_090_and_above(self) -> None:
        below = self.write("Archive/below-090.bin", b"below")
        at_floor = self.write("Archive/at-090.bin", b"at-floor")
        above = self.write("Archive/above-090.bin", b"above")
        below_id = self.add_decision(below, confidence=0.899)
        at_id = self.add_decision(at_floor, confidence=0.90)
        above_id = self.add_decision(above, confidence=0.96)

        floor_result = executor.execute_quarantine(
            self.connection,
            min_confidence=0.90,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-floor-090",
            now=NOW,
        )
        self.assertEqual(floor_result.moved, 2)
        self.assertEqual(floor_result.blocked, 0)
        self.assertFalse(at_floor.exists())
        self.assertFalse(above.exists())
        self.assertTrue(below.exists())
        self.assertEqual(self.decision(at_id)["status"], "applied")
        self.assertEqual(self.decision(above_id)["status"], "applied")
        self.assertEqual(self.decision(below_id)["status"], "pending")

        middle = self.write("Archive/mid-090.bin", b"mid")
        high = self.write("Archive/high-095.bin", b"high")
        mid_id = self.add_decision(middle, confidence=0.90)
        high_id = self.add_decision(high, confidence=0.95)

        high_result = executor.execute_quarantine(
            self.connection,
            min_confidence=0.95,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-floor-095",
            now=NOW,
        )
        self.assertEqual(high_result.moved, 1)
        self.assertEqual(high_result.blocked, 0)
        self.assertFalse(high.exists())
        self.assertTrue(middle.exists())
        self.assertEqual(self.decision(high_id)["status"], "applied")
        self.assertEqual(self.decision(mid_id)["status"], "pending")

    def test_cli_rejects_confidence_below_floor_before_database_writes(self) -> None:
        missing_db = self.root / "never-created-floor.sqlite3"
        for value in ("0.0", "0.5", "0.899"):
            with self.subTest(value=value):
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    code = cli.main(
                        [
                            "execute",
                            "--db",
                            str(missing_db),
                            "--drive-root",
                            str(self.drive),
                            "--batch-id",
                            "batch-cli-floor",
                            "--min-confidence",
                            value,
                            "--apply",
                        ]
                    )
                self.assertEqual(code, 1)
                self.assertFalse(missing_db.exists())
                self.assertFalse((self.drive / "_QUARANTINE").exists())
                self.assertIn("0.90", stderr.getvalue())

        config = json.loads(
            (REPO_ROOT / "config" / "triage.config.json").read_text(encoding="utf-8")
        )
        for bad_value in (None, False, 0.5):
            with self.subTest(config_value=bad_value):
                bad_config = self.root / f"bad-config-{bad_value}.json"
                config["llm"]["quarantine_min_confidence"] = bad_value
                bad_config.write_text(json.dumps(config), encoding="utf-8")
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    code = cli.main(
                        [
                            "execute",
                            "--config",
                            str(bad_config),
                            "--db",
                            str(missing_db),
                            "--drive-root",
                            str(self.drive),
                            "--batch-id",
                            "batch-cli-floor-config",
                            "--apply",
                        ]
                    )
                self.assertEqual(code, 1)
                self.assertFalse(missing_db.exists())
                self.assertFalse((self.drive / "_QUARANTINE").exists())
                self.assertIn("llm.quarantine_min_confidence", stderr.getvalue())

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
        action_id = self.add_action(
            batch_id="batch-preview-lock",
            original_path=str(self.drive / "Archive" / "preview-restore.bin"),
            quarantine_path=str(source),
            size_bytes=len(b"quarantined preview"),
            moved_at=schema.to_utc_iso(NOW.timestamp()),
            sha256=self.digest(b"quarantined preview"),
        )
        self.add_move_journal(action_id)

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
            sha256=self.digest(b"quarantined locked content"),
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

    # -- journal ordering and crash reconciliation ------------------------

    def test_move_prepares_durable_journal_before_filesystem_move(self) -> None:
        payload = b"prepared journal payload"
        path = self.write("Archive/prepared-order.bin", payload)
        file_id = self.add_decision(path, drive_serial="FAKE-D")
        original_move = executor._atomic_move
        observed: dict[str, object] = {}

        def observing_move(source: str, destination: str, *args: object, **kwargs: object) -> str:
            observer = schema.connect_database(self.db_path, initialize=False)
            try:
                row = observer.execute(
                    "SELECT * FROM quarantine_journal ORDER BY journal_id"
                ).fetchone()
                actions_count = observer.execute(
                    "SELECT COUNT(*) AS count FROM quarantine_actions"
                ).fetchone()["count"]
            finally:
                observer.close()
            observed["phase"] = row["phase"]
            observed["expected_sha256"] = row["expected_sha256"]
            observed["actions_count"] = int(actions_count)
            observed["source_exists"] = Path(source).exists()
            observed["destination_exists"] = Path(destination).exists()
            return original_move(source, destination, *args, **kwargs)

        with mock.patch.object(executor, "_atomic_move", side_effect=observing_move):
            result = executor.execute_quarantine(
                self.connection,
                dry_run=False,
                drive_root=self.drive,
                batch_id="batch-prepared-order",
                now=NOW,
            )

        self.assertEqual(result.moved, 1)
        self.assertEqual(observed["phase"], "prepared")
        self.assertEqual(observed["expected_sha256"], self.digest(payload))
        self.assertEqual(observed["actions_count"], 0)
        self.assertTrue(observed["source_exists"])
        self.assertFalse(observed["destination_exists"])

        journal = self.journals("batch-prepared-order")
        self.assertEqual(len(journal), 1)
        row = journal[0]
        self.assertEqual(row["operation"], "move")
        self.assertEqual(row["phase"], "moved")
        self.assertIsNotNone(row["action_id"])
        self.assertIsNotNone(row["completed_at"])
        self.assertEqual(row["expected_sha256"], self.digest(payload))
        self.assertEqual(guardrails.normalize_path(row["drive_root"]), guardrails.normalize_path(self.drive))
        self.assertEqual(
            guardrails.normalize_path(row["quarantine_root"]),
            guardrails.normalize_path(self.drive / "_QUARANTINE"),
        )
        self.assertEqual(row["batch_rel_path"], "Archive/prepared-order.bin")
        self.assertEqual(row["drive_serial"], "FAKE-D")

        action = self.actions("batch-prepared-order")[0]
        self.assertEqual(action["sha256"], self.digest(payload))
        self.assertEqual(action["batch_rel_path"], "Archive/prepared-order.bin")
        self.assertEqual(action["drive_serial"], "FAKE-D")
        self.assertEqual(action["status"], "quarantined")

    def test_crash_after_prepare_aborts_intent_and_retry_moves(self) -> None:
        path = self.write("Archive/abort-intent.bin", b"abort payload")
        file_id = self.add_decision(path)
        expected = (
            self.drive
            / "_QUARANTINE"
            / "batch-abort-intent"
            / "Archive"
            / "abort-intent.bin"
        )

        with mock.patch.object(
            executor, "_atomic_move", side_effect=CrashInjected("before move")
        ):
            with self.assertRaises(CrashInjected):
                executor.execute_quarantine(
                    self.connection,
                    dry_run=False,
                    drive_root=self.drive,
                    batch_id="batch-abort-intent",
                    now=NOW,
                )

        self.assertTrue(path.exists())
        self.assertFalse(expected.exists())
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.decision(file_id)["status"], "pending")
        self.assertEqual(self.file_status(file_id), "active")
        row = self.journals()[0]
        self.assertEqual(row["phase"], "prepared")
        self.assertIsNone(row["action_id"])

        reconciled = executor.reconcile_quarantine_journal(self.connection, now=NOW)
        self.assertEqual(len(reconciled.items), 1)
        self.assertEqual(reconciled.items[0].phase, "aborted")
        self.assertEqual(reconciled.as_dict()["counts"]["aborted"], 1)
        self.assertEqual(self.journals()[0]["phase"], "aborted")
        self.assertIsNotNone(self.journals()[0]["completed_at"])
        self.assertTrue(path.exists())
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.decision(file_id)["status"], "pending")
        self.assertEqual(
            executor.reconcile_quarantine_journal(self.connection, now=NOW).items, ()
        )

        moved = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-abort-retry",
            now=NOW,
        )
        self.assertEqual(moved.moved, 1)
        retry_destination = Path(moved.items[0].quarantine_path)
        self.assertEqual(retry_destination.read_bytes(), b"abort payload")
        self.assertEqual(len(self.journals("batch-abort-retry")), 1)
        self.assertEqual(self.journals("batch-abort-retry")[0]["phase"], "moved")

    def test_crash_after_rename_reconcile_finalizes_verified_action(self) -> None:
        payload = b"rename done payload"
        path = self.write("Archive/rename-before-finalize.bin", payload)
        file_id = self.add_decision(path)
        destination = (
            self.drive
            / "_QUARANTINE"
            / "batch-finalize-recovery"
            / "Archive"
            / "rename-before-finalize.bin"
        )

        with mock.patch.object(
            executor, "_finalize_move_audit", side_effect=CrashInjected("before finalize")
        ):
            with self.assertRaises(CrashInjected):
                executor.execute_quarantine(
                    self.connection,
                    dry_run=False,
                    drive_root=self.drive,
                    batch_id="batch-finalize-recovery",
                    now=NOW,
                )

        self.assertFalse(path.exists())
        self.assertEqual(destination.read_bytes(), payload)
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.journals()[0]["phase"], "prepared")
        self.assertEqual(self.decision(file_id)["status"], "pending")
        self.assertEqual(self.file_status(file_id), "active")

        reconciled = executor.reconcile_quarantine_journal(self.connection, now=NOW)
        self.assertEqual(len(reconciled.items), 1)
        self.assertEqual(reconciled.items[0].phase, "moved")
        actions = self.actions("batch-finalize-recovery")
        self.assertEqual(len(actions), 1)
        action = actions[0]
        self.assertEqual(action["status"], "quarantined")
        self.assertEqual(action["sha256"], self.digest(payload))
        self.assertEqual(Path(action["quarantine_path"]), destination)
        self.assertEqual(self.decision(file_id)["status"], "applied")
        self.assertEqual(self.file_status(file_id), "quarantined")
        journal = self.journals("batch-finalize-recovery")[0]
        self.assertEqual(journal["phase"], "moved")
        self.assertEqual(int(journal["action_id"]), int(action["action_id"]))
        self.assertIsNotNone(journal["completed_at"])

    def test_cross_volume_crash_records_temp_path_and_keeps_orphan(self) -> None:
        payload = b"cross volume crash payload"
        path = self.write("Archive/orphan-temp.bin", payload)
        file_id = self.add_decision(path)

        def crashing_copy(
            source: str,
            destination: str,
            *,
            temp_path: str | None = None,
            expected_identity: object = None,
        ) -> str:
            self.assertIsNotNone(temp_path)
            self.assertIsNotNone(expected_identity)
            Path(str(temp_path)).write_bytes(Path(source).read_bytes())
            raise CrashInjected("during cross-volume copy")

        with mock.patch.object(executor, "_same_device", return_value=False):
            with mock.patch.object(executor, "_atomic_move", side_effect=crashing_copy):
                with self.assertRaises(CrashInjected):
                    executor.execute_quarantine(
                        self.connection,
                        dry_run=False,
                        drive_root=self.drive,
                        batch_id="batch-orphan-temp",
                        now=NOW,
                    )

        row = self.journals()[0]
        temp_path = Path(row["temp_path"])
        self.assertEqual(temp_path.name[: len(executor._PARTIAL_PREFIX)], executor._PARTIAL_PREFIX)
        self.assertTrue(temp_path.exists())
        self.assertTrue(path.exists())

        reconciled = executor.reconcile_quarantine_journal(self.connection, now=NOW)
        self.assertEqual(reconciled.items[0].phase, "aborted")
        self.assertTrue(temp_path.exists())
        self.assertEqual(temp_path.read_bytes(), payload)
        self.assertTrue(path.exists())
        self.assertEqual(self.journals()[0]["phase"], "aborted")
        self.assertEqual(self.journals()[0]["temp_path"], str(temp_path))
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.decision(file_id)["status"], "pending")

    def test_move_conflict_becomes_needs_operator_without_overwrite_or_delete(self) -> None:
        path = self.write("Archive/conflict-source.bin", b"source payload")
        file_id = self.add_decision(path)
        destination = (
            self.drive
            / "_QUARANTINE"
            / "batch-conflict"
            / "Archive"
            / "conflict-source.bin"
        )

        with mock.patch.object(
            executor, "_atomic_move", side_effect=CrashInjected("before move")
        ):
            with self.assertRaises(CrashInjected):
                executor.execute_quarantine(
                    self.connection,
                    dry_run=False,
                    drive_root=self.drive,
                    batch_id="batch-conflict",
                    now=NOW,
                )
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(b"other payload")

        reconciled = executor.reconcile_quarantine_journal(self.connection, now=NOW)
        self.assertEqual(reconciled.items[0].phase, "needs_operator")
        self.assertEqual(reconciled.items[0].conflict_state, "both_present")
        self.assertEqual(self.journals()[0]["phase"], "needs_operator")
        self.assertEqual(self.journals()[0]["conflict_state"], "both_present")
        self.assertTrue(path.exists())
        self.assertEqual(path.read_bytes(), b"source payload")
        self.assertTrue(destination.exists())
        self.assertEqual(destination.read_bytes(), b"other payload")
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.decision(file_id)["status"], "pending")
        self.assertEqual(
            executor.reconcile_quarantine_journal(self.connection, now=NOW).items, ()
        )

        blocked = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-conflict-retry",
            now=NOW,
        )
        self.assertEqual(blocked.blocked, 1)
        self.assertEqual(blocked.moved, 0)
        self.assertIn("journal conflict", blocked.items[0].reason)
        self.assertTrue(path.exists())
        self.assertTrue(destination.exists())
        self.assertEqual(self.actions(), [])
        self.assertEqual(len(self.journals()), 1)

    def test_move_both_absent_and_hash_mismatch_become_needs_operator(self) -> None:
        absent_path = self.write("Archive/both-absent.bin", b"absent source")
        self.add_decision(absent_path)
        with mock.patch.object(
            executor, "_atomic_move", side_effect=CrashInjected("before move")
        ):
            with self.assertRaises(CrashInjected):
                executor.execute_quarantine(
                    self.connection,
                    dry_run=False,
                    drive_root=self.drive,
                    batch_id="batch-both-absent",
                    now=NOW,
                )
        absent_path.unlink()
        absent_result = executor.reconcile_quarantine_journal(self.connection, now=NOW)
        self.assertEqual(absent_result.items[0].phase, "needs_operator")
        self.assertEqual(absent_result.items[0].conflict_state, "both_absent")
        self.assertEqual(self.actions(), [])

        payload = b"substituted data"
        path = self.write("Archive/hash-mismatch.bin", payload)
        self.add_decision(path)
        destination = (
            self.drive
            / "_QUARANTINE"
            / "batch-hash-mismatch"
            / "Archive"
            / "hash-mismatch.bin"
        )
        with mock.patch.object(
            executor, "_finalize_move_audit", side_effect=CrashInjected("before finalize")
        ):
            with self.assertRaises(CrashInjected):
                executor.execute_quarantine(
                    self.connection,
                    dry_run=False,
                    drive_root=self.drive,
                    batch_id="batch-hash-mismatch",
                    now=NOW,
                )
        replacement = b"tampered content"
        self.assertEqual(len(replacement), len(payload))
        destination.write_bytes(replacement)
        mismatch_result = executor.reconcile_quarantine_journal(
            self.connection, now=NOW
        )
        self.assertEqual(len(mismatch_result.items), 1)
        self.assertEqual(mismatch_result.items[0].phase, "needs_operator")
        self.assertEqual(mismatch_result.items[0].conflict_state, "hash_mismatch")
        self.assertEqual(destination.read_bytes(), replacement)
        self.assertFalse(path.exists())
        self.assertEqual(self.actions("batch-hash-mismatch"), [])

    def test_rollback_crash_before_move_reconciles_blocked_then_retry(self) -> None:
        payload = b"rollback blocked payload"
        path = self.write("Archive/rollback-before.bin", payload)
        file_id = self.add_decision(path)
        moved = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-rb-before",
            now=NOW,
        )
        self.assertEqual(moved.moved, 1)
        source = Path(moved.items[0].quarantine_path)

        with mock.patch.object(
            executor, "_atomic_move", side_effect=CrashInjected("during rollback")
        ):
            with self.assertRaises(CrashInjected):
                executor.rollback_batch(
                    self.connection,
                    "batch-rb-before",
                    dry_run=False,
                    now=NOW,
                )

        rollback_journal = [
            row
            for row in self.journals()
            if row["operation"] == "rollback"
        ]
        self.assertEqual(len(rollback_journal), 1)
        self.assertEqual(rollback_journal[0]["phase"], "rollback_prepared")
        self.assertTrue(source.exists())
        self.assertFalse(path.exists())
        self.assertEqual(self.actions("batch-rb-before")[0]["status"], "quarantined")
        self.assertEqual(self.file_status(file_id), "quarantined")

        reconciled = executor.reconcile_quarantine_journal(self.connection, now=NOW)
        self.assertEqual(len(reconciled.items), 1)
        self.assertEqual(reconciled.items[0].phase, "rollback_blocked")
        self.assertTrue(source.exists())
        self.assertFalse(path.exists())
        self.assertEqual(self.actions("batch-rb-before")[0]["status"], "quarantined")
        self.assertEqual(self.file_status(file_id), "quarantined")
        blocked_row = [
            row
            for row in self.journals()
            if row["operation"] == "rollback"
        ][0]
        self.assertEqual(blocked_row["phase"], "rollback_blocked")
        self.assertIsNotNone(blocked_row["completed_at"])

        restored = executor.rollback_batch(
            self.connection, "batch-rb-before", dry_run=False, now=NOW
        )
        self.assertEqual(restored.restored, 1)
        self.assertEqual(path.read_bytes(), payload)
        self.assertFalse(source.exists())
        self.assertEqual(self.actions("batch-rb-before")[0]["status"], "restored")
        self.assertEqual(self.file_status(file_id), "restored")

    def test_rollback_crash_after_move_reconcile_finalizes_restored(self) -> None:
        payload = b"rollback done payload"
        path = self.write("Archive/rollback-after.bin", payload)
        file_id = self.add_decision(path)
        moved = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-rb-after",
            now=NOW,
        )
        source = Path(moved.items[0].quarantine_path)

        with mock.patch.object(
            executor, "_finalize_rollback_audit", side_effect=CrashInjected("before finalize")
        ):
            with self.assertRaises(CrashInjected):
                executor.rollback_batch(
                    self.connection,
                    "batch-rb-after",
                    dry_run=False,
                    now=NOW,
                )

        self.assertEqual(path.read_bytes(), payload)
        self.assertFalse(source.exists())
        action = self.actions("batch-rb-after")[0]
        self.assertEqual(action["status"], "quarantined")
        self.assertEqual(self.file_status(file_id), "quarantined")
        rollback_row = [
            row
            for row in self.journals()
            if row["operation"] == "rollback"
        ][0]
        self.assertEqual(rollback_row["phase"], "rollback_prepared")

        reconciled = executor.reconcile_quarantine_journal(self.connection, now=NOW)
        self.assertEqual(len(reconciled.items), 1)
        self.assertEqual(reconciled.items[0].phase, "restored")
        self.assertEqual(self.actions("batch-rb-after")[0]["status"], "restored")
        self.assertIsNotNone(self.actions("batch-rb-after")[0]["restored_at"])
        self.assertEqual(self.file_status(file_id), "restored")
        self.assertEqual(path.read_bytes(), payload)
        restored_row = [
            row
            for row in self.journals()
            if row["operation"] == "rollback"
        ][0]
        self.assertEqual(restored_row["phase"], "restored")
        self.assertIsNotNone(restored_row["completed_at"])

    def test_rollback_conflict_needs_operator_and_blocks_rollback_and_purge(self) -> None:
        payload = b"rollback conflict payload"
        path = self.write("Archive/rollback-conflict.bin", payload)
        file_id = self.add_decision(path)
        moved = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-rb-conflict",
            now=NOW,
        )
        source = Path(moved.items[0].quarantine_path)
        with mock.patch.object(
            executor, "_atomic_move", side_effect=CrashInjected("during rollback")
        ):
            with self.assertRaises(CrashInjected):
                executor.rollback_batch(
                    self.connection,
                    "batch-rb-conflict",
                    dry_run=False,
                    now=NOW,
                )
        path.write_bytes(b"operator replacement")
        reconciled = executor.reconcile_quarantine_journal(self.connection, now=NOW)
        self.assertEqual(reconciled.items[0].phase, "needs_operator")
        self.assertEqual(reconciled.items[0].conflict_state, "both_present")
        self.assertEqual(path.read_bytes(), b"operator replacement")
        self.assertEqual(source.read_bytes(), payload)
        self.assertEqual(self.actions("batch-rb-conflict")[0]["status"], "quarantined")
        self.assertEqual(self.file_status(file_id), "quarantined")

        blocked_rollback = executor.rollback_batch(
            self.connection, "batch-rb-conflict", dry_run=False, now=NOW
        )
        self.assertEqual(blocked_rollback.blocked, 1)
        self.assertEqual(blocked_rollback.restored, 0)
        self.assertIn("journal conflict", blocked_rollback.items[0].reason)
        self.assertEqual(path.read_bytes(), b"operator replacement")
        self.assertEqual(source.read_bytes(), payload)

        blocked_purge = executor.purge_quarantine(
            self.connection,
            batch_id="batch-rb-conflict",
            older_than_days=0,
            confirm=True,
            dry_run=False,
            now=NOW,
        )
        self.assertEqual(blocked_purge.blocked, 1)
        self.assertEqual(blocked_purge.purged, 0)
        self.assertTrue(source.exists())
        self.assertEqual(self.actions("batch-rb-conflict")[0]["status"], "quarantined")

    def test_rollback_hash_mismatch_after_move_needs_operator_without_overwrite(self) -> None:
        payload = b"rollback payload"
        path = self.write("Archive/rollback-hash.bin", payload)
        file_id = self.add_decision(path)
        executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-rb-hash",
            now=NOW,
        )
        with mock.patch.object(
            executor, "_finalize_rollback_audit", side_effect=CrashInjected("before finalize")
        ):
            with self.assertRaises(CrashInjected):
                executor.rollback_batch(
                    self.connection,
                    "batch-rb-hash",
                    dry_run=False,
                    now=NOW,
                )
        replacement = b"tampered content"
        self.assertEqual(len(replacement), len(payload))
        path.write_bytes(replacement)

        reconciled = executor.reconcile_quarantine_journal(self.connection, now=NOW)
        self.assertEqual(len(reconciled.items), 1)
        self.assertEqual(reconciled.items[0].phase, "needs_operator")
        self.assertEqual(reconciled.items[0].conflict_state, "hash_mismatch")
        self.assertEqual(path.read_bytes(), replacement)
        action = self.actions("batch-rb-hash")[0]
        self.assertEqual(action["status"], "quarantined")
        self.assertEqual(self.file_status(file_id), "quarantined")
        blocked = executor.rollback_batch(
            self.connection, "batch-rb-hash", dry_run=False, now=NOW
        )
        self.assertEqual(blocked.blocked, 1)
        self.assertEqual(blocked.restored, 0)
        self.assertEqual(path.read_bytes(), replacement)

    def test_purge_crash_before_delete_reconciles_blocked_then_retry(self) -> None:
        path = self.write("Archive/purge-before.iso", b"purge before payload")
        file_id = self.add_decision(path)
        moved = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-purge-before",
            now=NOW,
        )
        source = Path(moved.items[0].quarantine_path)
        aged = schema.to_utc_iso((NOW - timedelta(days=31)).timestamp())
        self.connection.execute(
            "UPDATE quarantine_actions SET moved_at = ? WHERE batch_id = ?",
            (aged, "batch-purge-before"),
        )
        self.connection.commit()

        with mock.patch.object(
            executor, "_delete_file", side_effect=CrashInjected("before purge delete")
        ):
            with self.assertRaises(CrashInjected):
                executor.purge_quarantine(
                    self.connection,
                    batch_id="batch-purge-before",
                    older_than_days=30,
                    confirm=True,
                    dry_run=False,
                    now=NOW,
                )
        self.assertTrue(source.exists())
        self.assertEqual(self.actions("batch-purge-before")[0]["status"], "quarantined")
        self.assertEqual(self.file_status(file_id), "quarantined")
        purge_row = [
            row for row in self.journals() if row["operation"] == "purge"
        ][0]
        self.assertEqual(purge_row["phase"], "purge_prepared")

        reconciled = executor.reconcile_quarantine_journal(self.connection, now=NOW)
        self.assertEqual(len(reconciled.items), 1)
        self.assertEqual(reconciled.items[0].phase, "purge_blocked")
        self.assertTrue(source.exists())
        self.assertEqual(self.actions("batch-purge-before")[0]["status"], "quarantined")
        self.assertEqual(self.file_status(file_id), "quarantined")
        blocked_row = [
            row for row in self.journals() if row["operation"] == "purge"
        ][0]
        self.assertEqual(blocked_row["phase"], "purge_blocked")
        self.assertIsNotNone(blocked_row["completed_at"])

        purged = executor.purge_quarantine(
            self.connection,
            batch_id="batch-purge-before",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            now=NOW,
        )
        self.assertEqual(purged.purged, 1)
        self.assertFalse(source.exists())
        self.assertEqual(self.actions("batch-purge-before")[0]["status"], "purged")
        self.assertEqual(self.file_status(file_id), "missing")

    def test_purge_crash_after_delete_reconcile_finalizes_purged(self) -> None:
        path = self.write("Archive/purge-after.iso", b"purge after payload")
        file_id = self.add_decision(path)
        moved = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-purge-after",
            now=NOW,
        )
        source = Path(moved.items[0].quarantine_path)
        aged = schema.to_utc_iso((NOW - timedelta(days=31)).timestamp())
        self.connection.execute(
            "UPDATE quarantine_actions SET moved_at = ? WHERE batch_id = ?",
            (aged, "batch-purge-after"),
        )
        self.connection.commit()

        with mock.patch.object(
            executor, "_finalize_purge_audit", side_effect=CrashInjected("before finalize")
        ):
            with self.assertRaises(CrashInjected):
                executor.purge_quarantine(
                    self.connection,
                    batch_id="batch-purge-after",
                    older_than_days=30,
                    confirm=True,
                    dry_run=False,
                    now=NOW,
                )
        self.assertFalse(source.exists())
        self.assertEqual(self.actions("batch-purge-after")[0]["status"], "quarantined")
        self.assertEqual(self.file_status(file_id), "quarantined")
        purge_row = [
            row for row in self.journals() if row["operation"] == "purge"
        ][0]
        self.assertEqual(purge_row["phase"], "purge_prepared")

        reconciled = executor.reconcile_quarantine_journal(self.connection, now=NOW)
        self.assertEqual(len(reconciled.items), 1)
        self.assertEqual(reconciled.items[0].phase, "purged")
        action = self.actions("batch-purge-after")[0]
        self.assertEqual(action["status"], "purged")
        self.assertIsNotNone(action["purged_at"])
        self.assertEqual(self.file_status(file_id), "missing")
        purged_row = [
            row for row in self.journals() if row["operation"] == "purge"
        ][0]
        self.assertEqual(purged_row["phase"], "purged")
        self.assertIsNotNone(purged_row["completed_at"])

    def test_purge_preserves_replacement_inventory_at_same_path(self) -> None:
        payload = b"original quarantined payload"
        replacement = b"replacement content after quarantine"
        target = self.write("Archive/replacement-purge.iso", payload)
        resolver = lambda path: scanner.VolumeIdentity(  # noqa: E731
            root=str(self.drive), serial="FAKE-D", label="D_mock"
        )
        inventory = scanner.InventoryScanner(
            self.connection, volume_resolver=resolver
        )
        first = inventory.scan([str(self.drive)])
        self.assertEqual(first.errors, 0)
        row = self.connection.execute(
            "SELECT * FROM files WHERE abs_path = ?", (str(target),)
        ).fetchone()
        file_id = int(row["file_id"])
        self.assertEqual(row["content_generation"], 1)
        self.add_decision_for_file(file_id, confidence=0.95, source="operator")

        moved = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-purge-replacement",
            now=NOW,
        )
        self.assertEqual(moved.moved, 1)
        source = Path(moved.items[0].quarantine_path)
        aged = schema.to_utc_iso((NOW - timedelta(days=31)).timestamp())
        self.connection.execute(
            "UPDATE quarantine_actions SET moved_at = ? WHERE batch_id = ?",
            (aged, "batch-purge-replacement"),
        )
        self.connection.commit()

        target.write_bytes(replacement)
        future = target.stat().st_mtime + 120
        os.utime(target, (future, future))
        second = inventory.scan([str(self.drive)])
        self.assertEqual(second.updated, 1)
        replacement_row = self.connection.execute(
            "SELECT * FROM files WHERE file_id = ?", (file_id,)
        ).fetchone()
        self.assertEqual(replacement_row["status"], "active")
        self.assertEqual(replacement_row["content_generation"], 2)
        self.assertEqual(replacement_row["size_bytes"], len(replacement))
        generation, snapshot = identity.decision_binding(replacement_row)
        self.connection.execute(
            "UPDATE triage_decisions SET verdict = 'review', confidence = 0.0, "
            "reason = 'replacement decision state', decision_source = 'operator', "
            "status = 'pending', source_content_generation = ?, "
            "source_content_identity = ?, updated_at = ? WHERE file_id = ?",
            (generation, snapshot, schema.utc_now_iso(), file_id),
        )
        self.connection.commit()
        file_before = dict(replacement_row)
        decision_before = dict(self.decision(file_id))

        purged = executor.purge_quarantine(
            self.connection,
            batch_id="batch-purge-replacement",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            now=NOW,
        )
        self.assertEqual(purged.purged, 1)
        self.assertFalse(source.exists())
        action = self.actions("batch-purge-replacement")[0]
        self.assertEqual(action["status"], "purged")
        self.assertIsNotNone(action["purged_at"])
        purge_row = [
            item
            for item in self.journals("batch-purge-replacement")
            if item["operation"] == "purge"
        ][0]
        self.assertEqual(purge_row["phase"], "purged")
        self.assertIsNotNone(purge_row["completed_at"])
        self.assertTrue(target.exists())
        self.assertEqual(target.read_bytes(), replacement)
        file_after = dict(
            self.connection.execute(
                "SELECT * FROM files WHERE file_id = ?", (file_id,)
            ).fetchone()
        )
        self.assertEqual(file_after, file_before)
        self.assertEqual(file_after["status"], "active")
        self.assertEqual(dict(self.decision(file_id)), decision_before)

    def test_interrupted_purge_reconcile_preserves_replacement_inventory(
        self,
    ) -> None:
        payload = b"original interrupted payload"
        replacement = b"replacement interrupted content"
        target = self.write("Archive/interrupted-replacement.iso", payload)
        resolver = lambda path: scanner.VolumeIdentity(  # noqa: E731
            root=str(self.drive), serial="FAKE-D", label="D_mock"
        )
        inventory = scanner.InventoryScanner(
            self.connection, volume_resolver=resolver
        )
        first = inventory.scan([str(self.drive)])
        self.assertEqual(first.errors, 0)
        row = self.connection.execute(
            "SELECT * FROM files WHERE abs_path = ?", (str(target),)
        ).fetchone()
        file_id = int(row["file_id"])
        self.add_decision_for_file(file_id, confidence=0.95, source="operator")
        moved = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-interrupted-replacement",
            now=NOW,
        )
        self.assertEqual(moved.moved, 1)
        source = Path(moved.items[0].quarantine_path)
        aged = schema.to_utc_iso((NOW - timedelta(days=31)).timestamp())
        self.connection.execute(
            "UPDATE quarantine_actions SET moved_at = ? WHERE batch_id = ?",
            (aged, "batch-interrupted-replacement"),
        )
        self.connection.commit()

        target.write_bytes(replacement)
        future = target.stat().st_mtime + 120
        os.utime(target, (future, future))
        second = inventory.scan([str(self.drive)])
        self.assertEqual(second.updated, 1)
        replacement_row = self.connection.execute(
            "SELECT * FROM files WHERE file_id = ?", (file_id,)
        ).fetchone()
        self.assertEqual(replacement_row["status"], "active")
        self.assertEqual(replacement_row["content_generation"], 2)
        generation, snapshot = identity.decision_binding(replacement_row)
        self.connection.execute(
            "UPDATE triage_decisions SET verdict = 'keep', confidence = 1.0, "
            "reason = 'replacement review state', decision_source = 'operator', "
            "status = 'pending', source_content_generation = ?, "
            "source_content_identity = ?, updated_at = ? WHERE file_id = ?",
            (generation, snapshot, schema.utc_now_iso(), file_id),
        )
        self.connection.commit()
        file_before = dict(replacement_row)
        decision_before = dict(self.decision(file_id))

        with mock.patch.object(
            executor, "_finalize_purge_audit", side_effect=CrashInjected("before finalize")
        ):
            with self.assertRaises(CrashInjected):
                executor.purge_quarantine(
                    self.connection,
                    batch_id="batch-interrupted-replacement",
                    older_than_days=30,
                    confirm=True,
                    dry_run=False,
                    now=NOW,
                )
        self.assertFalse(source.exists())
        self.assertEqual(
            self.actions("batch-interrupted-replacement")[0]["status"],
            "quarantined",
        )
        purge_row = [
            item
            for item in self.journals("batch-interrupted-replacement")
            if item["operation"] == "purge"
        ][0]
        self.assertEqual(purge_row["phase"], "purge_prepared")

        reconciled = executor.reconcile_quarantine_journal(self.connection, now=NOW)
        self.assertEqual(len(reconciled.items), 1)
        self.assertEqual(reconciled.items[0].phase, "purged")
        action = self.actions("batch-interrupted-replacement")[0]
        self.assertEqual(action["status"], "purged")
        self.assertIsNotNone(action["purged_at"])
        purge_row = [
            item
            for item in self.journals("batch-interrupted-replacement")
            if item["operation"] == "purge"
        ][0]
        self.assertEqual(purge_row["phase"], "purged")
        self.assertIsNotNone(purge_row["completed_at"])
        file_after = dict(
            self.connection.execute(
                "SELECT * FROM files WHERE file_id = ?", (file_id,)
            ).fetchone()
        )
        self.assertEqual(file_after, file_before)
        self.assertEqual(file_after["status"], "active")
        self.assertEqual(dict(self.decision(file_id)), decision_before)

    def test_ambiguous_purge_inventory_binding_blocks_and_needs_operator(
        self,
    ) -> None:
        path = self.write("Archive/ambiguous-purge.iso", b"ambiguous payload")
        file_id = self.add_decision(path)
        moved = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-ambiguous-purge",
            now=NOW,
        )
        self.assertEqual(moved.moved, 1)
        source = Path(moved.items[0].quarantine_path)
        aged = schema.to_utc_iso((NOW - timedelta(days=31)).timestamp())
        self.connection.execute(
            "UPDATE quarantine_actions SET moved_at = ? WHERE batch_id = ?",
            (aged, "batch-ambiguous-purge"),
        )
        self.connection.execute(
            "UPDATE triage_decisions SET source_content_identity = NULL "
            "WHERE file_id = ?",
            (file_id,),
        )
        self.connection.commit()

        blocked = executor.purge_quarantine(
            self.connection,
            batch_id="batch-ambiguous-purge",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            now=NOW,
        )
        self.assertEqual(blocked.blocked, 1)
        self.assertEqual(blocked.purged, 0)
        self.assertIn("operator review required", blocked.items[0].reason)
        self.assertTrue(source.exists())
        self.assertEqual(
            self.actions("batch-ambiguous-purge")[0]["status"], "quarantined"
        )
        self.assertEqual(self.file_status(file_id), "quarantined")
        self.assertEqual(
            [
                item
                for item in self.journals("batch-ambiguous-purge")
                if item["operation"] == "purge"
            ],
            [],
        )

        original_delete = executor._delete_file

        def delete_then_corrupt(target: str, **kwargs: object) -> None:
            original_delete(target, **kwargs)
            self.connection.execute(
                "UPDATE triage_decisions SET source_content_identity = NULL "
                "WHERE file_id = ?",
                (file_id,),
            )
            self.connection.commit()
            raise CrashInjected("before finalize")

        # Restore a valid binding first so the pre-delete gate passes, then
        # corrupt the linked binding between delete and finalization.
        generation, snapshot = identity.decision_binding(
            self.connection.execute(
                "SELECT * FROM files WHERE file_id = ?", (file_id,)
            ).fetchone()
        )
        self.connection.execute(
            "UPDATE triage_decisions SET source_content_generation = ?, "
            "source_content_identity = ? WHERE file_id = ?",
            (generation, snapshot, file_id),
        )
        self.connection.commit()
        with mock.patch.object(
            executor, "_delete_file", side_effect=delete_then_corrupt
        ):
            with self.assertRaises(CrashInjected):
                executor.purge_quarantine(
                    self.connection,
                    batch_id="batch-ambiguous-purge",
                    older_than_days=30,
                    confirm=True,
                    dry_run=False,
                    now=NOW,
                )
        self.assertFalse(source.exists())
        purge_row = [
            item
            for item in self.journals("batch-ambiguous-purge")
            if item["operation"] == "purge"
        ][0]
        self.assertEqual(purge_row["phase"], "purge_prepared")

        reconciled = executor.reconcile_quarantine_journal(self.connection, now=NOW)
        self.assertEqual(len(reconciled.items), 1)
        self.assertEqual(reconciled.items[0].phase, "needs_operator")
        self.assertEqual(
            reconciled.items[0].conflict_state, "inventory_identity_ambiguous"
        )
        purge_row = [
            item
            for item in self.journals("batch-ambiguous-purge")
            if item["operation"] == "purge"
        ][0]
        self.assertEqual(purge_row["phase"], "needs_operator")
        self.assertEqual(
            purge_row["conflict_state"], "inventory_identity_ambiguous"
        )
        self.assertEqual(
            self.actions("batch-ambiguous-purge")[0]["status"], "quarantined"
        )
        self.assertEqual(self.file_status(file_id), "quarantined")

    def test_mutating_operations_reconcile_journal_before_work(self) -> None:
        first = self.write("Archive/startup-first.bin", b"first payload")
        self.add_decision(first)
        first_dest = (
            self.drive
            / "_QUARANTINE"
            / "batch-startup-old"
            / "Archive"
            / "startup-first.bin"
        )
        with mock.patch.object(
            executor, "_finalize_move_audit", side_effect=CrashInjected("before finalize")
        ):
            with self.assertRaises(CrashInjected):
                executor.execute_quarantine(
                    self.connection,
                    dry_run=False,
                    drive_root=self.drive,
                    batch_id="batch-startup-old",
                    now=NOW,
                )
        self.assertFalse(first.exists())
        self.assertEqual(first_dest.read_bytes(), b"first payload")

        second = self.write("Archive/startup-second.bin", b"second payload")
        second_id = self.add_decision(second)
        result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-startup-new",
            now=NOW,
        )
        self.assertEqual(result.moved, 1)
        self.assertEqual(len(self.actions("batch-startup-old")), 1)
        self.assertEqual(len(self.actions("batch-startup-new")), 1)
        self.assertEqual(self.journals("batch-startup-old")[0]["phase"], "moved")
        self.assertEqual(self.journals("batch-startup-new")[0]["phase"], "moved")
        self.assertEqual(self.decision(second_id)["status"], "applied")

    def test_reconcile_command_reports_aborted_intent_and_respects_writer_lock(self) -> None:
        path = self.write("Archive/cli-reconcile.bin", b"cli reconcile payload")
        file_id = self.add_decision(path)
        with mock.patch.object(
            executor, "_atomic_move", side_effect=CrashInjected("before move")
        ):
            with self.assertRaises(CrashInjected):
                executor.execute_quarantine(
                    self.connection,
                    dry_run=False,
                    drive_root=self.drive,
                    batch_id="batch-cli-reconcile",
                    now=NOW,
                )

        with schema.writer_lock(self.connection):
            with self.assertRaises(schema.WriterLockBusy):
                executor.reconcile_quarantine_journal(self.connection, now=NOW)

        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli.main(["reconcile", "--db", str(self.db_path)])
        self.assertEqual(code, 0, stderr.getvalue())
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["counts"]["aborted"], 1)
        self.assertEqual(payload["items"][0]["phase"], "aborted")
        self.assertEqual(self.journals("batch-cli-reconcile")[0]["phase"], "aborted")
        self.assertTrue(path.exists())
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.decision(file_id)["status"], "pending")

    def test_forged_quarantine_path_at_same_named_root_elsewhere_is_blocked(
        self,
    ) -> None:
        payload = b"trusted forged-root payload"
        original = self.write("Archive/forged-root.bin", payload)
        file_id = self.add_decision(original)
        moved = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-forged-root",
            now=NOW,
        )
        self.assertEqual(moved.moved, 1)
        trusted_source = Path(moved.items[0].quarantine_path)
        elsewhere = (
            self.root
            / "Elsewhere"
            / "_QUARANTINE"
            / "batch-forged-root"
            / "Archive"
            / "forged-root.bin"
        )
        elsewhere.parent.mkdir(parents=True, exist_ok=True)
        os.replace(trusted_source, elsewhere)
        self.connection.execute(
            "UPDATE quarantine_actions SET quarantine_path = ? WHERE batch_id = ?",
            (str(elsewhere), "batch-forged-root"),
        )
        aged = schema.to_utc_iso((NOW - timedelta(days=31)).timestamp())
        self.connection.execute(
            "UPDATE quarantine_actions SET moved_at = ? WHERE batch_id = ?",
            (aged, "batch-forged-root"),
        )
        self.connection.commit()

        no_filesystem = (
            mock.patch.object(
                executor.guardrails,
                "check_guarded_path",
                side_effect=AssertionError("unexpected union guard check"),
            ),
            mock.patch.object(
                executor,
                "_verify_stored_quarantine_source",
                side_effect=AssertionError("unexpected file open/hash"),
            ),
            mock.patch.object(
                executor,
                "_atomic_move",
                side_effect=AssertionError("unexpected rename/copy"),
            ),
            mock.patch.object(
                executor,
                "_delete_file",
                side_effect=AssertionError("unexpected delete"),
            ),
            mock.patch.object(
                executor.guardrails,
                "create_guarded_directory",
                side_effect=AssertionError("unexpected mkdir"),
            ),
        )
        with no_filesystem[0], no_filesystem[1], no_filesystem[2], no_filesystem[3], no_filesystem[4]:
            rollback_preview = executor.rollback_batch(
                self.connection, "batch-forged-root", now=NOW
            )
            rollback_blocked = executor.rollback_batch(
                self.connection, "batch-forged-root", dry_run=False, now=NOW
            )
            purge_preview = executor.purge_quarantine(
                self.connection,
                batch_id="batch-forged-root",
                older_than_days=30,
                confirm=True,
                dry_run=True,
                now=NOW,
            )
            purge_blocked = executor.purge_quarantine(
                self.connection,
                batch_id="batch-forged-root",
                older_than_days=30,
                confirm=True,
                dry_run=False,
                now=NOW,
            )

        for result in (
            rollback_preview,
            rollback_blocked,
            purge_preview,
            purge_blocked,
        ):
            self.assertEqual(result.blocked, 1)
            self.assertEqual(result.planned, 0)
            self.assertEqual(result.restored, 0)
            self.assertEqual(result.purged, 0)
            self.assertIn("does not match recorded trusted root", result.items[0].reason)
        self.assertTrue(elsewhere.exists())
        self.assertFalse(original.exists())
        action = self.actions("batch-forged-root")[0]
        self.assertEqual(action["status"], "quarantined")
        self.assertIsNone(action["restored_at"])
        self.assertIsNone(action["purged_at"])
        self.assertEqual(self.file_status(file_id), "quarantined")
        self.assertEqual(self.decision(file_id)["status"], "applied")
        self.assertEqual(
            [
                row
                for row in self.journals()
                if row["operation"] in ("rollback", "purge")
            ],
            [],
        )

    def test_alternate_or_conflicting_root_provenance_is_blocked(self) -> None:
        payload = b"alternate root payload"
        alt_root = self.root / "OtherDrive"
        alt_source = (
            alt_root
            / "_QUARANTINE"
            / "batch-alt-root"
            / "Archive"
            / "alt.bin"
        )
        alt_source.parent.mkdir(parents=True, exist_ok=True)
        alt_source.write_bytes(payload)
        original = self.drive / "Archive" / "alt.bin"
        aged = schema.to_utc_iso((NOW - timedelta(days=31)).timestamp())
        self.add_action(
            batch_id="batch-alt-root",
            original_path=str(original),
            quarantine_path=str(alt_source),
            size_bytes=len(payload),
            moved_at=aged,
            sha256=self.digest(payload),
            drive_root=str(self.drive),
            quarantine_root=str(alt_root / "_QUARANTINE"),
            batch_rel_path="Archive/alt.bin",
        )

        rollback = executor.rollback_batch(
            self.connection, "batch-alt-root", dry_run=False, now=NOW
        )
        purge = executor.purge_quarantine(
            self.connection,
            batch_id="batch-alt-root",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            now=NOW,
        )
        self.assertEqual(rollback.blocked, 1)
        self.assertEqual(rollback.restored, 0)
        self.assertEqual(purge.blocked, 1)
        self.assertEqual(purge.purged, 0)
        self.assertTrue(alt_source.exists())
        self.assertFalse(original.exists())
        self.assertEqual(
            self.actions("batch-alt-root")[0]["status"], "quarantined"
        )

        outside_original = self.drive / "Archive" / "alt-outside.bin"
        outside_source = (
            alt_root
            / "_QUARANTINE"
            / "batch-outside-drive"
            / "Archive"
            / "alt-outside.bin"
        )
        outside_source.parent.mkdir(parents=True, exist_ok=True)
        outside_source.write_bytes(payload)
        self.add_action(
            batch_id="batch-outside-drive",
            original_path=str(outside_original),
            quarantine_path=str(outside_source),
            size_bytes=len(payload),
            moved_at=aged,
            sha256=self.digest(payload),
            drive_root=str(alt_root),
            quarantine_root=str(alt_root / "_QUARANTINE"),
            batch_rel_path="Archive/alt-outside.bin",
        )
        outside = executor.rollback_batch(
            self.connection, "batch-outside-drive", dry_run=False, now=NOW
        )
        self.assertEqual(outside.blocked, 1)
        self.assertEqual(outside.restored, 0)
        self.assertIn("outside its recorded trusted drive root", outside.items[0].reason)
        self.assertTrue(outside_source.exists())
        self.assertFalse(outside_original.exists())

    def test_stale_drive_identity_blocks_rollback_and_purge(self) -> None:
        payload = b"stale serial payload"
        original = self.write("Archive/stale-serial.bin", payload)
        file_id = self.add_decision(original, drive_serial="FAKE-D")
        moved = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-stale-serial",
            now=NOW,
        )
        self.assertEqual(moved.moved, 1)
        source = Path(moved.items[0].quarantine_path)
        self.connection.execute(
            "UPDATE files SET drive_serial = 'OTHER-D' WHERE file_id = ?",
            (file_id,),
        )
        self.connection.execute(
            "UPDATE quarantine_actions SET moved_at = ? WHERE batch_id = ?",
            (
                schema.to_utc_iso((NOW - timedelta(days=31)).timestamp()),
                "batch-stale-serial",
            ),
        )
        self.connection.commit()

        rollback = executor.rollback_batch(
            self.connection, "batch-stale-serial", dry_run=False, now=NOW
        )
        purge = executor.purge_quarantine(
            self.connection,
            batch_id="batch-stale-serial",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            now=NOW,
        )
        self.assertEqual(rollback.blocked, 1)
        self.assertEqual(rollback.restored, 0)
        self.assertEqual(purge.blocked, 1)
        self.assertEqual(purge.purged, 0)
        self.assertTrue(source.exists())
        self.assertFalse(original.exists())
        self.assertEqual(
            self.actions("batch-stale-serial")[0]["status"], "quarantined"
        )
        self.assertEqual(self.file_status(file_id), "quarantined")
        self.assertEqual(self.decision(file_id)["status"], "applied")

    def test_mounted_volume_serial_mismatch_blocks_move_without_mutation(self) -> None:
        path = self.write("Archive/mount-mismatch.bin", b"mounted payload")
        file_id = self.add_decision(path)
        wrong = scanner.VolumeIdentity(
            root=str(self.drive), serial="OTHER-D", label="Wrong_mock"
        )
        with mock.patch.object(executor, "_resolve_volume", return_value=wrong):
            dry = executor.execute_quarantine(
                self.connection,
                dry_run=True,
                drive_root=self.drive,
                batch_id="batch-mount-dry",
                now=NOW,
            )
            self.assertEqual(dry.blocked, 1)
            self.assertEqual(dry.planned, 0)
            self.assertIn("mounted volume serial differs", dry.items[0].reason)
            applied = executor.execute_quarantine(
                self.connection,
                dry_run=False,
                drive_root=self.drive,
                batch_id="batch-mount-apply",
                now=NOW,
            )
        self.assertEqual(applied.blocked, 1)
        self.assertEqual(applied.moved, 0)
        self.assertIn("mounted volume serial differs", applied.items[0].reason)
        self.assertTrue(path.exists())
        self.assertEqual(path.read_bytes(), b"mounted payload")
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.journals(), [])
        self.assertEqual(self.file_status(file_id), "active")
        decision = self.decision(file_id)
        self.assertEqual(decision["verdict"], "quarantine")
        self.assertEqual(decision["status"], "pending")
        self.assertFalse((self.drive / "_QUARANTINE").exists())

    def test_mounted_volume_serial_mismatch_blocks_rollback_and_purge(self) -> None:
        payload = b"rollback and purge mounted payload"
        original = self.write("Archive/mount-rollback.bin", payload)
        file_id = self.add_decision(original)
        moved = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-mount-restore",
            now=NOW,
        )
        self.assertEqual(moved.moved, 1)
        source = Path(moved.items[0].quarantine_path)
        aged = schema.to_utc_iso((NOW - timedelta(days=31)).timestamp())
        self.connection.execute(
            "UPDATE quarantine_actions SET moved_at = ? WHERE batch_id = ?",
            (aged, "batch-mount-restore"),
        )
        self.connection.commit()
        wrong = scanner.VolumeIdentity(
            root=str(self.drive), serial="OTHER-D", label="Wrong_mock"
        )
        with mock.patch.object(executor, "_resolve_volume", return_value=wrong):
            rollback = executor.rollback_batch(
                self.connection,
                "batch-mount-restore",
                dry_run=False,
                now=NOW,
            )
            path_rollback = executor.rollback_path(
                self.connection,
                original,
                dry_run=False,
                now=NOW,
            )
            purge_preview = executor.purge_quarantine(
                self.connection,
                batch_id="batch-mount-restore",
                older_than_days=30,
                confirm=True,
                dry_run=True,
                now=NOW,
            )
            purge = executor.purge_quarantine(
                self.connection,
                batch_id="batch-mount-restore",
                older_than_days=30,
                confirm=True,
                dry_run=False,
                now=NOW,
            )
        for result in (rollback, path_rollback, purge_preview, purge):
            self.assertEqual(result.blocked, 1)
            self.assertEqual(result.restored, 0)
            self.assertEqual(result.purged, 0)
            self.assertIn("mounted volume serial differs", result.items[0].reason)
        self.assertTrue(source.exists())
        self.assertEqual(source.read_bytes(), payload)
        self.assertFalse(original.exists())
        action = self.actions("batch-mount-restore")[0]
        self.assertEqual(action["status"], "quarantined")
        self.assertEqual(self.file_status(file_id), "quarantined")
        self.assertEqual(self.decision(file_id)["status"], "applied")
        self.assertEqual(
            [
                row
                for row in self.journals()
                if row["operation"] in ("rollback", "purge")
            ],
            [],
        )

    def test_unavailable_unreadable_and_missing_volume_serials_fail_closed(self) -> None:
        path = self.write("Archive/mount-unavailable.bin", b"unavailable payload")
        file_id = self.add_decision(path)
        unknown = scanner.VolumeIdentity(
            root=str(self.drive), serial=None, label=None
        )
        with mock.patch.object(executor, "_resolve_volume", return_value=unknown):
            unknown_result = executor.execute_quarantine(
                self.connection,
                dry_run=False,
                drive_root=self.drive,
                batch_id="batch-mount-unknown",
                now=NOW,
            )
        self.assertEqual(unknown_result.blocked, 1)
        self.assertEqual(unknown_result.moved, 0)
        self.assertIn(
            "mounted volume serial is unavailable or unknown",
            unknown_result.items[0].reason,
        )
        with mock.patch.object(
            executor, "_resolve_volume", side_effect=OSError("simulated unreadable")
        ):
            unreadable = executor.execute_quarantine(
                self.connection,
                dry_run=True,
                drive_root=self.drive,
                batch_id="batch-mount-unreadable",
                now=NOW,
            )
        self.assertEqual(unreadable.blocked, 1)
        self.assertIn(
            "mounted volume serial is unavailable or unknown",
            unreadable.items[0].reason,
        )
        self.assertTrue(path.exists())
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.journals(), [])
        self.assertEqual(self.decision(file_id)["status"], "pending")
        with self.connection:
            self.connection.execute(
                "UPDATE triage_decisions SET verdict = 'keep' WHERE file_id = ?",
                (file_id,),
            )

        unbound_path = self.write("Archive/mount-unbound.bin", b"unbound payload")
        unbound_id = self.add_decision(unbound_path, drive_serial=None)
        unbound = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-mount-unbound",
            now=NOW,
        )
        self.assertEqual(unbound.blocked, 1)
        self.assertEqual(unbound.moved, 0)
        self.assertIn("has no stored drive serial", unbound.items[0].reason)
        self.assertTrue(unbound_path.exists())
        self.assertEqual(self.decision(unbound_id)["status"], "pending")

        source = (
            self.drive
            / "_QUARANTINE"
            / "batch-mount-missing"
            / "Archive"
            / "missing-serial.bin"
        )
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(b"missing serial action")
        aged = schema.to_utc_iso((NOW - timedelta(days=31)).timestamp())
        action_id = self.add_action(
            batch_id="batch-mount-missing",
            original_path=str(self.drive / "Archive" / "missing-serial.bin"),
            quarantine_path=str(source),
            size_bytes=len(b"missing serial action"),
            moved_at=aged,
            sha256=self.digest(b"missing serial action"),
            drive_serial=None,
        )
        self.add_move_journal(action_id)
        rollback = executor.rollback_batch(
            self.connection, "batch-mount-missing", dry_run=False, now=NOW
        )
        purge = executor.purge_quarantine(
            self.connection,
            batch_id="batch-mount-missing",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            now=NOW,
        )
        self.assertEqual(rollback.blocked, 1)
        self.assertEqual(purge.blocked, 1)
        self.assertIn("has no stored drive serial", rollback.items[0].reason)
        self.assertIn("has no stored drive serial", purge.items[0].reason)
        self.assertTrue(source.exists())

    def test_mounted_volume_serial_match_is_case_insensitive(self) -> None:
        path = self.write("Archive/mount-case.bin", b"case payload")
        file_id = self.add_decision(path)
        matching = scanner.VolumeIdentity(
            root=str(self.drive), serial="fake-d", label="D_mock"
        )
        with mock.patch.object(executor, "_resolve_volume", return_value=matching):
            result = executor.execute_quarantine(
                self.connection,
                dry_run=False,
                drive_root=self.drive,
                batch_id="batch-mount-case",
                now=NOW,
            )
        self.assertEqual(result.moved, 1)
        self.assertEqual(result.blocked, 0)
        self.assertFalse(path.exists())
        self.assertEqual(self.file_status(file_id), "quarantined")

    def test_volume_replacement_between_analysis_and_execution_refuses(self) -> None:
        target = self.write("Archive/volume-swap.bin", b"analyzed content")
        initial = lambda _path: scanner.VolumeIdentity(  # noqa: E731
            root=str(self.drive), serial="FAKE-D", label="D_mock"
        )
        inventory = scanner.InventoryScanner(
            self.connection, volume_resolver=initial
        )
        stats = inventory.scan([str(self.drive)])
        self.assertEqual(stats.errors, 0)
        row = self.connection.execute(
            "SELECT file_id FROM files WHERE abs_path = ?", (str(target),)
        ).fetchone()
        self.assertIsNotNone(row)
        file_id = int(row["file_id"])
        self.add_decision_for_file(file_id, confidence=0.95, source="operator")
        swapped = lambda _path: scanner.VolumeIdentity(  # noqa: E731
            root=str(self.drive), serial="OTHER-D", label="Wrong_mock"
        )
        with mock.patch.object(executor, "_resolve_volume", side_effect=swapped):
            result = executor.execute_quarantine(
                self.connection,
                dry_run=False,
                drive_root=self.drive,
                batch_id="batch-volume-swap",
                now=NOW,
            )
        self.assertEqual(result.blocked, 1)
        self.assertEqual(result.moved, 0)
        self.assertIn("mounted volume serial differs", result.items[0].reason)
        self.assertTrue(target.exists())
        self.assertEqual(target.read_bytes(), b"analyzed content")
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.journals(), [])
        self.assertEqual(self.file_status(file_id), "active")
        decision = self.decision(file_id)
        self.assertEqual(decision["status"], "pending")
        self.assertEqual(decision["verdict"], "quarantine")

    def test_legacy_verify_and_upgrade_refuse_mounted_serial_mismatch(self) -> None:
        payload = b"legacy root mount payload"
        original = self.drive / "Archive" / "legacy-mount.bin"
        source = (
            self.drive
            / "_QUARANTINE"
            / "batch-legacy-mount"
            / "Archive"
            / "legacy-mount.bin"
        )
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(payload)
        root_action = self.add_action(
            batch_id="batch-legacy-mount",
            original_path=str(original),
            quarantine_path=str(source),
            size_bytes=len(payload),
            sha256=self.digest(payload),
            drive_root=None,
            drive_serial="FAKE-D",
            quarantine_root=None,
            batch_rel_path=None,
        )
        root_row = lambda: self.connection.execute(  # noqa: E731
            "SELECT * FROM quarantine_actions WHERE action_id = ?", (root_action,)
        ).fetchone()
        wrong = scanner.VolumeIdentity(
            root=str(self.drive), serial="OTHER-D", label="Wrong_mock"
        )
        with mock.patch.object(executor, "_resolve_volume", return_value=wrong):
            root_preview = executor.verify_quarantine_provenance(
                self.connection,
                batch_id="batch-legacy-mount",
                drive_root=self.drive,
                dry_run=True,
            )
            root_apply = executor.verify_quarantine_provenance(
                self.connection,
                batch_id="batch-legacy-mount",
                drive_root=self.drive,
                dry_run=False,
            )
        for result in (root_preview, root_apply):
            self.assertEqual(result.blocked, 1)
            self.assertEqual(result.planned, 0)
            self.assertEqual(result.verified, 0)
            self.assertIn("mounted volume serial differs", result.items[0].reason)
        self.assertIsNone(root_row()["drive_root"])
        self.assertTrue(source.exists())

        hash_payload = b"legacy hash mount payload"
        hash_source = (
            self.drive
            / "_QUARANTINE"
            / "batch-legacy-hash-mount"
            / "Archive"
            / "legacy-hash-mount.bin"
        )
        hash_source.parent.mkdir(parents=True, exist_ok=True)
        hash_source.write_bytes(hash_payload)
        hash_action = self.add_action(
            batch_id="batch-legacy-hash-mount",
            original_path=str(self.drive / "Archive" / "legacy-hash-mount.bin"),
            quarantine_path=str(hash_source),
            size_bytes=len(hash_payload),
            sha256=None,
        )
        hash_row = lambda: self.connection.execute(  # noqa: E731
            "SELECT sha256 FROM quarantine_actions WHERE action_id = ?", (hash_action,)
        ).fetchone()
        with mock.patch.object(executor, "_resolve_volume", return_value=wrong):
            hash_preview = executor.verify_quarantine_hashes(
                self.connection,
                batch_id="batch-legacy-hash-mount",
                dry_run=True,
            )
            hash_apply = executor.verify_quarantine_hashes(
                self.connection,
                batch_id="batch-legacy-hash-mount",
                dry_run=False,
            )
        for result in (hash_preview, hash_apply):
            self.assertEqual(result.blocked, 1)
            self.assertEqual(result.planned, 0)
            self.assertEqual(result.verified, 0)
            self.assertIn("mounted volume serial differs", result.items[0].reason)
        self.assertIsNone(hash_row()["sha256"])
        self.assertTrue(hash_source.exists())

    def test_reconciliation_marks_mounted_serial_mismatch_needs_operator(self) -> None:
        path = self.write("Archive/reconcile-mount.bin", b"reconcile payload")
        file_id = self.add_decision(path)
        with mock.patch.object(
            executor, "_atomic_move", side_effect=CrashInjected("before move")
        ):
            with self.assertRaises(CrashInjected):
                executor.execute_quarantine(
                    self.connection,
                    dry_run=False,
                    drive_root=self.drive,
                    batch_id="batch-reconcile-mount",
                    now=NOW,
                )
        wrong = scanner.VolumeIdentity(
            root=str(self.drive), serial="OTHER-D", label="Wrong_mock"
        )
        with mock.patch.object(executor, "_resolve_volume", return_value=wrong):
            reconciled = executor.reconcile_quarantine_journal(
                self.connection, now=NOW
            )
        self.assertEqual(len(reconciled.items), 1)
        self.assertEqual(reconciled.items[0].phase, "needs_operator")
        self.assertEqual(
            reconciled.items[0].conflict_state, "volume_identity_unverified"
        )
        self.assertIn("mounted volume serial differs", reconciled.items[0].reason)
        self.assertTrue(path.exists())
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.decision(file_id)["status"], "pending")
        journal = self.journals("batch-reconcile-mount")[0]
        self.assertEqual(journal["phase"], "needs_operator")
        self.assertEqual(journal["conflict_state"], "volume_identity_unverified")

    def test_legacy_missing_root_provenance_requires_locked_upgrade(self) -> None:
        payload = b"legacy root rollback payload"
        original = self.drive / "Archive" / "legacy-root.bin"
        source = (
            self.drive
            / "_QUARANTINE"
            / "batch-legacy-root"
            / "Archive"
            / "legacy-root.bin"
        )
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(payload)
        aged = schema.to_utc_iso((NOW - timedelta(days=31)).timestamp())
        action_id = self.add_action(
            batch_id="batch-legacy-root",
            original_path=str(original),
            quarantine_path=str(source),
            size_bytes=len(payload),
            moved_at=aged,
            sha256=self.digest(payload),
            drive_root=None,
            drive_serial="FAKE-D",
            quarantine_root=None,
            batch_rel_path=None,
        )
        self.add_move_journal(action_id)
        row = lambda: self.connection.execute(  # noqa: E731
            "SELECT * FROM quarantine_actions WHERE action_id = ?", (action_id,)
        ).fetchone()
        self.assertIsNone(row()["drive_root"])
        self.assertIsNone(row()["quarantine_root"])
        self.assertIsNone(row()["batch_rel_path"])
        self.assertEqual(row()["drive_serial"], "FAKE-D")

        rollback_preview = executor.rollback_batch(
            self.connection, "batch-legacy-root", now=NOW
        )
        rollback_blocked = executor.rollback_batch(
            self.connection, "batch-legacy-root", dry_run=False, now=NOW
        )
        purge_preview = executor.purge_quarantine(
            self.connection,
            batch_id="batch-legacy-root",
            older_than_days=30,
            confirm=True,
            dry_run=True,
            now=NOW,
        )
        purge_blocked = executor.purge_quarantine(
            self.connection,
            batch_id="batch-legacy-root",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            now=NOW,
        )
        for result in (
            rollback_preview,
            rollback_blocked,
            purge_preview,
            purge_blocked,
        ):
            self.assertEqual(result.blocked, 1)
            self.assertEqual(result.planned, 0)
            self.assertEqual(result.restored, 0)
            self.assertEqual(result.purged, 0)
            self.assertIn("verify-quarantine-roots", result.items[0].reason)
        self.assertTrue(source.exists())
        self.assertFalse(original.exists())
        self.assertEqual(row()["status"], "quarantined")
        journals = self.journals("batch-legacy-root")
        self.assertEqual(len(journals), 1)
        self.assertEqual(journals[0]["operation"], "move")
        self.assertEqual(journals[0]["phase"], "moved")

        derived = executor.verify_quarantine_provenance(
            self.connection, batch_id="batch-legacy-root", dry_run=False
        )
        self.assertEqual(derived.blocked, 1)
        self.assertEqual(derived.verified, 0)
        self.assertIsNone(row()["drive_root"])

        dry = executor.verify_quarantine_provenance(
            self.connection,
            batch_id="batch-legacy-root",
            drive_root=self.drive,
            dry_run=True,
        )
        self.assertEqual(dry.planned, 1)
        self.assertIsNone(row()["drive_root"])
        with schema.writer_lock(self.connection):
            with self.assertRaises(schema.WriterLockBusy):
                executor.verify_quarantine_provenance(
                    self.connection,
                    batch_id="batch-legacy-root",
                    drive_root=self.drive,
                    dry_run=False,
                )
        self.assertIsNone(row()["drive_root"])

        upgraded = executor.verify_quarantine_provenance(
            self.connection,
            batch_id="batch-legacy-root",
            drive_root=self.drive,
            dry_run=False,
        )
        self.assertEqual(upgraded.verified, 1)
        self.assertEqual(upgraded.blocked, 0)
        self.assertEqual(
            guardrails.normalize_path(row()["drive_root"]),
            guardrails.normalize_path(self.drive),
        )
        self.assertEqual(
            guardrails.normalize_path(row()["quarantine_root"]),
            guardrails.normalize_path(self.drive / "_QUARANTINE"),
        )
        self.assertEqual(row()["batch_rel_path"], "Archive/legacy-root.bin")
        self.assertEqual(row()["status"], "quarantined")

        restored = executor.rollback_batch(
            self.connection, "batch-legacy-root", dry_run=False, now=NOW
        )
        self.assertEqual(restored.restored, 1)
        self.assertEqual(original.read_bytes(), payload)
        self.assertFalse(source.exists())
        self.assertEqual(row()["status"], "restored")

        purge_payload = b"legacy root purge payload"
        purge_original = self.drive / "Archive" / "legacy-root-purge.iso"
        purge_source = (
            self.drive
            / "_QUARANTINE"
            / "batch-legacy-root-purge"
            / "Archive"
            / "legacy-root-purge.iso"
        )
        purge_source.parent.mkdir(parents=True, exist_ok=True)
        purge_source.write_bytes(purge_payload)
        purge_action = self.add_action(
            batch_id="batch-legacy-root-purge",
            original_path=str(purge_original),
            quarantine_path=str(purge_source),
            size_bytes=len(purge_payload),
            moved_at=aged,
            sha256=self.digest(purge_payload),
            drive_root=None,
            drive_serial="FAKE-D",
            quarantine_root=None,
            batch_rel_path=None,
        )
        upgraded_purge = executor.verify_quarantine_provenance(
            self.connection,
            batch_id="batch-legacy-root-purge",
            drive_root=self.drive,
            dry_run=False,
        )
        self.assertEqual(upgraded_purge.verified, 1)
        # R2e: repaired provenance is not a completed move entry, so the action
        # stays quarantined and the file is not deleted.
        refused_purge = executor.purge_quarantine(
            self.connection,
            batch_id="batch-legacy-root-purge",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            now=NOW,
        )
        self.assertEqual(refused_purge.blocked, 1)
        self.assertEqual(refused_purge.purged, 0)
        self.assertTrue(purge_source.exists())
        purge_row = self.connection.execute(
            "SELECT status, batch_rel_path FROM quarantine_actions "
            "WHERE action_id = ?",
            (purge_action,),
        ).fetchone()
        self.assertEqual(purge_row["status"], "quarantined")
        self.assertEqual(purge_row["batch_rel_path"], "Archive/legacy-root-purge.iso")

    def test_cli_verify_quarantine_roots_and_refuses_missing_provenance(self) -> None:
        payload = b"cli legacy root payload"
        original = self.drive / "Archive" / "cli-legacy-root.bin"
        source = (
            self.drive
            / "_QUARANTINE"
            / "batch-cli-legacy-root"
            / "Archive"
            / "cli-legacy-root.bin"
        )
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(payload)
        action_id = self.add_action(
            batch_id="batch-cli-legacy-root",
            original_path=str(original),
            quarantine_path=str(source),
            size_bytes=len(payload),
            sha256=self.digest(payload),
            drive_root=None,
            drive_serial="FAKE-D",
            quarantine_root=None,
            batch_rel_path=None,
        )

        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = cli.main(
                [
                    "verify-quarantine-roots",
                    "--db",
                    str(self.db_path),
                    "--batch",
                    "batch-cli-legacy-root",
                    "--drive-root",
                    str(self.drive),
                ]
            )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout.getvalue())["counts"]["planned"], 1)
        self.assertIsNone(
            self.connection.execute(
                "SELECT drive_root FROM quarantine_actions WHERE action_id = ?",
                (action_id,),
            ).fetchone()["drive_root"]
        )

        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli.main(
                [
                    "rollback",
                    "--db",
                    str(self.db_path),
                    "--batch",
                    "batch-cli-legacy-root",
                    "--apply",
                ]
            )
        self.assertEqual(code, 1)
        self.assertIn("blocked", stderr.getvalue())
        self.assertTrue(source.exists())
        self.assertFalse(original.exists())

        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = cli.main(
                [
                    "verify-quarantine-roots",
                    "--db",
                    str(self.db_path),
                    "--batch",
                    "batch-cli-legacy-root",
                    "--drive-root",
                    str(self.drive),
                    "--apply",
                ]
            )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout.getvalue())["counts"]["verified"], 1)
        self.assertEqual(
            self.connection.execute(
                "SELECT batch_rel_path FROM quarantine_actions WHERE action_id = ?",
                (action_id,),
            ).fetchone()["batch_rel_path"],
            "Archive/cli-legacy-root.bin",
        )

        forged_action = self.add_action(
            batch_id="batch-cli-forged-root",
            original_path=str(self.drive / "Archive" / "cli-forged-root.iso"),
            quarantine_path=str(
                self.root
                / "Elsewhere"
                / "_QUARANTINE"
                / "batch-cli-forged-root"
                / "Archive"
                / "cli-forged-root.iso"
            ),
            size_bytes=3,
            sha256=self.digest(b"abc"),
            drive_root=None,
            drive_serial="FAKE-D",
            quarantine_root=None,
            batch_rel_path=None,
        )
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli.main(
                [
                    "verify-quarantine-roots",
                    "--db",
                    str(self.db_path),
                    "--batch",
                    "batch-cli-forged-root",
                    "--drive-root",
                    str(self.drive),
                    "--apply",
                ]
            )
        self.assertEqual(code, 1)
        self.assertIn("trusted root provenance", stderr.getvalue())
        forged_row = self.connection.execute(
            "SELECT drive_root, status FROM quarantine_actions WHERE action_id = ?",
            (forged_action,),
        ).fetchone()
        self.assertIsNone(forged_row["drive_root"])
        self.assertEqual(forged_row["status"], "quarantined")

    def test_legacy_null_hash_requires_locked_upgrade_before_rollback_and_purge(
        self,
    ) -> None:
        payload = b"legacy payload"
        source = (
            self.drive
            / "_QUARANTINE"
            / "batch-legacy-rb"
            / "Archive"
            / "legacy.bin"
        )
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(payload)
        original = self.drive / "Archive" / "legacy.bin"
        rollback_action = self.add_action(
            batch_id="batch-legacy-rb",
            original_path=str(original),
            quarantine_path=str(source),
            size_bytes=len(payload),
            moved_at=schema.to_utc_iso(NOW.timestamp()),
        )
        rollback_row = lambda: self.connection.execute(  # noqa: E731
            "SELECT * FROM quarantine_actions WHERE action_id = ?",
            (rollback_action,),
        ).fetchone()
        self.assertIsNone(rollback_row()["sha256"])

        preview = executor.rollback_batch(
            self.connection, "batch-legacy-rb", now=NOW
        )
        self.assertEqual(preview.blocked, 1)
        self.assertEqual(preview.planned, 0)
        blocked = executor.rollback_batch(
            self.connection, "batch-legacy-rb", dry_run=False, now=NOW
        )
        self.assertEqual(blocked.blocked, 1)
        self.assertEqual(blocked.restored, 0)
        self.assertTrue(source.exists())
        self.assertFalse(original.exists())
        self.assertEqual(rollback_row()["status"], "quarantined")
        self.assertEqual(self.journals(), [])

        dry_verify = executor.verify_quarantine_hashes(
            self.connection, batch_id="batch-legacy-rb"
        )
        self.assertEqual(dry_verify.planned, 1)
        self.assertEqual(dry_verify.verified, 0)
        self.assertIsNone(rollback_row()["sha256"])

        with schema.writer_lock(self.connection):
            with self.assertRaises(schema.WriterLockBusy):
                executor.verify_quarantine_hashes(
                    self.connection,
                    batch_id="batch-legacy-rb",
                    dry_run=False,
                )
        self.assertIsNone(rollback_row()["sha256"])

        upgraded = executor.verify_quarantine_hashes(
            self.connection, batch_id="batch-legacy-rb", dry_run=False
        )
        self.assertEqual(upgraded.verified, 1)
        self.assertEqual(upgraded.blocked, 0)
        self.assertEqual(rollback_row()["sha256"], self.digest(payload))
        self.assertEqual(rollback_row()["status"], "quarantined")
        self.assertEqual(self.journals(), [])

        restored = executor.rollback_batch(
            self.connection, "batch-legacy-rb", dry_run=False, now=NOW
        )
        self.assertEqual(restored.restored, 1)
        self.assertEqual(original.read_bytes(), payload)
        self.assertFalse(source.exists())
        self.assertEqual(rollback_row()["status"], "restored")

        purge_payload = b"legacy purge payload"
        purge_source = (
            self.drive
            / "_QUARANTINE"
            / "batch-legacy-purge"
            / "Archive"
            / "legacy.iso"
        )
        purge_source.parent.mkdir(parents=True, exist_ok=True)
        purge_source.write_bytes(purge_payload)
        aged = schema.to_utc_iso((NOW - timedelta(days=31)).timestamp())
        purge_action = self.add_action(
            batch_id="batch-legacy-purge",
            original_path=str(self.drive / "Archive" / "legacy.iso"),
            quarantine_path=str(purge_source),
            size_bytes=len(purge_payload),
            moved_at=aged,
        )
        blocked_purge_preview = executor.purge_quarantine(
            self.connection,
            batch_id="batch-legacy-purge",
            older_than_days=30,
            confirm=True,
            dry_run=True,
            now=NOW,
        )
        self.assertEqual(blocked_purge_preview.blocked, 1)
        self.assertEqual(blocked_purge_preview.planned, 0)
        blocked_purge = executor.purge_quarantine(
            self.connection,
            batch_id="batch-legacy-purge",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            now=NOW,
        )
        self.assertEqual(blocked_purge.blocked, 1)
        self.assertEqual(blocked_purge.purged, 0)
        self.assertTrue(purge_source.exists())
        self.assertEqual(
            self.actions("batch-legacy-purge")[0]["status"], "quarantined"
        )
        self.assertEqual(
            [row for row in self.journals() if row["operation"] == "purge"], []
        )

        upgraded_purge = executor.verify_quarantine_hashes(
            self.connection, batch_id="batch-legacy-purge", dry_run=False
        )
        self.assertEqual(upgraded_purge.verified, 1)
        # R2e: a stored hash is not a completed move entry, so an action from
        # before the journal stays rollback/verify-only and is never purged.
        refused_purge = executor.purge_quarantine(
            self.connection,
            batch_id="batch-legacy-purge",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            now=NOW,
        )
        self.assertEqual(refused_purge.blocked, 1)
        self.assertEqual(refused_purge.purged, 0)
        self.assertTrue(purge_source.exists())
        self.assertEqual(
            self.connection.execute(
                "SELECT status FROM quarantine_actions WHERE action_id = ?",
                (purge_action,),
            ).fetchone()["status"],
            "quarantined",
        )

        missing_source = (
            self.drive
            / "_QUARANTINE"
            / "batch-legacy-missing"
            / "Archive"
            / "missing.bin"
        )
        missing_action = self.add_action(
            batch_id="batch-legacy-missing",
            original_path=str(self.drive / "Archive" / "missing.bin"),
            quarantine_path=str(missing_source),
            size_bytes=5,
        )
        missing_result = executor.verify_quarantine_hashes(
            self.connection, batch_id="batch-legacy-missing", dry_run=False
        )
        self.assertEqual(missing_result.skipped, 1)
        missing_row = self.connection.execute(
            "SELECT sha256, status FROM quarantine_actions WHERE action_id = ?",
            (missing_action,),
        ).fetchone()
        self.assertIsNone(missing_row["sha256"])
        self.assertEqual(missing_row["status"], "quarantined")

        unreadable_payload = b"unreadable payload"
        unreadable_source = (
            self.drive
            / "_QUARANTINE"
            / "batch-legacy-unreadable"
            / "Archive"
            / "unreadable.bin"
        )
        unreadable_source.parent.mkdir(parents=True, exist_ok=True)
        unreadable_source.write_bytes(unreadable_payload)
        unreadable_action = self.add_action(
            batch_id="batch-legacy-unreadable",
            original_path=str(self.drive / "Archive" / "unreadable.bin"),
            quarantine_path=str(unreadable_source),
            size_bytes=len(unreadable_payload),
        )
        with mock.patch.object(
            executor, "_sha256", side_effect=OSError("simulated unreadable")
        ):
            unreadable_result = executor.verify_quarantine_hashes(
                self.connection, batch_id="batch-legacy-unreadable", dry_run=False
            )
        self.assertEqual(unreadable_result.blocked, 1)
        unreadable_row = self.connection.execute(
            "SELECT sha256 FROM quarantine_actions WHERE action_id = ?",
            (unreadable_action,),
        ).fetchone()
        self.assertIsNone(unreadable_row["sha256"])
        self.assertTrue(unreadable_source.exists())
        recovered = executor.verify_quarantine_hashes(
            self.connection, batch_id="batch-legacy-unreadable", dry_run=False
        )
        self.assertEqual(recovered.verified, 1)
        self.assertEqual(
            self.connection.execute(
                "SELECT sha256 FROM quarantine_actions WHERE action_id = ?",
                (unreadable_action,),
            ).fetchone()["sha256"],
            self.digest(unreadable_payload),
        )

    def test_cli_verify_quarantine_hashes_is_dry_run_by_default_and_apply_locks(
        self,
    ) -> None:
        payload = b"cli legacy payload"
        source = (
            self.drive
            / "_QUARANTINE"
            / "batch-cli-legacy"
            / "Archive"
            / "cli.bin"
        )
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(payload)
        action_id = self.add_action(
            batch_id="batch-cli-legacy",
            original_path=str(self.drive / "Archive" / "cli.bin"),
            quarantine_path=str(source),
            size_bytes=len(payload),
        )
        stdout = io.StringIO()
        with schema.writer_lock(self.connection):
            with self.assertRaises(schema.WriterLockBusy):
                executor.verify_quarantine_hashes(
                    self.connection, batch_id="batch-cli-legacy", dry_run=False
                )
        with contextlib.redirect_stdout(stdout):
            code = cli.main(
                [
                    "verify-quarantine-hashes",
                    "--db",
                    str(self.db_path),
                    "--batch",
                    "batch-cli-legacy",
                ]
            )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout.getvalue())["counts"]["planned"], 1)
        self.assertIsNone(
            self.connection.execute(
                "SELECT sha256 FROM quarantine_actions WHERE action_id = ?",
                (action_id,),
            ).fetchone()["sha256"]
        )

        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = cli.main(
                [
                    "verify-quarantine-hashes",
                    "--db",
                    str(self.db_path),
                    "--batch",
                    "batch-cli-legacy",
                    "--apply",
                ]
            )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout.getvalue())["counts"]["verified"], 1)
        self.assertEqual(
            self.connection.execute(
                "SELECT sha256 FROM quarantine_actions WHERE action_id = ?",
                (action_id,),
            ).fetchone()["sha256"],
            self.digest(payload),
        )

        missing_action = self.add_action(
            batch_id="batch-cli-legacy-missing",
            original_path=str(self.drive / "Archive" / "gone.bin"),
            quarantine_path=str(
                self.drive
                / "_QUARANTINE"
                / "batch-cli-legacy-missing"
                / "Archive"
                / "gone.bin"
            ),
            size_bytes=3,
        )
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli.main(
                [
                    "verify-quarantine-hashes",
                    "--db",
                    str(self.db_path),
                    "--apply",
                ]
            )
        self.assertEqual(code, 1)
        self.assertIn("unverified", stderr.getvalue())
        self.assertIsNone(
            self.connection.execute(
                "SELECT sha256 FROM quarantine_actions WHERE action_id = ?",
                (missing_action,),
            ).fetchone()["sha256"]
        )

    def test_substituted_quarantine_blocks_rollback_and_purge_without_db_regression(
        self,
    ) -> None:
        payload = b"trusted payload"
        replacement = b"tampered conten"
        self.assertEqual(len(replacement), len(payload))
        original = self.write("Archive/substituted.bin", payload)
        file_id = self.add_decision(original)
        moved = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-substituted",
            now=NOW,
        )
        self.assertEqual(moved.moved, 1)
        source = Path(moved.items[0].quarantine_path)
        source.write_bytes(replacement)

        rollback_preview = executor.rollback_batch(
            self.connection, "batch-substituted", now=NOW
        )
        self.assertEqual(rollback_preview.blocked, 1)
        self.assertEqual(rollback_preview.planned, 0)
        rollback_blocked = executor.rollback_batch(
            self.connection, "batch-substituted", dry_run=False, now=NOW
        )
        self.assertEqual(rollback_blocked.blocked, 1)
        self.assertEqual(rollback_blocked.restored, 0)
        self.assertEqual(source.read_bytes(), replacement)
        self.assertFalse(original.exists())
        action = self.actions("batch-substituted")[0]
        self.assertEqual(action["status"], "quarantined")
        self.assertIsNone(action["restored_at"])
        self.assertEqual(self.file_status(file_id), "quarantined")
        decision = self.decision(file_id)
        self.assertEqual(decision["status"], "applied")
        self.assertEqual(decision["verdict"], "quarantine")
        self.assertEqual(
            [row for row in self.journals() if row["operation"] == "rollback"], []
        )

        aged = schema.to_utc_iso((NOW - timedelta(days=31)).timestamp())
        self.connection.execute(
            "UPDATE quarantine_actions SET moved_at = ? WHERE batch_id = ?",
            (aged, "batch-substituted"),
        )
        self.connection.commit()
        purge_preview = executor.purge_quarantine(
            self.connection,
            batch_id="batch-substituted",
            older_than_days=30,
            confirm=True,
            dry_run=True,
            now=NOW,
        )
        self.assertEqual(purge_preview.blocked, 1)
        self.assertEqual(purge_preview.planned, 0)
        purge_blocked = executor.purge_quarantine(
            self.connection,
            batch_id="batch-substituted",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            now=NOW,
        )
        self.assertEqual(purge_blocked.blocked, 1)
        self.assertEqual(purge_blocked.purged, 0)
        self.assertTrue(source.exists())
        self.assertEqual(source.read_bytes(), replacement)
        action = self.actions("batch-substituted")[0]
        self.assertEqual(action["status"], "quarantined")
        self.assertIsNone(action["purged_at"])
        self.assertEqual(self.file_status(file_id), "quarantined")
        decision = self.decision(file_id)
        self.assertEqual(decision["status"], "applied")
        self.assertEqual(decision["verdict"], "quarantine")
        self.assertEqual(
            [row for row in self.journals() if row["operation"] == "purge"], []
        )

    def test_interrupted_rollback_tampered_source_needs_operator_without_regression(
        self,
    ) -> None:
        payload = b"rollback tamper payload"
        replacement = b"X" * len(payload)
        original = self.write("Archive/rollback-tamper.bin", payload)
        file_id = self.add_decision(original)
        moved = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-rb-tamper",
            now=NOW,
        )
        source = Path(moved.items[0].quarantine_path)
        with mock.patch.object(
            executor, "_atomic_move", side_effect=CrashInjected("during rollback")
        ):
            with self.assertRaises(CrashInjected):
                executor.rollback_batch(
                    self.connection,
                    "batch-rb-tamper",
                    dry_run=False,
                    now=NOW,
                )
        source.write_bytes(replacement)

        reconciled = executor.reconcile_quarantine_journal(self.connection, now=NOW)
        self.assertEqual(len(reconciled.items), 1)
        self.assertEqual(reconciled.items[0].phase, "needs_operator")
        self.assertEqual(reconciled.items[0].conflict_state, "hash_mismatch")
        self.assertEqual(source.read_bytes(), replacement)
        self.assertFalse(original.exists())
        action = self.actions("batch-rb-tamper")[0]
        self.assertEqual(action["status"], "quarantined")
        self.assertIsNone(action["restored_at"])
        self.assertEqual(self.file_status(file_id), "quarantined")
        decision = self.decision(file_id)
        self.assertEqual(decision["status"], "applied")
        self.assertEqual(decision["verdict"], "quarantine")
        rollback_journal = [
            row for row in self.journals() if row["operation"] == "rollback"
        ][0]
        self.assertEqual(rollback_journal["phase"], "needs_operator")
        self.assertEqual(rollback_journal["conflict_state"], "hash_mismatch")

        blocked = executor.rollback_batch(
            self.connection, "batch-rb-tamper", dry_run=False, now=NOW
        )
        self.assertEqual(blocked.blocked, 1)
        self.assertEqual(blocked.restored, 0)
        self.assertEqual(source.read_bytes(), replacement)
        self.assertFalse(original.exists())
        self.assertEqual(self.actions("batch-rb-tamper")[0]["status"], "quarantined")
        self.assertEqual(self.file_status(file_id), "quarantined")
        self.assertEqual(self.decision(file_id)["status"], "applied")

    def test_interrupted_purge_tampered_source_needs_operator_without_regression(
        self,
    ) -> None:
        payload = b"purge tamper payload"
        replacement = b"Y" * len(payload)
        original = self.write("Archive/purge-tamper.iso", payload)
        file_id = self.add_decision(original)
        moved = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-purge-tamper",
            now=NOW,
        )
        source = Path(moved.items[0].quarantine_path)
        aged = schema.to_utc_iso((NOW - timedelta(days=31)).timestamp())
        self.connection.execute(
            "UPDATE quarantine_actions SET moved_at = ? WHERE batch_id = ?",
            (aged, "batch-purge-tamper"),
        )
        self.connection.commit()
        with mock.patch.object(
            executor, "_delete_file", side_effect=CrashInjected("before purge delete")
        ):
            with self.assertRaises(CrashInjected):
                executor.purge_quarantine(
                    self.connection,
                    batch_id="batch-purge-tamper",
                    older_than_days=30,
                    confirm=True,
                    dry_run=False,
                    now=NOW,
                )
        self.assertTrue(source.exists())
        source.write_bytes(replacement)

        reconciled = executor.reconcile_quarantine_journal(self.connection, now=NOW)
        self.assertEqual(len(reconciled.items), 1)
        self.assertEqual(reconciled.items[0].phase, "needs_operator")
        self.assertEqual(reconciled.items[0].conflict_state, "hash_mismatch")
        self.assertEqual(source.read_bytes(), replacement)
        action = self.actions("batch-purge-tamper")[0]
        self.assertEqual(action["status"], "quarantined")
        self.assertIsNone(action["purged_at"])
        self.assertEqual(self.file_status(file_id), "quarantined")
        decision = self.decision(file_id)
        self.assertEqual(decision["status"], "applied")
        self.assertEqual(decision["verdict"], "quarantine")
        purge_journal = [
            row for row in self.journals() if row["operation"] == "purge"
        ][0]
        self.assertEqual(purge_journal["phase"], "needs_operator")
        self.assertEqual(purge_journal["conflict_state"], "hash_mismatch")

        blocked = executor.purge_quarantine(
            self.connection,
            batch_id="batch-purge-tamper",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            now=NOW,
        )
        self.assertEqual(blocked.blocked, 1)
        self.assertEqual(blocked.purged, 0)
        self.assertTrue(source.exists())
        self.assertEqual(source.read_bytes(), replacement)
        self.assertEqual(self.actions("batch-purge-tamper")[0]["status"], "quarantined")
        self.assertEqual(self.file_status(file_id), "quarantined")
        self.assertEqual(self.decision(file_id)["status"], "applied")

    def test_invalid_journal_provenance_becomes_needs_operator(self) -> None:
        path = self.write("Archive/invalid-journal.bin", b"invalid journal")
        valid_quarantine = (
            self.drive
            / "_QUARANTINE"
            / "batch-invalid-journal"
            / "Archive"
            / "invalid-journal.bin"
        )
        self.connection.execute(
            "INSERT INTO quarantine_journal ("
            "batch_id, operation, phase, drive_root, quarantine_root, "
            "original_path, quarantine_path, size_bytes, expected_sha256, "
            "created_at, updated_at"
            ") VALUES (?, 'move', 'prepared', ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "batch-invalid-journal",
                str(self.root / "OtherDrive"),
                str(self.drive / "_QUARANTINE"),
                str(path),
                str(valid_quarantine),
                len(b"invalid journal"),
                self.digest(b"invalid journal"),
                schema.to_utc_iso(NOW.timestamp()),
                schema.to_utc_iso(NOW.timestamp()),
            ),
        )
        self.connection.commit()

        reconciled = executor.reconcile_quarantine_journal(self.connection, now=NOW)
        self.assertEqual(len(reconciled.items), 1)
        self.assertEqual(reconciled.items[0].phase, "needs_operator")
        self.assertEqual(reconciled.items[0].conflict_state, "invalid_journal")
        self.assertTrue(path.exists())
        self.assertFalse(valid_quarantine.exists())
        self.assertEqual(self.actions(), [])


    # -- mutation-adjacent identity revalidation (7A.17 / R3) --------------

    def test_replace_between_journal_and_move_refuses_without_mutation(self) -> None:
        payload = b"original move payload"
        replacement = b"R" * len(payload)
        path = self.write("Archive/replaced-before-move.bin", payload)
        file_id = self.add_decision(path)
        destination = (
            self.drive
            / "_QUARANTINE"
            / "batch-replaced-move"
            / "Archive"
            / "replaced-before-move.bin"
        )
        original_move = executor._atomic_move
        observed: dict[str, str] = {}

        def replace_then_move(
            source: str,
            destination_path: str,
            **kwargs: object,
        ) -> str:
            observer = schema.connect_database(self.db_path, initialize=False)
            try:
                journal = observer.execute(
                    "SELECT phase FROM quarantine_journal ORDER BY journal_id DESC LIMIT 1"
                ).fetchone()
            finally:
                observer.close()
            observed["phase"] = str(journal["phase"])
            Path(source).write_bytes(replacement)
            return original_move(source, destination_path, **kwargs)

        with mock.patch.object(executor, "_atomic_move", side_effect=replace_then_move):
            result = executor.execute_quarantine(
                self.connection,
                dry_run=False,
                drive_root=self.drive,
                batch_id="batch-replaced-move",
                now=NOW,
            )
        self.assertEqual(observed["phase"], "prepared")
        self.assertEqual(result.blocked, 1)
        self.assertEqual(result.moved, 0)
        self.assertIn("changed immediately before mutation", result.items[0].reason)
        self.assertEqual(path.read_bytes(), replacement)
        self.assertFalse(destination.exists())
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.file_status(file_id), "active")
        self.assertEqual(self.decision(file_id)["status"], "pending")
        self.assertEqual(self.decision(file_id)["verdict"], "quarantine")
        journal = self.journals("batch-replaced-move")[0]
        self.assertEqual(journal["phase"], "aborted")
        self.assertIsNone(journal["action_id"])

    def test_replace_between_journal_and_rollback_needs_operator(self) -> None:
        payload = b"original rollback payload"
        replacement = b"R" * len(payload)
        original = self.write("Archive/replaced-before-rollback.bin", payload)
        file_id = self.add_decision(original)
        moved = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-replaced-rollback",
            now=NOW,
        )
        self.assertEqual(moved.moved, 1)
        source = Path(moved.items[0].quarantine_path)
        original_move = executor._atomic_move
        observed: dict[str, str] = {}

        def replace_then_move(
            source_path: str,
            destination: str,
            **kwargs: object,
        ) -> str:
            observer = schema.connect_database(self.db_path, initialize=False)
            try:
                journal = observer.execute(
                    "SELECT phase FROM quarantine_journal "
                    "WHERE operation = 'rollback' ORDER BY journal_id DESC LIMIT 1"
                ).fetchone()
            finally:
                observer.close()
            observed["phase"] = str(journal["phase"])
            Path(source_path).write_bytes(replacement)
            return original_move(source_path, destination, **kwargs)

        with mock.patch.object(executor, "_atomic_move", side_effect=replace_then_move):
            result = executor.rollback_batch(
                self.connection,
                "batch-replaced-rollback",
                dry_run=False,
                now=NOW,
            )
        self.assertEqual(observed["phase"], "rollback_prepared")
        self.assertEqual(result.blocked, 1)
        self.assertEqual(result.restored, 0)
        self.assertIn("changed immediately before mutation", result.items[0].reason)
        self.assertEqual(source.read_bytes(), replacement)
        self.assertFalse(original.exists())
        self.assertEqual(self.file_status(file_id), "quarantined")
        action = self.actions("batch-replaced-rollback")[0]
        self.assertEqual(action["status"], "quarantined")
        self.assertIsNone(action["restored_at"])
        journal = [
            row for row in self.journals() if row["operation"] == "rollback"
        ][0]
        self.assertEqual(journal["phase"], "needs_operator")
        self.assertEqual(journal["conflict_state"], "hash_mismatch")

    def test_replace_between_journal_and_purge_needs_operator(self) -> None:
        payload = b"original purge payload"
        replacement = b"R" * len(payload)
        original = self.write("Archive/replaced-before-purge.iso", payload)
        file_id = self.add_decision(original)
        moved = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-replaced-purge",
            now=NOW,
        )
        self.assertEqual(moved.moved, 1)
        source = Path(moved.items[0].quarantine_path)
        aged = schema.to_utc_iso((NOW - timedelta(days=31)).timestamp())
        self.connection.execute(
            "UPDATE quarantine_actions SET moved_at = ? WHERE batch_id = ?",
            (aged, "batch-replaced-purge"),
        )
        self.connection.commit()
        original_delete = executor._delete_file
        observed: dict[str, str] = {}

        def replace_then_delete(target: str, **kwargs: object) -> None:
            observer = schema.connect_database(self.db_path, initialize=False)
            try:
                journal = observer.execute(
                    "SELECT phase FROM quarantine_journal "
                    "WHERE operation = 'purge' ORDER BY journal_id DESC LIMIT 1"
                ).fetchone()
            finally:
                observer.close()
            observed["phase"] = str(journal["phase"])
            Path(target).write_bytes(replacement)
            original_delete(target, **kwargs)

        with mock.patch.object(executor, "_delete_file", side_effect=replace_then_delete):
            result = executor.purge_quarantine(
                self.connection,
                batch_id="batch-replaced-purge",
                older_than_days=30,
                confirm=True,
                dry_run=False,
                now=NOW,
            )
        self.assertEqual(observed["phase"], "purge_prepared")
        self.assertEqual(result.blocked, 1)
        self.assertEqual(result.purged, 0)
        self.assertIn("changed immediately before mutation", result.items[0].reason)
        self.assertTrue(source.exists())
        self.assertEqual(source.read_bytes(), replacement)
        self.assertEqual(self.file_status(file_id), "quarantined")
        action = self.actions("batch-replaced-purge")[0]
        self.assertEqual(action["status"], "quarantined")
        self.assertIsNone(action["purged_at"])
        journal = [row for row in self.journals() if row["operation"] == "purge"][0]
        self.assertEqual(journal["phase"], "needs_operator")
        self.assertEqual(journal["conflict_state"], "hash_mismatch")

    def test_post_move_destination_mismatch_marks_needs_operator(self) -> None:
        payload = b"post move original payload"
        replacement = b"T" * len(payload)
        path = self.write("Archive/post-move-tamper.bin", payload)
        file_id = self.add_decision(path)
        destination = (
            self.drive
            / "_QUARANTINE"
            / "batch-post-move-tamper"
            / "Archive"
            / "post-move-tamper.bin"
        )
        original_move = executor._atomic_move

        def move_then_replace(
            source: str,
            destination_path: str,
            **kwargs: object,
        ) -> str:
            mode = original_move(source, destination_path, **kwargs)
            Path(destination_path).write_bytes(replacement)
            return mode

        with mock.patch.object(executor, "_atomic_move", side_effect=move_then_replace):
            result = executor.execute_quarantine(
                self.connection,
                dry_run=False,
                drive_root=self.drive,
                batch_id="batch-post-move-tamper",
                now=NOW,
            )
        self.assertEqual(result.blocked, 1)
        self.assertEqual(result.moved, 0)
        self.assertIn("changed immediately after mutation", result.items[0].reason)
        self.assertFalse(path.exists())
        self.assertEqual(destination.read_bytes(), replacement)
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.file_status(file_id), "active")
        self.assertEqual(self.decision(file_id)["status"], "pending")
        journal = self.journals("batch-post-move-tamper")[0]
        self.assertEqual(journal["phase"], "needs_operator")
        self.assertEqual(journal["conflict_state"], "hash_mismatch")

    def test_post_rollback_destination_mismatch_marks_needs_operator(self) -> None:
        payload = b"post rollback original payload"
        replacement = b"T" * len(payload)
        original = self.write("Archive/post-rollback-tamper.bin", payload)
        file_id = self.add_decision(original)
        moved = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-post-rollback-tamper",
            now=NOW,
        )
        self.assertEqual(moved.moved, 1)
        source = Path(moved.items[0].quarantine_path)
        original_move = executor._atomic_move

        def move_then_replace(
            source_path: str,
            destination: str,
            **kwargs: object,
        ) -> str:
            mode = original_move(source_path, destination, **kwargs)
            Path(destination).write_bytes(replacement)
            return mode

        with mock.patch.object(executor, "_atomic_move", side_effect=move_then_replace):
            result = executor.rollback_batch(
                self.connection,
                "batch-post-rollback-tamper",
                dry_run=False,
                now=NOW,
            )
        self.assertEqual(result.blocked, 1)
        self.assertEqual(result.restored, 0)
        self.assertIn("changed immediately after mutation", result.items[0].reason)
        self.assertFalse(source.exists())
        self.assertEqual(original.read_bytes(), replacement)
        self.assertEqual(self.file_status(file_id), "quarantined")
        action = self.actions("batch-post-rollback-tamper")[0]
        self.assertEqual(action["status"], "quarantined")
        self.assertIsNone(action["restored_at"])
        journal = [
            row for row in self.journals() if row["operation"] == "rollback"
        ][0]
        self.assertEqual(journal["phase"], "needs_operator")
        self.assertEqual(journal["conflict_state"], "hash_mismatch")

    def test_cross_volume_source_replacement_before_remove_preserves_both(self) -> None:
        payload = b"cross volume original payload"
        replacement = b"R" * len(payload)
        path = self.write("Archive/replaced-before-remove.bin", payload)
        file_id = self.add_decision(path)
        destination = (
            self.drive
            / "_QUARANTINE"
            / "batch-replaced-remove"
            / "Archive"
            / "replaced-before-remove.bin"
        )
        original_delete = executor._delete_file

        def replace_then_delete(target: str, **kwargs: object) -> None:
            if Path(target) == path:
                Path(target).write_bytes(replacement)
            original_delete(target, **kwargs)

        with (
            mock.patch.object(executor, "_same_device", return_value=False),
            mock.patch.object(
                executor, "_delete_file", side_effect=replace_then_delete
            ),
        ):
            result = executor.execute_quarantine(
                self.connection,
                dry_run=False,
                drive_root=self.drive,
                batch_id="batch-replaced-remove",
                now=NOW,
            )
        self.assertEqual(result.blocked, 1)
        self.assertEqual(result.moved, 0)
        self.assertIn("changed immediately before mutation", result.items[0].reason)
        self.assertEqual(path.read_bytes(), replacement)
        self.assertEqual(destination.read_bytes(), payload)
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.file_status(file_id), "active")
        self.assertEqual(self.decision(file_id)["status"], "pending")
        journal = self.journals("batch-replaced-remove")[0]
        self.assertEqual(journal["phase"], "needs_operator")
        self.assertEqual(journal["conflict_state"], "source_changed_before_remove")

    def test_decision_changed_after_selection_is_not_moved(self) -> None:
        path = self.write("Archive/changed-decision.bin", b"payload")
        file_id = self.add_decision(path)
        original_evaluate = executor._evaluate_source
        changed = {"done": False}

        def evaluate_then_override(*args: object, **kwargs: object):
            state, reason = original_evaluate(*args, **kwargs)
            if not changed["done"]:
                changed["done"] = True
                with self.connection:
                    self.connection.execute(
                        "UPDATE triage_decisions SET verdict = 'keep', "
                        "decision_source = 'operator', confidence = 1.0, "
                        "reason = 'operator keep', updated_at = ? WHERE file_id = ?",
                        (schema.utc_now_iso(), file_id),
                    )
            return state, reason

        with mock.patch.object(
            executor, "_evaluate_source", side_effect=evaluate_then_override
        ):
            result = executor.execute_quarantine(
                self.connection,
                dry_run=False,
                drive_root=self.drive,
                batch_id="batch-changed-decision",
                now=NOW,
            )

        self.assertEqual(result.skipped, 1)
        self.assertEqual(result.moved, 0)
        self.assertTrue(path.exists())
        self.assertEqual(self.actions("batch-changed-decision"), [])
        row = self.decision(file_id)
        self.assertEqual(row["verdict"], "keep")
        self.assertEqual(row["decision_source"], "operator")
        self.assertEqual(row["status"], "pending")

    def test_executor_rejects_non_boolean_gates_before_mutation(self) -> None:
        path = self.write("Archive/bool-gate.bin", b"payload")
        file_id = self.add_decision(path)
        with self.assertRaises(ValueError):
            executor.execute_quarantine(
                self.connection,
                dry_run="false",  # type: ignore[arg-type]
                drive_root=self.drive,
                batch_id="batch-bool",
            )
        with self.assertRaises(ValueError):
            executor.purge_quarantine(
                self.connection,
                confirm="false",  # type: ignore[arg-type]
                dry_run=False,
                batch_id="batch-bool",
            )
        with self.assertRaises(ValueError):
            executor.purge_quarantine(
                self.connection,
                confirm=True,
                dry_run="false",  # type: ignore[arg-type]
                batch_id="batch-bool",
            )
        with self.assertRaises(ValueError):
            executor.rollback_batch(
                self.connection,
                "batch-bool",
                dry_run="false",  # type: ignore[arg-type]
            )
        with self.assertRaises(ValueError):
            executor.verify_quarantine_hashes(
                self.connection,
                dry_run="false",  # type: ignore[arg-type]
            )
        self.assertTrue(path.exists())
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.decision(file_id)["status"], "pending")

    def test_directory_at_quarantine_source_blocks_without_missing_update(self) -> None:
        original = self.write("Archive/dir-source.bin", b"payload")
        file_id = self.add_decision(original)
        moved = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-dir-source",
            now=NOW,
        )
        self.assertEqual(moved.moved, 1)
        source = Path(moved.items[0].quarantine_path)
        source.unlink()
        source.mkdir()

        rollback = executor.rollback_batch(
            self.connection,
            "batch-dir-source",
            dry_run=False,
            now=NOW,
        )
        self.assertEqual(rollback.blocked, 1)
        self.assertEqual(rollback.restored, 0)
        self.assertTrue(source.is_dir())
        self.assertFalse(original.exists())
        action = self.actions("batch-dir-source")[0]
        self.assertEqual(action["status"], "quarantined")

        aged = schema.to_utc_iso((NOW - timedelta(days=31)).timestamp())
        self.connection.execute(
            "UPDATE quarantine_actions SET moved_at = ? WHERE batch_id = ?",
            (aged, "batch-dir-source"),
        )
        self.connection.commit()
        purged = executor.purge_quarantine(
            self.connection,
            batch_id="batch-dir-source",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            now=NOW,
        )
        self.assertEqual(purged.blocked, 1)
        self.assertEqual(purged.purged, 0)
        self.assertTrue(source.is_dir())
        self.assertEqual(
            self.actions("batch-dir-source")[0]["status"], "quarantined"
        )
        self.assertEqual(self.file_status(file_id), "quarantined")


def supports_case_variants(directory: Path) -> bool:
    """Whether ``directory`` keeps names that differ only by ASCII case apart."""

    probe = directory / "CaseProbe.tmp"
    other = directory / "caseprobe.tmp"
    probe.write_text("probe", encoding="utf-8")
    try:
        return not other.exists()
    finally:
        probe.unlink(missing_ok=True)


class CaseVariantQuarantineTest(unittest.TestCase):
    """M2.2d: quarantine identity stays exact on POSIX and folds on Windows."""

    def setUp(self) -> None:
        FIXTURE_PARENT.mkdir(parents=True, exist_ok=True)
        self._temp = tempfile.TemporaryDirectory(
            prefix="triage-case-variant-", dir=FIXTURE_PARENT
        )
        self.addCleanup(self._temp.cleanup)
        self.root = Path(self._temp.name)
        self.drive = self.root / "D_mock"
        self.drive.mkdir(parents=True, exist_ok=True)
        self.db_path = self.root / "triage.sqlite3"
        self.connection = schema.connect_database(self.db_path)
        self.addCleanup(self.connection.close)
        self._volume_patch = mock.patch.object(
            executor, "_resolve_volume", side_effect=self._resolve_volume
        )
        self._volume_patch.start()
        self.addCleanup(self._volume_patch.stop)

    @staticmethod
    def _resolve_volume(path: Path | str) -> scanner.VolumeIdentity:
        return scanner.VolumeIdentity(
            root=os.fspath(path), serial="FAKE-D", label="D_mock"
        )

    def _run(self, kind: str) -> int:
        now = schema.utc_now_iso()
        cursor = self.connection.execute(
            "INSERT INTO scan_runs (started_at, finished_at, status, platform) "
            "VALUES (?, ?, 'completed', ?)",
            (now, now, kind),
        )
        self.connection.commit()
        return int(cursor.lastrowid)

    def _add_decision(self, file_id: int) -> int:
        file_row = self.connection.execute(
            "SELECT * FROM files WHERE file_id = ?", (int(file_id),)
        ).fetchone()
        source_generation, source_identity = identity.decision_binding(file_row)
        now = schema.utc_now_iso()
        self.connection.execute(
            "INSERT INTO triage_decisions ("
            "file_id, group_id, verdict, confidence, category, reason, "
            "decision_source, status, created_at, updated_at, target_type, "
            "source_content_generation, source_content_identity"
            ") VALUES (?, NULL, 'quarantine', 0.95, 'stale_installer_or_download', "
            "'synthetic case-variant fixture', 'llm', 'pending', ?, ?, 'file', ?, ?)",
            (int(file_id), now, now, source_generation, source_identity),
        )
        self.connection.commit()
        return int(file_id)

    def _live_actions(self, key: str) -> list[int]:
        return [
            int(row["action_id"])
            for row in self.connection.execute(
                "SELECT action_id FROM quarantine_actions "
                "WHERE original_path_key = ? AND status = 'quarantined'",
                (key,),
            ).fetchall()
        ]

    def test_posix_key_lookups_keep_case_variants_distinct(self) -> None:
        run_id = self._run("posix")
        upper = "/mnt/d/Report.txt"
        lower = "/mnt/d/report.txt"
        upper_id = insert_file_row(self.connection, upper, run_id=run_id)
        lower_id = insert_file_row(self.connection, lower, run_id=run_id)
        upper_action = insert_quarantine_action_row(
            self.connection,
            upper_id,
            original_path=upper,
            batch_id="batch-posix-upper",
            moved_at=schema.utc_now_iso(),
            quarantine_path="/mnt/q/batch-posix-upper/Report.txt",
        )
        lower_action = insert_quarantine_action_row(
            self.connection,
            lower_id,
            original_path=lower,
            batch_id="batch-posix-lower",
            moved_at=schema.utc_now_iso(),
            quarantine_path="/mnt/q/batch-posix-lower/report.txt",
        )
        self.assertEqual(
            self._live_actions(schema.compute_path_key(upper, "posix")),
            [upper_action],
        )
        self.assertEqual(
            self._live_actions(schema.compute_path_key(lower, "posix")),
            [lower_action],
        )
        self.assertEqual(
            self.connection.execute(
                "SELECT COUNT(*) FROM quarantine_actions WHERE status = 'quarantined'"
            ).fetchone()[0],
            2,
        )

    def test_windows_key_lookup_folds_case_variants(self) -> None:
        run_id = self._run("windows")
        file_id = insert_file_row(
            self.connection, "D:\\Loose\\Report.txt", run_id=run_id
        )
        first = insert_quarantine_action_row(
            self.connection,
            file_id,
            original_path="D:\\Loose\\Report.txt",
            batch_id="batch-win-upper",
            moved_at=schema.utc_now_iso(),
            quarantine_path="D:\\_QUARANTINE\\batch-win-upper\\Loose\\Report.txt",
        )
        with self.assertRaises(sqlite3.IntegrityError):
            insert_quarantine_action_row(
                self.connection,
                file_id,
                original_path="D:\\Loose\\report.txt",
                batch_id="batch-win-lower",
                moved_at=schema.utc_now_iso(),
                quarantine_path="D:\\_QUARANTINE\\batch-win-lower\\Loose\\report.txt",
            )
        self.connection.rollback()
        self.assertEqual(
            self._live_actions(
                schema.compute_path_key("D:\\Loose\\report.txt", "windows")
            ),
            [first],
        )

    def test_opposite_platform_inventory_is_blocked_without_mutation(self) -> None:
        host = platform.platform_kind()
        other = "posix" if host == "windows" else "windows"
        run_id = self._run(other)
        path = self.drive / "Archive" / "mismatch.bin"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"mismatch payload")
        file_id = insert_file_row(
            self.connection, path, run_id=run_id, drive_serial="FAKE-D"
        )
        self._add_decision(file_id)
        result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-mismatch",
            now=NOW,
        )
        self.assertEqual(result.moved, 0)
        self.assertEqual(len(result.items), 1)
        self.assertEqual(result.items[0].status, "blocked")
        self.assertIn(
            "recorded platform does not match this host", result.items[0].reason
        )
        self.assertTrue(path.exists())
        self.assertFalse((self.drive / "_QUARANTINE").exists())
        self.assertEqual(
            self.connection.execute(
                "SELECT status FROM triage_decisions WHERE file_id = ?", (file_id,)
            ).fetchone()["status"],
            "pending",
        )

    def test_real_files_move_and_rollback_one_case_variant(self) -> None:
        if not supports_case_variants(self.drive):
            self.skipTest("requires a case-sensitive filesystem")
        upper = self.drive / "Archive" / "Report.txt"
        lower = self.drive / "Archive" / "report.txt"
        upper.parent.mkdir(parents=True, exist_ok=True)
        upper.write_bytes(b"upper payload")
        lower.write_bytes(b"lower payload")
        run_id = insert_scan_run(self.connection)
        upper_id = insert_file_row(
            self.connection, upper, run_id=run_id, drive_serial="FAKE-D"
        )
        lower_id = insert_file_row(
            self.connection, lower, run_id=run_id, drive_serial="FAKE-D"
        )
        self._add_decision(upper_id)
        self._add_decision(lower_id)

        moved = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-case-variant",
            now=NOW,
        )
        self.assertEqual(moved.moved, 2)
        self.assertFalse(upper.exists())
        self.assertFalse(lower.exists())
        self.assertEqual(
            {
                str(row["original_path_key"])
                for row in self.connection.execute(
                    "SELECT original_path_key FROM quarantine_actions"
                ).fetchall()
            },
            {
                schema.compute_path_key(str(upper), "posix"),
                schema.compute_path_key(str(lower), "posix"),
            },
        )

        restored = executor.rollback_path(
            self.connection, upper, dry_run=False, now=NOW
        )
        self.assertEqual(len(restored.items), 1)
        self.assertTrue(upper.exists())
        self.assertEqual(upper.read_bytes(), b"upper payload")
        self.assertFalse(lower.exists())
        self.assertEqual(
            self.connection.execute(
                "SELECT status FROM quarantine_actions WHERE original_path_key = ?",
                (schema.compute_path_key(str(lower), "posix"),),
            ).fetchone()["status"],
            "quarantined",
        )


class ExecutorDecompositionTests(unittest.TestCase):
    def test_facade_keeps_public_and_patchable_executor_api(self) -> None:
        expected = (
            "execute_quarantine",
            "rollback_batch",
            "rollback_path",
            "purge_quarantine",
            "reconcile_quarantine_journal",
            "verify_quarantine_hashes",
            "verify_quarantine_provenance",
            "validate_batch_id",
            "validate_quarantine_root",
            "new_batch_id",
            "list_batches",
            "_atomic_move",
            "_delete_file",
            "_drive_available",
            "_resolve_volume",
            "_same_device",
            "_sha256",
            "_volume_root",
            "_finalize_move_audit",
            "_finalize_rollback_audit",
            "_finalize_purge_audit",
            "_verify_stored_quarantine_source",
            "_capture_file_identity",
            "_verify_destination_identity",
        )
        for name in expected:
            with self.subTest(name=name):
                self.assertTrue(callable(getattr(executor, name)))

    def test_only_existing_guarded_primitive_calls_os_remove(self) -> None:
        deletion_sites: list[tuple[str, str]] = []
        for path in sorted(REPO_ROOT.glob("triage_executor*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if not isinstance(node, ast.FunctionDef):
                    continue
                for child in ast.walk(node):
                    if not isinstance(child, ast.Call):
                        continue
                    func = child.func
                    if (
                        isinstance(func, ast.Attribute)
                        and func.attr in {"remove", "unlink", "rmtree"}
                    ):
                        deletion_sites.append((path.name, node.name))
        self.assertEqual(deletion_sites, [("triage_executor_fs.py", "_delete_file")])


class JournalDecompositionTests(unittest.TestCase):
    def test_journal_facade_keeps_helper_api(self) -> None:
        expected = (
            "_JournalPathState",
            "_action_matches_journal",
            "_finalize_move_audit",
            "_finalize_purge_audit",
            "_finalize_rollback_audit",
            "_has_journal_conflict",
            "_journal_conflict_index",
            "_journal_item_from_row",
            "_journal_path_key",
            "_journal_sha",
            "_mark_journal_needs_operator",
            "_mark_journal_terminal",
            "_observe_journal_path",
            "_purge_file_inventory_scope",
            "_reconcile_action_hash",
            "_reconcile_journal_entry",
            "_reconcile_move_entry",
            "_reconcile_purge_entry",
            "_reconcile_quarantine_journal_locked",
            "_reconcile_rollback_entry",
            "_stored_action_hash",
            "_validated_journal_paths",
            "_verify_journal_file",
            "_verify_stored_quarantine_source",
            "reconcile_quarantine_journal",
        )
        for name in expected:
            with self.subTest(name=name):
                self.assertTrue(callable(getattr(journal, name)))
        self.assertEqual(
            set(journal._JOURNAL_ACTIVE_PHASES),
            {"prepared", "rollback_prepared", "purge_prepared"},
        )

    def test_journal_modules_stay_below_line_guideline(self) -> None:
        paths = sorted(REPO_ROOT.glob("triage_executor_journal*.py"))
        self.assertEqual(
            [path.name for path in paths],
            [
                "triage_executor_journal.py",
                "triage_executor_journal_purge.py",
                "triage_executor_journal_reconcile.py",
                "triage_executor_journal_records.py",
            ],
        )
        for path in paths:
            with self.subTest(module=path.name):
                lines = path.read_text(encoding="utf-8").splitlines()
                self.assertLess(len(lines), 800)


if __name__ == "__main__":
    unittest.main()

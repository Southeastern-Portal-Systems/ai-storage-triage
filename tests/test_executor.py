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
import triage_schema as schema
from tests.helpers import insert_file_row, insert_scan_run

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

    # -- tests -----------------------------------------------------------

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

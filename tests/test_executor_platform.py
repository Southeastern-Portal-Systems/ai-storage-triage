"""Slice R2a tests: platform/linkage gates, purge and reconcile preflight."""

from __future__ import annotations

import ast
import contextlib
import hashlib
import io
import json
import os
import sqlite3
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest import mock

import triage_cli as cli
import triage_executor as executor
import triage_executor_journal_purge as journal_purge
import triage_executor_journal_reconcile as reconcile
import triage_executor_models as models
import triage_executor_platform as gate
import triage_identity as identity
import triage_platform as platform
import triage_scanner as scanner
import triage_schema as schema
import triage_schema_v5 as schema_v5
from tests.helpers import (
    insert_file_row,
    insert_quarantine_action_row,
    insert_scan_run,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURE_PARENT = REPO_ROOT / ".runtime" / "test-tmp"
MODULE_PATH = REPO_ROOT / "triage_executor_platform.py"
NOW = datetime(2026, 11, 30, 12, 0, 0, tzinfo=UTC)
NOW_ISO = schema.to_utc_iso(NOW.timestamp()) or schema.utc_now_iso()
OTHER_KIND = platform.PLATFORM_POSIX if os.name == "nt" else platform.PLATFORM_WINDOWS
FOREIGN_PATH = (
    "/foreign/tree/leaf.bin"
    if os.name == "nt"
    else "C:\\foreign\\tree\\leaf.bin"
)
POSIX_PATH = "/var/lib/triage/missing-platform/leaf.bin"


class CrashInjected(BaseException):
    """Simulate process loss between durable journal steps."""


class GateTestCase(unittest.TestCase):
    def setUp(self) -> None:
        FIXTURE_PARENT.mkdir(parents=True, exist_ok=True)
        self._temp = tempfile.TemporaryDirectory(
            prefix="triage-platform-", dir=FIXTURE_PARENT
        )
        self.addCleanup(self._temp.cleanup)
        self.root = Path(self._temp.name)
        self.drive = self.root / "D_mock"
        self.drive.mkdir(parents=True, exist_ok=True)
        self.qroot = self.drive / "_QUARANTINE"
        self.qroot.mkdir(parents=True, exist_ok=True)
        self.db_path = self.root / "triage.sqlite3"
        self.connection = schema.connect_database(self.db_path)
        self.addCleanup(self.connection.close)
        self.run_id = insert_scan_run(self.connection)
        self._volume_patch = mock.patch.object(
            executor, "_resolve_volume", side_effect=self.resolve_volume
        )
        self._volume_patch.start()
        self.addCleanup(self._volume_patch.stop)

    # -- fixture helpers -------------------------------------------------

    def resolve_volume(self, path: object) -> scanner.VolumeIdentity:
        return scanner.VolumeIdentity(
            root=str(self.drive), serial="FAKE-D", label="D_mock"
        )

    def write(self, relative: str, payload: bytes) -> Path:
        path = self.drive / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        return path

    def add_file(
        self,
        path: str | os.PathLike[str] | None = None,
        *,
        name: str = "leaf.bin",
        run_id: int | None = None,
        status: str = "active",
        size_bytes: int | None = None,
    ) -> int:
        target = Path(path) if path is not None else self.drive / "Archive" / name
        return insert_file_row(
            self.connection,
            target,
            run_id=run_id or self.run_id,
            drive_serial="FAKE-D",
            status=status,
            size_bytes=size_bytes,
        )

    def add_decision(
        self,
        file_id: int,
        *,
        status: str = "pending",
        verdict: str = "quarantine",
    ) -> int:
        row = self.connection.execute(
            "SELECT * FROM files WHERE file_id = ?", (int(file_id),)
        ).fetchone()
        generation, snapshot = identity.decision_binding(row)
        cursor = self.connection.execute(
            "INSERT INTO triage_decisions ("
            "file_id, verdict, confidence, category, reason, decision_source, "
            "status, created_at, updated_at, target_type, "
            "source_content_generation, source_content_identity"
            ") VALUES (?, ?, 0.95, 'stale_installer_or_download', "
            "'synthetic R2a fixture', 'llm', ?, ?, ?, 'file', ?, ?)",
            (
                int(file_id),
                verdict,
                status,
                schema.utc_now_iso(),
                schema.utc_now_iso(),
                generation,
                snapshot,
            ),
        )
        self.connection.commit()
        decision_id = cursor.lastrowid
        if decision_id is None:
            raise RuntimeError("SQLite did not return a decision id")
        return int(decision_id)

    def add_action(
        self,
        file_id: int | None,
        *,
        batch_id: str = "batch-gate",
        original_path: str | os.PathLike[str] | None = None,
        quarantine_path: str | os.PathLike[str] | None = None,
        status: str = "quarantined",
        size_bytes: int = 4,
        sha256: str | None = None,
        drive_root: str | os.PathLike[str] | None = None,
        drive_serial: str | None = "FAKE-D",
        quarantine_root: str | os.PathLike[str] | None = None,
        batch_rel_path: str | os.PathLike[str] | None = None,
    ) -> int:
        original = Path(original_path) if original_path is not None else (
            self.drive / "Archive" / "aged.bin"
        )
        source = Path(quarantine_path) if quarantine_path is not None else (
            self.qroot / batch_id / "Archive" / "aged.bin"
        )
        return insert_quarantine_action_row(
            self.connection,
            file_id,
            original_path=original,
            batch_id=batch_id,
            moved_at=NOW_ISO,
            quarantine_path=source,
            status=status,
            size_bytes=size_bytes,
            source="operator",
            confidence=1.0,
            sha256=sha256,
            drive_root=self.drive if drive_root is None else drive_root,
            drive_serial=drive_serial,
            quarantine_root=self.qroot if quarantine_root is None else quarantine_root,
            batch_rel_path=(
                Path("Archive/aged.bin").as_posix()
                if batch_rel_path is None
                else batch_rel_path
            ),
        )

    def insert_journal(
        self, *, journal_id: int | None = None, **overrides: object
    ) -> sqlite3.Row:
        values: dict[str, object] = {
            "action_id": None,
            "batch_id": "batch-gate",
            "decision_id": None,
            "file_id": None,
            "operation": "move",
            "phase": "prepared",
            "drive_root": str(self.drive),
            "drive_serial": "FAKE-D",
            "quarantine_root": str(self.qroot),
            "batch_rel_path": "Archive/aged.bin",
            "original_path": str(self.drive / "Archive" / "aged.bin"),
            "quarantine_path": str(self.qroot / "batch-gate" / "Archive" / "aged.bin"),
            "temp_path": None,
            "size_bytes": 4,
            "expected_sha256": None,
            "error": None,
            "conflict_state": None,
            "created_at": NOW_ISO,
            "updated_at": NOW_ISO,
            "completed_at": None,
        }
        values.update(overrides)
        columns = list(values)
        if journal_id is not None:
            columns.insert(0, "journal_id")
            values = {"journal_id": int(journal_id), **values}
        placeholders = ", ".join("?" for _ in columns)
        self.connection.execute(
            f"INSERT INTO quarantine_journal ({', '.join(columns)}) "
            f"VALUES ({placeholders})",
            [values[column] for column in columns],
        )
        self.connection.commit()
        if journal_id is not None:
            key = int(journal_id)
        else:
            key = int(
                self.connection.execute(
                    "SELECT MAX(journal_id) FROM quarantine_journal"
                ).fetchone()[0]
            )
        return self.connection.execute(
            "SELECT * FROM quarantine_journal WHERE journal_id = ?", (key,)
        ).fetchone()

    def add_foreign_run(self, *, stored_platform: str | None = OTHER_KIND) -> int:
        cursor = self.connection.execute(
            "INSERT INTO scan_runs (started_at, finished_at, status, platform) "
            "VALUES (?, ?, 'completed', ?)",
            (schema.utc_now_iso(), schema.utc_now_iso(), stored_platform),
        )
        self.connection.commit()
        run_id = cursor.lastrowid
        if run_id is None:
            raise RuntimeError("SQLite did not return a run id")
        return int(run_id)

    def repoint_file(
        self, file_id: int, *, run_id: int, path: str, kind: str
    ) -> None:
        self.connection.execute(
            "UPDATE files SET scan_run_id = ?, drive_serial = NULL, "
            "abs_path = ?, rel_path = ?, path_key = ?, rel_path_key = ? "
            "WHERE file_id = ?",
            (
                int(run_id),
                path,
                path,
                schema_v5.compute_path_key(path, kind),
                schema_v5.compute_rel_path_key(path, kind),
                int(file_id),
            ),
        )
        self.connection.commit()

    def make_file_foreign(self, file_id: int) -> None:
        run_id = self.add_foreign_run()
        self.repoint_file(file_id, run_id=run_id, path=FOREIGN_PATH, kind=OTHER_KIND)

    def seed_action(
        self,
        *,
        batch_id: str = "batch-gate",
        rel: str = "Archive/aged.bin",
        payload: bytes = b"aged",
        file_status: str = "quarantined",
        with_move: bool = True,
        drive_root: str | os.PathLike[str] | None = None,
    ) -> dict[str, object]:
        path = self.write(rel, payload)
        digest = hashlib.sha256(payload).hexdigest()
        file_id = self.add_file(path, status=file_status, size_bytes=len(payload))
        decision_id = self.add_decision(file_id)
        qpath = self.qroot / batch_id / rel
        qpath.parent.mkdir(parents=True, exist_ok=True)
        qpath.write_bytes(payload)
        action_id = self.add_action(
            file_id,
            batch_id=batch_id,
            original_path=path,
            quarantine_path=qpath,
            status="quarantined",
            size_bytes=len(payload),
            sha256=digest,
            drive_root=drive_root,
            batch_rel_path=Path(rel).as_posix(),
        )
        move = None
        if with_move:
            move = self.insert_journal(
                action_id=action_id,
                batch_id=batch_id,
                decision_id=decision_id,
                file_id=file_id,
                operation="move",
                phase="moved",
                original_path=str(path),
                quarantine_path=str(qpath),
                size_bytes=len(payload),
                expected_sha256=digest,
                batch_rel_path=Path(rel).as_posix(),
                completed_at=NOW_ISO,
            )
        return {
            "path": path,
            "quarantine_path": qpath,
            "file_id": file_id,
            "decision_id": decision_id,
            "action_id": action_id,
            "move": move,
            "sha256": digest,
        }

    def age_action(self, action_id: int, days: int = 31) -> None:
        aged = schema.to_utc_iso((NOW - timedelta(days=days)).timestamp())
        self.connection.execute(
            "UPDATE quarantine_actions SET moved_at = ? WHERE action_id = ?",
            (aged, int(action_id)),
        )
        self.connection.commit()

    def corrupt_action_file_id(self, action_id: int, value: object) -> None:
        """Simulate a hand-edited action row: the write-time trigger guards writers."""
        self.connection.execute(
            "DROP TRIGGER IF EXISTS trg_quarantine_actions_key_update"
        )
        self.connection.execute("PRAGMA foreign_keys = OFF")
        self.connection.execute(
            "UPDATE quarantine_actions SET file_id = ? WHERE action_id = ?",
            (value, int(action_id)),
        )
        self.connection.commit()
        self.connection.execute("PRAGMA foreign_keys = ON")

    def corrupt_action_size(self, action_id: int, value: object) -> None:
        """Simulate a hand-edited size; SQLite keeps nonnumeric text under the check."""
        self.connection.execute(
            "UPDATE quarantine_actions SET size_bytes = ? WHERE action_id = ?",
            (value, int(action_id)),
        )
        self.connection.commit()

    def db_dump(self) -> str:
        return "\n".join(self.connection.iterdump())

    def file_snapshot(self) -> dict[str, str]:
        snapshot: dict[str, str] = {}
        for dirpath, _dirnames, filenames in os.walk(self.drive):
            for name in filenames:
                path = Path(dirpath) / name
                snapshot[path.relative_to(self.drive).as_posix()] = hashlib.sha256(
                    path.read_bytes()
                ).hexdigest()
        return snapshot

    def crash_move(self, *, batch_id: str, rel: str, payload: bytes) -> sqlite3.Row:
        path = self.write(rel, payload)
        file_id = self.add_file(path, size_bytes=len(payload))
        self.add_decision(file_id)
        with (
            mock.patch.object(
                executor,
                "_finalize_move_audit",
                side_effect=CrashInjected("before finalize"),
            ),
            self.assertRaises(CrashInjected),
        ):
            executor.execute_quarantine(
                self.connection,
                dry_run=False,
                drive_root=self.drive,
                batch_id=batch_id,
                now=NOW,
            )
        return self.connection.execute(
            "SELECT * FROM quarantine_journal "
            "WHERE batch_id = ? AND operation = 'move'",
            (batch_id,),
        ).fetchone()


class ModuleInvariantTest(unittest.TestCase):
    """Budget, stdlib-only and read-only invariants for the new module."""

    def _source(self) -> str:
        return MODULE_PATH.read_text(encoding="utf-8")

    def test_the_module_stays_under_four_hundred_eighty_lines(self) -> None:
        self.assertLess(len(self._source().splitlines()), 480)

    def test_the_module_imports_only_the_stdlib_and_the_platform_layer(self) -> None:
        allowed = {
            "__future__",
            "sqlite3",
            "collections",
            "typing",
            "triage_guardrails",
            "triage_platform",
            "triage_executor_journal_records",
            "triage_executor_numeric",
            "triage_path_kind",
        }
        tree = ast.parse(self._source())
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertIn(alias.name.split(".")[0], allowed)
            elif isinstance(node, ast.ImportFrom):
                self.assertIn((node.module or "").split(".")[0], allowed)

    def test_the_module_performs_no_filesystem_or_database_write(self) -> None:
        banned = {
            "open",
            "remove",
            "unlink",
            "rmtree",
            "rename",
            "replace",
            "mkdir",
            "makedirs",
            "write_text",
        }
        tree = ast.parse(self._source())
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Name):
                self.assertNotIn(func.id, banned)
            elif isinstance(func, ast.Attribute):
                self.assertNotIn(func.attr, banned)


class PlatformReasonTest(GateTestCase):
    def test_a_native_file_and_a_missing_file_are_allowed(self) -> None:
        file_id = self.add_file()
        self.assertEqual(gate.file_platform_reason(self.connection, file_id), "")
        self.assertEqual(gate.file_platform_reason(self.connection, None), "")
        self.assertEqual(gate.file_platform_reason(self.connection, 999_999), "")

    def test_a_foreign_run_is_refused(self) -> None:
        file_id = self.add_file()
        self.make_file_foreign(file_id)
        self.assertEqual(
            gate.file_platform_reason(self.connection, file_id),
            "recorded platform does not match this host",
        )

    def test_a_missing_platform_resolving_posix_is_refused(self) -> None:
        file_id = self.add_file()
        run_id = self.add_foreign_run(stored_platform=None)
        self.repoint_file(file_id, run_id=run_id, path=POSIX_PATH, kind="posix")
        self.assertEqual(
            gate.file_platform_reason(self.connection, file_id),
            "recorded platform is missing; reopen the database to repair it",
        )

    def test_an_unknown_run_is_refused(self) -> None:
        file_id = self.add_file()
        self.connection.execute("PRAGMA foreign_keys = OFF")
        self.connection.execute(
            "UPDATE files SET scan_run_id = ? WHERE file_id = ?", (424242, file_id)
        )
        self.connection.commit()
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.assertTrue(gate.file_platform_reason(self.connection, file_id))

    def test_path_platform_reason_uses_evidence_only(self) -> None:
        self.assertEqual(gate.path_platform_reason(None, "", "leaf.bin"), "")
        self.assertEqual(
            gate.path_platform_reason(FOREIGN_PATH),
            "recorded platform does not match this host",
        )
        native = "C:\\native\\leaf.bin" if os.name == "nt" else "/native/leaf.bin"
        self.assertEqual(gate.path_platform_reason(native, "//server/share"), "")

    def test_decision_and_journal_reasons_cover_every_link(self) -> None:
        seeded = self.seed_action()
        decision_id = int(seeded["decision_id"])
        move = seeded["move"]
        self.assertEqual(
            gate.decision_platform_reason(self.connection, decision_id), ""
        )
        self.assertEqual(
            gate.journal_platform_reason(self.connection, move), ""
        )

        # Foreign journal temp_path on its own.
        self.connection.execute(
            "UPDATE quarantine_journal SET temp_path = ? WHERE journal_id = ?",
            (FOREIGN_PATH, int(move["journal_id"])),
        )
        self.connection.commit()
        move = self.connection.execute(
            "SELECT * FROM quarantine_journal WHERE journal_id = ?",
            (int(seeded["move"]["journal_id"]),),
        ).fetchone()
        self.assertTrue(gate.journal_platform_reason(self.connection, move))

        # Foreign action drive_root on its own.
        self.connection.execute(
            "UPDATE quarantine_journal SET temp_path = NULL WHERE journal_id = ?",
            (int(move["journal_id"]),),
        )
        self.connection.execute(
            "UPDATE quarantine_actions SET drive_root = ? WHERE action_id = ?",
            (FOREIGN_PATH, int(seeded["action_id"])),
        )
        self.connection.commit()
        move = self.connection.execute(
            "SELECT * FROM quarantine_journal WHERE journal_id = ?",
            (int(move["journal_id"]),),
        ).fetchone()
        self.assertTrue(gate.journal_platform_reason(self.connection, move))

        # Foreign decision file on its own.
        self.connection.execute(
            "UPDATE quarantine_actions SET drive_root = ? WHERE action_id = ?",
            (str(self.drive), int(seeded["action_id"])),
        )
        self.connection.commit()
        self.make_file_foreign(int(seeded["file_id"]))
        self.assertTrue(
            gate.decision_platform_reason(self.connection, decision_id)
        )

    def test_is_host_file_requires_an_existing_native_row(self) -> None:
        file_id = self.add_file()
        self.assertTrue(gate.is_host_file(self.connection, file_id))
        self.assertFalse(gate.is_host_file(self.connection, None))
        self.assertFalse(gate.is_host_file(self.connection, 999_999))
        self.make_file_foreign(file_id)
        self.assertFalse(gate.is_host_file(self.connection, file_id))

    def test_action_history_accepts_normal_history(self) -> None:
        seeded = self.seed_action()
        action = self.connection.execute(
            "SELECT * FROM quarantine_actions WHERE action_id = ?",
            (int(seeded["action_id"]),),
        ).fetchone()
        self.assertEqual(gate.action_history_reason(self.connection, action), "")
        self.assertEqual(
            int(gate.original_move(self.connection, int(seeded["action_id"]))[
                "journal_id"
            ]),
            int(seeded["move"]["journal_id"]),
        )

        # An action from before the journal existed has no entries and passes.
        bare = self.add_action(
            None,
            batch_id="batch-pre-journal",
            original_path=self.drive / "Archive" / "pre.bin",
            quarantine_path=self.qroot / "batch-pre-journal" / "Archive" / "pre.bin",
        )
        action = self.connection.execute(
            "SELECT * FROM quarantine_actions WHERE action_id = ?", (bare,)
        ).fetchone()
        self.assertEqual(gate.action_history_reason(self.connection, action), "")
        self.assertIsNone(gate.original_move(self.connection, bare))

    def test_action_history_detects_each_disagreement(self) -> None:
        cases: dict[str, tuple[int, sqlite3.Row, sqlite3.Row]] = {}
        counter = {"n": 0}

        def fresh() -> tuple[int, sqlite3.Row, sqlite3.Row]:
            counter["n"] += 1
            seeded = self.seed_action(
                batch_id="batch-history", rel=f"Archive/h{counter['n']}.bin"
            )
            action = self.connection.execute(
                "SELECT * FROM quarantine_actions WHERE action_id = ?",
                (int(seeded["action_id"]),),
            ).fetchone()
            move = self.connection.execute(
                "SELECT * FROM quarantine_journal WHERE journal_id = ?",
                (int(seeded["move"]["journal_id"]),),
            ).fetchone()
            return int(seeded["action_id"]), action, move

        action_id, action, move = fresh()
        self.connection.execute(
            "UPDATE quarantine_journal SET batch_id = 'other' WHERE journal_id = ?",
            (int(move["journal_id"]),),
        )
        self.connection.commit()
        cases["batch"] = (action_id, action)

        action_id, action, move = fresh()
        self.connection.execute(
            "UPDATE quarantine_journal SET original_path = ? WHERE journal_id = ?",
            (str(self.drive / "Archive" / "other.bin"), int(move["journal_id"])),
        )
        self.connection.commit()
        cases["path"] = (action_id, action)

        action_id, action, move = fresh()
        self.insert_journal(
            action_id=action_id,
            batch_id="batch-history",
            decision_id=move["decision_id"],
            file_id=move["file_id"],
            operation="move",
            phase="moved",
            original_path=move["original_path"],
            quarantine_path=move["quarantine_path"],
            size_bytes=move["size_bytes"],
            expected_sha256=move["expected_sha256"],
            completed_at=NOW_ISO,
        )
        cases["two moves"] = (action_id, action)

        action_id, action, move = fresh()
        self.connection.execute(
            "UPDATE quarantine_journal SET phase = 'prepared' WHERE journal_id = ?",
            (int(move["journal_id"]),),
        )
        self.connection.commit()
        cases["not moved"] = (action_id, action)

        action_id, action, move = fresh()
        self.connection.execute(
            "UPDATE quarantine_journal SET size_bytes = size_bytes + 1 "
            "WHERE journal_id = ?",
            (int(move["journal_id"]),),
        )
        self.connection.commit()
        cases["size"] = (action_id, action)

        action_id, action, move = fresh()
        self.connection.execute(
            "UPDATE quarantine_journal SET expected_sha256 = ? WHERE journal_id = ?",
            ("0" * 64, int(move["journal_id"])),
        )
        self.connection.commit()
        cases["sha"] = (action_id, action)

        for name, (action_id, action) in cases.items():
            with self.subTest(case=name):
                action = self.connection.execute(
                    "SELECT * FROM quarantine_actions WHERE action_id = ?",
                    (action_id,),
                ).fetchone()
                self.assertEqual(
                    gate.action_history_reason(self.connection, action),
                    "quarantine history does not match this action; "
                    "operator review required",
                )

    def test_action_history_refuses_a_taken_over_batch_slot(self) -> None:
        path = self.write("Archive/taken.bin", b"taken")
        file_id = self.add_file(path, size_bytes=5)
        decision_id = self.add_decision(file_id)
        qpath = self.qroot / "batch-taken" / "Archive" / "taken.bin"
        qpath.parent.mkdir(parents=True, exist_ok=True)
        qpath.write_bytes(b"taken")
        # The action has no move entry; an unrelated completed move in the batch
        # already owns the same quarantine path.
        action_id = self.add_action(
            file_id,
            batch_id="batch-taken",
            original_path=path,
            quarantine_path=qpath,
            size_bytes=5,
            sha256=hashlib.sha256(b"taken").hexdigest(),
            batch_rel_path="Archive/taken.bin",
        )
        self.insert_journal(
            action_id=None,
            batch_id="batch-taken",
            decision_id=decision_id,
            file_id=file_id,
            operation="move",
            phase="moved",
            original_path=str(path),
            quarantine_path=str(qpath),
            size_bytes=5,
            completed_at=NOW_ISO,
        )
        action = self.connection.execute(
            "SELECT * FROM quarantine_actions WHERE action_id = ?", (action_id,)
        ).fetchone()
        self.assertTrue(gate.action_history_reason(self.connection, action))

    def test_linkage_conflict_reason_detects_ids_and_path_pairs(self) -> None:
        seeded = self.seed_action()
        rollback = self.insert_journal(
            action_id=int(seeded["action_id"]),
            batch_id="batch-gate",
            decision_id=int(seeded["decision_id"]),
            file_id=int(seeded["file_id"]),
            operation="rollback",
            phase="rollback_prepared",
            original_path=str(seeded["path"]),
            quarantine_path=str(seeded["quarantine_path"]),
            size_bytes=4,
            expected_sha256=seeded["sha256"],
        )
        self.assertEqual(
            gate.linkage_conflict_reason(self.connection, rollback), ""
        )

        # A second decision file disagrees with the journal's file.
        other_file = self.add_file(self.drive / "Archive" / "other.bin")
        other_decision = self.add_decision(other_file)
        self.connection.execute(
            "UPDATE quarantine_journal SET decision_id = ? WHERE journal_id = ?",
            (other_decision, int(rollback["journal_id"])),
        )
        self.connection.commit()
        rollback = self.connection.execute(
            "SELECT * FROM quarantine_journal WHERE journal_id = ?",
            (int(rollback["journal_id"]),),
        ).fetchone()
        self.assertTrue(gate.linkage_conflict_reason(self.connection, rollback))

        # A rollback entry whose path pair disagrees with its action.
        self.connection.execute(
            "UPDATE quarantine_journal SET decision_id = ?, original_path = ? "
            "WHERE journal_id = ?",
            (
                int(seeded["decision_id"]),
                str(self.drive / "Archive" / "elsewhere.bin"),
                int(rollback["journal_id"]),
            ),
        )
        self.connection.commit()
        rollback = self.connection.execute(
            "SELECT * FROM quarantine_journal WHERE journal_id = ?",
            (int(rollback["journal_id"]),),
        ).fetchone()
        self.assertTrue(gate.linkage_conflict_reason(self.connection, rollback))

    def test_journal_footprint_and_blocking_index_share_every_kind(self) -> None:
        seeded = self.seed_action()
        move = self.connection.execute(
            "SELECT * FROM quarantine_journal WHERE journal_id = ?",
            (int(seeded["move"]["journal_id"]),),
        ).fetchone()
        footprint = gate.journal_footprint(self.connection, move)
        self.assertIn(("decision", int(seeded["decision_id"])), footprint)
        self.assertIn(("file", int(seeded["file_id"])), footprint)
        self.assertIn(("action", int(seeded["action_id"])), footprint)
        self.assertTrue(
            any(kind == "path" for kind, _value in footprint)
        )

        index = gate.blocking_journal_index(self.connection, include_active=False)
        self.assertEqual(index, (frozenset(), frozenset(), frozenset(), frozenset()))
        self.assertFalse(gate.footprint_blocked(index, footprint))
        self.connection.execute(
            "UPDATE quarantine_journal SET phase = 'needs_operator' "
            "WHERE journal_id = ?",
            (int(move["journal_id"]),),
        )
        self.connection.commit()
        index = gate.blocking_journal_index(self.connection, include_active=False)
        self.assertTrue(gate.footprint_blocked(index, footprint))

    def test_preflight_holds_platform_linkage_and_overlap(self) -> None:
        native = self.insert_journal(journal_id=1)
        twin = self.insert_journal(
            journal_id=2,
            original_path=native["original_path"],
            quarantine_path=native["quarantine_path"],
        )
        foreign = self.insert_journal(
            journal_id=10, original_path=FOREIGN_PATH, quarantine_path=FOREIGN_PATH
        )
        held = gate.preflight_active_entries(
            self.connection,
            [native, twin, foreign],
        )
        self.assertEqual(held[0][0], "overlapping_entry")
        self.assertEqual(held[1][0], "overlapping_entry")
        self.assertEqual(held[2][0], "platform_mismatch")

    def test_a_malformed_entry_is_held_and_a_healthy_entry_still_reconciles(
        self,
    ) -> None:
        real = self.crash_move(
            batch_id="batch-malformed", rel="Archive/healthy.bin", payload=b"healthy"
        )
        broken = self.insert_journal(
            journal_id=900,
            operation="move",
            phase="prepared",
            original_path=str(self.drive / "Archive" / "broken.bin"),
            quarantine_path=str(self.drive / "Archive" / "broken.bin"),
            size_bytes=0,
        )
        self.connection.execute("PRAGMA foreign_keys = OFF")
        self.connection.execute(
            "UPDATE quarantine_journal SET action_id = ? WHERE journal_id = ?",
            ("not-an-id", int(broken["journal_id"])),
        )
        self.connection.commit()
        self.connection.execute("PRAGMA foreign_keys = ON")

        result = executor.reconcile_quarantine_journal(self.connection, now=NOW)

        by_id = {item.journal_id: item for item in result.items}
        self.assertEqual(by_id[int(real["journal_id"])].phase, "moved")
        self.assertEqual(by_id[900].phase, "prepared")
        self.assertEqual(by_id[900].conflict_state, "malformed_journal")
        self.assertIsNone(by_id[900].action_id)

    def test_a_malformed_entry_does_not_stop_the_preflight(self) -> None:
        first = self.insert_journal(journal_id=10)
        second = self.insert_journal(
            journal_id=20,
            original_path=str(self.drive / "Archive" / "other.bin"),
            quarantine_path=str(self.drive / "Archive" / "other.bin"),
        )
        self.connection.execute("PRAGMA foreign_keys = OFF")
        self.connection.execute(
            "UPDATE quarantine_journal SET decision_id = ? WHERE journal_id = 10",
            ("not-a-decision",),
        )
        self.connection.commit()
        self.connection.execute("PRAGMA foreign_keys = ON")
        first = self.connection.execute(
            "SELECT * FROM quarantine_journal WHERE journal_id = 10"
        ).fetchone()

        held = gate.preflight_active_entries(self.connection, [first, second])

        self.assertEqual(held[0], ("malformed_journal", gate._MALFORMED))
        self.assertNotIn(1, held)

    def test_stored_ids_convert_only_exact_integers_inside_sqlite_range(self) -> None:
        convert = gate._int_or_none
        for rejected in (
            "--1",
            "-+1",
            "+1",
            "",
            "-",
            " ",
            "1e3",
            "not-an-id",
            "9" * 5000,
            True,
            False,
            1.5,
            1.0,
            b"1",
            None,
            2**63,
            -(2**63) - 1,
        ):
            with self.subTest(value=rejected):
                self.assertIsNone(convert(rejected))
        self.assertEqual(convert(2**63 - 1), 2**63 - 1)
        self.assertEqual(convert(-(2**63)), -(2**63))
        self.assertEqual(convert(" 12 "), 12)
        self.assertEqual(convert("0007"), 7)

    def test_sizes_convert_only_non_negative_exact_integers(self) -> None:
        convert = gate._size_or_none
        for rejected in (
            "--1",
            "4.5",
            "not-a-size",
            4.5,
            -1,
            True,
            None,
            2**63,
        ):
            with self.subTest(value=rejected):
                self.assertIsNone(convert(rejected))
        self.assertEqual(convert(0), 0)
        self.assertEqual(convert(" 4 "), 4)

    def test_a_double_signed_entry_id_is_held_and_a_healthy_entry_reconciles(
        self,
    ) -> None:
        real = self.crash_move(
            batch_id="batch-double-sign",
            rel="Archive/healthy-sign.bin",
            payload=b"healthy-sign",
        )
        broken = self.insert_journal(
            journal_id=901,
            operation="move",
            phase="prepared",
            original_path=str(self.drive / "Archive" / "broken-sign.bin"),
            quarantine_path=str(self.drive / "Archive" / "broken-sign.bin"),
            size_bytes=0,
        )
        self.connection.execute("PRAGMA foreign_keys = OFF")
        self.connection.execute(
            "UPDATE quarantine_journal SET action_id = ? WHERE journal_id = ?",
            ("--1", int(broken["journal_id"])),
        )
        self.connection.commit()
        self.connection.execute("PRAGMA foreign_keys = ON")

        result = executor.reconcile_quarantine_journal(self.connection, now=NOW)

        by_id = {item.journal_id: item for item in result.items}
        self.assertEqual(by_id[int(real["journal_id"])].phase, "moved")
        self.assertEqual(by_id[901].conflict_state, "malformed_journal")
        self.assertEqual(by_id[901].reason, gate._MALFORMED)
        self.assertIsNone(by_id[901].action_id)

    def test_a_malformed_active_decision_file_id_is_held_and_a_healthy_entry_reconciles(
        self,
    ) -> None:
        real = self.crash_move(
            batch_id="batch-healthy-text",
            rel="Archive/healthy-text.bin",
            payload=b"healthy-text",
        )
        broken = self.crash_move(
            batch_id="batch-broken-text",
            rel="Archive/broken-text.bin",
            payload=b"broken-text",
        )
        broken_id = int(broken["journal_id"])
        self.connection.execute("PRAGMA foreign_keys = OFF")
        self.connection.execute(
            "UPDATE triage_decisions SET file_id = ? WHERE decision_id = ?",
            ("--1", int(broken["decision_id"])),
        )
        self.connection.commit()
        self.connection.execute("PRAGMA foreign_keys = ON")
        files_before = self.file_snapshot()

        result = executor.reconcile_quarantine_journal(self.connection, now=NOW)

        healthy = self.connection.execute(
            "SELECT phase FROM quarantine_journal WHERE journal_id = ?",
            (int(real["journal_id"]),),
        ).fetchone()
        self.assertEqual(healthy["phase"], "moved")
        by_id = {item.journal_id: item for item in result.items}
        self.assertEqual(by_id[broken_id].phase, "prepared")
        self.assertEqual(by_id[broken_id].conflict_state, "linkage_conflict")
        self.assertEqual(by_id[broken_id].reason, gate._MALFORMED)
        self.assertEqual(self.file_snapshot(), files_before)

    def test_a_fractional_active_decision_file_id_is_refused_instead_of_truncated(
        self,
    ) -> None:
        real = self.crash_move(
            batch_id="batch-healthy-float",
            rel="Archive/healthy-float.bin",
            payload=b"healthy-float",
        )
        broken = self.crash_move(
            batch_id="batch-broken-float",
            rel="Archive/broken-float.bin",
            payload=b"broken-float",
        )
        broken_id = int(broken["journal_id"])
        self.connection.execute("PRAGMA foreign_keys = OFF")
        self.connection.execute(
            "UPDATE triage_decisions SET file_id = ? WHERE decision_id = ?",
            (float(broken["file_id"]) + 0.5, int(broken["decision_id"])),
        )
        self.connection.commit()
        self.connection.execute("PRAGMA foreign_keys = ON")
        stored = self.connection.execute(
            "SELECT file_id FROM triage_decisions WHERE decision_id = ?",
            (int(broken["decision_id"]),),
        ).fetchone()["file_id"]
        # int() would truncate this back onto the linked file, so the reconcile
        # gate must refuse it before it selects an inventory row.
        self.assertEqual(int(stored), int(broken["file_id"]))
        files_before = self.file_snapshot()

        result = executor.reconcile_quarantine_journal(self.connection, now=NOW)

        healthy = self.connection.execute(
            "SELECT phase FROM quarantine_journal WHERE journal_id = ?",
            (int(real["journal_id"]),),
        ).fetchone()
        self.assertEqual(healthy["phase"], "moved")
        by_id = {item.journal_id: item for item in result.items}
        self.assertEqual(by_id[broken_id].phase, "prepared")
        self.assertEqual(by_id[broken_id].conflict_state, "linkage_conflict")
        self.assertEqual(by_id[broken_id].reason, gate._MALFORMED)
        self.assertEqual(self.file_snapshot(), files_before)

    def test_a_malformed_journal_size_is_held_before_any_write(self) -> None:
        real = self.crash_move(
            batch_id="batch-healthy-size",
            rel="Archive/healthy-size.bin",
            payload=b"healthy-size",
        )
        broken = self.insert_journal(
            journal_id=903,
            operation="move",
            phase="prepared",
            original_path=str(self.drive / "Archive" / "absent-size.bin"),
            quarantine_path=str(
                self.qroot / "batch-gate" / "Archive" / "absent-size.bin"
            ),
            batch_rel_path="Archive/absent-size.bin",
            size_bytes="not-a-size",
        )
        before = self.connection.execute(
            "SELECT * FROM quarantine_journal WHERE journal_id = ?",
            (int(broken["journal_id"]),),
        ).fetchone()
        files_before = self.file_snapshot()

        result = executor.reconcile_quarantine_journal(self.connection, now=NOW)

        healthy = self.connection.execute(
            "SELECT phase FROM quarantine_journal WHERE journal_id = ?",
            (int(real["journal_id"]),),
        ).fetchone()
        self.assertEqual(healthy["phase"], "moved")
        after = self.connection.execute(
            "SELECT * FROM quarantine_journal WHERE journal_id = ?",
            (int(broken["journal_id"]),),
        ).fetchone()
        # The malformed size must be refused before the needs_operator write.
        self.assertEqual(after["phase"], "prepared")
        self.assertIsNone(after["conflict_state"])
        self.assertEqual(after["updated_at"], before["updated_at"])
        by_id = {item.journal_id: item for item in result.items}
        self.assertEqual(by_id[903].phase, "prepared")
        self.assertEqual(by_id[903].conflict_state, "malformed_journal")
        self.assertEqual(by_id[903].reason, gate._MALFORMED)
        self.assertIsNone(by_id[903].size_bytes)
        self.assertEqual(self.file_snapshot(), files_before)

    def test_a_fractional_journal_size_is_held_before_any_write(self) -> None:
        real = self.crash_move(
            batch_id="batch-healthy-fraction",
            rel="Archive/healthy-fraction.bin",
            payload=b"healthy-fraction",
        )
        broken = self.insert_journal(
            journal_id=904,
            operation="move",
            phase="prepared",
            original_path=str(self.drive / "Archive" / "absent-fraction.bin"),
            quarantine_path=str(
                self.qroot / "batch-gate" / "Archive" / "absent-fraction.bin"
            ),
            batch_rel_path="Archive/absent-fraction.bin",
            size_bytes=4.5,
        )
        before = self.connection.execute(
            "SELECT * FROM quarantine_journal WHERE journal_id = ?",
            (int(broken["journal_id"]),),
        ).fetchone()

        result = executor.reconcile_quarantine_journal(self.connection, now=NOW)

        healthy = self.connection.execute(
            "SELECT phase FROM quarantine_journal WHERE journal_id = ?",
            (int(real["journal_id"]),),
        ).fetchone()
        self.assertEqual(healthy["phase"], "moved")
        after = self.connection.execute(
            "SELECT * FROM quarantine_journal WHERE journal_id = ?",
            (int(broken["journal_id"]),),
        ).fetchone()
        # int(4.5) == 4 would let the broken entry write needs_operator; refuse it.
        self.assertEqual(after["phase"], "prepared")
        self.assertIsNone(after["conflict_state"])
        self.assertEqual(after["updated_at"], before["updated_at"])
        by_id = {item.journal_id: item for item in result.items}
        self.assertEqual(by_id[904].phase, "prepared")
        self.assertEqual(by_id[904].conflict_state, "malformed_journal")
        self.assertEqual(by_id[904].reason, gate._MALFORMED)


class PurgeGateTest(GateTestCase):
    def test_a_foreign_action_is_blocked_in_dry_and_approved_modes(self) -> None:
        seeded = self.seed_action(drive_root=FOREIGN_PATH)
        self.age_action(int(seeded["action_id"]))
        before = self.db_dump()
        files_before = self.file_snapshot()

        for dry_run in (True, False):
            with self.subTest(dry_run=dry_run):
                result = executor.purge_quarantine(
                    self.connection,
                    batch_id="batch-gate",
                    older_than_days=30,
                    confirm=True,
                    dry_run=dry_run,
                    now=NOW,
                )
                self.assertEqual(result.purged, 0)
                self.assertEqual(result.items[0].status, "blocked")
                self.assertEqual(
                    result.items[0].reason,
                    "recorded platform does not match this host",
                )
                self.assertTrue(Path(seeded["quarantine_path"]).exists())

        self.assertEqual(self.db_dump(), before)
        self.assertEqual(self.file_snapshot(), files_before)

    def test_a_malformed_action_file_id_is_blocked_in_dry_and_approved_modes(
        self,
    ) -> None:
        seeded = self.seed_action()
        self.age_action(int(seeded["action_id"]))
        self.corrupt_action_file_id(int(seeded["action_id"]), "--1")
        before = self.db_dump()
        files_before = self.file_snapshot()

        for dry_run in (True, False):
            with self.subTest(dry_run=dry_run):
                result = executor.purge_quarantine(
                    self.connection,
                    batch_id="batch-gate",
                    older_than_days=30,
                    confirm=True,
                    dry_run=dry_run,
                    now=NOW,
                )
                self.assertEqual(result.purged, 0)
                self.assertEqual(result.items[0].status, "blocked")
                self.assertEqual(
                    result.items[0].reason,
                    "quarantine action identity is malformed; "
                    "operator review required",
                )
                self.assertIsNone(result.items[0].file_id)
                self.assertTrue(Path(seeded["quarantine_path"]).exists())

        self.assertEqual(self.db_dump(), before)
        self.assertEqual(self.file_snapshot(), files_before)

    def test_a_fractional_action_file_id_is_not_truncated_into_the_report(
        self,
    ) -> None:
        seeded = self.seed_action()
        self.age_action(int(seeded["action_id"]))
        self.corrupt_action_file_id(
            int(seeded["action_id"]), float(seeded["file_id"]) + 0.5
        )
        before = self.db_dump()
        files_before = self.file_snapshot()

        result = executor.purge_quarantine(
            self.connection,
            batch_id="batch-gate",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            now=NOW,
        )

        self.assertEqual(result.purged, 0)
        self.assertEqual(result.items[0].status, "blocked")
        # int(1.5) would report the linked file id; the gate must not fabricate it.
        self.assertIsNone(result.items[0].file_id)
        self.assertEqual(
            result.items[0].reason,
            "quarantine action identity is malformed; operator review required",
        )
        self.assertTrue(Path(seeded["quarantine_path"]).exists())
        self.assertEqual(self.db_dump(), before)
        self.assertEqual(self.file_snapshot(), files_before)

    def test_a_malformed_action_size_is_blocked_in_dry_and_approved_modes(self) -> None:
        seeded = self.seed_action()
        self.age_action(int(seeded["action_id"]))
        self.corrupt_action_size(int(seeded["action_id"]), "not-a-size")
        before = self.db_dump()
        files_before = self.file_snapshot()

        for dry_run in (True, False):
            with self.subTest(dry_run=dry_run):
                result = executor.purge_quarantine(
                    self.connection,
                    batch_id="batch-gate",
                    older_than_days=30,
                    confirm=True,
                    dry_run=dry_run,
                    now=NOW,
                )
                self.assertEqual(result.purged, 0)
                self.assertEqual(result.items[0].status, "blocked")
                self.assertEqual(
                    result.items[0].reason,
                    "quarantine action size is malformed; "
                    "operator review required",
                )
                self.assertIsNone(result.items[0].size_bytes)
                self.assertTrue(Path(seeded["quarantine_path"]).exists())

        self.assertEqual(self.db_dump(), before)
        self.assertEqual(self.file_snapshot(), files_before)

    def test_a_fractional_action_size_is_not_truncated_into_a_purge(self) -> None:
        seeded = self.seed_action()
        self.age_action(int(seeded["action_id"]))
        self.corrupt_action_size(int(seeded["action_id"]), 4.5)
        # Keep the move journal coherent with the action so only the numeric
        # contract stops int(4.5) from matching the four-byte source.
        self.connection.execute(
            "UPDATE quarantine_journal SET size_bytes = ? WHERE journal_id = ?",
            (4.5, int(seeded["move"]["journal_id"])),
        )
        self.connection.commit()
        before = self.db_dump()
        files_before = self.file_snapshot()

        for dry_run in (True, False):
            with self.subTest(dry_run=dry_run):
                result = executor.purge_quarantine(
                    self.connection,
                    batch_id="batch-gate",
                    older_than_days=30,
                    confirm=True,
                    dry_run=dry_run,
                    now=NOW,
                )
                self.assertEqual(result.purged, 0)
                self.assertEqual(result.items[0].status, "blocked")
                # int(4.5) == 4 matches the real file; refuse instead of deleting it.
                self.assertEqual(
                    result.items[0].reason,
                    "quarantine action size is malformed; "
                    "operator review required",
                )
                self.assertIsNone(result.items[0].size_bytes)
                self.assertTrue(Path(seeded["quarantine_path"]).exists())

        self.assertEqual(self.db_dump(), before)
        self.assertEqual(self.file_snapshot(), files_before)

    def test_purge_inventory_scope_refuses_a_malformed_action_size(self) -> None:
        seeded = self.seed_action()
        self.corrupt_action_size(int(seeded["action_id"]), "not-a-size")
        action = self.connection.execute(
            "SELECT * FROM quarantine_actions WHERE action_id = ?",
            (int(seeded["action_id"]),),
        ).fetchone()

        scope, detail, file_id = journal_purge._purge_file_inventory_scope(
            self.connection, action
        )

        # The public purge path blocks earlier; this locks the shared contract
        # at the internal boundary instead of leaving a raw int() truncation.
        self.assertEqual(scope, "ambiguous")
        self.assertEqual(detail, "quarantine action size is malformed")
        self.assertEqual(file_id, int(seeded["file_id"]))

    def test_a_disagreeing_history_blocks_before_any_file_access(self) -> None:
        seeded = self.seed_action()
        self.age_action(int(seeded["action_id"]))
        self.connection.execute(
            "UPDATE quarantine_journal SET quarantine_path = ? "
            "WHERE journal_id = ?",
            (
                str(self.drive / "Archive" / "somewhere-else.bin"),
                int(seeded["move"]["journal_id"]),
            ),
        )
        self.connection.commit()
        before = self.db_dump()
        files_before = self.file_snapshot()

        result = executor.purge_quarantine(
            self.connection,
            batch_id="batch-gate",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            now=NOW,
        )
        self.assertEqual(result.purged, 0)
        self.assertEqual(result.items[0].status, "blocked")
        self.assertEqual(
            result.items[0].reason,
            "quarantine history does not match this action; "
            "operator review required",
        )
        self.assertTrue(Path(seeded["quarantine_path"]).exists())
        self.assertEqual(self.db_dump(), before)
        self.assertEqual(self.file_snapshot(), files_before)

    def test_a_double_signed_move_decision_id_blocks_before_any_file_access(
        self,
    ) -> None:
        seeded = self.seed_action()
        self.age_action(int(seeded["action_id"]))
        self.connection.execute("PRAGMA foreign_keys = OFF")
        self.connection.execute(
            "UPDATE quarantine_journal SET decision_id = ? WHERE journal_id = ?",
            ("--1", int(seeded["move"]["journal_id"])),
        )
        self.connection.commit()
        self.connection.execute("PRAGMA foreign_keys = ON")
        action = self.connection.execute(
            "SELECT * FROM quarantine_actions WHERE action_id = ?",
            (int(seeded["action_id"]),),
        ).fetchone()
        self.assertEqual(
            gate.action_history_reason(self.connection, action), gate._MALFORMED
        )
        before = self.db_dump()
        files_before = self.file_snapshot()

        result = executor.purge_quarantine(
            self.connection,
            batch_id="batch-gate",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            now=NOW,
        )

        self.assertEqual(result.purged, 0)
        self.assertEqual(result.items[0].status, "blocked")
        self.assertEqual(result.items[0].reason, gate._MALFORMED)
        self.assertTrue(Path(seeded["quarantine_path"]).exists())
        self.assertEqual(self.db_dump(), before)
        self.assertEqual(self.file_snapshot(), files_before)

    def test_a_fractional_move_decision_id_is_refused_instead_of_truncated(
        self,
    ) -> None:
        seeded = self.seed_action()
        self.age_action(int(seeded["action_id"]))
        self.connection.execute("PRAGMA foreign_keys = OFF")
        self.connection.execute(
            "UPDATE quarantine_journal SET decision_id = ? WHERE journal_id = ?",
            (float(seeded["decision_id"]) + 0.5, int(seeded["move"]["journal_id"])),
        )
        self.connection.commit()
        self.connection.execute("PRAGMA foreign_keys = ON")
        stored = self.connection.execute(
            "SELECT decision_id FROM quarantine_journal WHERE journal_id = ?",
            (int(seeded["move"]["journal_id"]),),
        ).fetchone()["decision_id"]
        # int() would truncate this float onto the very decision that verifies,
        # which is why the gate must refuse it rather than compare it.
        self.assertEqual(int(stored), int(seeded["decision_id"]))
        before = self.db_dump()
        files_before = self.file_snapshot()

        result = executor.purge_quarantine(
            self.connection,
            batch_id="batch-gate",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            now=NOW,
        )

        self.assertEqual(result.purged, 0)
        self.assertEqual(result.items[0].status, "blocked")
        self.assertEqual(result.items[0].reason, gate._MALFORMED)
        self.assertTrue(Path(seeded["quarantine_path"]).exists())
        self.assertEqual(self.db_dump(), before)
        self.assertEqual(self.file_snapshot(), files_before)

    def test_a_refused_active_entry_blocks_purge_through_its_decision(self) -> None:
        seeded = self.seed_action()
        self.age_action(int(seeded["action_id"]))
        refused = self.insert_journal(
            journal_id=900,
            decision_id=int(seeded["decision_id"]),
            file_id=None,
            operation="move",
            phase="prepared",
            original_path=FOREIGN_PATH,
            quarantine_path=FOREIGN_PATH,
            size_bytes=4,
        )
        before = self.db_dump()
        files_before = self.file_snapshot()

        result = executor.purge_quarantine(
            self.connection,
            batch_id="batch-gate",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            now=NOW,
        )

        self.assertEqual(result.purged, 0)
        self.assertEqual(result.items[0].status, "blocked")
        self.assertIn("journal conflict", result.items[0].reason)
        self.assertTrue(Path(seeded["quarantine_path"]).exists())
        held = self.connection.execute(
            "SELECT phase FROM quarantine_journal WHERE journal_id = ?",
            (int(refused["journal_id"]),),
        ).fetchone()
        self.assertEqual(held["phase"], "prepared")
        self.assertEqual(self.db_dump(), before)
        self.assertEqual(self.file_snapshot(), files_before)

    def test_a_needs_operator_entry_blocks_purge_through_its_decision(self) -> None:
        seeded = self.seed_action()
        self.age_action(int(seeded["action_id"]))
        self.insert_journal(
            journal_id=901,
            decision_id=int(seeded["decision_id"]),
            file_id=None,
            operation="move",
            phase="needs_operator",
            original_path=str(self.drive / "Archive" / "unrelated.bin"),
            quarantine_path=str(self.drive / "Archive" / "unrelated.bin"),
            size_bytes=4,
        )
        before = self.db_dump()
        files_before = self.file_snapshot()

        result = executor.purge_quarantine(
            self.connection,
            batch_id="batch-gate",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            now=NOW,
        )

        self.assertEqual(result.purged, 0)
        self.assertEqual(result.items[0].status, "blocked")
        self.assertIn("journal conflict", result.items[0].reason)
        self.assertTrue(Path(seeded["quarantine_path"]).exists())
        self.assertEqual(self.db_dump(), before)
        self.assertEqual(self.file_snapshot(), files_before)

    def test_an_unrelated_active_entry_does_not_block_a_healthy_purge(self) -> None:
        seeded = self.seed_action()
        self.age_action(int(seeded["action_id"]))
        self.insert_journal(
            journal_id=902,
            operation="move",
            phase="prepared",
            original_path=FOREIGN_PATH,
            quarantine_path=FOREIGN_PATH,
            size_bytes=4,
        )
        result = executor.purge_quarantine(
            self.connection,
            batch_id="batch-gate",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            now=NOW,
        )
        self.assertEqual(result.purged, 1)
        self.assertFalse(Path(seeded["quarantine_path"]).exists())

    def test_matching_host_purge_is_unchanged(self) -> None:
        seeded = self.seed_action()
        self.age_action(int(seeded["action_id"]))
        result = executor.purge_quarantine(
            self.connection,
            batch_id="batch-gate",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            now=NOW,
        )
        self.assertEqual(result.purged, 1)
        self.assertFalse(Path(seeded["quarantine_path"]).exists())
        action = self.connection.execute(
            "SELECT * FROM quarantine_actions WHERE action_id = ?",
            (int(seeded["action_id"]),),
        ).fetchone()
        self.assertEqual(action["status"], "purged")
        file_row = self.connection.execute(
            "SELECT * FROM files WHERE file_id = ?", (int(seeded["file_id"]),)
        ).fetchone()
        self.assertEqual(file_row["status"], "missing")

    # -- R2e: purge needs exactly one completed move entry ----------------

    def purge_once(self, *, dry_run: bool) -> executor.QuarantineResult:
        return executor.purge_quarantine(
            self.connection,
            batch_id="batch-gate",
            older_than_days=30,
            confirm=True,
            dry_run=dry_run,
            now=NOW,
        )

    def assert_blocked_for_missing_move(
        self,
        result: executor.QuarantineResult,
        item: executor.QuarantineItem | None = None,
    ) -> None:
        target = result.items[0] if item is None else item
        self.assertEqual(result.purged, 0)
        self.assertEqual(target.status, "blocked")
        self.assertEqual(
            target.reason,
            "purge requires exactly one completed move journal entry; "
            "operator review required",
        )

    def test_a_candidate_without_a_move_entry_is_blocked_in_dry_and_approved(
        self,
    ) -> None:
        seeded = self.seed_action(rel="Archive/no-move.bin", with_move=False)
        self.age_action(int(seeded["action_id"]))
        before = self.db_dump()
        files_before = self.file_snapshot()

        for dry_run in (True, False):
            with self.subTest(dry_run=dry_run):
                result = self.purge_once(dry_run=dry_run)
                self.assert_blocked_for_missing_move(result)
                self.assertTrue(Path(seeded["quarantine_path"]).exists())

        self.assertEqual(self.db_dump(), before)
        self.assertEqual(self.file_snapshot(), files_before)

    def test_the_inventory_row_state_cannot_bypass_the_move_requirement(
        self,
    ) -> None:
        cases = {"missing_row": None, "reactivated": "active", "missing": "missing"}
        for name, file_status in cases.items():
            with self.subTest(case=name):
                seeded = self.seed_action(
                    rel=f"Archive/state-{name}.bin",
                    with_move=False,
                    file_status=file_status or "quarantined",
                )
                if file_status is None:
                    self.connection.execute(
                        "DELETE FROM files WHERE file_id = ?",
                        (int(seeded["file_id"]),),
                    )
                    self.connection.commit()
                self.age_action(int(seeded["action_id"]))
                files_before = self.file_snapshot()

                result = self.purge_once(dry_run=False)

                # Earlier cases stay queued as blocked candidates, so match this
                # case's own item instead of whatever lands at items[0].
                current = [
                    item
                    for item in result.items
                    if item.quarantine_path == str(seeded["quarantine_path"])
                ]
                self.assertEqual(len(current), 1)
                self.assert_blocked_for_missing_move(result, current[0])
                self.assertTrue(Path(seeded["quarantine_path"]).exists())
                self.assertEqual(self.file_snapshot(), files_before)
                action = self.connection.execute(
                    "SELECT * FROM quarantine_actions WHERE action_id = ?",
                    (int(seeded["action_id"]),),
                ).fetchone()
                self.assertEqual(action["status"], "quarantined")
                self.assertIsNone(action["purged_at"])

    def test_a_missing_source_without_a_move_entry_is_not_reported_as_missing(
        self,
    ) -> None:
        seeded = self.seed_action(rel="Archive/absent.bin", with_move=False)
        Path(seeded["quarantine_path"]).unlink()
        self.age_action(int(seeded["action_id"]))
        before = self.db_dump()
        files_before = self.file_snapshot()

        result = self.purge_once(dry_run=False)

        self.assert_blocked_for_missing_move(result)
        action = self.connection.execute(
            "SELECT * FROM quarantine_actions WHERE action_id = ?",
            (int(seeded["action_id"]),),
        ).fetchone()
        # The gate runs before any file probe, so the action is not rewritten.
        self.assertEqual(action["status"], "quarantined")
        self.assertEqual(self.db_dump(), before)
        self.assertEqual(self.file_snapshot(), files_before)

    def test_two_completed_moves_are_not_treated_as_one(self) -> None:
        seeded = self.seed_action(rel="Archive/two-moves.bin")
        self.insert_journal(
            action_id=int(seeded["action_id"]),
            batch_id="batch-gate",
            decision_id=int(seeded["decision_id"]),
            file_id=int(seeded["file_id"]),
            operation="move",
            phase="moved",
            original_path=str(seeded["path"]),
            quarantine_path=str(seeded["quarantine_path"]),
            size_bytes=len(b"aged"),
            expected_sha256=seeded["sha256"],
            batch_rel_path="Archive/two-moves.bin",
            completed_at=NOW_ISO,
        )
        self.age_action(int(seeded["action_id"]))
        before = self.db_dump()
        files_before = self.file_snapshot()

        result = self.purge_once(dry_run=False)

        self.assert_blocked_for_missing_move(result)
        self.assertTrue(Path(seeded["quarantine_path"]).exists())
        self.assertEqual(self.db_dump(), before)
        self.assertEqual(self.file_snapshot(), files_before)

    def test_an_interrupted_purge_without_a_move_entry_is_not_finalized(
        self,
    ) -> None:
        seeded = self.seed_action(rel="Archive/interrupted.bin")
        self.age_action(int(seeded["action_id"]))
        purge_entry = self.insert_journal(
            action_id=int(seeded["action_id"]),
            batch_id="batch-gate",
            decision_id=int(seeded["decision_id"]),
            file_id=int(seeded["file_id"]),
            operation="purge",
            phase="purge_prepared",
            original_path=str(seeded["path"]),
            quarantine_path=str(seeded["quarantine_path"]),
            size_bytes=len(b"aged"),
            expected_sha256=seeded["sha256"],
            batch_rel_path="Archive/interrupted.bin",
        )
        Path(seeded["quarantine_path"]).unlink()
        # The inventory row and the move entry are both gone: only the pending
        # purge entry remains, which must never finalize without the move.
        self.connection.execute(
            "DELETE FROM files WHERE file_id = ?", (int(seeded["file_id"]),)
        )
        self.connection.execute(
            "DELETE FROM quarantine_journal WHERE journal_id = ?",
            (int(seeded["move"]["journal_id"]),),
        )
        self.connection.commit()
        files_before = self.file_snapshot()

        result = self.purge_once(dry_run=False)

        self.assert_blocked_for_missing_move(result)
        journal = self.connection.execute(
            "SELECT * FROM quarantine_journal WHERE journal_id = ?",
            (int(purge_entry["journal_id"]),),
        ).fetchone()
        self.assertEqual(journal["phase"], "needs_operator")
        self.assertEqual(journal["conflict_state"], "inventory_identity_ambiguous")
        self.assertIn("unique completed move journal", journal["error"])
        action = self.connection.execute(
            "SELECT * FROM quarantine_actions WHERE action_id = ?",
            (int(seeded["action_id"]),),
        ).fetchone()
        self.assertEqual(action["status"], "quarantined")
        self.assertIsNone(action["purged_at"])
        self.assertEqual(self.file_snapshot(), files_before)

    def test_a_null_action_link_cannot_finalize_an_interrupted_purge(self) -> None:
        # A purge entry is always written with its action_id, so a NULL link is a
        # lost or edited link. Recovery must refuse it instead of resolving the
        # sentinel -1, which is a legal SQLite action id another row can own.
        payload = b"aged"
        path = self.write("Archive/null-link.bin", payload)
        file_id = self.add_file(path, status="quarantined", size_bytes=len(payload))
        decision_id = self.add_decision(file_id)
        qpath = self.qroot / "batch-gate" / "Archive" / "null-link.bin"
        digest = hashlib.sha256(payload).hexdigest()
        decoy = self.add_action(
            file_id,
            batch_id="batch-gate",
            original_path=path,
            quarantine_path=qpath,
            size_bytes=len(payload),
            sha256=digest,
            batch_rel_path="Archive/null-link.bin",
        )
        self.connection.execute(
            "UPDATE quarantine_actions SET action_id = -1 WHERE action_id = ?",
            (decoy,),
        )
        purge_entry = self.insert_journal(
            action_id=None,
            batch_id="batch-gate",
            decision_id=decision_id,
            file_id=file_id,
            operation="purge",
            phase="purge_prepared",
            original_path=str(path),
            quarantine_path=str(qpath),
            size_bytes=len(payload),
            expected_sha256=digest,
            batch_rel_path="Archive/null-link.bin",
        )
        # The only move row the sentinel -1 would own is an aborted move.
        self.insert_journal(
            action_id=-1,
            batch_id="batch-gate",
            decision_id=decision_id,
            file_id=file_id,
            operation="move",
            phase="aborted",
            original_path=str(path),
            quarantine_path=str(qpath),
            size_bytes=len(payload),
            expected_sha256=digest,
            batch_rel_path="Archive/null-link.bin",
        )
        # Absent source and no inventory row, so only the link stands in the way.
        self.connection.execute("DELETE FROM files WHERE file_id = ?", (file_id,))
        self.connection.commit()
        files_before = self.file_snapshot()

        result = self.purge_once(dry_run=False)

        self.assertEqual(result.purged, 0)
        journal = self.connection.execute(
            "SELECT * FROM quarantine_journal WHERE journal_id = ?",
            (int(purge_entry["journal_id"]),),
        ).fetchone()
        self.assertEqual(journal["phase"], "needs_operator")
        self.assertEqual(journal["conflict_state"], "missing_action")
        self.assertIn("no linked quarantine action", journal["error"])
        action = self.connection.execute(
            "SELECT * FROM quarantine_actions WHERE action_id = -1"
        ).fetchone()
        self.assertEqual(action["status"], "quarantined")
        self.assertIsNone(action["purged_at"])
        self.assertEqual(self.file_snapshot(), files_before)

    def test_a_null_action_link_cannot_finalize_a_rollback(self) -> None:
        payload = b"rollback payload"
        original = self.write("Archive/null-link-rollback.bin", payload)
        file_id = self.add_file(original, status="quarantined", size_bytes=len(payload))
        decision_id = self.add_decision(file_id)
        qpath = self.qroot / "batch-gate" / "Archive" / "null-link-rollback.bin"
        digest = hashlib.sha256(payload).hexdigest()
        decoy = self.add_action(
            file_id,
            batch_id="batch-gate",
            original_path=original,
            quarantine_path=qpath,
            size_bytes=len(payload),
            sha256=digest,
            batch_rel_path="Archive/null-link-rollback.bin",
        )
        self.connection.execute(
            "UPDATE quarantine_actions SET action_id = -1 WHERE action_id = ?",
            (decoy,),
        )
        rollback_entry = self.insert_journal(
            action_id=None,
            batch_id="batch-gate",
            decision_id=decision_id,
            file_id=file_id,
            operation="rollback",
            phase="rollback_prepared",
            original_path=str(original),
            quarantine_path=str(qpath),
            size_bytes=len(payload),
            expected_sha256=digest,
            batch_rel_path="Archive/null-link-rollback.bin",
        )
        self.connection.commit()

        result = executor.reconcile_quarantine_journal(self.connection, now=NOW)

        self.assertEqual(result.items[0].phase, "needs_operator")
        journal = self.connection.execute(
            "SELECT * FROM quarantine_journal WHERE journal_id = ?",
            (int(rollback_entry["journal_id"]),),
        ).fetchone()
        self.assertEqual(journal["phase"], "needs_operator")
        self.assertEqual(journal["conflict_state"], "missing_action")
        self.assertIn("no linked quarantine action", journal["error"])
        action = self.connection.execute(
            "SELECT * FROM quarantine_actions WHERE action_id = -1"
        ).fetchone()
        self.assertEqual(action["status"], "quarantined")
        self.assertIsNone(action["restored_at"])
        self.assertTrue(Path(original).exists())


class ExecutorSizeGateTest(GateTestCase):
    """R2a: one malformed stored inventory size must never abort a pass."""

    def corrupt_file_size(self, file_id: int, value: object) -> None:
        """Simulate a hand-edited inventory size; SQLite keeps text under the check."""
        self.connection.execute(
            "UPDATE files SET size_bytes = ? WHERE file_id = ?",
            (value, int(file_id)),
        )
        self.connection.commit()

    def test_a_malformed_inventory_size_blocks_in_dry_and_approved_modes(
        self,
    ) -> None:
        cases = (
            ("nonnumeric text", "not-a-size"),
            ("infinite real", float("inf")),
            ("out-of-range digits", "9" * 40),
        )
        for index, (label, stored) in enumerate(cases):
            with self.subTest(size=label):
                payload = b"payload"
                path = self.write(f"Archive/overflow-{index}.bin", payload)
                file_id = self.add_file(path, size_bytes=len(payload))
                self.add_decision(file_id)
                self.corrupt_file_size(file_id, stored)
                files_before = self.file_snapshot()

                for dry_run in (True, False):
                    with self.subTest(size=label, dry_run=dry_run):
                        result = executor.execute_quarantine(
                            self.connection,
                            dry_run=dry_run,
                            drive_root=self.drive,
                            batch_id=f"batch-size-gate-{index}",
                            now=NOW,
                        )
                        self.assertEqual(result.blocked, 1)
                        self.assertEqual(result.moved, 0)
                        self.assertEqual(result.items[0].status, "blocked")
                        self.assertEqual(
                            result.items[0].reason,
                            "inventory size is malformed; "
                            "operator review required",
                        )
                        self.assertIsNone(result.items[0].size_bytes)
                        self.assertTrue(path.exists())
                        self.assertEqual(path.read_bytes(), payload)

                self.assertEqual(self.file_snapshot(), files_before)
                self.assertEqual(self.count_rows("quarantine_actions"), 0)
                self.assertEqual(self.count_rows("quarantine_journal"), 0)
                decision = self.connection.execute(
                    "SELECT status FROM triage_decisions WHERE file_id = ?",
                    (int(file_id),),
                ).fetchone()
                # Only an approved pass may record the guardrail block.
                self.assertEqual(decision["status"], "blocked_by_guardrail")

    def test_a_fractional_inventory_size_is_not_truncated_into_a_move(self) -> None:
        payload = b"AAAA"
        path = self.write("Archive/fractional-size.bin", payload)
        file_id = self.add_file(path, size_bytes=len(payload))
        self.add_decision(file_id)
        self.corrupt_file_size(file_id, 4.5)
        files_before = self.file_snapshot()

        result = executor.execute_quarantine(
            self.connection,
            dry_run=True,
            drive_root=self.drive,
            batch_id="batch-size-gate",
            now=NOW,
        )

        # int(4.5) == 4 would match the four-byte file; the gate must refuse it.
        self.assertEqual(result.blocked, 1)
        self.assertEqual(
            result.items[0].reason,
            "inventory size is malformed; operator review required",
        )
        self.assertIsNone(result.items[0].size_bytes)
        self.assertTrue(path.exists())
        self.assertEqual(self.file_snapshot(), files_before)

    def test_a_malformed_sibling_size_blocks_the_group_survivor_check(self) -> None:
        payload = b"AAAA"
        full_hash = hashlib.sha256(payload).hexdigest()
        candidate = self.write("Archive/group-candidate.bin", payload)
        sibling = self.write("Archive/group-sibling.bin", payload)
        candidate_id = insert_file_row(
            self.connection,
            candidate,
            run_id=self.run_id,
            size_bytes=len(payload),
            full_hash=full_hash,
            drive_serial="FAKE-D",
        )
        sibling_id = insert_file_row(
            self.connection,
            sibling,
            run_id=self.run_id,
            size_bytes=len(payload),
            full_hash=full_hash,
            drive_serial="FAKE-D",
        )
        cursor = self.connection.execute(
            "INSERT INTO duplicate_groups ("
            "full_hash, size_bytes, file_count, reclaimable_bytes, "
            "created_at, updated_at) VALUES (?, ?, 2, ?, ?, ?)",
            (full_hash, len(payload), len(payload), NOW_ISO, NOW_ISO),
        )
        self.connection.commit()
        group_id = cursor.lastrowid
        decision_id = self.add_decision(candidate_id)
        self.connection.execute(
            "UPDATE triage_decisions SET group_id = ? WHERE decision_id = ?",
            (int(group_id), int(decision_id)),
        )
        self.connection.commit()
        self.corrupt_file_size(sibling_id, "not-a-size")
        files_before = self.file_snapshot()

        result = executor.execute_quarantine(
            self.connection,
            dry_run=True,
            drive_root=self.drive,
            batch_id="batch-size-gate",
            now=NOW,
        )

        self.assertEqual(result.blocked, 1)
        self.assertEqual(result.moved, 0)
        self.assertIn("inventory size is malformed", result.items[0].reason)
        self.assertTrue(candidate.exists())
        self.assertTrue(sibling.exists())
        self.assertEqual(self.file_snapshot(), files_before)

    def count_rows(self, table: str) -> int:
        row = self.connection.execute(
            f"SELECT COUNT(*) AS total FROM {table}"
        ).fetchone()
        return int(row["total"])


class ReconcilePreflightTest(GateTestCase):
    def test_two_overlapping_entries_are_both_held_in_either_order(self) -> None:
        real = self.crash_move(
            batch_id="batch-overlap", rel="Archive/overlap.bin", payload=b"overlap"
        )
        destination = Path(real["quarantine_path"])
        self.assertTrue(destination.exists())

        for other_id in (-1, 9000):
            with self.subTest(other_id=other_id):
                other = self.insert_journal(
                    journal_id=other_id,
                    batch_id=real["batch_id"],
                    decision_id=real["decision_id"],
                    file_id=real["file_id"],
                    operation="move",
                    phase="prepared",
                    original_path=real["original_path"],
                    quarantine_path=real["quarantine_path"],
                    size_bytes=real["size_bytes"],
                    expected_sha256=real["expected_sha256"],
                )
                before = self.db_dump()
                files_before = self.file_snapshot()

                result = executor.reconcile_quarantine_journal(
                    self.connection, now=NOW
                )

                self.assertEqual(len(result.items), 2)
                for item in result.items:
                    self.assertEqual(item.phase, "prepared")
                    self.assertEqual(item.conflict_state, "overlapping_entry")
                self.assertEqual(self.db_dump(), before)
                self.assertEqual(self.file_snapshot(), files_before)
                self.assertTrue(destination.exists())
                self.connection.execute(
                    "DELETE FROM quarantine_journal WHERE journal_id = ?",
                    (int(other["journal_id"]),),
                )
                self.connection.commit()

    def test_a_chain_of_three_overlapping_entries_is_held(self) -> None:
        self.insert_journal(
            journal_id=10,
            original_path=str(self.drive / "Archive" / "p1.bin"),
            quarantine_path=str(self.drive / "Archive" / "p1.bin"),
        )
        self.insert_journal(
            journal_id=20,
            original_path=str(self.drive / "Archive" / "p1.bin"),
            quarantine_path=str(self.drive / "Archive" / "p2.bin"),
        )
        self.insert_journal(
            journal_id=30,
            original_path=str(self.drive / "Archive" / "p2.bin"),
            quarantine_path=str(self.drive / "Archive" / "p2.bin"),
        )
        before = self.db_dump()

        result = executor.reconcile_quarantine_journal(self.connection, now=NOW)

        self.assertEqual(len(result.items), 3)
        self.assertEqual(
            {item.conflict_state for item in result.items}, {"overlapping_entry"}
        )
        self.assertEqual(self.db_dump(), before)

    def test_two_identical_unnormalizable_paths_overlap(self) -> None:
        self.insert_journal(journal_id=10, original_path=123, quarantine_path=123)
        self.insert_journal(journal_id=20, original_path=123, quarantine_path=123)
        before = self.db_dump()
        result = executor.reconcile_quarantine_journal(self.connection, now=NOW)
        self.assertEqual(len(result.items), 2)
        self.assertEqual(
            {item.conflict_state for item in result.items}, {"overlapping_entry"}
        )
        self.assertEqual(self.db_dump(), before)

    def test_an_unrelated_refused_entry_does_not_stop_the_real_one(self) -> None:
        real = self.crash_move(
            batch_id="batch-unrelated", rel="Archive/real.bin", payload=b"real"
        )
        self.insert_journal(
            journal_id=900,
            operation="move",
            phase="prepared",
            original_path=FOREIGN_PATH,
            quarantine_path=FOREIGN_PATH,
            size_bytes=0,
        )
        result = executor.reconcile_quarantine_journal(self.connection, now=NOW)
        by_id = {item.journal_id: item for item in result.items}
        self.assertEqual(by_id[int(real["journal_id"])].phase, "moved")
        foreign = next(item for item in result.items if item.journal_id == 900)
        self.assertEqual(foreign.phase, "prepared")
        self.assertEqual(foreign.conflict_state, "platform_mismatch")
        self.assertTrue(Path(real["quarantine_path"]).exists())

    def test_no_journal_write_happens_before_the_preflight(self) -> None:
        real = self.crash_move(
            batch_id="batch-nowrite", rel="Archive/nowrite.bin", payload=b"nowrite"
        )
        self.insert_journal(
            journal_id=-1,
            batch_id=real["batch_id"],
            decision_id=real["decision_id"],
            file_id=real["file_id"],
            operation="move",
            phase="prepared",
            original_path=real["original_path"],
            quarantine_path=real["quarantine_path"],
            size_bytes=real["size_bytes"],
            expected_sha256=real["expected_sha256"],
        )
        with (
            mock.patch.object(
                reconcile, "_mark_journal_needs_operator"
            ) as mark_operator,
            mock.patch.object(
                reconcile, "_mark_journal_terminal"
            ) as mark_terminal,
            mock.patch.object(schema, "durable_write") as durable_write,
        ):
            result = executor.reconcile_quarantine_journal(
                self.connection, now=NOW
            )
        self.assertEqual(len(result.items), 2)
        mark_operator.assert_not_called()
        mark_terminal.assert_not_called()
        durable_write.assert_not_called()

    def test_a_direct_caller_cannot_skip_the_platform_gate(self) -> None:
        row = self.insert_journal(
            journal_id=10,
            original_path=FOREIGN_PATH,
            quarantine_path=FOREIGN_PATH,
        )
        item = reconcile._reconcile_journal_entry(
            self.connection,
            row,
            now_iso=NOW_ISO,
            extra_deny=None,
            policy=None,
        )
        self.assertEqual(item.phase, "needs_operator")
        self.assertEqual(item.conflict_state, "platform_mismatch")

    def test_a_direct_caller_cannot_skip_the_linkage_gate(self) -> None:
        seeded = self.seed_action()
        rollback = self.insert_journal(
            action_id=int(seeded["action_id"]),
            batch_id="batch-gate",
            decision_id=int(seeded["decision_id"]),
            file_id=int(seeded["file_id"]),
            operation="rollback",
            phase="rollback_prepared",
            original_path=str(self.drive / "Archive" / "elsewhere.bin"),
            quarantine_path=str(seeded["quarantine_path"]),
            size_bytes=4,
            expected_sha256=seeded["sha256"],
        )
        item = reconcile._reconcile_journal_entry(
            self.connection,
            rollback,
            now_iso=NOW_ISO,
            extra_deny=None,
            policy=None,
        )
        self.assertEqual(item.phase, "needs_operator")
        self.assertEqual(item.conflict_state, "linkage_conflict")

    def test_a_null_action_file_cannot_restore_an_unrelated_live_file(self) -> None:
        seeded = self.seed_action(rel="Archive/orphan.bin", payload=b"orphan")
        victim = self.add_file(
            self.drive / "Archive" / "victim.bin", name="victim.bin"
        )
        self.connection.execute(
            "DELETE FROM files WHERE file_id = ?", (int(seeded["file_id"]),)
        )
        self.connection.commit()
        action = self.connection.execute(
            "SELECT * FROM quarantine_actions WHERE action_id = ?",
            (int(seeded["action_id"]),),
        ).fetchone()
        self.assertIsNone(action["file_id"])
        self.insert_journal(
            action_id=int(seeded["action_id"]),
            batch_id="batch-gate",
            decision_id=None,
            file_id=victim,
            operation="rollback",
            phase="rollback_prepared",
            batch_rel_path="Archive/orphan.bin",
            original_path=str(seeded["path"]),
            quarantine_path=str(seeded["quarantine_path"]),
            size_bytes=len(b"orphan"),
            expected_sha256=seeded["sha256"],
        )
        Path(seeded["quarantine_path"]).unlink()
        before = self.db_dump()
        files_before = self.file_snapshot()

        result = executor.reconcile_quarantine_journal(self.connection, now=NOW)

        rollback = next(item for item in result.items if item.operation == "rollback")
        self.assertEqual(rollback.conflict_state, "linkage_conflict")
        self.assertEqual(rollback.phase, "rollback_prepared")
        self.assertIn("history does not match", rollback.reason)
        self.assertEqual(self.db_dump(), before)
        self.assertEqual(self.file_snapshot(), files_before)
        victim_row = self.connection.execute(
            "SELECT status FROM files WHERE file_id = ?", (victim,)
        ).fetchone()
        self.assertEqual(victim_row["status"], "active")

    def test_a_crashed_purge_with_a_disagreeing_move_stays_unwritten(self) -> None:
        seeded = self.seed_action(batch_id="batch-crash-purge", rel="Archive/cp.bin")
        self.age_action(int(seeded["action_id"]))
        self.insert_journal(
            action_id=int(seeded["action_id"]),
            batch_id="batch-crash-purge",
            decision_id=int(seeded["decision_id"]),
            file_id=int(seeded["file_id"]),
            operation="purge",
            phase="purge_prepared",
            original_path=str(seeded["path"]),
            quarantine_path=str(seeded["quarantine_path"]),
            size_bytes=4,
            expected_sha256=seeded["sha256"],
        )
        # The original move entry now disagrees with the action it produced.
        self.connection.execute(
            "UPDATE quarantine_journal SET drive_root = ? WHERE journal_id = ?",
            (FOREIGN_PATH, int(seeded["move"]["journal_id"])),
        )
        self.connection.commit()
        before = self.db_dump()
        files_before = self.file_snapshot()

        result = executor.reconcile_quarantine_journal(self.connection, now=NOW)

        purge_item = next(item for item in result.items if item.operation == "purge")
        self.assertEqual(purge_item.phase, "purge_prepared")
        self.assertIn(
            purge_item.conflict_state, {"linkage_conflict", "platform_mismatch"}
        )
        self.assertTrue(Path(seeded["quarantine_path"]).exists())
        self.assertEqual(self.db_dump(), before)
        self.assertEqual(self.file_snapshot(), files_before)


class ReconcileCommandTest(GateTestCase):
    """Slice R2d: the reconcile command reports entries it left unwritten."""

    def run_reconcile(self) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli.main(["reconcile", "--db", str(self.db_path)])
        return code, stdout.getvalue(), stderr.getvalue()

    def test_held_entries_are_reported_and_the_command_returns_1(self) -> None:
        for journal_id in (10, 20):
            self.insert_journal(journal_id=journal_id)

        code, stdout, stderr = self.run_reconcile()

        self.assertEqual(code, 1, stderr)
        payload = json.loads(stdout)
        self.assertEqual(payload["counts"]["unwritten"], 2)
        self.assertEqual(payload["counts"]["needs_operator"], 0)
        self.assertEqual(
            {item["conflict_state"] for item in payload["items"]},
            {"overlapping_entry"},
        )
        self.assertIn("left 2 journal entries unwritten", stderr)
        self.assertIn("journal_id 10 (overlapping_entry)", stderr)
        self.assertIn("journal_id 20 (overlapping_entry)", stderr)
        phases = self.connection.execute(
            "SELECT journal_id, phase FROM quarantine_journal ORDER BY journal_id"
        ).fetchall()
        self.assertEqual(
            [(int(row["journal_id"]), str(row["phase"])) for row in phases],
            [(10, "prepared"), (20, "prepared")],
        )

    def test_a_written_entry_returns_0_without_unwritten_entries(self) -> None:
        self.write("Archive/aged.bin", b"aged")
        self.insert_journal(journal_id=7)

        code, stdout, stderr = self.run_reconcile()

        self.assertEqual(code, 0, stderr)
        self.assertEqual(stderr, "")
        payload = json.loads(stdout)
        self.assertEqual(payload["counts"]["unwritten"], 0)
        self.assertEqual(payload["counts"]["aborted"], 1)
        self.assertEqual(payload["items"][0]["phase"], "aborted")

    def test_unwritten_phases_match_the_active_journal_phases(self) -> None:
        self.assertEqual(
            set(models.UNWRITTEN_PHASES), set(reconcile._JOURNAL_ACTIVE_PHASES)
        )

    def test_the_unwritten_diagnostic_passes_through_the_redactor(self) -> None:
        for journal_id in (10, 20):
            self.insert_journal(journal_id=journal_id)
        real_redact = cli.lookup.redact_text
        seen: list[str] = []

        def spy(value: Any) -> Any:
            if isinstance(value, str) and "journal entries unwritten" in value:
                seen.append(value)
                return "REDACTED-DIAGNOSTIC"
            return real_redact(value)

        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            mock.patch.object(cli.lookup, "redact_text", side_effect=spy),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            code = cli.main(["reconcile", "--db", str(self.db_path)])

        self.assertEqual(code, 1)
        self.assertEqual(stderr.getvalue().strip(), "REDACTED-DIAGNOSTIC")
        self.assertEqual(len(seen), 1)
        self.assertIn("journal_id 10 (overlapping_entry)", seen[0])
        self.assertIn("journal_id 20 (overlapping_entry)", seen[0])
        self.assertEqual(json.loads(stdout.getvalue())["counts"]["unwritten"], 2)


if __name__ == "__main__":
    unittest.main()

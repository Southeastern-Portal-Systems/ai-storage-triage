"""Release-readiness stress and adversarial coverage.

This focused companion to ``tests/test_adversarial.py`` exercises the five
first-download / stress scenarios end to end against synthetic fixtures only:

1. scan checkpoint resume refusal after a mounted-volume serial swap, and the
   CLI ``scan --fresh`` reset path;
2. stale preview fingerprints and bulk-selection bindings after a file mutation
   plus rescan;
3. malformed JSON, unknown fields, and out-of-range confidence failing closed to
   ``review`` at ``0.0``;
4. journal reconciliation after injected move/rollback/purge interruptions with
   no duplicate inventory rows and no overwritten restores;
5. the loopback-only console boundary plus safe DOM and redaction invariants.

Every test runs under ``.runtime/test-tmp`` with temporary SQLite databases,
injected volume resolvers, an in-process HTTP transport for the LLM, and an
ephemeral ``127.0.0.1`` server.  No test scans a live volume, reads ``.env`` /
secret fixtures, contacts a network endpoint, or moves real user data.
"""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import io
import json
import os
import sqlite3
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import triage_cli
import triage_dossier as dossier
import triage_executor as executor
import triage_guardrails as guardrails
import triage_identity as identity
import triage_llm as llm
import triage_preview as preview
import triage_scanner as scanner
import triage_schema as schema
import triage_server as server
from tests.helpers import insert_file_row, insert_scan_run

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = REPO_ROOT / "config" / "triage.config.json"
FRONTEND = REPO_ROOT / "frontend"
FIXTURE_PARENT = REPO_ROOT / ".runtime" / "test-tmp"
NOW = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
FAKE_KEY = "sk-test-placeholder-not-a-real-secret-1234567890"
EVIL_FILENAME = "<img src=x onerror=alert(1)>.txt"
EVIL_REASON = '<script>alert("stress review")</script>'


class CrashInjected(BaseException):
    """Simulate process loss between durable journal steps."""


class SimulatedInterruption(RuntimeError):
    """Deterministic interruption raised from a scan progress callback."""


def _digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


class RecordedTransport:
    """In-process LLM transport that replays queued responses."""

    def __init__(self, responses: list[llm.HttpResponse]) -> None:
        self.responses = list(responses)
        self.requests: list[llm.HttpRequest] = []

    def __call__(self, request: llm.HttpRequest) -> llm.HttpResponse:
        self.requests.append(request)
        if not self.responses:
            raise AssertionError("transport received more requests than expected")
        return self.responses.pop(0)


def _verdict(
    target_id: str,
    *,
    decision: str = "quarantine",
    confidence: float = 0.99,
    category: str = "stale_installer_or_download",
    reason: str = "synthetic stress fixture verdict",
) -> dict[str, object]:
    return {
        "target_id": target_id,
        "verdict": decision,
        "confidence": confidence,
        "category": category,
        "reason": reason,
    }


def _chat_response(
    content: object | None = None,
    *,
    verdicts: list[dict[str, object]] | None = None,
    raw_body: bytes | None = None,
) -> llm.HttpResponse:
    if raw_body is not None:
        return llm.HttpResponse(status=200, headers={}, body=raw_body)
    if content is None:
        content = json.dumps({"verdicts": verdicts or []})
    return llm.HttpResponse(
        status=200,
        headers={"Content-Type": "application/json"},
        body=json.dumps({"choices": [{"message": {"content": content}}]}).encode(
            "utf-8"
        ),
    )


class StressReleaseTestCase(unittest.TestCase):
    def setUp(self) -> None:
        FIXTURE_PARENT.mkdir(parents=True, exist_ok=True)
        self._temp = tempfile.TemporaryDirectory(
            prefix="triage-stress-", dir=FIXTURE_PARENT
        )
        self.addCleanup(self._temp.cleanup)
        self.root = Path(self._temp.name)
        self.drive = self.root / "D_mock"
        self.drive.mkdir(parents=True, exist_ok=True)
        self.db_path = self.root / "triage.sqlite3"
        self.connection = schema.connect_database(self.db_path)
        self.addCleanup(self.connection.close)
        self.run_id = insert_scan_run(self.connection)
        self.server: server.TriageHTTPServer | None = None
        self.base = ""
        self._volume_patch = mock.patch.object(
            executor,
            "_resolve_volume",
            side_effect=self.resolve_synthetic_volume,
        )
        self._volume_patch.start()
        self.addCleanup(self._volume_patch.stop)

    # -- fixture helpers --------------------------------------------------

    def resolve_synthetic_volume(self, path: Path | str) -> scanner.VolumeIdentity:
        text = os.fspath(path)
        upper = text.upper()
        for letter in ("C", "D", "E"):
            if f"{letter}_MOCK" in upper:
                return scanner.VolumeIdentity(
                    root=os.path.abspath(text),
                    serial=f"FAKE-{letter}",
                    label=f"{letter}_mock",
                )
        return scanner.VolumeIdentity(
            root=os.path.abspath(text), serial="FAKE-D", label="D_mock"
        )

    def write_file(self, drive: Path, relative: str, payload: bytes) -> Path:
        path = drive / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        return path

    def add_decision(
        self,
        path: Path,
        *,
        confidence: float = 0.95,
        verdict: str = "quarantine",
        source: str = "llm",
        status: str = "pending",
        category: str = "stale_installer_or_download",
        reason: str = "synthetic stress fixture",
        bind: bool = True,
        connection: sqlite3.Connection | None = None,
        run_id: int | None = None,
        drive: Path | None = None,
    ) -> tuple[int, int]:
        conn = connection or self.connection
        serial = "FAKE-D"
        if drive is not None:
            for letter in ("C", "D", "E"):
                if f"{letter}_MOCK" in os.fspath(drive).upper():
                    serial = f"FAKE-{letter}"
                    break
        try:
            inode_id = identity.inode_identifier(os.lstat(path))
        except OSError:
            inode_id = None
        file_id = insert_file_row(
            conn,
            path,
            run_id=run_id if run_id is not None else self.run_id,
            inode_id=inode_id,
            drive_serial=serial,
        )
        row = conn.execute(
            "SELECT * FROM files WHERE file_id = ?", (file_id,)
        ).fetchone()
        generation, content_identity = (
            identity.decision_binding(row) if bind else (None, None)
        )
        now = schema.utc_now_iso()
        cursor = conn.execute(
            "INSERT INTO triage_decisions ("
            "file_id, verdict, confidence, category, reason, decision_source, "
            "status, created_at, updated_at, target_type, "
            "source_content_generation, source_content_identity"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'file', ?, ?)",
            (
                file_id,
                verdict,
                confidence,
                category,
                reason,
                source,
                status,
                now,
                now,
                generation,
                content_identity,
            ),
        )
        conn.commit()
        decision_id = cursor.lastrowid
        if decision_id is None:
            raise RuntimeError("SQLite did not return a decision id")
        return file_id, int(decision_id)

    def add_quarantine_action(
        self,
        connection: sqlite3.Connection,
        *,
        batch_id: str,
        original_path: Path,
        quarantine_path: Path,
        status: str = "quarantined",
        sha256: str | None = None,
        moved_at: str | None = None,
    ) -> int:
        cursor = connection.execute(
            "INSERT INTO quarantine_actions ("
            "batch_id, file_id, original_path, quarantine_path, size_bytes, "
            "decision_source, confidence, reason, status, moved_at, sha256, "
            "drive_root, drive_serial, quarantine_root, batch_rel_path"
            ") VALUES (?, NULL, ?, ?, 0, 'operator', 1.0, 'fixture', ?, ?, ?, "
            "?, 'FAKE-D', ?, ?)",
            (
                batch_id,
                os.fspath(original_path),
                os.fspath(quarantine_path),
                status,
                moved_at or schema.utc_now_iso(),
                sha256,
                os.fspath(self.drive),
                os.fspath(self.drive / executor.QUARANTINE_FOLDER_NAME),
                "Loose",
            ),
        )
        connection.commit()
        action_id = cursor.lastrowid
        if action_id is None:
            raise RuntimeError("SQLite did not return an action id")
        return int(action_id)

    def selection_binding(
        self, connection: sqlite3.Connection, decision_id: int
    ) -> dict[str, object]:
        row = connection.execute(
            "SELECT d.decision_id, d.updated_at AS decision_updated_at, "
            "       d.source_content_generation, d.source_content_identity, "
            "       f.content_generation "
            "FROM triage_decisions d JOIN files f ON f.file_id = d.file_id "
            "WHERE d.decision_id = ?",
            (int(decision_id),),
        ).fetchone()
        if row is None:
            raise RuntimeError(f"decision {decision_id} is missing")
        raw_identity = row["source_content_identity"]
        identity_digest = (
            hashlib.sha256(raw_identity.encode("utf-8")).hexdigest()
            if isinstance(raw_identity, str) and raw_identity
            else None
        )
        source_generation = row["source_content_generation"]
        return {
            "decision_id": int(row["decision_id"]),
            "content_generation": int(row["content_generation"]),
            "source_content_generation": (
                int(source_generation) if source_generation is not None else None
            ),
            "source_content_identity_sha256": identity_digest,
            "decision_updated_at": str(row["decision_updated_at"]),
        }

    def count_rows(self, connection: sqlite3.Connection, table: str) -> int:
        return int(
            connection.execute(f"SELECT COUNT(*) AS total FROM {table}").fetchone()[
                "total"
            ]
        )

    def file_status(self, connection: sqlite3.Connection, file_id: int) -> str:
        return str(
            connection.execute(
                "SELECT status FROM files WHERE file_id = ?", (int(file_id),)
            ).fetchone()["status"]
        )

    def fresh_case(self, name: str) -> tuple[Path, sqlite3.Connection]:
        case = self.root / name
        drive = case / "D_mock"
        drive.mkdir(parents=True, exist_ok=True)
        connection = schema.connect_database(case / "triage.sqlite3")
        self.addCleanup(connection.close)
        insert_scan_run(connection)
        return drive, connection

    # -- 1. checkpoint resume refusal and CLI --fresh ---------------------

    def test_scan_resume_refuses_volume_swap_and_cli_fresh_resets(self) -> None:
        scan_root = self.root / "scan-tree"
        created: list[Path] = []
        for folder_index in range(3):
            folder = scan_root / f"group-{folder_index}"
            folder.mkdir(parents=True, exist_ok=True)
            for file_index in range(6):
                path = folder / f"file-{file_index:02d}.txt"
                path.write_text(
                    f"synthetic resume payload {folder_index}-{file_index}\n",
                    encoding="utf-8",
                    newline="\n",
                )
                created.append(path)

        mounted = {"serial": "FAKE-STRESS-A"}

        def resolver(_path: str | os.PathLike[str]) -> scanner.VolumeIdentity:
            return scanner.VolumeIdentity(
                root=str(scan_root), serial=mounted["serial"], label="stress drive"
            )

        def inventory() -> scanner.InventoryScanner:
            return scanner.InventoryScanner(
                self.connection,
                volume_resolver=resolver,
                checkpoint_batch_size=3,
            )

        def interrupt(event: scanner.ScanProgress) -> None:
            if event.status == "running" and event.files_scanned >= 6:
                raise SimulatedInterruption("simulated scan interruption")

        base_runs = self.count_rows(self.connection, "scan_runs")
        with self.assertLogs(scanner.logger, level="ERROR"):
            with self.assertRaises(SimulatedInterruption):
                inventory().scan([str(scan_root)], progress_callback=interrupt)
        failed_run = int(
            self.connection.execute(
                "SELECT run_id FROM scan_runs ORDER BY run_id DESC LIMIT 1"
            ).fetchone()["run_id"]
        )
        self.assertEqual(
            self.count_rows(self.connection, "scan_runs"), base_runs + 1
        )

        # A swapped volume under the same root must refuse to resume.
        mounted["serial"] = "FAKE-STRESS-B"
        config_path = self._demo_config()
        with mock.patch.object(scanner, "resolve_volume", side_effect=resolver):
            code, _out, err = self.run_cli(
                "scan",
                "--config",
                str(config_path),
                "--db",
                str(self.db_path),
                "--roots",
                str(scan_root),
                "--no-progress",
            )
        self.assertEqual(code, 1)
        self.assertIn("mounted volume identity changed", err)
        self.assertIn("resume=False", err)
        self.assertEqual(
            self.count_rows(self.connection, "scan_runs"), base_runs + 1
        )
        checkpoint = self.connection.execute(
            "SELECT status, phase FROM scan_checkpoints WHERE run_id = ?",
            (failed_run,),
        ).fetchone()
        self.assertEqual(checkpoint["status"], "failed")
        self.assertNotEqual(checkpoint["phase"], "completed")
        partial_rows = self.count_rows(self.connection, "files")
        self.assertGreater(partial_rows, 0)
        self.assertLess(partial_rows, len(created))
        self.assertEqual(
            int(
                self.connection.execute(
                    "SELECT COUNT(DISTINCT abs_path) AS unique_paths FROM files"
                ).fetchone()["unique_paths"]
            ),
            partial_rows,
        )

        # --fresh supersedes the interrupted checkpoint and starts a new run.
        with mock.patch.object(scanner, "resolve_volume", side_effect=resolver):
            code, out, err = self.run_cli(
                "scan",
                "--config",
                str(config_path),
                "--db",
                str(self.db_path),
                "--roots",
                str(scan_root),
                "--fresh",
                "--no-progress",
            )
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["status"], "completed")
        self.assertEqual(payload["files_scanned"], len(created))
        self.assertGreater(int(payload["run_id"]), failed_run)
        old_run = self.connection.execute(
            "SELECT status FROM scan_runs WHERE run_id = ?", (failed_run,)
        ).fetchone()
        self.assertEqual(old_run["status"], "aborted")
        self.assertEqual(
            self.connection.execute(
                "SELECT status FROM scan_checkpoints WHERE run_id = ?",
                (failed_run,),
            ).fetchone()["status"],
            "aborted",
        )
        self.assertEqual(self.count_rows(self.connection, "files"), len(created))
        self.assertEqual(
            int(
                self.connection.execute(
                    "SELECT COUNT(DISTINCT abs_path) AS unique_paths FROM files"
                ).fetchone()["unique_paths"]
            ),
            len(created),
        )
        self.assertEqual(
            self.count_rows(self.connection, "scan_runs"), base_runs + 2
        )

        # A follow-up scan is a normal incremental pass: still one row per path.
        with mock.patch.object(scanner, "resolve_volume", side_effect=resolver):
            code, out, err = self.run_cli(
                "scan",
                "--config",
                str(config_path),
                "--db",
                str(self.db_path),
                "--roots",
                str(scan_root),
                "--no-progress",
            )
        self.assertEqual(code, 0, err)
        self.assertEqual(
            self.connection.execute(
                "SELECT COUNT(DISTINCT abs_path) AS unique_paths FROM files"
            ).fetchone()["unique_paths"],
            len(created),
        )
        incremental = json.loads(out)
        self.assertEqual(incremental["status"], "completed")
        self.assertEqual(incremental["inserted"], 0)
        self.assertEqual(self.count_rows(self.connection, "files"), len(created))

    def _demo_config(self) -> Path:
        """Copy the shipped config and clear the C: exclusion for temp roots only."""

        config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        config["scan"]["exclude_drive_letters"] = []
        config["artifacts"]["database"] = str(self.db_path)
        path = self.root / "stress.config.json"
        path.write_text(json.dumps(config, indent=2), encoding="utf-8")
        return path

    def run_cli(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = triage_cli.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    # -- 2. stale preview / bulk-selection after mutation -----------------

    def test_stale_preview_and_bulk_selection_refuse_mutated_content(self) -> None:
        target = self.write_file(
            self.drive, "Loose/reviewed-installer.bin", b"reviewed payload v1"
        )
        file_id, decision_id = self.add_decision(target, confidence=0.95)
        snapshot = preview.build_cleanup_preview(
            self.connection, drive_root=self.drive, now=NOW
        )
        self.assertEqual(snapshot["buckets"]["move"]["count"], 1)
        reviewed_selection = self.selection_binding(self.connection, decision_id)

        # Replace the file with different bytes and rescan (hash/identity change).
        target.write_bytes(b"replacement payload v2 with a different length\n")
        rescan = scanner.InventoryScanner(
            self.connection,
            volume_resolver=lambda _path: scanner.VolumeIdentity(
                root=str(self.drive), serial="FAKE-D", label="D_mock"
            ),
            checkpoint_batch_size=2,
        )
        stats = rescan.scan([str(self.drive)], resume=False)
        self.assertEqual(stats.status, "completed")
        self.assertEqual(stats.updated, 1)
        row = self.connection.execute(
            "SELECT content_generation FROM files WHERE file_id = ?", (file_id,)
        ).fetchone()
        self.assertEqual(int(row["content_generation"]), 2)

        with self.assertRaises(preview.StalePreviewError):
            executor.execute_quarantine(
                self.connection,
                dry_run=False,
                drive_root=self.drive,
                batch_id="stress-stale-preview",
                now=NOW,
                expected_preview_id=snapshot["preview_id"],
            )
        self.assertEqual(self.count_rows(self.connection, "quarantine_actions"), 0)
        self.assertEqual(self.count_rows(self.connection, "quarantine_journal"), 0)
        self.assertEqual(
            target.read_bytes(), b"replacement payload v2 with a different length\n"
        )

        with self.assertRaises(server.ApiError) as stale:
            server.bulk_override_decisions(
                self.connection,
                {
                    "selections": [reviewed_selection],
                    "verdict": "quarantine",
                    "reason": "stale browser selection",
                },
                rules_path=self.root / "operator_rules.jsonl",
            )
        self.assertEqual(stale.exception.status, 409)
        self.assertEqual(stale.exception.error, "stale_selection")
        decision = self.connection.execute(
            "SELECT verdict, confidence, status, decision_source, "
            "       source_content_generation FROM triage_decisions "
            "WHERE decision_id = ?",
            (decision_id,),
        ).fetchone()
        self.assertEqual(decision["verdict"], "review")
        self.assertEqual(float(decision["confidence"]), 0.0)
        self.assertEqual(decision["status"], "pending")
        self.assertEqual(decision["decision_source"], "llm")
        self.assertEqual(int(decision["source_content_generation"]), 1)
        self.assertEqual(self.count_rows(self.connection, "quarantine_actions"), 0)

    # -- 3. fail-closed LLM schema validation -----------------------------

    def test_malformed_unknown_and_out_of_range_llm_items_fail_closed(self) -> None:
        first = self.add_llm_file("one.txt")
        others = [self.add_llm_file(f"item-{index}.txt") for index in range(5)]
        invalid_confidences = [1.5, -0.01, float("nan")]
        transport = RecordedTransport(
            [
                _chat_response(raw_body=b"<html>not json</html>"),
                _chat_response(
                    content=json.dumps(
                        {
                            "verdicts": [
                                {
                                    **_verdict(f"file:{others[0]}"),
                                    "confidence": invalid_confidences[0],
                                },
                                {
                                    **_verdict(f"file:{others[1]}"),
                                    "confidence": invalid_confidences[1],
                                },
                                {
                                    **_verdict(f"file:{others[2]}"),
                                    "confidence": invalid_confidences[2],
                                },
                                _verdict(f"file:{others[3]}", decision="delete"),
                                {
                                    **_verdict(f"file:{others[4]}"),
                                    "unexpected": "field",
                                },
                            ]
                        }
                    )
                ),
            ]
        )
        settings = self.llm_settings()
        client = llm.TriageClient(
            settings,
            transport=transport,
            sleep=lambda _delay: None,
            clock=lambda: 0.0,
        )
        batches = [
            self.llm_batch(0, [first]),
            self.llm_batch(1, others),
        ]

        result = llm.triage_batches(
            self.connection, batches, settings=settings, client=client
        )

        self.assertEqual(result.batches_completed, 2)
        self.assertEqual(result.decisions_written, 6)
        self.assertFalse(any(item.valid for item in result.verdicts))
        rows = self.connection.execute(
            "SELECT verdict, confidence, decision_source, status "
            "FROM triage_decisions"
        ).fetchall()
        self.assertEqual(len(rows), 6)
        for row in rows:
            self.assertEqual(row["verdict"], "review")
            self.assertEqual(float(row["confidence"]), 0.0)
            self.assertEqual(row["decision_source"], "llm")
            self.assertEqual(row["status"], "pending")
        statuses = [
            (row["status"], row["error"])
            for row in self.connection.execute(
                "SELECT status, error FROM llm_batches ORDER BY batch_id"
            ).fetchall()
        ]
        self.assertEqual([status for status, _error in statuses], ["invalid", "completed"])
        self.assertIn("5 item(s) failed closed to review", statuses[1][1])

        cleanup = preview.build_cleanup_preview(
            self.connection, drive_root=self.drive, now=NOW
        )
        self.assertEqual(cleanup["buckets"]["move"]["count"], 0)
        dry = executor.execute_quarantine(
            self.connection, dry_run=True, drive_root=self.drive, now=NOW
        )
        self.assertEqual(dry.moved, 0)
        self.assertEqual(dry.planned, 0)
        self.assertEqual(self.count_rows(self.connection, "quarantine_actions"), 0)

    def add_llm_file(self, name: str) -> int:
        path = self.drive / "Loose" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"llm fixture")
        return insert_file_row(
            self.connection,
            path,
            run_id=self.run_id,
            size_bytes=len(b"llm fixture"),
            mtime_utc=schema.to_utc_iso((NOW - timedelta(days=2)).timestamp()),
            drive_serial="FAKE-D",
        )

    def llm_settings(self) -> llm.LlmSettings:
        return llm.LlmSettings(
            base_url="http://127.0.0.1:11434",
            model="fixture-model",
            api_key=FAKE_KEY,
            timeout_seconds=5.0,
            max_requests_per_run=10,
            max_tokens_per_run=50_000,
            temperature=0.0,
            max_retries=1,
            backoff_seconds=0.0,
            max_consecutive_failures=3,
        )

    def llm_batch(
        self, index: int, file_ids: list[int]
    ) -> dossier.DossierBatch:
        items = tuple(
            {
                "target_id": f"file:{file_id}",
                "target_type": "file",
                "path": f"Loose/item-{file_id}.txt",
                "name": f"item-{file_id}.txt",
                "extension": ".txt",
                "size_bytes": len(b"llm fixture"),
            }
            for file_id in file_ids
        )
        return dossier.DossierBatch(
            index=index, dossiers=items, estimated_tokens=64
        )

    # -- 4. journal reconciliation after interrupted operations -----------

    def test_interrupted_move_and_rollback_reconcile_without_duplicates(self) -> None:
        drive, connection = self.fresh_case("journal-move")
        payload = b"interrupted move payload"
        path = self.write_file(drive, "Archive/move-me.bin", payload)
        file_id, _decision_id = self.add_decision(
            path, connection=connection, drive=drive
        )
        self.assertEqual(self.count_rows(connection, "files"), 1)

        with mock.patch.object(
            executor, "_atomic_move", side_effect=CrashInjected("before move")
        ):
            with self.assertRaises(CrashInjected):
                executor.execute_quarantine(
                    connection,
                    dry_run=False,
                    drive_root=drive,
                    batch_id="stress-move",
                    now=NOW,
                )
        self.assertTrue(path.exists())
        self.assertEqual(self.count_rows(connection, "quarantine_actions"), 0)
        reconciled = executor.reconcile_quarantine_journal(connection, now=NOW)
        self.assertEqual([item.phase for item in reconciled.items], ["aborted"])
        self.assertEqual(self.count_rows(connection, "files"), 1)
        self.assertEqual(
            connection.execute(
                "SELECT status FROM triage_decisions WHERE file_id = ?",
                (file_id,),
            ).fetchone()["status"],
            "pending",
        )

        moved = executor.execute_quarantine(
            connection,
            dry_run=False,
            drive_root=drive,
            batch_id="stress-move-retry",
            now=NOW,
        )
        self.assertEqual(moved.moved, 1)
        source = Path(moved.items[0].quarantine_path)
        self.assertEqual(source.read_bytes(), payload)
        self.assertFalse(path.exists())
        self.assertEqual(self.count_rows(connection, "files"), 1)
        self.assertEqual(self.count_rows(connection, "quarantine_actions"), 1)

        # Interrupted rollback reconciles to rollback_blocked, not a restore.
        with mock.patch.object(
            executor, "_atomic_move", side_effect=CrashInjected("during rollback")
        ):
            with self.assertRaises(CrashInjected):
                executor.rollback_batch(
                    connection, "stress-move-retry", dry_run=False, now=NOW
                )
        reconciled = executor.reconcile_quarantine_journal(connection, now=NOW)
        self.assertEqual(
            [item.phase for item in reconciled.items], ["rollback_blocked"]
        )
        self.assertTrue(source.exists())
        self.assertFalse(path.exists())
        self.assertEqual(self.count_rows(connection, "files"), 1)
        self.assertEqual(self.count_rows(connection, "quarantine_actions"), 1)

        # A replacement at the original path must never be overwritten.
        path.write_bytes(b"replacement at the original path")
        blocked = executor.rollback_batch(
            connection, "stress-move-retry", dry_run=False, now=NOW
        )
        self.assertEqual(blocked.restored, 0)
        self.assertEqual(blocked.blocked + blocked.failed, 1)
        self.assertEqual(path.read_bytes(), b"replacement at the original path")
        self.assertTrue(source.exists())
        action = connection.execute(
            "SELECT status FROM quarantine_actions WHERE batch_id = ?",
            ("stress-move-retry",),
        ).fetchone()
        self.assertEqual(action["status"], "quarantined")
        self.assertEqual(self.count_rows(connection, "files"), 1)
        self.assertEqual(self.count_rows(connection, "quarantine_actions"), 1)
        self.assertEqual(
            executor.reconcile_quarantine_journal(connection, now=NOW).items, ()
        )

    def test_interrupted_purge_reconciles_without_duplicate_rows(self) -> None:
        drive, connection = self.fresh_case("journal-purge")
        payload = b"interrupted purge payload"
        path = self.write_file(drive, "Archive/purge-me.iso", payload)
        file_id, _decision_id = self.add_decision(
            path, connection=connection, drive=drive
        )
        moved = executor.execute_quarantine(
            connection,
            dry_run=False,
            drive_root=drive,
            batch_id="stress-purge",
            now=NOW,
        )
        self.assertEqual(moved.moved, 1)
        source = Path(moved.items[0].quarantine_path)
        aged = schema.to_utc_iso((NOW - timedelta(days=31)).timestamp())
        connection.execute(
            "UPDATE quarantine_actions SET moved_at = ? WHERE batch_id = ?",
            (aged, "stress-purge"),
        )
        connection.commit()

        with mock.patch.object(
            executor, "_delete_file", side_effect=CrashInjected("before delete")
        ):
            with self.assertRaises(CrashInjected):
                executor.purge_quarantine(
                    connection,
                    batch_id="stress-purge",
                    older_than_days=30,
                    confirm=True,
                    dry_run=False,
                    now=NOW,
                )
        self.assertTrue(source.exists())
        self.assertEqual(self.count_rows(connection, "files"), 1)
        self.assertEqual(self.count_rows(connection, "quarantine_actions"), 1)
        reconciled = executor.reconcile_quarantine_journal(connection, now=NOW)
        self.assertEqual([item.phase for item in reconciled.items], ["purge_blocked"])
        self.assertTrue(source.exists())
        self.assertEqual(
            connection.execute(
                "SELECT status FROM quarantine_actions WHERE batch_id = ?",
                ("stress-purge",),
            ).fetchone()["status"],
            "quarantined",
        )

        purged = executor.purge_quarantine(
            connection,
            batch_id="stress-purge",
            older_than_days=30,
            confirm=True,
            dry_run=False,
            now=NOW,
        )
        self.assertEqual(purged.purged, 1)
        self.assertFalse(source.exists())
        action = connection.execute(
            "SELECT status, purged_at FROM quarantine_actions WHERE batch_id = ?",
            ("stress-purge",),
        ).fetchone()
        self.assertEqual(action["status"], "purged")
        self.assertIsNotNone(action["purged_at"])
        self.assertEqual(self.file_status(connection, file_id), "missing")
        self.assertEqual(self.count_rows(connection, "files"), 1)
        self.assertEqual(self.count_rows(connection, "quarantine_actions"), 1)
        self.assertEqual(
            executor.reconcile_quarantine_journal(connection, now=NOW).items, ()
        )

    # -- 5. loopback-only console, safe DOM, and redaction ----------------

    def test_loopback_boundary_dom_sinks_and_redaction(self) -> None:
        self.assertEqual(server.DEFAULT_HOST, "127.0.0.1")
        for bad_host in (
            "0.0.0.0",
            "::",
            "::1",
            "localhost",
            "127.0.0.2",
            "192.168.1.10",
            "example.com",
        ):
            with self.subTest(host=bad_host):
                with self.assertRaises(ValueError):
                    server.create_server(
                        self.db_path, host=bad_host, port=0, static_dir=FRONTEND
                    )

        file_id, decision_id = self.add_decision(
            self.drive / "Loose" / "evil.txt",
            verdict="review",
            confidence=0.4,
            category="ambiguous_data",
            reason=EVIL_REASON,
            bind=False,
        )
        # Use a filename-shaped inventory value without touching it on disk.
        file_row = self.connection.execute(
            "SELECT * FROM files WHERE file_id = ?", (file_id,)
        ).fetchone()
        self.assertIsNotNone(file_row)
        self.connection.execute(
            "UPDATE files SET filename = ?, abs_path = ? WHERE file_id = ?",
            (EVIL_FILENAME, str(self.drive / "Loose" / EVIL_FILENAME), file_id),
        )
        secret_batch = "report.sk-1234567890"
        self.add_quarantine_action(
            self.connection,
            batch_id=secret_batch,
            original_path=self.drive / "Loose" / "note.txt",
            quarantine_path=(
                self.drive / executor.QUARANTINE_FOLDER_NAME / secret_batch
                / "Loose" / "note.txt"
            ),
        )
        self.start_server()

        assert self.server is not None
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        self.assertGreater(self.server.server_address[1], 0)

        # Host-header rebinding and cross-origin writes are refused.
        status, _headers, body = self.raw_call(
            "GET", "/api/summary", host="evil.example"
        )
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(body)["error"], "forbidden_host")
        status, _headers, body = self.raw_call(
            "GET", "/api/summary", host="127.0.0.1.evil.example"
        )
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(body)["error"], "forbidden_host")

        override_path = f"/api/decisions/{decision_id}/override"
        status, _headers, payload = self.json_call(
            "POST", override_path, {"verdict": "keep"}, include_origin=False
        )
        self.assertEqual(status, 403)
        self.assertEqual(payload["error"], "forbidden_origin")
        status, _headers, payload = self.json_call(
            "POST",
            override_path,
            {"verdict": "keep"},
            headers={"Origin": "http://evil.example"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(payload["error"], "forbidden_origin")
        status, _headers, payload = self.json_call(
            "POST",
            override_path,
            {"verdict": "keep"},
            headers={"Content-Type": "text/plain"},
        )
        self.assertEqual(status, 415)
        self.assertEqual(payload["error"], "unsupported_media_type")
        self.assertEqual(
            self.connection.execute(
                "SELECT verdict FROM triage_decisions WHERE decision_id = ?",
                (decision_id,),
            ).fetchone()["verdict"],
            "review",
        )

        # Static assets carry a strict CSP and contain no markup sinks.
        status, headers, raw = self.call("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("script-src 'self'", headers["content-security-policy"])
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        html = raw.decode("utf-8")
        self.assertNotIn("onerror=", html.lower())
        self.assertNotIn("onclick=", html.lower())
        status, headers, raw = self.call("GET", "/app.js")
        self.assertEqual(status, 200)
        self.assertIn("javascript", headers["content-type"])
        app_js = raw.decode("utf-8")
        for sink in (
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
        ):
            self.assertNotIn(sink, app_js)
        self.assertIn("textContent", app_js)
        self.assertIn("createElement", app_js)
        for traversal in (
            "/../triage_server.py",
            "/%2e%2e/triage_server.py",
            "/app.js/../../triage_server.py",
        ):
            status, _headers, _raw = self.call("GET", traversal)
            self.assertEqual(status, 404, traversal)

        # Untrusted text round-trips as plain JSON data, never as markup.
        status, headers, payload = self.json_call(
            "GET", "/api/queue?verdict=review&q=onerror"
        )
        self.assertEqual(status, 200)
        self.assertIn("application/json", headers["content-type"])
        self.assertEqual(payload["total"], 1)
        self.assertEqual(payload["items"][0]["filename"], EVIL_FILENAME)
        self.assertEqual(payload["items"][0]["reason"], EVIL_REASON)

        # Credential-shaped batch ids are redacted at the response boundary.
        status, _headers, listed = self.json_call(
            "GET", "/api/quarantine/batches"
        )
        self.assertEqual(status, 200)
        self.assertNotIn("sk-1234567890", json.dumps(listed))
        self.assertIn(
            "report.[REDACTED]",
            [item["batch_id"] for item in listed["batches"]],
        )
        self.assertNotIn(
            "placeholder-not-a-secret",
            guardrails.redact_text(
                "api_key=placeholder-not-a-secret Bearer placeholder-not-a-secret"
            ),
        )

    def start_server(self) -> None:
        self.server = server.create_server(
            self.db_path,
            port=0,
            static_dir=FRONTEND,
            rules_path=self.root / "operator_rules.jsonl",
        )
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.01},
            daemon=True,
        )
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def call(
        self,
        method: str,
        path: str,
        payload: object | None = None,
        *,
        headers: dict[str, str] | None = None,
        include_origin: bool = True,
    ) -> tuple[int, dict[str, str], bytes]:
        body: bytes | None = None
        request_headers = {"Accept": "application/json"}
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            request_headers["Content-Type"] = "application/json"
        if include_origin and method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
            request_headers["Origin"] = self.base
        if headers:
            request_headers.update(headers)
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.server.server_address[1], timeout=10
        )
        try:
            connection.request(method, path, body=body, headers=request_headers)
            response = connection.getresponse()
            raw = response.read()
            response_headers = {
                key.lower(): value for key, value in response.getheaders()
            }
            return response.status, response_headers, raw
        finally:
            connection.close()

    def raw_call(
        self, method: str, path: str, *, host: str
    ) -> tuple[int, dict[str, str], bytes]:
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.server.server_address[1], timeout=10
        )
        try:
            connection.putrequest(method, path, skip_host=True)
            connection.putheader("Host", host)
            connection.putheader("Accept", "application/json")
            connection.endheaders()
            response = connection.getresponse()
            raw = response.read()
            response_headers = {
                key.lower(): value for key, value in response.getheaders()
            }
            return response.status, response_headers, raw
        finally:
            connection.close()

    def json_call(
        self,
        method: str,
        path: str,
        payload: object | None = None,
        *,
        headers: dict[str, str] | None = None,
        include_origin: bool = True,
    ) -> tuple[int, dict[str, str], object]:
        status, response_headers, raw = self.call(
            method, path, payload, headers=headers, include_origin=include_origin
        )
        parsed = json.loads(raw.decode("utf-8")) if raw else None
        return status, response_headers, parsed


if __name__ == "__main__":
    unittest.main()

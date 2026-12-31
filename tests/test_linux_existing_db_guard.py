"""POSIX preview guard: existing databases never migrate, WAL-upgrade, or backup.

Synthetic SQLite fixtures only; no live volume or real database is touched.
"""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import io
import json
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import triage_cli as cli
import triage_platform as platform
import triage_schema as schema
import triage_schema_v5 as schema_v5
import triage_server as server

REPO_ROOT = Path(__file__).resolve().parents[1]
FRONTEND = REPO_ROOT / "frontend"
CONFIG = REPO_ROOT / "config" / "triage.config.json"
SCHEMA_V4_PATH = REPO_ROOT / "tests" / "fixtures" / "schema_v4.sql"
FIXTURE_PARENT = REPO_ROOT / ".runtime" / "test-tmp"


def _posix_host():
    return mock.patch.object(
        platform, "platform_kind", return_value=platform.PLATFORM_POSIX
    )


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _file_names(root: Path) -> list[str]:
    return sorted(path.name for path in root.iterdir() if path.is_file())


def _build_v4_database(path: Path) -> None:
    connection = sqlite3.connect(path)
    try:
        connection.executescript(SCHEMA_V4_PATH.read_text(encoding="utf-8"))
        connection.execute(
            "INSERT INTO schema_meta(key, value) VALUES ('schema_version', '4')"
        )
        connection.execute(
            "INSERT INTO scan_runs(run_id, started_at, status) "
            "VALUES (1, '2026-01-01T00:00:00.000000Z', 'completed')"
        )
        connection.execute(
            "INSERT INTO files (file_id, rel_path, abs_path, parent_dir, filename, "
            "size_bytes, mtime_utc, ctime_utc, scan_run_id) VALUES "
            "(1, 'Old\\a.txt', 'C:\\Old\\a.txt', 'C:\\Old', 'a.txt', 3, "
            "'2026-01-01T00:00:00.000000Z', '2026-01-01T00:00:00.000000Z', 1)"
        )
        connection.execute(
            "INSERT INTO quarantine_actions (batch_id, file_id, original_path, "
            "quarantine_path, size_bytes, decision_source, confidence, reason, "
            "status, moved_at) VALUES ('batch-v4', 1, 'C:\\Old\\a.txt', "
            "'C:\\_QUARANTINE\\batch-v4\\Old\\a.txt', 3, 'rule', 1.0, 'legacy', "
            "'quarantined', '2026-01-01T00:00:00.000000Z')"
        )
        connection.execute("PRAGMA user_version = 4")
        connection.commit()
    finally:
        connection.close()


def _build_v5_delete_mode_database(path: Path) -> None:
    connection = schema.connect_database(path)
    connection.close()
    raw = sqlite3.connect(path)
    try:
        raw.execute("PRAGMA journal_mode = DELETE")
        raw.commit()
    finally:
        raw.close()


class ExistingDatabaseGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        FIXTURE_PARENT.mkdir(parents=True, exist_ok=True)
        self._temp = tempfile.TemporaryDirectory(
            prefix="triage-linux-db-guard-", dir=FIXTURE_PARENT
        )
        self.addCleanup(self._temp.cleanup)
        self.root = Path(self._temp.name)

    def test_posix_refuses_existing_v4_before_backup_or_migration(self) -> None:
        db = self.root / "legacy-v4.sqlite3"
        _build_v4_database(db)
        before_hash = _sha256(db)
        before_names = _file_names(self.root)
        with _posix_host(), \
                mock.patch.object(
                    schema_v5,
                    "migrate_v4_to_v5",
                    side_effect=AssertionError("migration must not run on POSIX"),
                ), \
                mock.patch.object(
                    schema_v5,
                    "_backup_before_migration",
                    side_effect=AssertionError("backup must not run on POSIX"),
                ), \
                mock.patch.object(
                    schema_v5.os,
                    "replace",
                    side_effect=AssertionError("os.replace must not run on POSIX"),
                ):
            with self.assertRaises(schema.ExistingDatabaseMigrationRefused) as caught:
                schema.connect_database(db)
        message = str(caught.exception)
        self.assertIn("read-only Linux preview", message)
        self.assertIn("back up", message)
        self.assertIn("migrating in place", message)
        self.assertEqual(_sha256(db), before_hash)
        self.assertEqual(_file_names(self.root), before_names)
        self.assertEqual(list(self.root.glob("*.pre-v5-*")), [])
        self.assertFalse(Path(str(db) + "-wal").exists())
        self.assertFalse(Path(str(db) + "-shm").exists())

    def test_posix_readonly_open_refuses_existing_v4_with_same_error(self) -> None:
        db = self.root / "legacy-v4.sqlite3"
        _build_v4_database(db)
        before_hash = _sha256(db)
        before_names = _file_names(self.root)
        with _posix_host():
            with self.assertRaises(schema.ExistingDatabaseMigrationRefused) as caught:
                schema.connect_readonly_database(db)
        self.assertIn("read-only Linux preview", str(caught.exception))
        self.assertEqual(_sha256(db), before_hash)
        self.assertEqual(_file_names(self.root), before_names)
        self.assertEqual(list(self.root.glob("*.pre-v5-*")), [])

    def test_posix_existing_v5_skips_wal_upgrade_and_schema_init(self) -> None:
        db = self.root / "v5.sqlite3"
        _build_v5_delete_mode_database(db)
        before_hash = _sha256(db)
        before_names = _file_names(self.root)
        with _posix_host(), mock.patch.object(
            schema,
            "initialize_schema",
            side_effect=AssertionError("schema init must not run for existing DB"),
        ):
            connection = schema.connect_database(db)
            try:
                schema.verify_schema(connection)
                journal_mode = connection.execute(
                    "PRAGMA journal_mode"
                ).fetchone()[0]
            finally:
                connection.close()
            observer = schema.connect_database(db, initialize=False)
            try:
                observer_mode = observer.execute(
                    "PRAGMA journal_mode"
                ).fetchone()[0]
            finally:
                observer.close()
            reader = schema.connect_readonly_database(db)
            try:
                reader_mode = reader.execute(
                    "PRAGMA journal_mode"
                ).fetchone()[0]
            finally:
                reader.close()
        self.assertEqual(journal_mode, "delete")
        self.assertEqual(observer_mode, "delete")
        self.assertEqual(reader_mode, "delete")
        self.assertEqual(_sha256(db), before_hash)
        self.assertEqual(_file_names(self.root), before_names)
        self.assertEqual(list(self.root.glob("*.pre-v5-*")), [])

    def test_posix_fresh_database_is_still_created(self) -> None:
        db = self.root / "fresh.sqlite3"
        with _posix_host():
            connection = schema.connect_database(db)
            try:
                schema.verify_schema(connection)
                journal_mode = connection.execute(
                    "PRAGMA journal_mode"
                ).fetchone()[0]
            finally:
                connection.close()
        self.assertEqual(journal_mode, "wal")
        self.assertTrue(db.is_file())
        self.assertEqual(list(self.root.glob("*.pre-v5-*")), [])

    def test_cli_read_and_write_commands_refuse_v4_with_clear_exit(self) -> None:
        cases = {
            "scan": [
                "scan",
                "--roots",
                str(self.root / "synthetic-root"),
                "--fresh",
                "--no-progress",
            ],
            "analyze": ["analyze"],
            "preview": ["preview"],
            "find": ["find"],
            "export-sidecar": ["export-sidecar"],
            "batches": ["batches"],
        }
        for label, argv in cases.items():
            with self.subTest(command=label):
                case_dir = self.root / label
                case_dir.mkdir()
                db = case_dir / "legacy-v4.sqlite3"
                _build_v4_database(db)
                before_hash = _sha256(db)
                before_names = _file_names(case_dir)
                stdout = io.StringIO()
                stderr = io.StringIO()
                with _posix_host(), contextlib.redirect_stdout(
                    stdout
                ), contextlib.redirect_stderr(stderr):
                    code = cli.main(
                        [
                            *argv,
                            "--config",
                            str(CONFIG),
                            "--db",
                            str(db),
                        ]
                    )
                self.assertEqual(code, 1)
                self.assertEqual(stdout.getvalue(), "")
                self.assertIn("read-only Linux preview", stderr.getvalue())
                self.assertIn("back up", stderr.getvalue())
                self.assertEqual(_sha256(db), before_hash)
                self.assertEqual(_file_names(case_dir), before_names)
                self.assertEqual(list(case_dir.glob("*.pre-v5-*")), [])


class ExistingDatabaseServerGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        FIXTURE_PARENT.mkdir(parents=True, exist_ok=True)
        self._temp = tempfile.TemporaryDirectory(
            prefix="triage-linux-db-server-", dir=FIXTURE_PARENT
        )
        self.addCleanup(self._temp.cleanup)
        self.root = Path(self._temp.name)
        self.rules = self.root / "operator_rules.jsonl"

    def _request(
        self, port: int, method: str, path: str, payload: dict | None = None
    ) -> tuple[int, dict]:
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
            headers["Origin"] = f"http://127.0.0.1:{port}"
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            raw = response.read()
            return response.status, json.loads(raw.decode("utf-8")) if raw else {}
        finally:
            connection.close()

    def test_console_startup_refuses_v4_before_any_write(self) -> None:
        db = self.root / "legacy-v4.sqlite3"
        _build_v4_database(db)
        before_hash = _sha256(db)
        before_names = _file_names(self.root)
        with _posix_host():
            with self.assertRaises(schema.ExistingDatabaseMigrationRefused) as caught:
                server.create_server(
                    db,
                    port=0,
                    static_dir=FRONTEND,
                    rules_path=self.rules,
                )
        self.assertIn("read-only Linux preview", str(caught.exception))
        self.assertEqual(_sha256(db), before_hash)
        self.assertEqual(_file_names(self.root), before_names)
        self.assertEqual(list(self.root.glob("*.pre-v5-*")), [])

    def test_console_reads_keep_existing_v5_non_wal_mode_untouched(self) -> None:
        db = self.root / "v5.sqlite3"
        _build_v5_delete_mode_database(db)
        before_hash = _sha256(db)
        before_names = _file_names(self.root)
        with _posix_host():
            created = server.create_server(
                db,
                port=0,
                static_dir=FRONTEND,
                rules_path=self.rules,
            )
            port = created.server_address[1]
            thread = threading.Thread(
                target=created.serve_forever,
                kwargs={"poll_interval": 0.01},
                daemon=True,
            )
            thread.start()
            try:
                statuses = {}
                for path in (
                    "/api/health",
                    "/api/summary",
                    "/api/queue",
                    "/api/find",
                    "/api/preview",
                    "/api/quarantine/batches",
                ):
                    status, payload = self._request(port, "GET", path)
                    statuses[path] = status
                    self.assertEqual(
                        status,
                        200,
                        f"{path}: {payload}",
                    )
            finally:
                created.shutdown()
                created.server_close()
        self.assertEqual(set(statuses.values()), {200})
        self.assertEqual(_sha256(db), before_hash)
        self.assertEqual(_file_names(self.root), before_names)
        self.assertEqual(list(self.root.glob("*.pre-v5-*")), [])


if __name__ == "__main__":
    unittest.main()

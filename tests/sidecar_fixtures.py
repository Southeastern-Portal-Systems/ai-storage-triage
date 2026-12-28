"""Shared synthetic fixtures for the ``triage-sidecar/1`` test modules.

All fixtures are synthetic rows in a temporary SQLite database under
``.runtime/test-tmp/`` plus small temporary files.  No live drive is scanned,
no user file content is read, and no network/LLM call is made.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import sqlite3
import tempfile
import unittest
from pathlib import Path

import triage_cli as cli
import triage_identity as identity
import triage_schema as schema
import triage_sidecar as sidecar
from tests import helpers

FIXTURE_TS = "2026-12-23T12:00:00.000000Z"
_FIXTURE_PARENT = Path(__file__).resolve().parents[1] / ".runtime" / "test-tmp"

_PAYLOAD_KEYS = {
    "schema_version",
    "generated_at",
    "source_tool",
    "triage_db_sha256",
    "snapshot",
    "provenance",
    "artifacts",
}
_SNAPSHOT_KEYS = {
    "snapshot_id",
    "database_schema_version",
    "latest_scan_run_id",
    "latest_scan_completed_at",
    "artifact_count",
    "projection_sha256",
    "filters",
}
_ARTIFACT_KEYS = {
    "raw_path",
    "volume_serial",
    "size_bytes",
    "sha256",
    "content_generation",
    "decision",
    "decision_status",
    "decision_authoritative",
    "decision_suppressed_reason",
    "decision_source",
    "confidence",
    "category",
    "quarantined_path",
    "is_derived",
    "derivation",
    "triage_binding_digest",
    "input_snapshot_ids",
}
_PROVENANCE_KEYS = {"is_derived", "derivation", "input_snapshot_ids"}
_DB_SIDE_SUFFIXES = ("-wal", "-shm", "-journal")


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _snapshot_files(root: Path) -> dict[str, str]:
    return {
        str(path.relative_to(root)): _sha256_file(path)
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _stable_db_files(root: Path) -> dict[str, str]:
    """Hash database files, ignoring SQLite's transient WAL/shm scaffolding."""

    return {
        path.name: _sha256_file(path)
        for path in sorted(root.iterdir())
        if path.is_file() and not path.name.endswith(_DB_SIDE_SUFFIXES)
    }


class SidecarTestCase(unittest.TestCase):
    def setUp(self) -> None:
        _FIXTURE_PARENT.mkdir(parents=True, exist_ok=True)
        self._tmp = tempfile.TemporaryDirectory(
            prefix="triage-sidecar-", dir=_FIXTURE_PARENT
        )
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.db_path = self.tmp / "triage.sqlite3"
        self.connection: sqlite3.Connection | None = schema.connect_database(
            self.db_path
        )
        self.addCleanup(self.close_writer)
        self.run_id: int | None = None
        self.tree = self.tmp / "tree"

    # -- fixture helpers -------------------------------------------------- #

    def close_writer(self) -> None:
        connection = self.connection
        self.connection = None
        if connection is not None:
            connection.close()

    def add_scan(self, *, finished: str = FIXTURE_TS) -> int:
        assert self.connection is not None
        cursor = self.connection.execute(
            "INSERT INTO scan_runs (started_at, finished_at, status) "
            "VALUES (?, ?, 'completed')",
            (finished, finished),
        )
        self.connection.commit()
        self.run_id = int(cursor.lastrowid)
        return self.run_id

    def ensure_scan(self) -> int:
        return self.run_id if self.run_id is not None else self.add_scan()

    def add_file(
        self,
        abs_path: str | Path,
        *,
        rel_path: str | None = None,
        size_bytes: int = 100,
        full_hash: str | None = None,
        drive_serial: str | None = None,
        status: str = "active",
    ) -> int:
        assert self.connection is not None
        return helpers.insert_file_row(
            self.connection,
            abs_path,
            run_id=self.ensure_scan(),
            size_bytes=size_bytes,
            mtime_utc=FIXTURE_TS,
            full_hash=full_hash,
            drive_serial=drive_serial,
            rel_path=rel_path,
            status=status,
        )

    def add_decision(
        self,
        file_id: int,
        *,
        verdict: str,
        confidence: float,
        category: str | None,
        source: str = "rule",
        status: str = "pending",
        reason: str = "fixture decision",
    ) -> int:
        assert self.connection is not None
        file_row = self.connection.execute(
            "SELECT * FROM files WHERE file_id = ?", (file_id,)
        ).fetchone()
        generation, snapshot = identity.decision_binding(file_row)
        cursor = self.connection.execute(
            "INSERT INTO triage_decisions ("
            "file_id, verdict, confidence, category, reason, decision_source, "
            "status, created_at, updated_at, source_content_generation, "
            "source_content_identity"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                file_id,
                verdict,
                confidence,
                category,
                reason,
                source,
                status,
                FIXTURE_TS,
                FIXTURE_TS,
                generation,
                snapshot,
            ),
        )
        self.connection.commit()
        return int(cursor.lastrowid)

    def add_quarantine(
        self,
        file_id: int,
        *,
        original_path: str,
        batch_id: str,
        quarantine_path: str,
        status: str = "quarantined",
        size_bytes: int = 100,
        source: str = "llm",
        confidence: float = 0.95,
    ) -> int:
        assert self.connection is not None
        cursor = self.connection.execute(
            "INSERT INTO quarantine_actions ("
            "batch_id, file_id, original_path, quarantine_path, size_bytes, "
            "decision_source, confidence, reason, status, moved_at, sha256"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                batch_id,
                file_id,
                original_path,
                quarantine_path,
                size_bytes,
                source,
                confidence,
                "fixture quarantine action",
                status,
                FIXTURE_TS,
                None,
            ),
        )
        self.connection.commit()
        return int(cursor.lastrowid)

    def table_counts(self) -> dict[str, int]:
        connection = self.connection
        close = False
        if connection is None:
            connection = schema.connect_readonly_database(self.db_path)
            close = True
        try:
            return {
                table: int(
                    connection.execute(
                        f"SELECT COUNT(*) FROM {table}"
                    ).fetchone()[0]
                )
                for table in (
                    "scan_runs",
                    "files",
                    "triage_decisions",
                    "quarantine_actions",
                    "quarantine_journal",
                    "llm_batches",
                )
            }
        finally:
            if close:
                connection.close()

    def export(self, *, db_path: Path | None = None, **kwargs) -> dict:
        database = self.db_path if db_path is None else db_path
        connection = schema.connect_readonly_database(database)
        try:
            return sidecar.export_sidecar(connection, **kwargs)
        finally:
            connection.close()

    def seed_basic(self) -> dict[str, int]:
        ids: dict[str, int] = {}
        ids["kept"] = self.add_file(
            r"E:\Archive\docs\report.pdf",
            rel_path=r"Archive\docs\report.pdf",
            size_bytes=1000,
            full_hash="a" * 64,
            drive_serial="VOL-E-0001",
        )
        ids["kept_decision"] = self.add_decision(
            ids["kept"],
            verdict="keep",
            confidence=1.0,
            category="docs",
        )
        ids["quarantined"] = self.add_file(
            r"E:\Clutter\cache\temp.bin",
            rel_path=r"Clutter\cache\temp.bin",
            size_bytes=300,
            drive_serial="VOL-E-0001",
        )
        ids["quarantined_decision"] = self.add_decision(
            ids["quarantined"],
            verdict="quarantine",
            confidence=0.95,
            category="regenerable_cache",
            source="llm",
        )
        ids["quarantined_action"] = self.add_quarantine(
            ids["quarantined"],
            original_path=r"E:\Clutter\cache\temp.bin",
            batch_id="batch-fixture-01",
            quarantine_path=(
                r"E:\_QUARANTINE\batch-fixture-01\Clutter\cache\temp.bin"
            ),
            size_bytes=300,
        )
        ids["unassigned"] = self.add_file(
            r"D:\Archive\misc\unknown.dat",
            rel_path=r"Archive\misc\unknown.dat",
            size_bytes=0,
        )
        ids["restored"] = self.add_file(
            r"E:\Clutter\cache\other.bin",
            rel_path=r"Clutter\cache\other.bin",
            size_bytes=50,
        )
        ids["restored_action"] = self.add_quarantine(
            ids["restored"],
            original_path=r"E:\Clutter\cache\other.bin",
            batch_id="batch-fixture-02",
            quarantine_path=(
                r"E:\_QUARANTINE\batch-fixture-02\Clutter\cache\other.bin"
            ),
            status="restored",
            size_bytes=50,
        )
        # Unsafe rows must never appear in the export.
        self.add_file(
            r"E:\Archive\.env",
            rel_path=r"Archive\.env",
            size_bytes=10,
        )
        self.add_file(
            r"C:\Windows\System32\cmd.exe",
            rel_path=r"Windows\System32\cmd.exe",
            size_bytes=10,
        )
        self.add_file(
            r"E:\Archive\gone.txt",
            rel_path=r"Archive\gone.txt",
            size_bytes=10,
            status="missing",
        )
        # A corrupted/inconsistent relative path must not leak a protected form.
        self.add_file(
            r"E:\Archive\innocent.txt",
            rel_path=r"Windows\System32\cmd.exe",
            size_bytes=10,
        )
        return ids

    # -- CLI helper ------------------------------------------------------- #

    def run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()


__all__ = [
    "FIXTURE_TS",
    "SidecarTestCase",
    "_ARTIFACT_KEYS",
    "_PAYLOAD_KEYS",
    "_PROVENANCE_KEYS",
    "_SNAPSHOT_KEYS",
    "_sha256_file",
    "_snapshot_files",
    "_stable_db_files",
    "helpers",
    "schema",
    "sidecar",
]

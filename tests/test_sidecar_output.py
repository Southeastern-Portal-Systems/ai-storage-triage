"""Output-safety and WAL-snapshot tests for the ``triage-sidecar/1`` export.

Covers the create-only, link-safe ``--output`` writer and the single-snapshot
read transaction while a concurrent WAL writer commits.  All fixtures are
synthetic temporary files and SQLite rows; no live drive is scanned.
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import unittest
from unittest import mock

import triage_sidecar as sidecar
from tests.sidecar_fixtures import (
    FIXTURE_TS,
    SidecarTestCase,
    _sha256_file,
)


class OutputSafetyTests(SidecarTestCase):
    """The ``--output`` path is create-only and never follows a link."""

    def test_cli_writes_deterministic_file_or_stdout(self) -> None:
        self.seed_basic()
        self.close_writer()
        expected = sidecar.render_sidecar(self.export())
        output = self.tmp / "sidecar.json"

        code, stdout, stderr = self.run_cli(
            [
                "export-sidecar",
                "--db",
                str(self.db_path),
                "--output",
                str(output),
            ]
        )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(stdout, "")
        self.assertEqual(output.read_text(encoding="utf-8"), expected)

        code, stdout, stderr = self.run_cli(
            ["export-sidecar", "--db", str(self.db_path)]
        )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(stdout, expected)

        code, stdout, stderr = self.run_cli(
            [
                "export-sidecar",
                "--db",
                str(self.db_path),
                "--root",
                r"E:\Archive",
            ]
        )
        self.assertEqual(code, 0, stderr)
        payload = json.loads(stdout)
        self.assertEqual(
            [artifact["raw_path"] for artifact in payload["artifacts"]],
            [r"docs\report.pdf"],
        )

    def test_cli_refuses_to_overwrite_database_or_write_protected_path(self) -> None:
        self.seed_basic()
        self.close_writer()
        before = _sha256_file(self.db_path)

        code, _stdout, stderr = self.run_cli(
            [
                "export-sidecar",
                "--db",
                str(self.db_path),
                "--output",
                str(self.db_path),
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("must not overwrite", stderr)
        self.assertEqual(_sha256_file(self.db_path), before)

        code, _stdout, stderr = self.run_cli(
            [
                "export-sidecar",
                "--db",
                str(self.db_path),
                "--output",
                r"C:\Windows\System32\sidecar.json",
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("protected path", stderr)

    def test_cli_refuses_existing_output_file(self) -> None:
        self.seed_basic()
        self.close_writer()
        output = self.tmp / "sidecar.json"
        output.write_text("operator sentinel\n", encoding="utf-8", newline="\n")

        code, _stdout, stderr = self.run_cli(
            [
                "export-sidecar",
                "--db",
                str(self.db_path),
                "--output",
                str(output),
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("existing sidecar output", stderr)
        self.assertEqual(
            output.read_text(encoding="utf-8"), "operator sentinel\n"
        )

    def test_cli_refuses_hardlink_output_target(self) -> None:
        self.seed_basic()
        self.close_writer()
        victim = self.tmp / "operator-notes.txt"
        victim.write_text("keep me\n", encoding="utf-8", newline="\n")
        output = self.tmp / "sidecar.json"
        try:
            os.link(victim, output)
        except OSError as error:
            self.skipTest(f"hardlinks unavailable: {error}")

        code, _stdout, stderr = self.run_cli(
            [
                "export-sidecar",
                "--db",
                str(self.db_path),
                "--output",
                str(output),
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("existing sidecar output", stderr)
        self.assertEqual(victim.read_text(encoding="utf-8"), "keep me\n")
        self.assertEqual(output.read_text(encoding="utf-8"), "keep me\n")

    def test_cli_refuses_symlink_output_target(self) -> None:
        self.seed_basic()
        self.close_writer()
        victim = self.tmp / "operator-notes.txt"
        victim.write_text("keep me\n", encoding="utf-8", newline="\n")
        output = self.tmp / "sidecar.json"
        try:
            os.symlink(victim, output)
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"symlinks unavailable: {error}")

        code, _stdout, stderr = self.run_cli(
            [
                "export-sidecar",
                "--db",
                str(self.db_path),
                "--output",
                str(output),
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("existing sidecar output", stderr)
        self.assertEqual(victim.read_text(encoding="utf-8"), "keep me\n")

    @unittest.skipUnless(os.name == "nt", "junction test is Windows-specific")
    def test_cli_refuses_junction_output_parent(self) -> None:
        self.seed_basic()
        self.close_writer()
        real_dir = self.tmp / "real-output"
        real_dir.mkdir()
        junction = self.tmp / "junction-output"
        created = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction), str(real_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        if created.returncode != 0:
            self.skipTest("junction creation unavailable")

        output = junction / "sidecar.json"
        code, _stdout, stderr = self.run_cli(
            [
                "export-sidecar",
                "--db",
                str(self.db_path),
                "--output",
                str(output),
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("reparse point", stderr.casefold())
        self.assertFalse((real_dir / "sidecar.json").exists())


class SnapshotConsistencyTests(SidecarTestCase):
    """A writer committing mid-export must not leak into the payload."""

    def test_export_reads_one_consistent_snapshot(self) -> None:
        old_run = self.add_scan(finished=FIXTURE_TS)
        self.add_file(
            r"E:\Archive\old.txt",
            rel_path=r"Archive\old.txt",
            size_bytes=10,
        )
        self.close_writer()

        original_latest_scan = sidecar._latest_scan
        state = {"wrote": False}

        def write_then_read(connection):
            if not state["wrote"]:
                state["wrote"] = True
                writer = sqlite3.connect(str(self.db_path), timeout=30)
                try:
                    writer.execute("PRAGMA busy_timeout = 30000")
                    writer.execute(
                        "INSERT INTO scan_runs (started_at, finished_at, status) "
                        "VALUES (?, ?, 'completed')",
                        (
                            "2026-12-24T12:00:00.000000Z",
                            "2026-12-24T12:00:00.000000Z",
                        ),
                    )
                    new_run = int(
                        writer.execute(
                            "SELECT last_insert_rowid()"
                        ).fetchone()[0]
                    )
                    writer.execute(
                        "INSERT INTO files (drive_serial, rel_path, abs_path, "
                        "parent_dir, filename, ext, size_bytes, mtime_utc, "
                        "ctime_utc, scan_run_id) "
                        "VALUES (?, ?, ?, ?, ?, '', ?, ?, ?, ?)",
                        (
                            "VOL-E-0002",
                            r"Archive\new.txt",
                            r"E:\Archive\new.txt",
                            r"E:\Archive",
                            "new.txt",
                            10,
                            "2026-12-24T12:00:00.000000Z",
                            "2026-12-24T12:00:00.000000Z",
                            new_run,
                        ),
                    )
                    writer.commit()
                finally:
                    writer.close()
            return original_latest_scan(connection)

        with mock.patch.object(
            sidecar, "_latest_scan", side_effect=write_then_read
        ):
            payload = self.export()

        self.assertEqual(payload["snapshot"]["latest_scan_run_id"], old_run)
        self.assertEqual(
            payload["snapshot"]["latest_scan_completed_at"], FIXTURE_TS
        )
        self.assertEqual(
            [artifact["raw_path"] for artifact in payload["artifacts"]],
            [r"Archive\old.txt"],
        )
        self.assertEqual(payload["snapshot"]["artifact_count"], 1)


if __name__ == "__main__":
    unittest.main()

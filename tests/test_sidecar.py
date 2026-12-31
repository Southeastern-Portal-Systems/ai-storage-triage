"""Core ``triage-sidecar/1`` export tests: contract, determinism, authority.

Output-path safety and WAL snapshot coverage lives in ``test_sidecar_output.py``.
All fixtures are synthetic rows in a temporary SQLite database under
``.runtime/test-tmp/``.  No live drive is scanned, no user file content is read,
and no network/LLM call is made.
"""

from __future__ import annotations

import json
import sqlite3
import unittest
from pathlib import Path
from unittest import mock

import triage_guardrails as guardrails
import triage_platform as platform
import triage_sidecar as sidecar
from tests import helpers
from tests.sidecar_fixtures import (
    FIXTURE_TS,
    SidecarTestCase,
    _ARTIFACT_KEYS,
    _PAYLOAD_KEYS,
    _PROVENANCE_KEYS,
    _SNAPSHOT_KEYS,
    _sha256_file,
    _snapshot_files,
    _stable_db_files,
    schema,
)


class ShapeAndNullTests(SidecarTestCase):
    def test_contract_shape_explicit_nulls_and_binding(self) -> None:
        self.seed_ids = self.seed_basic()
        self.close_writer()

        payload = self.export()

        self.assertEqual(set(payload), _PAYLOAD_KEYS)
        self.assertEqual(payload["schema_version"], "triage-sidecar/1")
        self.assertEqual(payload["source_tool"], "ai-storage-triage")
        self.assertEqual(payload["generated_at"], FIXTURE_TS)
        self.assertIsNotNone(schema.parse_utc_iso(payload["generated_at"]))
        self.assertRegex(payload["triage_db_sha256"] or "", r"^[0-9a-f]{64}$")
        self.assertEqual(set(payload["snapshot"]), _SNAPSHOT_KEYS)
        self.assertEqual(
            payload["snapshot"]["snapshot_id"],
            sidecar.DATABASE_SNAPSHOT_PREFIX + payload["triage_db_sha256"],
        )
        self.assertEqual(set(payload["provenance"]), _PROVENANCE_KEYS)
        self.assertIs(payload["provenance"]["is_derived"], True)
        self.assertEqual(
            payload["provenance"]["input_snapshot_ids"],
            [payload["snapshot"]["snapshot_id"]],
        )
        self.assertEqual(
            payload["snapshot"]["database_schema_version"], schema.SCHEMA_VERSION
        )
        self.assertEqual(payload["snapshot"]["latest_scan_run_id"], self.run_id)
        self.assertEqual(
            payload["snapshot"]["latest_scan_completed_at"], FIXTURE_TS
        )
        self.assertEqual(
            payload["snapshot"]["artifact_count"], len(payload["artifacts"])
        )
        self.assertRegex(
            payload["snapshot"]["projection_sha256"], r"^[0-9a-f]{64}$"
        )
        self.assertEqual(
            payload["snapshot"]["filters"],
            {"path_prefix": None, "root": None, "batch": None},
        )

        self.assertEqual(len(payload["artifacts"]), 4)
        for artifact in payload["artifacts"]:
            self.assertEqual(set(artifact), _ARTIFACT_KEYS | {"volume_serial_kind"})
            self.assertIs(artifact["is_derived"], True)
            self.assertTrue(artifact["derivation"])

        by_rel = {artifact["raw_path"]: artifact for artifact in payload["artifacts"]}
        self.assertEqual(
            set(by_rel),
            {
                r"Archive\docs\report.pdf",
                r"Clutter\cache\temp.bin",
                r"Archive\misc\unknown.dat",
                r"Clutter\cache\other.bin",
            },
        )

        kept = by_rel[r"Archive\docs\report.pdf"]
        self.assertEqual(kept["volume_serial"], "VOL-E-0001")
        self.assertEqual(kept["size_bytes"], 1000)
        self.assertEqual(kept["sha256"], "a" * 64)
        self.assertEqual(kept["content_generation"], 1)
        self.assertEqual(kept["decision"], "keep")
        self.assertEqual(kept["decision_status"], "pending")
        self.assertIs(kept["decision_authoritative"], True)
        self.assertIsNone(kept["decision_suppressed_reason"])
        self.assertEqual(kept["decision_source"], "rule")
        self.assertEqual(kept["confidence"], 1.0)
        self.assertEqual(kept["category"], "docs")
        self.assertIsNone(kept["quarantined_path"])
        self.assertRegex(kept["triage_binding_digest"] or "", r"^[0-9a-f]{64}$")
        self.assertEqual(
            kept["input_snapshot_ids"],
            [
                payload["snapshot"]["snapshot_id"],
                f"{sidecar.INVENTORY_SNAPSHOT_PREFIX}{self.run_id}",
                f"{sidecar.DECISION_SNAPSHOT_PREFIX}{self.seed_ids['kept_decision']}",
            ],
        )

        quarantined = by_rel[r"Clutter\cache\temp.bin"]
        self.assertEqual(quarantined["decision"], "quarantine")
        self.assertEqual(quarantined["decision_status"], "pending")
        self.assertIs(quarantined["decision_authoritative"], True)
        self.assertEqual(quarantined["decision_source"], "llm")
        self.assertEqual(
            quarantined["quarantined_path"],
            r"E:\_QUARANTINE\batch-fixture-01\Clutter\cache\temp.bin",
        )
        self.assertIsNone(quarantined["sha256"])
        self.assertIn(
            f"{sidecar.QUARANTINE_SNAPSHOT_PREFIX}"
            f"{self.seed_ids['quarantined_action']}",
            quarantined["input_snapshot_ids"],
        )

        unknown = by_rel[r"Archive\misc\unknown.dat"]
        self.assertEqual(unknown["size_bytes"], 0)
        self.assertEqual(unknown["content_generation"], 1)
        self.assertEqual(unknown["decision"], "unassigned")
        self.assertIsNone(unknown["decision_status"])
        self.assertIs(unknown["decision_authoritative"], False)
        self.assertIsNone(unknown["decision_suppressed_reason"])
        self.assertIsNone(unknown["volume_serial"])
        self.assertIsNone(unknown["sha256"])
        self.assertIsNone(unknown["decision_source"])
        self.assertIsNone(unknown["confidence"])
        self.assertIsNone(unknown["category"])
        self.assertIsNone(unknown["quarantined_path"])
        self.assertIsNone(unknown["triage_binding_digest"])

        restored = by_rel[r"Clutter\cache\other.bin"]
        self.assertIsNone(restored["quarantined_path"])
        self.assertEqual(restored["decision"], "unassigned")
        self.assertIn(
            f"{sidecar.QUARANTINE_SNAPSHOT_PREFIX}"
            f"{self.seed_ids['restored_action']}",
            restored["input_snapshot_ids"],
        )

        self.assertNotIn(r"Archive\.env", by_rel)
        self.assertNotIn(r"Windows\System32\cmd.exe", by_rel)
        self.assertNotIn(r"Archive\gone.txt", by_rel)
        self.assertNotIn(r"Archive\innocent.txt", by_rel)


class RedactionTests(SidecarTestCase):
    def test_all_text_fields_are_redacted(self) -> None:
        self.ensure_scan()
        file_id = self.add_file(
            r"E:\Archive\docs\api_key=fixture-super-secret.txt",
            rel_path=r"Archive\docs\api_key=fixture-super-secret.txt",
            size_bytes=10,
        )
        self.add_decision(
            file_id,
            verdict="review",
            confidence=0.4,
            category="token=fixture-token-value",
            status="pending",
            reason="fixture reason",
        )
        self.close_writer()

        payload = self.export()
        serialized = sidecar.render_sidecar(payload)

        self.assertNotIn("fixture-super-secret", serialized)
        self.assertNotIn("fixture-token-value", serialized)
        self.assertIn(guardrails.REDACTED, serialized)
        artifact = payload["artifacts"][0]
        self.assertIn(guardrails.REDACTED, artifact["raw_path"])
        self.assertIn(guardrails.REDACTED, artifact["category"])


class DeterminismTests(SidecarTestCase):
    def test_identical_state_renders_byte_identical_json(self) -> None:
        self.seed_basic()
        self.close_writer()

        first = sidecar.render_sidecar(self.export())
        second = sidecar.render_sidecar(self.export())
        self.assertEqual(first, second)

        copied_db = self.tmp / "copied.sqlite3"
        copied_db.write_bytes(self.db_path.read_bytes())
        third = sidecar.render_sidecar(self.export(db_path=copied_db))
        self.assertEqual(third, first)

        payload = json.loads(first)
        self.assertEqual(
            first,
            json.dumps(
                payload, sort_keys=True, indent=2, ensure_ascii=True
            )
            + "\n",
        )

    def test_export_never_consults_live_filesystem_guardrails(self) -> None:
        """Live lstat-based probes must not influence an export.

        The projection is derived purely from the SQLite snapshot, so an export
        that suddenly saw a cloud-placeholder attribute, reparse point, or
        resolved short name on disk must still render byte-identical output.
        With the old call to ``is_protected_path`` the second render would drop
        rows; the string-only deny-list keeps it stable.
        """

        self.seed_basic()
        self.close_writer()
        baseline = sidecar.render_sidecar(self.export())

        with mock.patch.object(
            guardrails,
            "is_protected_path",
            side_effect=AssertionError(
                "sidecar export must not call is_protected_path"
            ),
        ), mock.patch.object(
            guardrails,
            "is_cloud_placeholder",
            side_effect=AssertionError(
                "sidecar export must not probe cloud attributes"
            ),
        ), mock.patch.object(
            guardrails,
            "is_reparse_point",
            side_effect=AssertionError(
                "sidecar export must not probe reparse points"
            ),
        ):
            changed = sidecar.render_sidecar(self.export())

        self.assertEqual(changed, baseline)

    def test_empty_database_uses_deterministic_epoch_timestamp(self) -> None:
        self.close_writer()
        payload = self.export()
        self.assertEqual(payload["artifacts"], [])
        self.assertEqual(payload["generated_at"], sidecar.EPOCH_UTC)
        self.assertEqual(payload["snapshot"]["artifact_count"], 0)
        self.assertIsNone(payload["snapshot"]["latest_scan_run_id"])
        self.assertIsNone(payload["snapshot"]["latest_scan_completed_at"])


class ReadOnlyGuaranteeTests(SidecarTestCase):
    def _seed_disk_tree(self) -> None:
        self.tree.mkdir(parents=True, exist_ok=True)
        (self.tree / "docs").mkdir(parents=True, exist_ok=True)
        (self.tree / "docs" / "note.txt").write_text(
            "synthetic sidecar fixture\n", encoding="utf-8", newline="\n"
        )
        (self.tree / "cache.bin").write_bytes(b"synthetic-cache")
        self.add_file(
            self.tree / "docs" / "note.txt",
            rel_path=r"tree\docs\note.txt",
            size_bytes=24,
        )
        self.add_file(
            self.tree / "cache.bin",
            rel_path=r"tree\cache.bin",
            size_bytes=16,
        )

    def test_export_leaves_db_and_files_untouched(self) -> None:
        self._seed_disk_tree()
        self.close_writer()

        tree_before = _snapshot_files(self.tree)
        db_before = _stable_db_files(self.tmp)
        db_main_before = _sha256_file(self.db_path)
        counts_before = self.table_counts()

        with mock.patch(
            "socket.socket",
            side_effect=AssertionError("sidecar export must not use the network"),
        ):
            first = sidecar.render_sidecar(self.export())
            second = sidecar.render_sidecar(self.export())

        self.assertEqual(first, second)
        self.assertEqual(_snapshot_files(self.tree), tree_before)
        self.assertEqual(_stable_db_files(self.tmp), db_before)
        self.assertEqual(_sha256_file(self.db_path), db_main_before)
        self.assertEqual(self.table_counts(), counts_before)
        self.assertFalse((self.tree / "_QUARANTINE").exists())
        self.assertFalse((self.tmp / "_QUARANTINE").exists())

    def test_missing_database_is_never_created(self) -> None:
        missing = self.tmp / "absent.sqlite3"
        with self.assertRaises(FileNotFoundError):
            schema.connect_readonly_database(missing)
        self.assertFalse(missing.exists())


class FilterAndCliTests(SidecarTestCase):
    def test_path_prefix_root_and_batch_filters(self) -> None:
        self.seed_basic()
        self.close_writer()

        prefixed = self.export(path_prefix=r"E:\Archive")
        self.assertEqual(
            [artifact["raw_path"] for artifact in prefixed["artifacts"]],
            [r"Archive\docs\report.pdf"],
        )
        self.assertEqual(prefixed["snapshot"]["filters"]["path_prefix"], r"E:\Archive")

        rooted = self.export(root=r"E:\Archive")
        self.assertEqual(
            [artifact["raw_path"] for artifact in rooted["artifacts"]],
            [r"docs\report.pdf"],
        )
        self.assertEqual(rooted["snapshot"]["filters"]["root"], r"E:\Archive")

        batched = self.export(batch="batch-fixture-01")
        self.assertEqual(
            [artifact["raw_path"] for artifact in batched["artifacts"]],
            [r"Clutter\cache\temp.bin"],
        )
        self.assertEqual(
            batched["artifacts"][0]["quarantined_path"],
            r"E:\_QUARANTINE\batch-fixture-01\Clutter\cache\temp.bin",
        )
        self.assertEqual(batched["snapshot"]["filters"]["batch"], "batch-fixture-01")

        restored_batch = self.export(batch="batch-fixture-02")
        self.assertEqual(
            [artifact["raw_path"] for artifact in restored_batch["artifacts"]],
            [r"Clutter\cache\other.bin"],
        )
        self.assertIsNone(restored_batch["artifacts"][0]["quarantined_path"])

    def test_cli_rejects_invalid_batch_and_missing_database(self) -> None:
        self.seed_basic()
        self.close_writer()

        code, _stdout, stderr = self.run_cli(
            [
                "export-sidecar",
                "--db",
                str(self.db_path),
                "--batch",
                "../escape",
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("batch_id", stderr)

        missing = self.tmp / "absent.sqlite3"
        code, _stdout, stderr = self.run_cli(
            ["export-sidecar", "--db", str(missing)]
        )
        self.assertEqual(code, 1)
        self.assertIn("database not found", stderr)
        self.assertFalse(missing.exists())


class DecisionAuthorityTests(SidecarTestCase):
    """Stale, dismissed, and blocked decisions never look authoritative."""

    def test_stale_content_binding_is_rejected(self) -> None:
        self.ensure_scan()
        file_id = self.add_file(
            r"E:\Archive\stale.bin",
            rel_path=r"Archive\stale.bin",
            size_bytes=10,
        )
        decision_id = self.add_decision(
            file_id,
            verdict="quarantine",
            confidence=0.99,
            category="cache",
            source="llm",
        )
        # Simulate a content change after the decision was recorded.
        self.connection.execute(
            "UPDATE files SET content_generation = content_generation + 1 "
            "WHERE file_id = ?",
            (file_id,),
        )
        self.connection.commit()
        self.close_writer()

        artifact = self.export()["artifacts"][0]
        self.assertEqual(artifact["decision"], "unassigned")
        self.assertEqual(artifact["decision_status"], "pending")
        self.assertIs(artifact["decision_authoritative"], False)
        self.assertIsNone(artifact["decision_source"])
        self.assertIsNone(artifact["confidence"])
        self.assertIsNone(artifact["category"])
        self.assertIsNone(artifact["triage_binding_digest"])
        self.assertIn(
            "content", (artifact["decision_suppressed_reason"] or "").casefold()
        )
        self.assertNotIn(
            f"{sidecar.DECISION_SNAPSHOT_PREFIX}{decision_id}",
            artifact["input_snapshot_ids"],
        )

    def test_dismissed_and_blocked_decisions_are_not_authoritative(self) -> None:
        self.ensure_scan()
        for index, status in enumerate(
            ("dismissed", "blocked_by_guardrail")
        ):
            file_id = self.add_file(
                rf"E:\Archive\suppressed-{index}.bin",
                rel_path=rf"Archive\suppressed-{index}.bin",
                size_bytes=10,
            )
            self.add_decision(
                file_id,
                verdict="quarantine",
                confidence=0.99,
                category="cache",
                status=status,
            )
        self.close_writer()

        artifacts = self.export()["artifacts"]
        by_status = {
            artifact["decision_status"]: artifact for artifact in artifacts
        }
        self.assertEqual(set(by_status), {"dismissed", "blocked_by_guardrail"})
        for status, artifact in by_status.items():
            self.assertEqual(artifact["decision"], "unassigned")
            self.assertIs(artifact["decision_authoritative"], False)
            self.assertIn(
                status, (artifact["decision_suppressed_reason"] or "")
            )
            self.assertIsNone(artifact["confidence"])
            self.assertIsNone(artifact["category"])
            self.assertIsNone(artifact["triage_binding_digest"])


class ProvenanceContractTests(SidecarTestCase):
    """Derived artifacts carry explicit NEO-style input snapshot ids."""

    def test_input_snapshot_ids_are_explicit_and_deterministic(self) -> None:
        ids = self.seed_basic()
        self.close_writer()

        first = self.export()
        second = self.export()
        snapshot_id = first["snapshot"]["snapshot_id"]
        self.assertEqual(
            snapshot_id,
            sidecar.DATABASE_SNAPSHOT_PREFIX + first["triage_db_sha256"],
        )
        self.assertEqual(first["provenance"]["input_snapshot_ids"], [snapshot_id])

        by_rel = {
            artifact["raw_path"]: artifact
            for artifact in first["artifacts"]
        }
        kept = by_rel[r"Archive\docs\report.pdf"]
        self.assertEqual(
            kept["input_snapshot_ids"],
            [
                snapshot_id,
                f"{sidecar.INVENTORY_SNAPSHOT_PREFIX}{self.run_id}",
                f"{sidecar.DECISION_SNAPSHOT_PREFIX}{ids['kept_decision']}",
            ],
        )
        self.assertEqual(
            second["snapshot"]["snapshot_id"], snapshot_id
        )
        self.assertEqual(
            second["artifacts"], first["artifacts"]
        )


class PosixLegacyActionJoinTests(SidecarTestCase):
    """Legacy NULL-file_id actions join by v5 path key, never POSIX NOCASE."""

    def _add_posix_file(self, run_id: int, abs_path: str, rel_path: str) -> int:
        assert self.connection is not None
        parent, _separator, filename = abs_path.rpartition("/")
        ext = "." + filename.rsplit(".", 1)[1] if "." in filename else ""
        cursor = self.connection.execute(
            "INSERT INTO files (rel_path, abs_path, path_key, rel_path_key, "
            "parent_dir, filename, ext, size_bytes, mtime_utc, ctime_utc, "
            "nlink, is_reparse, scan_run_id, status) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 100, ?, ?, 1, 0, ?, 'active')",
            (
                rel_path,
                abs_path,
                abs_path,
                rel_path,
                parent,
                filename,
                ext,
                FIXTURE_TS,
                FIXTURE_TS,
                run_id,
            ),
        )
        self.connection.commit()
        return int(cursor.lastrowid)

    def _seed_posix_case_pair(self) -> tuple[int, int, int]:
        assert self.connection is not None
        cursor = self.connection.execute(
            "INSERT INTO scan_runs (started_at, finished_at, status, platform) "
            "VALUES (?, ?, 'completed', 'posix')",
            (FIXTURE_TS, FIXTURE_TS),
        )
        self.connection.commit()
        run_id = int(cursor.lastrowid)
        self.run_id = run_id
        upper = self._add_posix_file(run_id, "/mnt/x/Report.txt", "Report.txt")
        lower = self._add_posix_file(run_id, "/mnt/x/report.txt", "report.txt")
        action = helpers.insert_quarantine_action_row(
            self.connection,
            None,
            original_path="/mnt/x/Report.txt",
            batch_id="batch-posix",
            quarantine_path="/mnt/x/_QUARANTINE/batch-posix/Report.txt",
            moved_at=FIXTURE_TS,
            platform_kind="posix",
        )
        self.close_writer()
        return upper, lower, action

    def test_posix_case_variants_do_not_share_legacy_action(self) -> None:
        _upper, _lower, action = self._seed_posix_case_pair()
        payload = self.export()
        by_rel = {item["raw_path"]: item for item in payload["artifacts"]}
        self.assertEqual(set(by_rel), {"Report.txt", "report.txt"})
        self.assertEqual(
            by_rel["Report.txt"]["quarantined_path"],
            "/mnt/x/_QUARANTINE/batch-posix/Report.txt",
        )
        self.assertIsNone(by_rel["report.txt"]["quarantined_path"])
        action_id = f"{sidecar.QUARANTINE_SNAPSHOT_PREFIX}{action}"
        self.assertIn(action_id, by_rel["Report.txt"]["input_snapshot_ids"])
        self.assertNotIn(action_id, by_rel["report.txt"]["input_snapshot_ids"])

        batched = self.export(batch="batch-posix")
        self.assertEqual(
            [item["raw_path"] for item in batched["artifacts"]], ["Report.txt"]
        )

    def test_copied_posix_fixture_exports_read_only_without_wal_upgrade(self) -> None:
        _upper, _lower, action = self._seed_posix_case_pair()
        raw = sqlite3.connect(self.db_path)
        try:
            raw.execute("PRAGMA journal_mode = DELETE")
            raw.commit()
        finally:
            raw.close()
        copied = self.tmp / "copied-posix.sqlite3"
        copied.write_bytes(self.db_path.read_bytes())
        before_hash = _sha256_file(copied)
        with mock.patch.object(
            platform, "platform_kind", return_value=platform.PLATFORM_POSIX
        ):
            payload = sidecar.export_from_path(copied)
        by_rel = {item["raw_path"]: item for item in payload["artifacts"]}
        self.assertEqual(set(by_rel), {"Report.txt", "report.txt"})
        self.assertIn(
            f"{sidecar.QUARANTINE_SNAPSHOT_PREFIX}{action}",
            by_rel["Report.txt"]["input_snapshot_ids"],
        )
        self.assertIsNone(by_rel["report.txt"]["quarantined_path"])
        self.assertEqual(_sha256_file(copied), before_hash)
        self.assertFalse(Path(str(copied) + "-wal").exists())
        self.assertFalse(Path(str(copied) + "-shm").exists())

    def test_windows_legacy_exact_key_still_matches_case_insensitively(self) -> None:
        self.ensure_scan()
        self.add_file(r"E:\Archive\Temp.bin", rel_path=r"Archive\Temp.bin")
        assert self.connection is not None
        helpers.insert_quarantine_action_row(
            self.connection,
            None,
            original_path=r"E:\Archive\temp.bin",
            original_path_key=r"E:\Archive\temp.bin",
            batch_id="batch-win",
            quarantine_path=r"E:\_QUARANTINE\batch-win\Archive\Temp.bin",
            moved_at=FIXTURE_TS,
            platform_kind="windows",
        )
        self.close_writer()
        payload = self.export()
        entry = payload["artifacts"][0]
        self.assertEqual(
            entry["quarantined_path"],
            r"E:\_QUARANTINE\batch-win\Archive\Temp.bin",
        )
        batched = self.export(batch="batch-win")
        self.assertEqual(len(batched["artifacts"]), 1)


class VolumeSerialKindTests(SidecarTestCase):
    """§2.4: every entry names its volume-identity format."""

    def test_windows_run_serial_is_volume_serial(self) -> None:
        self.seed_basic()
        self.close_writer()

        payload = self.export()
        by_rel = {
            artifact["raw_path"]: artifact for artifact in payload["artifacts"]
        }
        self.assertEqual(
            by_rel[r"Archive\docs\report.pdf"]["volume_serial_kind"],
            "volume-serial",
        )
        self.assertIsNone(
            by_rel[r"Archive\misc\unknown.dat"]["volume_serial_kind"]
        )

    def test_posix_run_uuid_is_fs_uuid(self) -> None:
        assert self.connection is not None
        cursor = self.connection.execute(
            "INSERT INTO scan_runs (started_at, finished_at, status, platform) "
            "VALUES (?, ?, 'completed', 'posix')",
            (FIXTURE_TS, FIXTURE_TS),
        )
        self.connection.commit()
        self.run_id = int(cursor.lastrowid)
        serial = "12345678-1234-4234-8234-123456789abc"
        self.add_file(
            "/mnt/triage/Archive/report.pdf",
            rel_path="Archive/report.pdf",
            drive_serial=serial,
        )
        self.close_writer()

        entry = self.export()["artifacts"][0]
        self.assertEqual(entry["volume_serial"], serial)
        self.assertEqual(entry["volume_serial_kind"], "fs-uuid")


if __name__ == "__main__":
    unittest.main()

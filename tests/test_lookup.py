"""Slice B1 tests: read-only find query contract, freshness, and lookup indexes.

All fixtures are synthetic rows in temp SQLite databases; no real volume is
scanned and no user file is opened.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import triage_guardrails as guardrails
import triage_lookup as lookup
import triage_schema as schema

UTC_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
NOW = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)


def _iso(value: datetime | str | None) -> str | None:
    if value is None or isinstance(value, str):
        return value
    return value.astimezone(timezone.utc).strftime(UTC_FORMAT)


class LookupTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="triage-lookup-")
        self.addCleanup(self._tmp.cleanup)
        self.db_path = Path(self._tmp.name) / "triage.sqlite3"
        self.connection = schema.connect_database(self.db_path)
        self.addCleanup(self.connection.close)
        self.run_id: int | None = None

    # -- fixture helpers -------------------------------------------------- #

    def add_scan(
        self,
        *,
        started: datetime | str | None = NOW,
        finished: datetime | str | None | object = ...,
        status: str = "completed",
    ) -> int:
        finish_value = started if finished is ... else finished
        cursor = self.connection.execute(
            "INSERT INTO scan_runs (started_at, finished_at, status) "
            "VALUES (?, ?, ?)",
            (_iso(started), _iso(finish_value), status),
        )
        self.connection.commit()
        return int(cursor.lastrowid)

    def ensure_scan(self) -> int:
        if self.run_id is None:
            self.run_id = self.add_scan()
        return self.run_id

    def add_file(
        self,
        path: str,
        *,
        size: int = 100,
        mtime: datetime | str = NOW,
        status: str = "active",
        partial: str | None = None,
        full: str | None = None,
        drive_label: str | None = None,
        name: str | None = None,
        ext: str | None = None,
        scan_run_id: int | None = None,
        inode_id: str | None = None,
    ) -> int:
        run_id = scan_run_id if scan_run_id is not None else self.ensure_scan()
        filename = name if name is not None else path.rsplit("\\", 1)[-1]
        extension = (
            ext
            if ext is not None
            else os.path.splitext(filename)[1].lower()
        )
        parent = path.rsplit("\\", 1)[0] if "\\" in path else ""
        cursor = self.connection.execute(
            "INSERT INTO files ("
            "drive_serial, drive_label, rel_path, abs_path, parent_dir, "
            "filename, ext, size_bytes, mtime_utc, ctime_utc, inode_id, nlink, "
            "is_reparse, partial_hash, full_hash, scan_run_id, status"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?, ?, ?, ?)",
            (
                None,
                drive_label,
                path,
                path,
                parent,
                filename,
                extension,
                size,
                _iso(mtime),
                _iso(mtime),
                inode_id,
                partial,
                full,
                run_id,
                status,
            ),
        )
        self.connection.commit()
        return int(cursor.lastrowid)

    def add_group(
        self, full_hash: str, *, size: int = 100, file_count: int = 2
    ) -> int:
        cursor = self.connection.execute(
            "INSERT INTO duplicate_groups ("
            "full_hash, size_bytes, file_count, reclaimable_bytes, "
            "created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                full_hash,
                size,
                file_count,
                size * (file_count - 1),
                _iso(NOW),
                _iso(NOW),
            ),
        )
        self.connection.commit()
        return int(cursor.lastrowid)

    def add_decision(
        self,
        file_id: int,
        *,
        verdict: str = "keep",
        confidence: float = 1.0,
        category: str | None = "docs",
        status: str = "pending",
        source: str = "rule",
        reason: str = "canonical copy at drive priority rank 10",
        group_id: int | None = None,
    ) -> int:
        cursor = self.connection.execute(
            "INSERT INTO triage_decisions ("
            "file_id, group_id, verdict, confidence, category, reason, "
            "decision_source, status, created_at, updated_at"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                file_id,
                group_id,
                verdict,
                confidence,
                category,
                reason,
                source,
                status,
                _iso(NOW),
                _iso(NOW),
            ),
        )
        self.connection.commit()
        return int(cursor.lastrowid)

    def paths(self, params: dict[str, Any] | None = None) -> list[str]:
        result = lookup.find_files(self.connection, params, now=NOW)
        return [item["name"] for item in result["items"]]

    def clear_inventory(self) -> None:
        for table in (
            "triage_decisions",
            "duplicate_groups",
            "files",
            "scan_runs",
        ):
            self.connection.execute(f"DELETE FROM {table}")
        self.connection.commit()
        self.run_id = None


class FilterAndMetadataTests(LookupTestCase):
    def seed(self) -> dict[str, int]:
        ids: dict[str, int] = {}
        ids["report"] = self.add_file(
            r"E:\Archive\docs\report.pdf",
            size=1000,
            mtime=NOW - timedelta(days=2),
            partial="a" * 64,
            full=None,
        )
        ids["summary"] = self.add_file(
            r"E:\Archive\docs\summary.txt",
            size=500,
            mtime=NOW - timedelta(days=10),
        )
        ids["photo"] = self.add_file(
            r"D:\Archive\media\photo.JPG",
            size=2000,
            mtime=NOW - timedelta(days=1),
        )
        ids["empty"] = self.add_file(
            r"E:\Archive\misc\empty.bin",
            size=0,
            mtime=NOW - timedelta(days=30),
            partial="b" * 64,
            full="c" * 64,
        )
        ids["quarantined"] = self.add_file(
            r"E:\Archive\misc\old.log",
            size=300,
            status="quarantined",
        )
        return ids

    def test_default_query_returns_only_active_rows_in_path_order(self) -> None:
        ids = self.seed()
        dup_hash = "h" * 64
        group_id = self.add_group(dup_hash, size=1000, file_count=2)
        copy_id = self.add_file(
            r"E:\Archive\dup\report-copy.pdf",
            size=1000,
            full=dup_hash,
        )
        self.connection.execute(
            "UPDATE files SET full_hash = ? WHERE file_id = ?",
            (dup_hash, ids["report"]),
        )
        self.connection.commit()
        self.add_decision(
            ids["report"], verdict="keep", group_id=group_id
        )
        self.add_decision(
            copy_id, verdict="quarantine", group_id=group_id
        )

        result = lookup.find_files(self.connection, now=NOW)
        names = [item["name"] for item in result["items"]]
        self.assertEqual(
            names,
            [
                "photo.JPG",
                "report.pdf",
                "summary.txt",
                "report-copy.pdf",
                "empty.bin",
            ],
        )
        self.assertTrue(all(item["status"] == "active" for item in result["items"]))
        self.assertEqual(result["query"]["status"], "active")
        self.assertEqual(result["query"]["sort"], "path")
        self.assertEqual(result["query"]["order"], "asc")
        self.assertEqual(result["page"], 1)
        self.assertEqual(result["page_size"], 50)
        self.assertEqual(result["total"], 5)
        self.assertEqual(result["total_pages"], 1)

        # Metadata shape and NULL-safe hashes (NULL stays None, never 0).
        report_item = next(
            item for item in result["items"] if item["name"] == "report.pdf"
        )
        self.assertEqual(report_item["path"], r"E:\Archive\docs\report.pdf")
        self.assertEqual(report_item["extension"], ".pdf")
        self.assertEqual(report_item["drive"], "E")
        self.assertEqual(report_item["size_bytes"], 1000)
        self.assertEqual(report_item["hashes"]["partial"], "a" * 64)
        self.assertEqual(report_item["hashes"]["full"], dup_hash)
        self.assertTrue(report_item["is_duplicate"])

        summary_item = next(
            item for item in result["items"] if item["name"] == "summary.txt"
        )
        self.assertIsNone(summary_item["hashes"]["partial"])
        self.assertIsNone(summary_item["hashes"]["full"])
        self.assertIsNone(summary_item["duplicate_group_id"])
        self.assertFalse(summary_item["is_duplicate"])
        self.assertFalse(summary_item["is_canonical"])
        self.assertIsNone(summary_item["decision"])

        empty_item = next(
            item for item in result["items"] if item["name"] == "empty.bin"
        )
        self.assertEqual(empty_item["size_bytes"], 0)
        self.assertEqual(empty_item["hashes"]["full"], "c" * 64)
        self.assertNotIn("snippet", empty_item)

        canonical_item = next(
            item for item in result["items"] if item["name"] == "report.pdf"
        )
        self.assertTrue(canonical_item["is_duplicate"])
        self.assertTrue(canonical_item["is_canonical"])
        self.assertEqual(canonical_item["duplicate_group_id"], group_id)
        self.assertEqual(canonical_item["decision"]["verdict"], "keep")
        self.assertEqual(canonical_item["decision"]["confidence"], 1.0)
        self.assertEqual(canonical_item["decision"]["status"], "pending")

        copy_item = next(
            item
            for item in result["items"]
            if item["name"] == "report-copy.pdf"
        )
        self.assertTrue(copy_item["is_duplicate"])
        self.assertFalse(copy_item["is_canonical"])
        self.assertEqual(copy_item["decision"]["verdict"], "quarantine")

    def test_q_matches_filename_or_path_substring(self) -> None:
        self.seed()
        self.assertEqual(self.paths({"q": "report"}), ["report.pdf"])
        self.assertEqual(self.paths({"q": "REPORT"}), ["report.pdf"])
        self.assertEqual(
            self.paths({"q": r"media\photo"}), ["photo.JPG"]
        )
        self.assertEqual(self.paths({"q": "no-such-thing"}), [])

    def test_extension_size_age_and_drive_filters(self) -> None:
        self.seed()
        label_id = self.add_file(
            r"Z:\Archive\labeled.dat",
            size=50,
            drive_label="Backup Drive",
        )
        self.assertEqual(self.paths({"extension": ".pdf"}), ["report.pdf"])
        self.assertEqual(self.paths({"extension": "PDF"}), ["report.pdf"])
        self.assertEqual(
            self.paths({"extension": ".JPG"}), ["photo.JPG"]
        )
        self.assertEqual(
            self.paths({"min_size": 1000}),
            ["photo.JPG", "report.pdf"],
        )
        self.assertEqual(
            self.paths({"max_size": 500}),
            ["summary.txt", "empty.bin", "labeled.dat"],
        )
        self.assertEqual(
            self.paths({"min_size": 500, "max_size": 1000}),
            ["report.pdf", "summary.txt"],
        )
        self.assertEqual(
            self.paths({"min_age_days": 5}),
            ["summary.txt", "empty.bin"],
        )
        self.assertEqual(
            self.paths({"max_age_days": 5}),
            ["photo.JPG", "report.pdf", "labeled.dat"],
        )
        self.assertEqual(
            self.paths({"stale_days": 5, "max_age_days": 20}),
            ["summary.txt"],
        )
        self.assertEqual(
            self.paths({"drive": "E"}),
            ["report.pdf", "summary.txt", "empty.bin"],
        )
        self.assertEqual(
            self.paths({"drive": "d:"}), ["photo.JPG"]
        )
        self.assertEqual(
            self.paths({"drive": "backup drive"}), ["labeled.dat"]
        )
        # Purely synthetic single-letter file matched by drive label.
        self.add_file(
            r"X:\Archive\labeled2.dat",
            size=50,
            drive_label="E",
        )
        self.assertEqual(
            self.paths({"drive": "e"}),
            ["report.pdf", "summary.txt", "empty.bin", "labeled2.dat"],
        )
        self.assertIsNotNone(label_id)

    def test_status_filter_defaults_and_decision_filters(self) -> None:
        ids = self.seed()
        self.add_decision(
            ids["report"],
            verdict="keep",
            confidence=1.0,
            category="docs",
            status="pending",
        )
        self.add_decision(
            ids["summary"],
            verdict="review",
            confidence=0.45,
            category="docs",
            status="pending",
        )
        self.add_decision(
            ids["photo"],
            verdict="quarantine",
            confidence=0.95,
            category=None,
            status="applied",
        )

        self.assertEqual(
            self.paths({"status": "quarantined"}), ["old.log"]
        )
        self.assertEqual(
            self.paths({"verdict": "review"}), ["summary.txt"]
        )
        self.assertEqual(
            self.paths({"category": "docs"}),
            ["report.pdf", "summary.txt"],
        )
        self.assertEqual(
            self.paths({"category": "uncategorized"}), ["photo.JPG"]
        )
        self.assertEqual(
            self.paths({"min_confidence": 0.5}),
            ["photo.JPG", "report.pdf"],
        )
        self.assertEqual(
            self.paths({"max_confidence": 0.5}), ["summary.txt"]
        )
        self.assertEqual(
            self.paths({"min_confidence": 0.45, "max_confidence": 0.95}),
            ["photo.JPG", "summary.txt"],
        )
        self.assertEqual(
            self.paths({"decision_status": "applied"}), ["photo.JPG"]
        )

    def test_duplicate_and_canonical_filters(self) -> None:
        dup_hash = "d" * 64
        group_id = self.add_group(dup_hash, size=100, file_count=2)
        canonical_id = self.add_file(
            r"E:\Archive\dup\canonical.txt", full=dup_hash
        )
        copy_id = self.add_file(
            r"E:\Archive\dup\copy.txt", full=dup_hash
        )
        self.add_file(r"E:\Archive\dup\unique.txt")
        self.add_decision(
            canonical_id, verdict="keep", group_id=group_id
        )
        self.add_decision(
            copy_id, verdict="quarantine", group_id=group_id
        )

        self.assertEqual(
            self.paths({"duplicate_only": "true"}),
            ["canonical.txt", "copy.txt"],
        )
        self.assertEqual(
            self.paths({"canonical_only": "1"}), ["canonical.txt"]
        )
        self.assertEqual(
            self.paths({"duplicate_only": True, "canonical_only": True}),
            ["canonical.txt"],
        )

    def test_sorting_order_and_confidence_null_last(self) -> None:
        ids = self.seed()
        self.add_decision(ids["report"], verdict="keep", confidence=1.0)
        self.add_decision(ids["summary"], verdict="review", confidence=0.45)
        # photo.JPG has no decision -> NULL confidence.

        self.assertEqual(
            self.paths({"sort": "name", "order": "asc", "page_size": 200}),
            ["empty.bin", "photo.JPG", "report.pdf", "summary.txt"],
        )
        self.assertEqual(
            self.paths({"sort": "size", "order": "desc"}),
            ["photo.JPG", "report.pdf", "summary.txt", "empty.bin"],
        )
        self.assertEqual(
            self.paths({"sort": "mtime", "order": "asc"}),
            ["empty.bin", "summary.txt", "report.pdf", "photo.JPG"],
        )
        self.assertEqual(
            self.paths({"sort": "confidence", "order": "desc"}),
            ["report.pdf", "summary.txt", "photo.JPG", "empty.bin"],
        )
        self.assertEqual(
            self.paths({"sort": "confidence", "order": "asc"}),
            ["summary.txt", "report.pdf", "photo.JPG", "empty.bin"],
        )


class WildcardEscapingTests(LookupTestCase):
    def test_like_wildcards_and_backslash_are_escaped(self) -> None:
        self.add_file(r"E:\Archive\a\100%_report.txt")
        self.add_file(r"E:\Archive\a\100Xreport.txt")
        self.add_file(r"E:\Archive\a\plain.txt")

        self.assertEqual(
            self.paths({"q": "100%_"}), ["100%_report.txt"]
        )
        self.assertEqual(self.paths({"q": "%"}), ["100%_report.txt"])
        self.assertEqual(self.paths({"q": "_"}), ["100%_report.txt"])
        self.assertEqual(
            self.paths({"q": r"Archive\a\100%_"}), ["100%_report.txt"]
        )
        result = lookup.find_files(
            self.connection, {"q": r"Archive\a\100%_"}, now=NOW
        )
        self.assertEqual(result["total"], 1)

    def test_literal_percent_filter_does_not_match_everything(self) -> None:
        self.add_file(r"E:\Archive\plain.txt")
        self.assertEqual(self.paths({"q": "%"}), [])
        self.assertEqual(self.paths({"q": "_"}), [])


class PaginationAndInvalidParamTests(LookupTestCase):
    def test_pagination_bounds_and_page_metadata(self) -> None:
        for index in range(3):
            self.add_file(rf"E:\Archive\pag\file{index}.txt")
        first = lookup.find_files(
            self.connection, {"page_size": 2, "page": 1}, now=NOW
        )
        self.assertEqual(first["total"], 3)
        self.assertEqual(first["total_pages"], 2)
        self.assertEqual(
            [item["name"] for item in first["items"]],
            ["file0.txt", "file1.txt"],
        )
        second = lookup.find_files(
            self.connection, {"page_size": 2, "page": 2}, now=NOW
        )
        self.assertEqual(
            [item["name"] for item in second["items"]], ["file2.txt"]
        )
        maxed = lookup.find_files(
            self.connection, {"page_size": lookup.MAX_PAGE_SIZE}, now=NOW
        )
        self.assertEqual(maxed["page_size"], 200)
        empty = lookup.find_files(
            self.connection, {"page_size": 2, "page": 9}, now=NOW
        )
        self.assertEqual(empty["items"], [])
        self.assertEqual(empty["total"], 3)

    def test_invalid_parameters_are_rejected_cleanly(self) -> None:
        self.add_file(r"E:\Archive\ok.txt")
        cases: list[tuple[dict[str, Any], str]] = [
            ({"bogus": "1"}, "bogus"),
            ({"sort": "reason"}, "sort"),
            ({"order": "sideways"}, "order"),
            ({"status": "blocked_by_guardrail"}, "status"),
            ({"status": "deleted"}, "status"),
            ({"verdict": "delete"}, "verdict"),
            ({"decision_status": "missing"}, "decision_status"),
            ({"page": 0}, "page"),
            ({"page": "abc"}, "page"),
            ({"page": "1.5"}, "page"),
            ({"page_size": 0}, "page_size"),
            ({"page_size": lookup.MAX_PAGE_SIZE + 1}, "page_size"),
            ({"page_size": "1.5"}, "page_size"),
            ({"min_size": -1}, "min_size"),
            ({"max_size": "x"}, "max_size"),
            ({"min_size": 10, "max_size": 5}, "min_size"),
            ({"min_age_days": -1}, "min_age_days"),
            ({"min_age_days": 10, "max_age_days": 5}, "min_age_days"),
            ({"stale_days": -2}, "stale_days"),
            ({"min_confidence": 1.5}, "min_confidence"),
            ({"max_confidence": -0.1}, "max_confidence"),
            ({"min_confidence": "nan"}, "min_confidence"),
            (
                {"min_confidence": 0.9, "max_confidence": 0.1},
                "min_confidence",
            ),
            ({"duplicate_only": "maybe"}, "duplicate_only"),
            ({"canonical_only": "2"}, "canonical_only"),
            ({"extension": "bad/ext"}, "extension"),
            ({"drive": ":"}, "drive"),
        ]
        for params, expected_param in cases:
            with self.subTest(params=params):
                with self.assertRaises(lookup.InvalidQueryError) as raised:
                    lookup.find_files(self.connection, params, now=NOW)
                self.assertEqual(raised.exception.param, expected_param)
        with self.assertRaises(lookup.InvalidQueryError):
            lookup.find_files(
                self.connection,
                now=NOW,
                stale_after_days=-1,
            )

    def test_parse_query_normalizes_values(self) -> None:
        query = lookup.parse_find_query(
            {
                "q": " report ",
                "extension": "PDF",
                "drive": "e:",
                "sort": "NAME",
                "order": "DESC",
                "page": "2",
                "page_size": "10",
                "duplicate_only": "on",
                "canonical_only": "0",
                "status": "",
            }
        )
        self.assertEqual(query.q, " report ")
        self.assertEqual(query.extension, ".pdf")
        self.assertEqual(query.drive, "E")
        self.assertEqual(query.sort, "name")
        self.assertEqual(query.order, "desc")
        self.assertEqual(query.page, 2)
        self.assertEqual(query.page_size, 10)
        self.assertTrue(query.duplicate_only)
        self.assertFalse(query.canonical_only)
        self.assertEqual(query.status, "active")


class SafetyFilteringTests(LookupTestCase):
    def test_protected_secret_and_missing_rows_are_never_returned(self) -> None:
        ok_id = self.add_file(r"E:\Archive\ok.txt")
        self.add_file(r"C:\Windows\System32\cmd.exe")
        self.add_file(r"E:\Archive\.env")
        self.add_file(r"E:\Archive\repo\.git\config")
        blocked_id = self.add_file(r"E:\Archive\blocked.txt")
        missing_id = self.add_file(
            r"E:\Archive\gone.txt", status="missing"
        )
        self.add_file(r"E:\Archive\old.log", status="quarantined")
        self.add_decision(blocked_id, verdict="review", status="blocked_by_guardrail")
        self.add_decision(missing_id, verdict="keep", status="applied")

        default = lookup.find_files(
            self.connection, {"page_size": 200}, now=NOW
        )
        self.assertEqual(
            [item["name"] for item in default["items"]],
            ["blocked.txt", "ok.txt"],
        )
        self.assertEqual(default["total"], 2)
        self.assertEqual({item["file_id"] for item in default["items"]},
                         {ok_id, blocked_id})

        protected_q = lookup.find_files(
            self.connection, {"q": "cmd.exe"}, now=NOW
        )
        self.assertEqual(protected_q["items"], [])
        self.assertEqual(protected_q["total"], 0)
        secret_q = lookup.find_files(
            self.connection, {"q": ".env"}, now=NOW
        )
        self.assertEqual(secret_q["items"], [])

        # `missing` is a real files.status value but is never returnable.
        missing = lookup.find_files(
            self.connection, {"status": "missing"}, now=NOW
        )
        self.assertEqual(missing["items"], [])
        self.assertEqual(missing["total"], 0)

        blocked = lookup.find_files(
            self.connection,
            {"decision_status": "blocked_by_guardrail"},
            now=NOW,
        )
        self.assertEqual(
            [item["name"] for item in blocked["items"]], ["blocked.txt"]
        )
        blocked_item = blocked["items"][0]
        self.assertEqual(blocked_item["status"], "active")
        self.assertEqual(
            blocked_item["decision"]["status"], "blocked_by_guardrail"
        )

        quarantined = lookup.find_files(
            self.connection, {"status": "quarantined"}, now=NOW
        )
        self.assertEqual(
            [item["name"] for item in quarantined["items"]], ["old.log"]
        )

    def test_blocked_by_guardrail_is_not_a_file_status_in_schema(self) -> None:
        self.add_file(r"E:\Archive\ok.txt")
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute(
                "INSERT INTO files ("
                "rel_path, abs_path, parent_dir, filename, ext, size_bytes, "
                "mtime_utc, ctime_utc, scan_run_id, status"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    r"E:\Archive\bad.txt",
                    r"E:\Archive\bad.txt",
                    r"E:\Archive",
                    "bad.txt",
                    ".txt",
                    1,
                    _iso(NOW),
                    _iso(NOW),
                    self.ensure_scan(),
                    "blocked_by_guardrail",
                ),
            )
        self.connection.rollback()


class ConfiguredPolicyAndRedactionTests(LookupTestCase):
    def test_configured_policy_excludes_matching_historical_rows(self) -> None:
        self.add_file(r"E:\Archive\CustomKeep\kept.txt")
        self.add_file(r"E:\Archive\DeniedPrefix\denied.txt")
        self.add_file(r"E:\Archive\notes\ok.txt")
        self.add_file(r"E:\Archive\notes\vault.custom-secret")
        policy = guardrails.GuardrailPolicy(
            extra_deny=(r"E:\Archive\DeniedPrefix",),
            extra_components=("CustomKeep",),
            extra_secret_patterns=("*.custom-secret",),
        )

        default = lookup.find_files(
            self.connection, {"page_size": 200}, now=NOW
        )
        self.assertEqual(
            sorted(item["name"] for item in default["items"]),
            ["denied.txt", "kept.txt", "ok.txt", "vault.custom-secret"],
        )
        self.assertEqual(default["total"], 4)

        empty_policy = lookup.find_files(
            self.connection,
            {"page_size": 200},
            now=NOW,
            policy=guardrails.GuardrailPolicy(),
        )
        self.assertEqual(
            sorted(item["name"] for item in empty_policy["items"]),
            ["denied.txt", "kept.txt", "ok.txt", "vault.custom-secret"],
        )

        filtered = lookup.find_files(
            self.connection,
            {"page_size": 200},
            now=NOW,
            policy=policy,
        )
        self.assertEqual(
            [item["name"] for item in filtered["items"]], ["ok.txt"]
        )
        self.assertEqual(filtered["total"], 1)
        self.assertEqual(filtered["total_pages"], 1)

    def test_output_and_error_redaction_preserves_contracts(self) -> None:
        file_id = self.add_file(
            r"E:\Archive\notes\api_key=placeholder-not-a-secret.txt",
            partial="p" * 64,
            full=None,
        )
        self.add_decision(
            file_id,
            verdict="keep",
            confidence=1.0,
            category="token=placeholder-not-a-secret",
            status="pending",
        )

        result = lookup.find_files(
            self.connection,
            {"q": "api_key=placeholder-not-a-secret"},
            now=NOW,
        )
        self.assertEqual(result["query"]["q"], "api_key=[REDACTED]")
        self.assertEqual(result["total"], 1)
        item = result["items"][0]
        self.assertEqual(item["name"], "api_key=[REDACTED]")
        self.assertEqual(item["path"], r"E:\Archive\notes\api_key=[REDACTED]")
        self.assertEqual(item["decision"]["category"], "token=[REDACTED]")
        self.assertIsNone(item["hashes"]["full"])
        self.assertEqual(item["hashes"]["partial"], "p" * 64)
        self.assertEqual(result["freshness"]["state"], "current")
        self.assertEqual(
            set(result["freshness"]),
            {
                "state",
                "is_current",
                "is_stale",
                "stale_after_days",
                "latest_completed_scan",
                "latest_completed_scan_at",
                "active_file_count",
                "active_bytes",
                "active_physical_file_count",
                "active_physical_bytes",
            },
        )
        self.assertNotIn("placeholder-not-a-secret", json.dumps(result))

        query_echo = lookup.find_files(
            self.connection,
            {"q": "Bearer placeholder-token-1234"},
            now=NOW,
        )
        self.assertEqual(query_echo["query"]["q"], "Bearer [REDACTED]")
        self.assertNotIn("placeholder-token-1234", json.dumps(query_echo))
        self.assertEqual(query_echo["freshness"]["state"], "current")

        with self.assertRaises(lookup.InvalidQueryError) as raised:
            lookup.find_files(
                self.connection,
                {"Bearer placeholder-token-1234": "1"},
                now=NOW,
            )
        self.assertEqual(raised.exception.param, "Bearer [REDACTED]")
        self.assertNotIn("placeholder-token-1234", str(raised.exception))
        with self.assertRaises(lookup.InvalidQueryError) as valid:
            lookup.find_files(self.connection, {"bogus": "1"}, now=NOW)
        self.assertEqual(valid.exception.param, "bogus")
        self.assertEqual(
            valid.exception.message, "unknown query parameter(s): bogus"
        )

    def test_readonly_connection_with_policy_and_redaction_stays_zero_write(
        self,
    ) -> None:
        self.add_file(r"E:\Archive\CustomKeep\kept.txt")
        self.add_file(r"E:\Archive\notes\ok.txt", partial="p" * 64)
        self.add_file(r"E:\Archive\notes\api_key=placeholder-not-a-secret.txt")
        self.connection.commit()
        self.connection.close()
        before_bytes = self.db_path.read_bytes()

        policy = guardrails.GuardrailPolicy(extra_components=("CustomKeep",))
        readonly = schema.connect_readonly_database(self.db_path)
        try:
            before_changes = readonly.total_changes
            result = lookup.find_files(
                readonly,
                {"q": "api_key=placeholder-not-a-secret"},
                now=NOW,
                policy=policy,
            )
            self.assertEqual(
                [item["name"] for item in result["items"]],
                ["api_key=[REDACTED]"],
            )
            all_rows = lookup.find_files(
                readonly, {"page_size": 200}, now=NOW, policy=policy
            )
            self.assertEqual(
                sorted(item["name"] for item in all_rows["items"]),
                ["api_key=[REDACTED]", "ok.txt"],
            )
            self.assertEqual(readonly.total_changes, before_changes)
        finally:
            readonly.close()

        self.assertEqual(self.db_path.read_bytes(), before_bytes)


class B42HardeningAndRedactionTests(LookupTestCase):
    def test_dotted_filename_extension_and_query_echoes_are_redacted(
        self,
    ) -> None:
        secret = "placeholder-not-a-secret"
        self.add_file(
            rf"E:\Archive\notes\report.api_key={secret}.txt",
            partial="p" * 64,
            full=None,
        )
        result = lookup.find_files(
            self.connection,
            {"q": f"report.api_key={secret}"},
            now=NOW,
        )
        self.assertEqual(result["query"]["q"], "report.api_key=[REDACTED]")
        self.assertEqual(result["items"][0]["name"], "report.api_key=[REDACTED]")
        self.assertEqual(
            result["items"][0]["path"],
            r"E:\Archive\notes\report.api_key=[REDACTED]",
        )
        self.assertNotIn(secret, json.dumps(result))

        extension = lookup.find_files(
            self.connection,
            {"extension": f".token={secret}"},
            now=NOW,
        )
        self.assertEqual(
            extension["query"]["extension"], ".token=[REDACTED]"
        )
        self.assertNotIn(secret, json.dumps(extension))

        encoded = lookup.find_files(
            self.connection,
            {"q": f"api_key%3D{secret}"},
            now=NOW,
        )
        self.assertEqual(encoded["query"]["q"], "api_key%3D[REDACTED]")
        self.assertNotIn(secret, json.dumps(encoded))

    def test_payload_redacts_db_keys_and_preserves_aggregate_counts(
        self,
    ) -> None:
        payload = {
            "by_category": {
                "token=placeholder-one": 2,
                "token=placeholder-two": 3,
                "docs": 1,
            },
            "items": [
                {
                    "batch_id": "report-custom-2026",
                    "path": r"E:\Archive\api_key=placeholder-one.txt",
                },
                {
                    "batch_id": "report.sk-1234567890",
                    "quarantine_batch_id": "batch-custom-2026",
                },
            ],
        }
        redacted = lookup.redact_payload(payload)
        self.assertEqual(
            redacted["by_category"],
            {"token=[REDACTED]": 5, "docs": 1},
        )
        self.assertEqual(sum(redacted["by_category"].values()), 6)
        serialized = json.dumps(redacted)
        self.assertNotIn("placeholder-one", serialized)
        self.assertNotIn("placeholder-two", serialized)
        self.assertEqual(
            redacted["items"][0]["batch_id"], "report-custom-2026"
        )
        self.assertEqual(
            redacted["items"][0]["path"], r"E:\Archive\api_key=[REDACTED]"
        )
        self.assertEqual(
            redacted["items"][1]["batch_id"], "report.[REDACTED]"
        )
        self.assertEqual(
            redacted["items"][1]["quarantine_batch_id"], "batch-custom-2026"
        )
        self.assertNotIn("sk-1234567890", json.dumps(redacted))

    def test_oversized_numeric_date_and_blank_thresholds_validate(
        self,
    ) -> None:
        self.add_file(r"E:\Archive\ok.txt")
        cases: list[tuple[dict[str, Any], str]] = [
            ({"page": 10**30}, "page"),
            ({"page": "9" * 6000}, "page"),
            ({"min_size": 10**30}, "min_size"),
            ({"max_size": "9" * 100}, "max_size"),
            ({"min_age_days": 10**400}, "min_age_days"),
            ({"max_age_days": 1e12}, "max_age_days"),
            ({"stale_days": 1e12}, "stale_days"),
        ]
        for params, expected_param in cases:
            with self.subTest(params=params):
                with self.assertRaises(lookup.InvalidQueryError) as raised:
                    lookup.find_files(self.connection, params, now=NOW)
                self.assertEqual(raised.exception.param, expected_param)

        with self.assertRaises(lookup.InvalidQueryError) as blank:
            lookup.find_files(
                self.connection, {"q": "ok"}, now=NOW, stale_after_days=""
            )
        self.assertEqual(blank.exception.param, "stale_after_days")
        with self.assertRaises(lookup.InvalidQueryError) as blank_direct:
            lookup.inventory_freshness(
                self.connection, now=NOW, stale_after_days="   "
            )
        self.assertEqual(blank_direct.exception.param, "stale_after_days")

        with self.assertRaises(lookup.InvalidQueryError) as overflow:
            lookup.find_files(
                self.connection,
                {"max_age_days": 365_000},
                now=datetime(1, 1, 2, tzinfo=timezone.utc),
            )
        self.assertEqual(overflow.exception.param, "max_age_days")

    def test_future_scan_clock_skew_and_implausible_future(self) -> None:
        skew_run = self.add_scan(
            started=NOW + timedelta(seconds=60),
            finished=NOW + timedelta(seconds=60),
        )
        self.add_file(r"E:\Archive\skew.txt", scan_run_id=skew_run)
        skew = lookup.inventory_freshness(self.connection, now=NOW)
        self.assertEqual(skew["state"], "current")
        self.assertTrue(skew["is_current"])

        self.clear_inventory()
        future_run = self.add_scan(
            started=NOW + timedelta(days=3),
            finished=NOW + timedelta(days=3),
        )
        self.add_file(r"E:\Archive\future.txt", scan_run_id=future_run)
        future = lookup.inventory_freshness(self.connection, now=NOW)
        self.assertEqual(future["state"], "stale")
        self.assertTrue(future["is_stale"])
        self.assertFalse(future["is_current"])

    def test_physical_bytes_deduplicate_shared_inodes(self) -> None:
        self.add_file(
            r"E:\Archive\hardlink-a.bin", size=500, inode_id="1:100"
        )
        self.add_file(
            r"E:\Archive\hardlink-b.bin", size=500, inode_id="1:100"
        )
        self.add_file(r"E:\Archive\unique.bin", size=200, inode_id="1:200")
        self.add_file(r"E:\Archive\no-inode.bin", size=50)
        fresh = lookup.inventory_freshness(self.connection, now=NOW)
        self.assertEqual(fresh["active_file_count"], 4)
        self.assertEqual(fresh["active_bytes"], 1250)
        self.assertEqual(fresh["active_physical_file_count"], 3)
        self.assertEqual(fresh["active_physical_bytes"], 750)

    def test_encoded_bearer_and_control_characters_are_sanitized(self) -> None:
        secret = "placeholder-token-1234"
        self.assertEqual(
            lookup.redact_text(f"Bearer+{secret}"),
            "Bearer+[REDACTED]",
        )
        self.assertEqual(
            lookup.redact_text(f"Bearer\x00{secret}"),
            "Bearer [REDACTED]",
        )
        sanitized = lookup.redact_text(
            f"line1\r\napi_key=placeholder-not-a-secret\x7fline2"
        )
        self.assertEqual(
            sanitized, "line1 api_key=[REDACTED] line2"
        )
        self.assertNotIn("\r", sanitized)
        self.assertNotIn("\n", sanitized)
        self.assertNotIn("\x7f", sanitized)
        self.assertNotIn("placeholder-not-a-secret", sanitized)

    def test_credential_shaped_batch_ids_are_redacted_in_payloads(
        self,
    ) -> None:
        payload = {
            "batch_id": "report.sk-1234567890",
            "items": [
                {"batch_id": "sk-1234567890"},
                {"batch_id": "batch-2026.12.23"},
            ],
        }
        redacted = lookup.redact_payload(payload)
        self.assertEqual(redacted["batch_id"], "report.[REDACTED]")
        self.assertEqual(redacted["items"][0]["batch_id"], "[REDACTED]")
        self.assertEqual(
            redacted["items"][1]["batch_id"], "batch-2026.12.23"
        )
        self.assertNotIn("sk-1234567890", json.dumps(redacted))


class FreshnessTests(LookupTestCase):
    def test_no_scan_state(self) -> None:
        empty = lookup.inventory_freshness(self.connection, now=NOW)
        self.assertEqual(empty["state"], "no-scan")
        self.assertFalse(empty["is_current"])
        self.assertFalse(empty["is_stale"])
        self.assertIsNone(empty["latest_completed_scan"])
        self.assertIsNone(empty["latest_completed_scan_at"])
        self.assertEqual(empty["active_file_count"], 0)
        self.assertEqual(empty["active_bytes"], 0)

        result = lookup.find_files(self.connection, now=NOW)
        self.assertEqual(result["items"], [])
        self.assertEqual(result["total"], 0)
        self.assertEqual(result["freshness"]["state"], "no-scan")

    def test_running_or_failed_scans_do_not_count_as_completed(self) -> None:
        running_id = self.add_scan(status="running")
        self.add_scan(status="failed")
        self.add_file(r"E:\Archive\ok.txt", scan_run_id=running_id)
        state = lookup.inventory_freshness(self.connection, now=NOW)
        self.assertEqual(state["state"], "no-scan")
        self.assertEqual(state["active_file_count"], 1)

    def test_empty_state(self) -> None:
        run_id = self.add_scan(started=NOW)
        self.add_file(
            r"E:\Archive\old.log", status="quarantined", scan_run_id=run_id
        )
        state = lookup.inventory_freshness(self.connection, now=NOW)
        self.assertEqual(state["state"], "empty")
        self.assertFalse(state["is_current"])
        self.assertEqual(state["active_file_count"], 0)
        self.assertEqual(state["active_bytes"], 0)

    def test_current_state_and_counts(self) -> None:
        finished = NOW - timedelta(days=1)
        run_id = self.add_scan(started=finished, finished=finished)
        self.add_file(r"E:\Archive\a.txt", size=120, scan_run_id=run_id)
        self.add_file(r"E:\Archive\b.txt", size=80, scan_run_id=run_id)
        state = lookup.inventory_freshness(self.connection, now=NOW)
        self.assertEqual(state["state"], "current")
        self.assertTrue(state["is_current"])
        self.assertFalse(state["is_stale"])
        self.assertEqual(state["latest_completed_scan"]["run_id"], run_id)
        self.assertEqual(state["latest_completed_scan_at"], _iso(finished))
        self.assertEqual(state["active_file_count"], 2)
        self.assertEqual(state["active_bytes"], 200)

        result = lookup.find_files(self.connection, {"q": "a"}, now=NOW)
        self.assertEqual(result["freshness"], state)

    def test_stale_state_threshold_and_latest_completed_selection(self) -> None:
        old_finished = NOW - timedelta(days=10)
        old_run = self.add_scan(started=old_finished, finished=old_finished)
        self.add_scan(
            started=NOW - timedelta(hours=2),
            finished=NOW - timedelta(hours=1),
            status="failed",
        )
        self.add_scan(status="running")
        self.add_file(r"E:\Archive\old.txt", scan_run_id=old_run)

        state = lookup.inventory_freshness(self.connection, now=NOW)
        self.assertEqual(state["state"], "stale")
        self.assertFalse(state["is_current"])
        self.assertTrue(state["is_stale"])
        self.assertEqual(state["latest_completed_scan"]["run_id"], old_run)
        self.assertEqual(
            state["latest_completed_scan_at"], _iso(old_finished)
        )

        relaxed = lookup.inventory_freshness(
            self.connection, now=NOW, stale_after_days=30
        )
        self.assertEqual(relaxed["state"], "current")
        self.assertEqual(relaxed["stale_after_days"], 30.0)

        stale_result = lookup.find_files(
            self.connection, now=NOW, stale_after_days=7
        )
        self.assertEqual(stale_result["freshness"]["state"], "stale")

    def test_finished_at_fallback_and_invalid_timestamp_are_stale(self) -> None:
        started = NOW - timedelta(days=1)
        run_id = self.add_scan(started=started, finished=None)
        self.add_file(r"E:\Archive\a.txt", scan_run_id=run_id)
        fallback = lookup.inventory_freshness(self.connection, now=NOW)
        self.assertEqual(fallback["state"], "current")
        self.assertEqual(fallback["latest_completed_scan_at"], _iso(started))

        self.clear_inventory()
        invalid_run = self.add_scan(
            started="not-a-timestamp", finished="not-a-timestamp"
        )
        self.add_file(r"E:\Archive\b.txt", scan_run_id=invalid_run)
        invalid = lookup.inventory_freshness(self.connection, now=NOW)
        self.assertEqual(invalid["state"], "stale")
        self.assertTrue(invalid["is_stale"])


class ZeroWriteAndSchemaTests(LookupTestCase):
    def test_readonly_connection_runs_queries_with_no_writes(self) -> None:
        self.add_scan(started=NOW)
        self.add_file(
            r"E:\Archive\docs\report.pdf", size=100, full=None, partial="p" * 64
        )
        self.add_file(r"E:\Archive\docs\notes.txt", size=20)
        self.connection.commit()

        before_changes = self.connection.total_changes
        before_version = self.connection.execute(
            "PRAGMA data_version"
        ).fetchone()[0]
        result = lookup.find_files(
            self.connection, {"q": "report"}, now=NOW
        )
        freshness = lookup.inventory_freshness(self.connection, now=NOW)
        self.assertEqual(len(result["items"]), 1)
        self.assertEqual(freshness["state"], "current")
        self.assertEqual(self.connection.total_changes, before_changes)
        self.assertEqual(
            self.connection.execute("PRAGMA data_version").fetchone()[0],
            before_version,
        )

        self.connection.close()
        before_bytes = self.db_path.read_bytes()
        before_hash = hashlib.sha256(before_bytes).hexdigest()
        before_size = self.db_path.stat().st_size

        readonly = schema.connect_readonly_database(self.db_path)
        try:
            ro_result = lookup.find_files(readonly, {"q": "report"}, now=NOW)
            self.assertEqual(len(ro_result["items"]), 1)
            self.assertEqual(
                ro_result["items"][0]["hashes"]["partial"], "p" * 64
            )
            self.assertIsNone(ro_result["items"][0]["hashes"]["full"])
            self.assertEqual(
                lookup.inventory_freshness(readonly, now=NOW)["state"],
                "current",
            )
            with self.assertRaises(sqlite3.OperationalError):
                readonly.execute(
                    "UPDATE files SET status = 'missing' WHERE file_id = 1"
                )
        finally:
            readonly.close()

        after_bytes = self.db_path.read_bytes()
        self.assertEqual(hashlib.sha256(after_bytes).hexdigest(), before_hash)
        self.assertEqual(self.db_path.stat().st_size, before_size)

    def test_lookup_indexes_exist_and_initialization_is_idempotent(self) -> None:
        schema.initialize_schema(self.connection)
        schema.initialize_schema(self.connection)
        schema.verify_schema(self.connection)
        listed = {
            str(row["name"])
            for row in self.connection.execute("PRAGMA index_list('files')")
        }
        expected = {
            "idx_files_status",
            "idx_files_size_bytes",
            "idx_files_filename",
            "idx_files_ext",
            "idx_files_mtime_utc",
            "idx_files_drive_letter",
            "idx_files_drive_label",
        }
        self.assertTrue(expected <= listed, expected - listed)

    def test_empty_database_query_does_not_crash(self) -> None:
        result = lookup.find_files(
            self.connection,
            {"q": "anything", "min_age_days": 5},
            now=NOW,
        )
        self.assertEqual(result["items"], [])
        self.assertEqual(result["total"], 0)
        self.assertEqual(result["total_pages"], 0)
        self.assertEqual(result["freshness"]["state"], "no-scan")


if __name__ == "__main__":
    unittest.main()

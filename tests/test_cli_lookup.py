"""Slice B2 tests: read-only CLI ``find`` subcommand over synthetic SQLite.

All fixtures are synthetic rows in temp SQLite databases; no real volume is
scanned and no user file is opened.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import stat
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import triage_cli as cli
from tests import test_lookup as lookup_tests


class CliFindTestCase(lookup_tests.LookupTestCase):
    def run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def run_find(
        self, *args: str, db_path: Path | None = None
    ) -> tuple[int, str, str]:
        database = self.db_path if db_path is None else db_path
        return self.run_cli(["find", "--db", str(database), *args])

    def run_find_ok(self, *args: str) -> dict:
        code, stdout, stderr = self.run_find(*args)
        self.assertEqual(code, 0, stderr)
        self.assertTrue(stdout.strip())
        return json.loads(stdout)

    def seed_current(self) -> tuple[dict[str, int], datetime]:
        self.clear_inventory()
        now = datetime.now(timezone.utc)
        scan_time = now - timedelta(days=2)
        self.run_id = self.add_scan(started=scan_time, finished=scan_time)
        ids: dict[str, int] = {}
        ids["report"] = self.add_file(
            r"E:\Archive\docs\report.pdf",
            size=1000,
            mtime=now - timedelta(days=2),
            partial="a" * 64,
            full=None,
        )
        ids["summary"] = self.add_file(
            r"E:\Archive\docs\summary.txt",
            size=500,
            mtime=now - timedelta(days=10),
        )
        ids["photo"] = self.add_file(
            r"D:\Archive\media\photo.JPG",
            size=2000,
            mtime=now - timedelta(days=1),
        )
        ids["empty"] = self.add_file(
            r"E:\Archive\misc\empty.bin",
            size=0,
            mtime=now - timedelta(days=30),
            partial="b" * 64,
            full="c" * 64,
        )
        ids["quarantined"] = self.add_file(
            r"E:\Archive\misc\old.log",
            size=300,
            mtime=now,
            status="quarantined",
        )
        ids["missing"] = self.add_file(
            r"E:\Archive\gone.txt",
            size=10,
            mtime=now,
            status="missing",
        )
        ids["protected"] = self.add_file(
            r"C:\Windows\System32\cmd.exe", size=10, mtime=now
        )
        ids["secret"] = self.add_file(r"E:\Archive\.env", size=10, mtime=now)
        ids["blocked"] = self.add_file(
            r"E:\Archive\blocked.txt", size=50, mtime=now
        )
        self.add_decision(
            ids["blocked"],
            verdict="review",
            confidence=0.4,
            category=None,
            status="blocked_by_guardrail",
        )
        return ids, now


class CliJsonAndSafetyTests(CliFindTestCase):
    def test_default_find_returns_stable_json_and_excludes_unsafe_rows(self) -> None:
        self.seed_current()

        payload = self.run_find_ok()

        self.assertEqual(
            set(payload),
            {"query", "freshness", "items", "total", "page", "page_size", "total_pages"},
        )
        self.assertEqual(payload["freshness"]["state"], "current")
        self.assertTrue(payload["freshness"]["is_current"])
        self.assertFalse(payload["freshness"]["is_stale"])
        self.assertEqual(payload["query"]["status"], "active")
        self.assertEqual(payload["query"]["sort"], "path")
        self.assertEqual(payload["query"]["order"], "asc")
        self.assertEqual(payload["page"], 1)
        self.assertEqual(payload["page_size"], 50)
        self.assertEqual(payload["total"], 5)
        self.assertEqual(payload["total_pages"], 1)
        names = [item["name"] for item in payload["items"]]
        self.assertEqual(
            names,
            [
                "photo.JPG",
                "blocked.txt",
                "report.pdf",
                "summary.txt",
                "empty.bin",
            ],
        )
        self.assertNotIn("cmd.exe", names)
        self.assertNotIn(".env", names)
        self.assertNotIn("gone.txt", names)
        self.assertNotIn("old.log", names)

        report = next(
            item for item in payload["items"] if item["name"] == "report.pdf"
        )
        self.assertEqual(report["path"], r"E:\Archive\docs\report.pdf")
        self.assertEqual(report["size_bytes"], 1000)
        self.assertEqual(report["hashes"]["partial"], "a" * 64)
        self.assertIsNone(report["hashes"]["full"])
        self.assertNotIn("snippet", report)
        blocked = next(
            item for item in payload["items"] if item["name"] == "blocked.txt"
        )
        self.assertEqual(blocked["status"], "active")
        self.assertEqual(
            blocked["decision"]["status"], "blocked_by_guardrail"
        )

        blocked_only = self.run_find_ok(
            "--decision-status", "blocked_by_guardrail"
        )
        self.assertEqual(
            [item["name"] for item in blocked_only["items"]],
            ["blocked.txt"],
        )
        missing = self.run_find_ok("--status", "missing")
        self.assertEqual(missing["items"], [])
        self.assertEqual(missing["total"], 0)
        quarantined = self.run_find_ok("--status", "quarantined")
        self.assertEqual(
            [item["name"] for item in quarantined["items"]], ["old.log"]
        )


class CliFilterAndPaginationTests(CliFindTestCase):
    def test_filters_sort_order_age_and_pagination(self) -> None:
        self.seed_current()

        report = self.run_find_ok("--q", "report")
        self.assertEqual([item["name"] for item in report["items"]], ["report.pdf"])

        pdf = self.run_find_ok("--extension", "PDF")
        self.assertEqual([item["name"] for item in pdf["items"]], ["report.pdf"])
        self.assertEqual(pdf["query"]["extension"], ".pdf")

        sized = self.run_find_ok(
            "--min-size", "1000", "--max-size", "2000",
            "--sort", "size", "--order", "desc",
        )
        self.assertEqual(
            [item["name"] for item in sized["items"]],
            ["photo.JPG", "report.pdf"],
        )

        aged = self.run_find_ok("--min-age-days", "5")
        self.assertEqual(
            [item["name"] for item in aged["items"]],
            ["summary.txt", "empty.bin"],
        )
        fresh = self.run_find_ok("--max-age-days", "5")
        self.assertEqual(
            [item["name"] for item in fresh["items"]],
            ["photo.JPG", "blocked.txt", "report.pdf"],
        )
        stale_days = self.run_find_ok("--stale-days", "5")
        self.assertEqual(
            [item["name"] for item in stale_days["items"]],
            ["summary.txt", "empty.bin"],
        )

        page = self.run_find_ok(
            "--sort", "name", "--order", "asc",
            "--page", "2", "--page-size", "2",
        )
        self.assertEqual(page["total"], 5)
        self.assertEqual(page["page"], 2)
        self.assertEqual(page["page_size"], 2)
        self.assertEqual(page["total_pages"], 3)
        self.assertEqual(
            [item["name"] for item in page["items"]],
            ["photo.JPG", "report.pdf"],
        )

        current = self.run_find_ok("--stale-after-days", "7")
        self.assertEqual(current["freshness"]["state"], "current")
        stale = self.run_find_ok("--stale-after-days", "1")
        self.assertEqual(stale["freshness"]["state"], "stale")
        self.assertTrue(stale["freshness"]["is_stale"])
        self.assertEqual(stale["freshness"]["stale_after_days"], 1.0)

    def test_decision_and_duplicate_filters_via_cli(self) -> None:
        self.clear_inventory()
        now = datetime.now(timezone.utc)
        self.run_id = self.add_scan(started=now, finished=now)
        dup_hash = "d" * 64
        group_id = self.add_group(dup_hash, size=100, file_count=2)
        canonical = self.add_file(
            r"E:\Archive\dup\canonical.txt",
            size=100,
            mtime=now,
            full=dup_hash,
        )
        copy = self.add_file(
            r"E:\Archive\dup\copy.txt",
            size=100,
            mtime=now,
            full=dup_hash,
        )
        self.add_file(r"E:\Archive\dup\unique.txt", size=100, mtime=now)
        blocked = self.add_file(
            r"E:\Archive\dup\blocked.txt", size=100, mtime=now
        )
        self.add_decision(
            canonical,
            verdict="keep",
            confidence=1.0,
            category="docs",
            status="pending",
            group_id=group_id,
        )
        self.add_decision(
            copy,
            verdict="quarantine",
            confidence=0.95,
            category="docs",
            status="pending",
            group_id=group_id,
        )
        self.add_decision(
            blocked,
            verdict="review",
            confidence=0.5,
            category=None,
            status="blocked_by_guardrail",
        )

        duplicates = self.run_find_ok("--duplicate-only")
        self.assertEqual(
            [item["name"] for item in duplicates["items"]],
            ["canonical.txt", "copy.txt"],
        )
        canonical_only = self.run_find_ok("--canonical-only")
        self.assertEqual(
            [item["name"] for item in canonical_only["items"]],
            ["canonical.txt"],
        )
        quarantined = self.run_find_ok("--verdict", "quarantine")
        self.assertEqual(
            [item["name"] for item in quarantined["items"]], ["copy.txt"]
        )
        uncategorized = self.run_find_ok("--category", "uncategorized")
        self.assertEqual(
            [item["name"] for item in uncategorized["items"]], ["blocked.txt"]
        )
        confined = self.run_find_ok("--min-confidence", "0.9")
        self.assertEqual(
            [item["name"] for item in confined["items"]],
            ["canonical.txt", "copy.txt"],
        )
        blocked_only = self.run_find_ok(
            "--decision-status", "blocked_by_guardrail"
        )
        self.assertEqual(
            [item["name"] for item in blocked_only["items"]],
            ["blocked.txt"],
        )
        self.assertEqual(blocked_only["items"][0]["status"], "active")

    def test_all_query_flags_are_wired_and_echoed(self) -> None:
        self.seed_current()

        payload = self.run_find_ok(
            "--q", "report",
            "--extension", "PDF",
            "--min-size", "10",
            "--max-size", "5000",
            "--min-age-days", "1",
            "--max-age-days", "30",
            "--stale-days", "0.5",
            "--drive", "e:",
            "--status", "active",
            "--verdict", "review",
            "--category", "docs",
            "--decision-status", "pending",
            "--min-confidence", "0.1",
            "--max-confidence", "0.9",
            "--duplicate-only",
            "--canonical-only",
            "--sort", "name",
            "--order", "desc",
            "--page", "2",
            "--page-size", "5",
            "--stale-after-days", "3",
        )

        self.assertEqual(
            payload["query"],
            {
                "q": "report",
                "extension": ".pdf",
                "min_size": 10,
                "max_size": 5000,
                "min_age_days": 1.0,
                "max_age_days": 30.0,
                "stale_days": 0.5,
                "drive": "E",
                "status": "active",
                "verdict": "review",
                "category": "docs",
                "decision_status": "pending",
                "min_confidence": 0.1,
                "max_confidence": 0.9,
                "duplicate_only": True,
                "canonical_only": True,
                "sort": "name",
                "order": "desc",
                "page": 2,
                "page_size": 5,
            },
        )
        self.assertEqual(payload["freshness"]["stale_after_days"], 3.0)


class CliErrorAndReadOnlyTests(CliFindTestCase):
    def test_missing_database_fails_cleanly_without_creating_it(self) -> None:
        missing_db = (
            Path(self._tmp.name) / "never-created-dir" / "missing.sqlite3"
        )
        code, stdout, stderr = self.run_find(db_path=missing_db)
        self.assertEqual(code, 1)
        self.assertEqual(stdout, "")
        self.assertIn("database not found", stderr.lower())
        self.assertFalse(missing_db.exists())
        self.assertFalse(missing_db.parent.exists())

    def test_invalid_query_and_flag_values_fail_cleanly(self) -> None:
        cases = [
            (["--page", "abc"], "page"),
            (["--page", "0"], "page"),
            (["--page-size", "201"], "page_size"),
            (["--page-size", "0"], "page_size"),
            (["--sort", "bogus"], "sort"),
            (["--order", "up"], "order"),
            (["--min-confidence", "2"], "min_confidence"),
            (["--min-confidence", "nan"], "min_confidence"),
            (["--min-size", "-1"], "min_size"),
            (["--min-size", "100", "--max-size", "50"], "min_size"),
            (["--stale-after-days", "nope"], "stale_after_days"),
            (["--stale-after-days", "-1"], "stale_after_days"),
            (["--status", "blocked_by_guardrail"], "status"),
            (["--decision-status", "bogus"], "decision_status"),
            (["--extension", "bad ext"], "extension"),
            (["--drive", "??"], "drive"),
        ]
        for args, expected_param in cases:
            with self.subTest(args=args):
                code, stdout, stderr = self.run_find(*args)
                self.assertEqual(code, 1)
                self.assertEqual(stdout, "")
                self.assertIn(f"error: {expected_param}:", stderr)
                self.assertNotIn("Traceback", stderr)

    def test_empty_and_no_scan_databases_return_envelopes(self) -> None:
        payload = self.run_find_ok()
        self.assertEqual(payload["items"], [])
        self.assertEqual(payload["total"], 0)
        self.assertEqual(payload["total_pages"], 0)
        self.assertEqual(payload["freshness"]["state"], "no-scan")
        self.assertFalse(payload["freshness"]["is_current"])
        self.assertFalse(payload["freshness"]["is_stale"])
        self.assertIsNone(payload["freshness"]["latest_completed_scan"])

        now = datetime.now(timezone.utc)
        self.add_scan(started=now, finished=now)
        empty = self.run_find_ok()
        self.assertEqual(empty["items"], [])
        self.assertEqual(empty["total"], 0)
        self.assertEqual(empty["freshness"]["state"], "empty")
        self.assertEqual(empty["freshness"]["active_file_count"], 0)
        self.assertEqual(empty["freshness"]["active_bytes"], 0)
        self.assertIsNotNone(empty["freshness"]["latest_completed_scan"])

    def test_read_only_database_file_serves_find_without_mutating_db(self) -> None:
        self.seed_current()
        self.connection.commit()
        self.connection.close()

        before_bytes = self.db_path.read_bytes()
        before_hash = hashlib.sha256(before_bytes).hexdigest()
        before_size = self.db_path.stat().st_size
        original_mode = self.db_path.stat().st_mode
        try:
            os.chmod(self.db_path, stat.S_IREAD)
            code, stdout, stderr = self.run_find("--q", "report")
        finally:
            os.chmod(self.db_path, original_mode)

        self.assertEqual(code, 0, stderr)
        payload = json.loads(stdout)
        self.assertEqual(
            [item["name"] for item in payload["items"]], ["report.pdf"]
        )
        self.assertEqual(payload["freshness"]["state"], "current")

        after_bytes = self.db_path.read_bytes()
        self.assertEqual(hashlib.sha256(after_bytes).hexdigest(), before_hash)
        self.assertEqual(after_bytes, before_bytes)
        self.assertEqual(self.db_path.stat().st_size, before_size)
        allowed = {
            self.db_path.name,
            f"{self.db_path.name}-wal",
            f"{self.db_path.name}-shm",
        }
        extras = {path.name for path in self.db_path.parent.iterdir()} - allowed
        self.assertEqual(extras, set())


class CliPolicyAndRedactionTests(CliFindTestCase):
    def write_custom_config(self) -> Path:
        config = json.loads(cli.DEFAULT_CONFIG.read_text(encoding="utf-8"))
        config["scan"]["extra_deny"] = [r"E:\Archive\CustomKeep"]
        config["deny_list"]["secret_files"] = [
            *config["deny_list"]["secret_files"],
            "*.custom-secret",
        ]
        path = Path(self._tmp.name) / "custom-triage.config.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        return path

    def test_configured_policy_excludes_matching_rows(self) -> None:
        self.seed_current()
        self.add_file(r"E:\Archive\CustomKeep\kept.txt")
        self.add_file(r"E:\Archive\notes\vault.custom-secret")
        self.add_file(r"E:\Archive\notes\kept-visible.txt")

        baseline = self.run_find_ok("--page-size", "200")
        baseline_names = [item["name"] for item in baseline["items"]]
        self.assertIn("kept.txt", baseline_names)
        self.assertIn("vault.custom-secret", baseline_names)
        self.assertIn("kept-visible.txt", baseline_names)

        config_path = self.write_custom_config()
        code, stdout, stderr = self.run_cli(
            [
                "find",
                "--config",
                str(config_path),
                "--db",
                str(self.db_path),
                "--page-size",
                "200",
            ]
        )
        self.assertEqual(code, 0, stderr)
        filtered = json.loads(stdout)
        filtered_names = [item["name"] for item in filtered["items"]]
        self.assertNotIn("kept.txt", filtered_names)
        self.assertNotIn("vault.custom-secret", filtered_names)
        self.assertIn("kept-visible.txt", filtered_names)
        self.assertIn("report.pdf", filtered_names)

    def test_find_output_and_error_redaction(self) -> None:
        self.seed_current()
        file_id = self.add_file(
            r"E:\Archive\notes\api_key=placeholder-not-a-secret.txt"
        )
        self.add_decision(
            file_id,
            verdict="keep",
            confidence=1.0,
            category="token=placeholder-not-a-secret",
            status="pending",
        )

        code, stdout, stderr = self.run_find(
            "--q", "api_key=placeholder-not-a-secret"
        )
        self.assertEqual(code, 0, stderr)
        self.assertNotIn("placeholder-not-a-secret", stdout)
        payload = json.loads(stdout)
        self.assertEqual(payload["query"]["q"], "api_key=[REDACTED]")
        self.assertEqual(len(payload["items"]), 1)
        item = payload["items"][0]
        self.assertEqual(item["name"], "api_key=[REDACTED]")
        self.assertEqual(item["path"], r"E:\Archive\notes\api_key=[REDACTED]")
        self.assertEqual(item["decision"]["category"], "token=[REDACTED]")
        self.assertIsNone(item["hashes"]["full"])
        self.assertEqual(payload["freshness"]["state"], "current")

        code, stdout, stderr = self.run_find(
            "--q", "Bearer placeholder-token-1234"
        )
        self.assertEqual(code, 0, stderr)
        self.assertNotIn("placeholder-token-1234", stdout)
        self.assertEqual(
            json.loads(stdout)["query"]["q"], "Bearer [REDACTED]"
        )

        code, stdout, stderr = self.run_find(
            "--q", "Bearer+placeholder-token-1234"
        )
        self.assertEqual(code, 0, stderr)
        self.assertNotIn("placeholder-token-1234", stdout)
        self.assertEqual(
            json.loads(stdout)["query"]["q"], "Bearer+[REDACTED]"
        )

        missing_db = (
            Path(self._tmp.name)
            / "api_key=placeholder-not-a-secret"
            / "missing.sqlite3"
        )
        code, stdout, stderr = self.run_find(db_path=missing_db)
        self.assertEqual(code, 1)
        self.assertEqual(stdout, "")
        self.assertIn("[REDACTED]", stderr)
        self.assertNotIn("placeholder-not-a-secret", stderr)
        self.assertFalse(missing_db.exists())
        self.assertFalse(missing_db.parent.exists())

    def test_argparse_diagnostics_redact_credentials(self) -> None:
        secret = "placeholder-not-a-secret"
        cases = [
            ["find", "--unknown-flag", f"token={secret}"],
            ["find", "--unknown-flag", f"foo.token={secret}"],
            ["execute", "--limit", f"token={secret}"],
            ["execute", "--limit", f"api_key%3D{secret}"],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    with self.assertRaises(SystemExit) as raised:
                        cli.main(argv)
                self.assertEqual(raised.exception.code, 2)
                text = stderr.getvalue()
                self.assertNotIn(secret, text)
                self.assertIn("[REDACTED]", text)

    def test_oversized_values_and_blank_threshold_match_contract(self) -> None:
        self.seed_current()
        cases = [
            (["--page", "9" * 100], "page"),
            (["--min-size", "9" * 100], "min_size"),
            (["--max-age-days", "1e12"], "max_age_days"),
            (["--stale-after-days", "1e12"], "stale_after_days"),
        ]
        for args, expected_param in cases:
            with self.subTest(args=args):
                code, stdout, stderr = self.run_find(*args)
                self.assertEqual(code, 1)
                self.assertEqual(stdout, "")
                self.assertIn(f"error: {expected_param}:", stderr)
                self.assertNotIn("Traceback", stderr)

        for blank in ("", "   ", "\t\n"):
            with self.subTest(stale_after_days=blank):
                payload = self.run_find_ok("--stale-after-days", blank)
                self.assertEqual(
                    payload["freshness"]["stale_after_days"],
                    cli.lookup.DEFAULT_STALE_AFTER_DAYS,
                )


if __name__ == "__main__":
    unittest.main()

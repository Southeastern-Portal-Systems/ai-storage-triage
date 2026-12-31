"""R2b: one platform resolver for the lookup, server and sidecar readers."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import tempfile
import unittest
from pathlib import Path

import triage_lookup as lookup
import triage_path_kind as path_kind
import triage_platform as platform
import triage_schema as schema
import triage_server as server
import triage_sidecar as sidecar

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_V4_PATH = REPO_ROOT / "tests" / "fixtures" / "schema_v4.sql"
_RUNTIME = REPO_ROOT / ".runtime" / "test-tmp"
TS = "2026-12-29T12:00:00.000000Z"
LATER = "2026-12-29T13:00:00.000000Z"
WINDOWS_SERIAL = "ABCD-1234"
POSIX_SERIAL = "12345678-1234-4234-8234-123456789abc"


def _name(path: str) -> str:
    return re.split(r"[\\/]", path)[-1]


def _insert_v5_run(
    connection: sqlite3.Connection,
    *,
    kind: object = None,
    roots: object = None,
    raw_roots: str | None = None,
    finished: str = TS,
) -> int:
    cursor = connection.execute(
        "INSERT INTO scan_runs "
        "(started_at, finished_at, roots_json, status, platform) "
        "VALUES (?, ?, ?, 'completed', ?)",
        (
            finished,
            finished,
            raw_roots if raw_roots is not None else json.dumps(roots or []),
            kind,
        ),
    )
    connection.commit()
    return int(cursor.lastrowid)


def _insert_v5_file(
    connection: sqlite3.Connection,
    run_id: int,
    abs_path: str,
    *,
    serial: str | None = None,
) -> int:
    name = _name(abs_path)
    cursor = connection.execute(
        "INSERT INTO files (drive_serial, rel_path, abs_path, path_key, "
        "rel_path_key, parent_dir, filename, ext, size_bytes, mtime_utc, "
        "ctime_utc, nlink, is_reparse, scan_run_id, status) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, '', 100, ?, ?, 1, 0, ?, 'active')",
        (serial, name, abs_path, abs_path, name, abs_path, name, TS, TS, run_id),
    )
    connection.commit()
    return int(cursor.lastrowid)


def _add_decision(connection: sqlite3.Connection, file_id: int) -> None:
    connection.execute(
        "INSERT INTO triage_decisions (file_id, verdict, confidence, category, "
        "reason, decision_source, status, created_at, updated_at) "
        "VALUES (?, 'review', 0.5, NULL, 'fixture', 'rule', 'pending', ?, ?)",
        (file_id, TS, TS),
    )
    connection.commit()


def _v4_connection(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(str(path))
    connection.row_factory = sqlite3.Row
    connection.executescript(SCHEMA_V4_PATH.read_text(encoding="utf-8"))
    connection.execute("PRAGMA user_version = 4")
    connection.commit()
    return connection


def _insert_v4_run(
    connection: sqlite3.Connection,
    *,
    roots: object = None,
    finished: str = TS,
) -> int:
    cursor = connection.execute(
        "INSERT INTO scan_runs (started_at, finished_at, roots_json, status) "
        "VALUES (?, ?, ?, 'completed')",
        (finished, finished, json.dumps(roots or [])),
    )
    connection.commit()
    return int(cursor.lastrowid)


def _insert_v4_file(
    connection: sqlite3.Connection,
    run_id: int,
    abs_path: str,
    *,
    serial: str | None = None,
) -> int:
    name = _name(abs_path)
    cursor = connection.execute(
        "INSERT INTO files (drive_serial, rel_path, abs_path, parent_dir, "
        "filename, ext, size_bytes, mtime_utc, ctime_utc, nlink, is_reparse, "
        "scan_run_id, status) "
        "VALUES (?, ?, ?, ?, ?, '', 100, ?, ?, 1, 0, ?, 'active')",
        (serial, name, abs_path, abs_path, name, TS, TS, run_id),
    )
    connection.commit()
    return int(cursor.lastrowid)


class _V5Case(unittest.TestCase):
    def setUp(self) -> None:
        _RUNTIME.mkdir(parents=True, exist_ok=True)
        self._tmp = tempfile.TemporaryDirectory(prefix="path-kind-", dir=_RUNTIME)
        self.addCleanup(self._tmp.cleanup)
        self.db_path = Path(self._tmp.name) / "triage.sqlite3"
        self.connection = schema.connect_database(self.db_path)
        self.addCleanup(self.connection.close)


class ClassifyPathKindTests(unittest.TestCase):
    def test_windows_spellings(self) -> None:
        for value in ("D:\\", "D:/", "d:\\x", "\\\\server", "\\\\server\\share"):
            with self.subTest(value=value):
                self.assertEqual(
                    path_kind.classify_path_kind(value),
                    platform.PLATFORM_WINDOWS,
                )

    def test_posix_spellings(self) -> None:
        for value in ("/", "/x", "/mnt/triage/report.pdf"):
            with self.subTest(value=value):
                self.assertEqual(
                    path_kind.classify_path_kind(value), platform.PLATFORM_POSIX
                )

    def test_double_forward_slash_gives_no_evidence(self) -> None:
        for value in ("//x", "//server/share", "///x"):
            with self.subTest(value=value):
                self.assertIsNone(path_kind.classify_path_kind(value))

    def test_ambiguous_or_empty_values(self) -> None:
        for value in (
            "",
            None,
            42,
            b"/x",
            "relative.txt",
            "C:",
            "\\server",
            # Unicode letters must not pass as a drive letter (``K`` KELVIN SIGN
            # lowercases to ``k`` but is not an ASCII drive letter).
            "\u212a:\\x",
            "\u0130:\\x",
        ):
            with self.subTest(value=value):
                self.assertIsNone(path_kind.classify_path_kind(value))


class RootsDeclarationTests(unittest.TestCase):
    def test_list_declares_one_kind(self) -> None:
        roots = json.dumps([{"path": "/mnt/x", "platform": "posix"}])
        self.assertEqual(
            path_kind.roots_declaration(roots, tolerant=False), "posix"
        )

    def test_single_dict_declares_one_kind(self) -> None:
        roots = json.dumps({"path": "D:\\", "platform": "windows"})
        self.assertEqual(
            path_kind.roots_declaration(roots, tolerant=False), "windows"
        )

    def test_no_declaration(self) -> None:
        for roots in (None, "", "[]", json.dumps([{"path": "D:\\"}])):
            with self.subTest(roots=roots):
                self.assertIsNone(
                    path_kind.roots_declaration(roots, tolerant=False)
                )

    def test_mixed_or_unknown_declaration_raises(self) -> None:
        cases = (
            json.dumps([{"platform": "posix"}, {"platform": "windows"}]),
            json.dumps([{"platform": "darwin"}]),
            "not json",
        )
        for roots in cases:
            with (
                self.subTest(roots=roots),
                self.assertRaises(path_kind.PlatformEvidenceError),
            ):
                path_kind.roots_declaration(roots, tolerant=False)

    def test_tolerant_declaration_ignores_bad_input(self) -> None:
        for roots in (
            json.dumps([{"platform": "posix"}, {"platform": "windows"}]),
            json.dumps([{"platform": "darwin"}]),
            "not json",
        ):
            with self.subTest(roots=roots):
                self.assertIsNone(
                    path_kind.roots_declaration(roots, tolerant=True)
                )

    def test_deeply_nested_json_is_a_controlled_error(self) -> None:
        deep = "[" * 50000 + "]" * 50000
        self.assertIsNone(path_kind.roots_declaration(deep, tolerant=True))
        with self.assertRaises(path_kind.PlatformEvidenceError):
            path_kind.roots_declaration(deep, tolerant=False)


class _QueryLog:
    """A connection proxy that records SQL and forwards everything else."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self._connection = connection
        self.sql: list[str] = []

    def execute(self, sql: str, params: object = ()) -> object:
        self.sql.append(sql)
        return self._connection.execute(sql, params)


class ResolveRunPlatformTests(_V5Case):
    def test_column_wins_and_skips_file_rows_without_conflict_check(self) -> None:
        run_id = _insert_v5_run(
            self.connection,
            kind="windows",
            roots=[{"path": "/mnt/x", "platform": "posix"}],
        )
        _insert_v5_file(self.connection, run_id, "/mnt/x/B.txt")
        logged = _QueryLog(self.connection)

        resolved = path_kind.resolve_run_platform(logged, run_id)

        self.assertEqual(
            (resolved.kind, resolved.source, resolved.conflict),
            ("windows", "column", True),
        )
        self.assertFalse(any("FROM files" in sql for sql in logged.sql))

    def test_conflict_with_paths_is_reported_only_when_checked(self) -> None:
        run_id = _insert_v5_run(self.connection, kind="windows")
        _insert_v5_file(self.connection, run_id, "/mnt/x/report.pdf")

        quiet = path_kind.resolve_run_platform(self.connection, run_id)
        checked = path_kind.resolve_run_platform(
            self.connection, run_id, check_conflict=True
        )

        self.assertFalse(quiet.conflict)
        self.assertTrue(checked.conflict)
        self.assertEqual(checked.kind, "windows")

    def test_unknown_or_empty_column_raises(self) -> None:
        # A database upgraded before R3a can still hold these values: its scan_runs column
        # had no CHECK and no platform trigger (roadmap §2.3.1, R3a).
        self.connection.execute("PRAGMA ignore_check_constraints = ON")
        for name in ("trg_scan_runs_platform_insert", "trg_scan_runs_platform_update"):
            self.connection.execute(f"DROP TRIGGER {name}")
        for value in ("darwin", ""):
            with self.subTest(value=value):
                run_id = _insert_v5_run(self.connection, kind=value or None)
                if value == "":
                    self.connection.execute(
                        "UPDATE scan_runs SET platform = '' WHERE run_id = ?",
                        (run_id,),
                    )
                    self.connection.commit()
                with self.assertRaises(path_kind.PlatformEvidenceError):
                    path_kind.resolve_run_platform(self.connection, run_id)
        self.connection.execute("PRAGMA ignore_check_constraints = OFF")

    def test_missing_column_declares_or_reads_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="path-kind-v4-", dir=_RUNTIME) as tmp:
            path = Path(tmp) / "v4.sqlite3"
            connection = _v4_connection(path)
            try:
                declared = _insert_v4_run(
                    connection, roots=[{"path": "/mnt/x", "platform": "posix"}]
                )
                _insert_v4_file(connection, declared, "/mnt/x/report.pdf")
                by_paths = _insert_v4_run(connection)
                _insert_v4_file(connection, by_paths, "D:\\report.pdf")

                self.assertEqual(
                    path_kind.resolve_run_platform(connection, declared),
                    path_kind.RunPlatform("posix", "roots_json", False),
                )
                self.assertEqual(
                    path_kind.resolve_run_platform(connection, by_paths),
                    path_kind.RunPlatform("windows", "paths", False),
                )
            finally:
                connection.close()

    def test_declaration_contradicting_paths_raises(self) -> None:
        with tempfile.TemporaryDirectory(prefix="path-kind-v4-", dir=_RUNTIME) as tmp:
            path = Path(tmp) / "v4.sqlite3"
            connection = _v4_connection(path)
            try:
                run_id = _insert_v4_run(
                    connection, roots=[{"path": "D:\\", "platform": "posix"}]
                )
                _insert_v4_file(connection, run_id, "D:\\report.pdf")
                with self.assertRaises(path_kind.PlatformEvidenceError):
                    path_kind.resolve_run_platform(connection, run_id)
            finally:
                connection.close()

    def test_mixed_path_evidence_raises(self) -> None:
        run_id = _insert_v5_run(self.connection)
        _insert_v5_file(self.connection, run_id, "D:\\report.pdf")
        _insert_v5_file(self.connection, run_id, "/mnt/x/report.pdf")
        with self.assertRaises(path_kind.PlatformEvidenceError):
            path_kind.resolve_run_platform(self.connection, run_id)

    def test_nothing_defaults(self) -> None:
        run_id = _insert_v5_run(self.connection)
        self.assertEqual(
            path_kind.resolve_run_platform(self.connection, run_id),
            path_kind.RunPlatform("windows", "default", False),
        )
        self.assertEqual(
            path_kind.resolve_run_platform(
                self.connection, run_id, default_platform="posix"
            ).kind,
            "posix",
        )

    def test_unknown_run_and_bad_default_raise(self) -> None:
        with self.assertRaises(path_kind.PlatformEvidenceError):
            path_kind.resolve_run_platform(self.connection, 9999)
        run_id = _insert_v5_run(self.connection)
        with self.assertRaises(path_kind.PlatformEvidenceError):
            path_kind.resolve_run_platform(
                self.connection, run_id, default_platform="darwin"
            )

    def test_deeply_nested_roots_keep_column_precedence(self) -> None:
        deep = "[" * 50000 + "]" * 50000
        run_id = _insert_v5_run(self.connection, kind="posix", raw_roots=deep)
        self.assertEqual(
            path_kind.resolve_run_platform(
                self.connection, run_id, check_conflict=True
            ),
            path_kind.RunPlatform("posix", "column", False),
        )
        legacy = _insert_v5_run(self.connection, raw_roots=deep, finished=LATER)
        with self.assertRaises(path_kind.PlatformEvidenceError):
            path_kind.resolve_run_platform(self.connection, legacy)

    def test_non_integer_run_id_raises(self) -> None:
        _insert_v5_run(self.connection, kind="posix")
        for value in (1.5, 1.0, "1", True, None):
            with (
                self.subTest(value=value),
                self.assertRaises(path_kind.PlatformEvidenceError),
            ):
                path_kind.resolve_run_platform(self.connection, value)

    def test_latest_run_platform_uses_the_newest_run(self) -> None:
        self.assertEqual(
            path_kind.latest_run_platform(self.connection),
            path_kind.RunPlatform("windows", "default", False),
        )
        _insert_v5_run(self.connection, kind="posix")
        _insert_v5_run(self.connection, kind="windows", finished=LATER)
        self.assertEqual(
            path_kind.latest_run_platform(self.connection).kind, "windows"
        )


class SidecarRunKindTests(_V5Case):
    def test_mixed_platform_runs_keep_their_own_kind(self) -> None:
        windows = _insert_v5_run(self.connection, kind="windows")
        posix = _insert_v5_run(self.connection, kind="posix", finished=LATER)
        _insert_v5_file(
            self.connection, windows, "D:\\a.txt", serial=WINDOWS_SERIAL
        )
        _insert_v5_file(
            self.connection, posix, "/mnt/x/b.txt", serial=POSIX_SERIAL
        )

        artifacts = sidecar.export_sidecar(self.connection)["artifacts"]

        self.assertEqual(
            {entry["raw_path"]: entry["volume_serial_kind"] for entry in artifacts},
            {"a.txt": "volume-serial", "b.txt": "fs-uuid"},
        )

    def _export_with_run_id(self, literal: str) -> None:
        with tempfile.TemporaryDirectory(
            prefix="path-kind-run-id-", dir=_RUNTIME
        ) as tmp:
            connection = schema.connect_database(Path(tmp) / "sidecar.sqlite3")
            try:
                run_id = _insert_v5_run(connection, kind="posix")
                _insert_v5_file(
                    connection, run_id, "/mnt/x/a.txt", serial=POSIX_SERIAL
                )
                connection.execute("PRAGMA foreign_keys = OFF")
                connection.execute(f"UPDATE files SET scan_run_id = {literal}")
                connection.commit()
                sidecar.export_sidecar(connection)
            finally:
                connection.close()

    def test_fractional_and_non_numeric_run_ids_fail_closed(self) -> None:
        for label, literal in (("fractional", "1.5"), ("text", "'abc'")):
            with (
                self.subTest(label=label),
                self.assertRaises(path_kind.PlatformEvidenceError),
            ):
                self._export_with_run_id(literal)


class ReaderAgreementTests(_V5Case):
    def test_null_column_run_resolves_posix_everywhere(self) -> None:
        run_id = _insert_v5_run(self.connection, kind=None)
        first = _insert_v5_file(
            self.connection, run_id, "/mnt/x/B.txt", serial=POSIX_SERIAL
        )
        second = _insert_v5_file(
            self.connection, run_id, "/mnt/x/a.txt", serial=POSIX_SERIAL
        )
        _add_decision(self.connection, first)
        _add_decision(self.connection, second)

        self.assertEqual(lookup.resolve_platform_kind(self.connection), "posix")
        items = server.query_queue(
            self.connection, {"sort": ["path"], "order": ["asc"]}
        )["items"]
        self.assertEqual([item["abs_path"] for item in items],
                         ["/mnt/x/B.txt", "/mnt/x/a.txt"])
        artifacts = sidecar.export_sidecar(self.connection)["artifacts"]
        self.assertEqual(
            {entry["volume_serial_kind"] for entry in artifacts}, {"fs-uuid"}
        )


class LegacyV4Tests(unittest.TestCase):
    def setUp(self) -> None:
        _RUNTIME.mkdir(parents=True, exist_ok=True)
        self._tmp = tempfile.TemporaryDirectory(prefix="path-kind-v4-", dir=_RUNTIME)
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / "v4.sqlite3"

    def test_legacy_windows_run_resolves_everywhere(self) -> None:
        connection = _v4_connection(self.path)
        try:
            run_id = _insert_v4_run(connection, roots=[{"path": "D:\\"}])
            first = _insert_v4_file(
                connection, run_id, "D:\\B.txt", serial=WINDOWS_SERIAL
            )
            second = _insert_v4_file(
                connection, run_id, "D:\\a.txt", serial=WINDOWS_SERIAL
            )
            _add_decision(connection, first)
            _add_decision(connection, second)

            self.assertEqual(lookup.resolve_platform_kind(connection), "windows")
            items = server.query_queue(
                connection, {"sort": ["path"], "order": ["asc"]}
            )["items"]
            self.assertEqual(
                [item["abs_path"] for item in items], ["D:\\a.txt", "D:\\B.txt"]
            )
            artifacts = sidecar.export_sidecar(connection)["artifacts"]
            self.assertEqual(
                {entry["volume_serial_kind"] for entry in artifacts},
                {"volume-serial"},
            )
        finally:
            connection.close()

    def test_find_works_on_v4_with_windows_paths(self) -> None:
        connection = _v4_connection(self.path)
        try:
            run_id = _insert_v4_run(connection)
            _insert_v4_file(connection, run_id, "D:\\B.txt")
            _insert_v4_file(connection, run_id, "D:\\a.txt")
        finally:
            connection.commit()
            connection.close()
        before = hashlib.sha256(self.path.read_bytes()).hexdigest()

        reader = schema.connect_readonly_database(self.path)
        try:
            payload = lookup.find_files(
                reader, {"sort": "path", "order": "asc"}
            )
            user_version = reader.execute("PRAGMA user_version").fetchone()[0]
        finally:
            reader.close()
        after = hashlib.sha256(self.path.read_bytes()).hexdigest()

        self.assertEqual(
            [item["path"] for item in payload["items"]],
            ["D:\\a.txt", "D:\\B.txt"],
        )
        self.assertEqual(user_version, 4)
        self.assertEqual(after, before)
        self.assertFalse(Path(str(self.path) + "-wal").exists())

    def test_find_works_on_v4_with_posix_paths(self) -> None:
        connection = _v4_connection(self.path)
        try:
            run_id = _insert_v4_run(connection)
            _insert_v4_file(connection, run_id, "/mnt/x/B.txt")
            _insert_v4_file(connection, run_id, "/mnt/x/a.txt")
        finally:
            connection.commit()
            connection.close()
        before = hashlib.sha256(self.path.read_bytes()).hexdigest()

        reader = schema.connect_readonly_database(self.path)
        try:
            self.assertEqual(
                lookup.resolve_platform_kind(reader), platform.PLATFORM_POSIX
            )
            payload = lookup.find_files(
                reader, {"sort": "path", "order": "asc"}
            )
            user_version = reader.execute("PRAGMA user_version").fetchone()[0]
        finally:
            reader.close()
        after = hashlib.sha256(self.path.read_bytes()).hexdigest()

        self.assertEqual(
            [item["path"] for item in payload["items"]],
            ["/mnt/x/B.txt", "/mnt/x/a.txt"],
        )
        self.assertEqual(user_version, 4)
        self.assertEqual(after, before)
        self.assertFalse(Path(str(self.path) + "-wal").exists())

    def test_find_with_no_runs_defaults_and_reads_nothing(self) -> None:
        connection = _v4_connection(self.path)
        connection.close()
        before = hashlib.sha256(self.path.read_bytes()).hexdigest()

        reader = schema.connect_readonly_database(self.path)
        try:
            payload = lookup.find_files(reader)
            user_version = reader.execute("PRAGMA user_version").fetchone()[0]
        finally:
            reader.close()

        self.assertEqual(payload["items"], [])
        self.assertEqual(payload["total"], 0)
        self.assertEqual(user_version, 4)
        self.assertEqual(hashlib.sha256(self.path.read_bytes()).hexdigest(), before)
        self.assertFalse(Path(str(self.path) + "-wal").exists())


if __name__ == "__main__":
    unittest.main()

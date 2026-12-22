"""Phase 2 tests: deterministic size/partial/full hashing and duplicate groups.

Every fixture lives under ``.runtime/test-tmp``.  No test scans a live drive or
mutates a real user file.  Hash spies prove that unique-size files are never
opened and that a second run reuses stored hashes.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest import mock

import triage_dedupe as dedupe
import triage_guardrails as guardrails
import triage_scanner as scanner
import triage_schema as schema
from tests.helpers import (
    DUPLICATE_PAYLOAD,
    create_junction,
    insert_file_row,
    insert_scan_run,
    remove_junction,
    synthetic_drives,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = REPO_ROOT / "config" / "triage.config.json"
FIXTURE_PARENT = REPO_ROOT / ".runtime" / "test-tmp"


def resolver_for(volumes: dict[str, str]) -> Callable[[str], scanner.VolumeIdentity]:
    """Build a fake volume resolver mapping root prefixes to serial numbers."""

    entries = [
        (os.path.normcase(os.path.abspath(root)), os.path.abspath(root), serial)
        for root, serial in volumes.items()
    ]

    def resolve(path: str) -> scanner.VolumeIdentity:
        absolute = os.path.abspath(os.fspath(path))
        normalized = os.path.normcase(absolute)
        for root_norm, root_abs, serial in entries:
            if normalized == root_norm or normalized.startswith(root_norm + os.sep):
                return scanner.VolumeIdentity(
                    root=root_abs, serial=serial, label=f"Mock {serial}"
                )
        return scanner.VolumeIdentity(root=absolute, serial=None, label=None)

    return resolve


class CountingHasher(dedupe.FileHasher):
    """Record every path that is actually hashed."""

    def __init__(self) -> None:
        super().__init__()
        self.partial_paths: list[str] = []
        self.full_paths: list[str] = []

    def partial(self, path: str, size_bytes: int) -> str:
        self.partial_paths.append(path)
        return super().partial(path, size_bytes)

    def full(self, path: str) -> str:
        self.full_paths.append(path)
        return super().full(path)


class PhaseTwoTestCase(unittest.TestCase):
    def setUp(self) -> None:
        FIXTURE_PARENT.mkdir(parents=True, exist_ok=True)
        self._temp = tempfile.TemporaryDirectory(
            prefix="triage-phase2-", dir=FIXTURE_PARENT
        )
        self.addCleanup(self._temp.cleanup)
        self.root = Path(self._temp.name)
        self.connection = schema.connect_database(self.root / "triage.sqlite3")
        self.addCleanup(self.connection.close)
        self.run_id = insert_scan_run(self.connection)

    def rows(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        return self.connection.execute(sql, params).fetchall()

    def scan_fixtures(self, fixtures) -> scanner.ScanStats:
        volumes = {
            str(drive): f"FAKE-{letter}" for letter, drive in fixtures.drives.items()
        }
        inventory = scanner.InventoryScanner(
            self.connection, volume_resolver=resolver_for(volumes)
        )
        return inventory.scan(
            [fixtures.c_mock, fixtures.d_mock, fixtures.e_mock]
        )

    def write(self, name: str, payload: bytes) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        return path

    def add_file(self, path: Path, *, size: int | None = None, inode: str | None = None,
                 full_hash: str | None = None, partial_hash: str | None = None) -> int:
        return insert_file_row(
            self.connection,
            path,
            run_id=self.run_id,
            size_bytes=size,
            inode_id=inode,
            full_hash=full_hash,
            partial_hash=partial_hash,
        )

    def file_row(self, filename: str) -> sqlite3.Row:
        row = self.connection.execute(
            "SELECT * FROM files WHERE filename = ?", (filename,)
        ).fetchone()
        self.assertIsNotNone(row, f"missing inventory row for {filename}")
        return row


class SchemaAdditionsTests(PhaseTwoTestCase):
    def test_phase_two_tables_exist_and_verify(self) -> None:
        schema.verify_schema(self.connection)
        tables = {
            row["name"]
            for row in self.rows("SELECT name FROM sqlite_master WHERE type = 'table'")
        }
        self.assertTrue({"duplicate_groups", "triage_decisions"} <= tables)

        group_columns = {
            row["name"] for row in self.rows("PRAGMA table_info('duplicate_groups')")
        }
        self.assertEqual(
            group_columns,
            {
                "group_id",
                "full_hash",
                "size_bytes",
                "file_count",
                "reclaimable_bytes",
                "created_at",
                "updated_at",
            },
        )

    def test_constraints_reject_invalid_groups_and_decisions(self) -> None:
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute(
                "INSERT INTO duplicate_groups "
                "(full_hash, size_bytes, file_count, reclaimable_bytes, created_at, updated_at) "
                "VALUES ('h', 1, 1, 0, 'now', 'now')"
            )
        file_id = self.add_file(self.write("single.bin", b"x"), size=1)
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute(
                "INSERT INTO triage_decisions "
                "(file_id, verdict, confidence, reason, decision_source, created_at, updated_at) "
                "VALUES (?, 'delete', 1.0, '', 'rule', 'now', 'now')",
                (file_id,),
            )


class HashingStageTests(PhaseTwoTestCase):
    def test_unique_size_files_are_never_hashed(self) -> None:
        with synthetic_drives() as fixtures:
            self.scan_fixtures(fixtures)
            hasher = CountingHasher()
            stats = dedupe.Deduplicator(self.connection, hasher=hasher).run()

            hashed_paths = {
                os.path.normcase(path)
                for path in hasher.partial_paths + hasher.full_paths
            }
            unique_paths = {
                os.path.normcase(row["abs_path"])
                for row in self.rows(
                    "SELECT abs_path FROM files WHERE status = 'active' "
                    "AND size_bytes > 0 AND size_bytes IN ("
                    "  SELECT size_bytes FROM files WHERE status = 'active' "
                    "  AND size_bytes > 0 GROUP BY size_bytes "
                    "  HAVING COUNT(DISTINCT COALESCE(inode_id, abs_path)) = 1)"
                )
            }
            self.assertTrue(unique_paths)
            self.assertEqual(hashed_paths & unique_paths, set())
            self.assertEqual(stats.hashing_errors, 0)

            for unique_name in (
                "README.md",
                "main.py",
                "requirements.txt",
                "stale-notes.txt",
                "empty.txt",
            ):
                row = self.file_row(unique_name)
                self.assertIsNone(row["partial_hash"], unique_name)
                self.assertIsNone(row["full_hash"], unique_name)

            # ``package.json`` and ``app.js`` happen to share a byte size but not
            # content, so they get a partial hash and must stop before full hashing.
            for same_size_name in ("package.json", "app.js"):
                row = self.file_row(same_size_name)
                self.assertIsNotNone(row["partial_hash"], same_size_name)
                self.assertIsNone(row["full_hash"], same_size_name)

    def test_exact_duplicates_are_materialized_with_reclaimable_bytes(self) -> None:
        with synthetic_drives() as fixtures:
            self.scan_fixtures(fixtures)
            stats = dedupe.Deduplicator(self.connection).run()

            groups = self.rows("SELECT * FROM duplicate_groups")
            self.assertEqual(len(groups), 1)
            group = groups[0]
            expected_hash = hashlib.sha256(DUPLICATE_PAYLOAD).hexdigest()
            self.assertEqual(group["full_hash"], expected_hash)
            self.assertEqual(group["size_bytes"], len(DUPLICATE_PAYLOAD))
            self.assertEqual(group["file_count"], 3)
            self.assertEqual(
                group["reclaimable_bytes"], 2 * len(DUPLICATE_PAYLOAD)
            )
            self.assertEqual(stats.duplicate_groups, 1)
            self.assertEqual(stats.duplicate_copies, 3)
            self.assertEqual(stats.reclaimable_bytes, 2 * len(DUPLICATE_PAYLOAD))

            members = self.rows(
                "SELECT * FROM files WHERE full_hash = ? ORDER BY abs_path",
                (expected_hash,),
            )
            self.assertEqual(len(members), 3)
            for row in members:
                self.assertIsNotNone(row["partial_hash"])
                self.assertIsNotNone(row["full_hash"])

    def test_same_size_different_content_stops_before_full_hash(self) -> None:
        left = self.write("left.bin", b"A" * 4096)
        right = self.write("right.bin", b"B" * 4096)
        copy = self.write("copy-left.bin", b"A" * 4096)
        left_id = self.add_file(left, inode="dev:1")
        right_id = self.add_file(right, inode="dev:2")
        copy_id = self.add_file(copy, inode="dev:3")

        stats = dedupe.Deduplicator(self.connection).run()

        self.assertEqual(stats.partial_hashed, 3)
        self.assertEqual(stats.full_hashed, 2)
        self.assertEqual(stats.duplicate_groups, 1)

        right_row = self.connection.execute(
            "SELECT * FROM files WHERE file_id = ?", (right_id,)
        ).fetchone()
        self.assertIsNotNone(right_row["partial_hash"])
        self.assertIsNone(right_row["full_hash"])
        full_hashes = {
            row["full_hash"]
            for row in self.rows(
                "SELECT full_hash FROM files WHERE file_id IN (?, ?)",
                (left_id, copy_id),
            )
        }
        self.assertEqual(len(full_hashes), 1)

    def test_hardlinks_are_one_physical_copy_and_are_never_hashed_alone(self) -> None:
        source = self.write("source.bin", b"C" * 2048)
        alias = self.root / "alias.bin"
        try:
            os.link(source, alias)
        except OSError as exc:
            self.skipTest(f"host cannot create hardlinks: {exc}")

        self.add_file(source, inode="dev:42", size=2048)
        self.add_file(alias, inode="dev:42", size=2048)

        hasher = CountingHasher()
        stats = dedupe.Deduplicator(self.connection, hasher=hasher).run()

        self.assertEqual(stats.size_groups, 0)
        self.assertEqual(hasher.partial_paths, [])
        self.assertEqual(hasher.full_paths, [])
        self.assertEqual(self.rows("SELECT * FROM duplicate_groups"), [])
        for row in self.rows("SELECT * FROM files"):
            self.assertIsNone(row["partial_hash"])
            self.assertIsNone(row["full_hash"])

    def test_hardlinked_group_counts_one_copy_per_inode(self) -> None:
        source = self.write("source2.bin", b"D" * 3000)
        alias = self.root / "alias2.bin"
        try:
            os.link(source, alias)
        except OSError as exc:
            self.skipTest(f"host cannot create hardlinks: {exc}")
        separate = self.write("separate2.bin", b"D" * 3000)

        self.add_file(source, inode="dev:7", size=3000)
        self.add_file(alias, inode="dev:7", size=3000)
        self.add_file(separate, inode="dev:8", size=3000)

        stats = dedupe.Deduplicator(self.connection).run()

        group = self.rows("SELECT * FROM duplicate_groups")[0]
        self.assertEqual(group["file_count"], 2)
        self.assertEqual(group["reclaimable_bytes"], 3000)
        self.assertEqual(stats.duplicate_copies, 2)
        # All three paths share the digest; only two physical files were hashed.
        rows = self.rows("SELECT * FROM files")
        self.assertEqual(len({row["full_hash"] for row in rows}), 1)

    def test_second_run_reuses_hashes_and_reads_nothing(self) -> None:
        with synthetic_drives() as fixtures:
            self.scan_fixtures(fixtures)
            first = dedupe.Deduplicator(self.connection, hasher=CountingHasher()).run()
            self.assertGreater(first.partial_hashed, 0)
            self.assertGreater(first.full_hashed, 0)

            hasher = CountingHasher()
            second = dedupe.Deduplicator(self.connection, hasher=hasher).run()
            self.assertEqual(second.partial_hashed, 0)
            self.assertEqual(second.full_hashed, 0)
            self.assertEqual(hasher.partial_paths, [])
            self.assertEqual(hasher.full_paths, [])
            self.assertEqual(second.duplicate_groups, 1)

    def test_zero_byte_files_are_never_grouped_or_hashed(self) -> None:
        first = self.write("empty-a.txt", b"")
        second = self.write("empty-b.txt", b"")
        self.add_file(first, size=0, inode="dev:1")
        self.add_file(second, size=0, inode="dev:2")

        hasher = CountingHasher()
        stats = dedupe.Deduplicator(self.connection, hasher=hasher).run()

        self.assertEqual(stats.size_groups, 0)
        self.assertEqual(hasher.partial_paths, [])
        self.assertEqual(self.rows("SELECT * FROM duplicate_groups"), [])


class ReadBoundaryTests(PhaseTwoTestCase):
    def custom_policy(self, prefix: Path) -> guardrails.GuardrailPolicy:
        config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        config["scan"]["extra_deny"] = [str(prefix)]
        guardrails.validate_config(config)
        return guardrails.policy_from_config(config)

    def test_custom_policy_prefix_blocks_dedupe_reads_and_leaves_hashes_null(self) -> None:
        blocked_dir = self.root / "CustomKeep"
        left = self.write("CustomKeep/a.bin", b"X" * 128)
        right = self.write("CustomKeep/b.bin", b"X" * 128)
        normal = self.write("normal/c.bin", b"X" * 128)
        self.add_file(left, inode="dev:1")
        self.add_file(right, inode="dev:2")
        self.add_file(normal, inode="dev:3")
        policy = self.custom_policy(blocked_dir)

        hasher = CountingHasher()
        with mock.patch.object(
            guardrails.os, "open", wraps=os.open
        ) as mocked_open:
            stats = dedupe.Deduplicator(
                self.connection, hasher=hasher, policy=policy
            ).run()

        self.assertEqual(stats.hashing_errors, 2)
        hashed_paths = {
            os.path.normcase(path)
            for path in hasher.partial_paths + hasher.full_paths
        }
        self.assertNotIn(os.path.normcase(str(left)), hashed_paths)
        self.assertNotIn(os.path.normcase(str(right)), hashed_paths)
        self.assertIn(os.path.normcase(str(normal)), hashed_paths)
        opened_paths = {
            os.path.normcase(os.path.abspath(str(call.args[0])))
            for call in mocked_open.call_args_list
        }
        self.assertNotIn(os.path.normcase(str(left)), opened_paths)
        self.assertNotIn(os.path.normcase(str(right)), opened_paths)
        for path in (left, right):
            row = self.rows(
                "SELECT * FROM files WHERE abs_path = ?", (os.path.abspath(path),)
            )[0]
            self.assertIsNone(row["partial_hash"])
            self.assertIsNone(row["full_hash"])
        normal_row = self.rows(
            "SELECT * FROM files WHERE abs_path = ?", (os.path.abspath(normal),)
        )[0]
        self.assertIsNotNone(normal_row["partial_hash"])
        self.assertEqual(self.rows("SELECT * FROM duplicate_groups"), [])

    def test_hardcoded_floor_still_blocks_when_config_is_customized(self) -> None:
        floor_file = self.write("AppData/Local/floor.bin", b"Y" * 64)
        normal = self.write("normal/floor-copy.bin", b"Y" * 64)
        self.add_file(floor_file, inode="dev:1")
        self.add_file(normal, inode="dev:2")
        policy = self.custom_policy(self.root / "CustomKeep")

        hasher = CountingHasher()
        stats = dedupe.Deduplicator(
            self.connection, hasher=hasher, policy=policy
        ).run()

        hashed_paths = {
            os.path.normcase(path)
            for path in hasher.partial_paths + hasher.full_paths
        }
        self.assertNotIn(os.path.normcase(str(floor_file)), hashed_paths)
        row = self.rows(
            "SELECT * FROM files WHERE abs_path = ?", (os.path.abspath(floor_file),)
        )[0]
        self.assertIsNone(row["partial_hash"])
        self.assertIsNone(row["full_hash"])
        self.assertGreaterEqual(stats.hashing_errors, 1)
        self.assertEqual(self.rows("SELECT * FROM duplicate_groups"), [])

    def test_changed_file_clears_stale_hashes_and_is_not_grouped(self) -> None:
        left = self.write("changed/a.bin", b"A" * 80)
        right = self.write("changed/b.bin", b"A" * 80)
        self.add_file(
            left,
            inode="dev:1",
            partial_hash="deadbeef",
            full_hash="cafebabe",
        )
        self.add_file(right, inode="dev:2")
        future = left.stat().st_mtime + 120
        os.utime(left, (future, future))

        stats = dedupe.Deduplicator(self.connection).run()

        left_row = self.rows(
            "SELECT * FROM files WHERE abs_path = ?", (os.path.abspath(left),)
        )[0]
        self.assertIsNone(left_row["partial_hash"])
        self.assertIsNone(left_row["full_hash"])
        self.assertGreaterEqual(stats.hashing_errors, 1)
        self.assertEqual(self.rows("SELECT * FROM duplicate_groups"), [])

    def test_ancestor_junction_on_hash_target_is_refused_before_access(self) -> None:
        real_dir = self.root / "real"
        real_dir.mkdir(parents=True, exist_ok=True)
        target = real_dir / "copy.bin"
        target.write_bytes(b"Z" * 96)
        normal = self.write("normal/copy.bin", b"Z" * 96)
        link = create_junction(self.root / "linked", real_dir)
        if link is None:
            self.skipTest("host could not create a junction")
        self.addCleanup(remove_junction, link)
        linked_target = link / "copy.bin"

        self.add_file(linked_target, inode="dev:1")
        self.add_file(normal, inode="dev:2")
        hasher = CountingHasher()
        stats = dedupe.Deduplicator(self.connection, hasher=hasher).run()

        hashed_paths = {
            os.path.normcase(path)
            for path in hasher.partial_paths + hasher.full_paths
        }
        self.assertNotIn(os.path.normcase(str(linked_target)), hashed_paths)
        row = self.rows(
            "SELECT * FROM files WHERE abs_path = ?",
            (os.path.abspath(linked_target),),
        )[0]
        self.assertIsNone(row["partial_hash"])
        self.assertIsNone(row["full_hash"])
        self.assertGreaterEqual(stats.hashing_errors, 1)
        self.assertEqual(self.rows("SELECT * FROM duplicate_groups"), [])


class PartialRangeTests(unittest.TestCase):
    def test_ranges_are_merged_and_cover_head_middle_tail(self) -> None:
        size = 10 * 1024
        ranges = dedupe.partial_ranges(size, chunk_bytes=1024)
        previous_end = 0
        for start, end in ranges:
            self.assertLess(start, end)
            self.assertGreaterEqual(start, previous_end)
            previous_end = end
        self.assertEqual(ranges[0][0], 0)
        self.assertEqual(ranges[-1][1], size)
        self.assertLessEqual(sum(end - start for start, end in ranges), size)

    def test_partial_hash_hashes_only_selected_ranges(self) -> None:
        payload = bytes(range(256)) * 800  # 204,800 bytes
        path = FIXTURE_PARENT / "partial-ranges.bin"
        FIXTURE_PARENT.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        self.addCleanup(path.unlink)
        digest = dedupe.compute_partial_hash(path)
        self.assertEqual(
            digest,
            hashlib.sha256(
                b"".join(
                    payload[start:end]
                    for start, end in dedupe.partial_ranges(len(payload))
                )
            ).hexdigest(),
        )


if __name__ == "__main__":
    unittest.main()

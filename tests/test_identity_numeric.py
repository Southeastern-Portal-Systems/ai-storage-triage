"""Strict numeric rules for stored content identity (R2a numeric boundary).

Synthetic temp directories and SQLite only.  A stored identity number that is not
exactly integral must never authorize a move or a purge, and must not abort the
batch at any boundary covered here.
"""

from __future__ import annotations

import json
import os
import unittest
from pathlib import Path

import triage_executor as executor
import triage_identity as identity
import triage_llm as llm
import triage_rules as rules
import triage_schema as schema
import triage_server as server
from tests.test_executor_platform import NOW, GateTestCase

NUMERIC = ("size_bytes", "nlink", "content_generation")
_REFUSED = (True, 4.5, 1.0, -1, 2**63, float("inf"), float("nan"), "abc")


def _valid_identity(**overrides: object) -> dict[str, object]:
    values: dict[str, object] = dict.fromkeys(identity.CONTENT_IDENTITY_FIELDS, "x")
    values.update(size_bytes=4, nlink=1, content_generation=1)
    values.update(overrides)
    return values


class IdentityRuleTest(unittest.TestCase):
    def test_refused_values_raise_value_error_only(self) -> None:
        for name in NUMERIC:
            for value in _REFUSED:
                with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                    identity.content_identity(_valid_identity(**{name: value}))

    def test_minimums_are_enforced(self) -> None:
        for name in ("nlink", "content_generation"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                identity.content_identity(_valid_identity(**{name: 0}))
        with self.assertRaises(ValueError):
            identity.content_generation({"content_generation": 1.5})

    def test_valid_limits_and_null_inventory_values_are_accepted(self) -> None:
        built = identity.content_identity(
            _valid_identity(size_bytes=0, nlink="1", content_generation=2**63 - 1)
        )
        self.assertEqual((built["size_bytes"], built["nlink"]), (0, 1))
        self.assertIsNone(
            identity.content_identity(_valid_identity(nlink=None))["nlink"]
        )

    def test_a_malformed_bound_generation_is_a_refusal_not_an_exception(self) -> None:
        current = _valid_identity()
        snapshot = json.dumps(current)
        for bound in (1.5, 1.0, True, float("inf")):
            with self.subTest(column=bound):
                decision = {
                    "source_content_generation": bound,
                    "source_content_identity": snapshot,
                }
                self.assertIn(
                    "malformed", identity.validate_decision_binding(decision, current)
                )
        for bound in (1.5, 1.0, True, float("inf")):
            with self.subTest(snapshot=bound):
                decision = {
                    "source_content_generation": 1,
                    "source_content_identity": json.dumps(
                        _valid_identity(content_generation=bound)
                    ),
                }
                self.assertTrue(identity.validate_decision_binding(decision, current))

    def test_deeply_nested_snapshot_is_malformed(self) -> None:
        self.assertIsNone(identity.parse_content_identity("[" * 200_000))


class BoundaryCase(GateTestCase):
    def poke_snapshot(self, decision_id: int, name: str, literal: str) -> None:
        """Rewrite one snapshot field with a raw JSON literal (a hand edit)."""
        raw = self.connection.execute(
            "SELECT source_content_identity FROM triage_decisions "
            "WHERE decision_id = ?",
            (decision_id,),
        ).fetchone()[0]
        parsed = json.loads(raw)
        parsed[name] = "@"
        self.connection.execute(
            "UPDATE triage_decisions SET source_content_identity = ? "
            "WHERE decision_id = ?",
            (json.dumps(parsed).replace('"@"', literal), decision_id),
        )
        self.connection.commit()

    def corrupt_file(self, file_id: int, column: str, value: object) -> None:
        self.connection.execute(
            f"UPDATE files SET {column} = ? WHERE file_id = ?", (value, file_id)
        )
        self.connection.commit()

    def value(self, sql: str, *params: object) -> object:
        return self.connection.execute(sql, params).fetchone()[0]

    def decision_row(self, file_id: int) -> tuple[object, ...] | None:
        row = self.connection.execute(
            "SELECT verdict, decision_source, source_content_identity "
            "FROM triage_decisions WHERE file_id = ?",
            (file_id,),
        ).fetchone()
        return None if row is None else tuple(row)


class PurgeBoundaryTest(BoundaryCase):
    def seed_pair(self) -> tuple[dict[str, object], dict[str, object]]:
        broken = self.seed_action()
        healthy = self.seed_action(rel="Other/ok.bin", payload=b"okay")
        for seeded in (broken, healthy):
            self.age_action(int(seeded["action_id"]))
        return broken, healthy

    def assert_refused(self, broken: dict, healthy: dict) -> None:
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
                statuses = [item.status for item in result.items]
                self.assertEqual(
                    statuses, ["blocked", "planned" if dry_run else "purged"]
                )
                self.assertTrue(Path(broken["quarantine_path"]).exists())
        self.assertFalse(Path(healthy["quarantine_path"]).exists())
        self.assertEqual(
            self.value("SELECT status FROM files WHERE file_id = ?", broken["file_id"]),
            "quarantined",
        )

    def test_malformed_snapshot_numbers_block_only_their_own_entry(self) -> None:
        for name, literal in (
            ("size_bytes", "4.5"),
            ("size_bytes", "1e309"),
            ("nlink", "1.5"),
            ("content_generation", "1.0"),
        ):
            with self.subTest(name=name, literal=literal):
                self.tearDown_fixture()
                broken, healthy = self.seed_pair()
                self.poke_snapshot(int(broken["decision_id"]), name, literal)
                self.assert_refused(broken, healthy)

    def test_malformed_inventory_size_blocks_only_its_own_entry(self) -> None:
        for value in (4.5, float("inf")):
            with self.subTest(value=value):
                self.tearDown_fixture()
                broken, healthy = self.seed_pair()
                self.corrupt_file(int(broken["file_id"]), "size_bytes", value)
                self.assert_refused(broken, healthy)

    def tearDown_fixture(self) -> None:
        """Give each sub-case a fresh drive and database."""
        self.doCleanups()
        self.setUp()


class ExecuteBoundaryTest(BoundaryCase):
    def seed_pending(self, rel: str) -> tuple[Path, int, int]:
        path = self.write(rel, b"aged")
        file_id = self.add_file(path, size_bytes=4)
        info = os.lstat(path)
        self.connection.execute(
            "UPDATE files SET mtime_utc = ?, inode_id = ? WHERE file_id = ?",
            (
                schema.to_utc_iso(info.st_mtime),
                identity.inode_identifier(info),
                file_id,
            ),
        )
        self.connection.commit()
        return path, file_id, self.add_decision(file_id)

    def test_malformed_snapshot_size_never_moves_the_file(self) -> None:
        for literal in ("4.5", "1e309"):
            with self.subTest(literal=literal):
                self.doCleanups()
                self.setUp()
                broken, broken_id, decision_id = self.seed_pending("Archive/broken.bin")
                healthy, healthy_id, _ = self.seed_pending("Archive/healthy.bin")
                self.poke_snapshot(decision_id, "size_bytes", literal)
                for dry_run in (True, False):
                    result = executor.execute_quarantine(
                        self.connection,
                        dry_run=dry_run,
                        drive_root=self.drive,
                        batch_id="batch-x",
                        now=NOW,
                    )
                    self.assertEqual(
                        {item.file_id: item.status for item in result.items},
                        {
                            broken_id: "blocked",
                            healthy_id: "planned" if dry_run else "moved",
                        },
                    )
                    self.assertTrue(broken.exists())
                self.assertFalse(healthy.exists())


class ReconcileBoundaryTest(BoundaryCase):
    def test_malformed_snapshot_holds_one_entry_and_the_next_reconciles(self) -> None:
        for literal in ("4.5", "1e309"):
            with self.subTest(literal=literal):
                self.doCleanups()
                self.setUp()
                healthy = self.crash_move(
                    batch_id="batch-ok", rel="Other/ok.bin", payload=b"okay"
                )
                broken = self.seed_action()
                Path(broken["quarantine_path"]).unlink()
                entry = self.insert_journal(
                    action_id=broken["action_id"],
                    file_id=broken["file_id"],
                    decision_id=broken["decision_id"],
                    operation="purge",
                    phase="purge_prepared",
                    original_path=str(broken["path"]),
                    quarantine_path=str(broken["quarantine_path"]),
                    expected_sha256=broken["sha256"],
                )
                self.poke_snapshot(int(broken["decision_id"]), "size_bytes", literal)
                # The healthy entry must sort after the broken one.
                self.connection.execute(
                    "UPDATE quarantine_journal SET journal_id = 900 "
                    "WHERE journal_id = ?",
                    (healthy["journal_id"],),
                )
                self.connection.commit()

                executor.reconcile_quarantine_journal(self.connection, now=NOW)

                held = self.connection.execute(
                    "SELECT phase, conflict_state FROM quarantine_journal "
                    "WHERE journal_id = ?",
                    (entry["journal_id"],),
                ).fetchone()
                self.assertEqual(
                    tuple(held), ("needs_operator", "inventory_identity_ambiguous")
                )
                self.assertEqual(
                    self.value(
                        "SELECT phase FROM quarantine_journal WHERE journal_id = 900"
                    ),
                    "moved",
                )
                self.assertEqual(
                    self.value(
                        "SELECT status FROM quarantine_actions WHERE action_id = ?",
                        broken["action_id"],
                    ),
                    "quarantined",
                )
                self.assertEqual(
                    self.value(
                        "SELECT status FROM files WHERE file_id = ?", broken["file_id"]
                    ),
                    "quarantined",
                )


class DecisionWriterTest(BoundaryCase):
    """A malformed inventory row is never written and never aborts healthy work."""

    BAD_SIZES = (4.5, float("inf"))

    def fresh(self) -> None:
        self.doCleanups()
        self.setUp()

    def seed_review(self, name: str) -> tuple[int, int]:
        path = self.write(f"Loose/{name}", b"aged")
        file_id = self.add_file(path, size_bytes=4)
        return file_id, self.add_decision(file_id, verdict="review")

    def selection(self, decision_id: int) -> dict[str, object]:
        row = self.connection.execute(
            "SELECT source_content_generation, source_content_identity, updated_at "
            "FROM triage_decisions WHERE decision_id = ?",
            (decision_id,),
        ).fetchone()
        return {
            "decision_id": decision_id,
            "content_generation": 1,
            "source_content_generation": row[0],
            "source_content_identity_sha256": server._source_identity_digest(row[1]),
            "decision_updated_at": row[2],
        }

    def test_rules_skip_the_row_and_write_the_healthy_one(self) -> None:
        for value in self.BAD_SIZES:
            with self.subTest(value=value):
                self.fresh()
                broken = self.add_file(self.write("tmp/a.tmp", b"aged"), size_bytes=4)
                healthy = self.add_file(self.write("tmp/b.tmp", b"aged"), size_bytes=4)
                self.corrupt_file(broken, "size_bytes", value)
                # Old enough that the stale-item rule proposes both files.
                for file_id in (broken, healthy):
                    self.corrupt_file(file_id, "mtime_utc", "2020-01-01T00:00:00.000000Z")

                stats = rules.apply_rules(
                    self.connection, settings=rules.RuleSettings(), now=NOW
                )

                self.assertEqual(stats.skipped_malformed, 1)
                self.assertIsNone(self.decision_row(broken))
                self.assertIsNotNone(self.decision_row(healthy))

    def test_llm_persist_skips_the_row_and_writes_the_healthy_one(self) -> None:
        for value in self.BAD_SIZES:
            with self.subTest(value=value):
                self.fresh()
                broken = self.add_file(self.write("a.bin", b"aged"), size_bytes=4)
                healthy = self.add_file(self.write("b.bin", b"aged"), size_bytes=4)
                self.corrupt_file(broken, "size_bytes", value)
                verdicts = [
                    llm.TriageVerdict(
                        target_id=f"file:{file_id}",
                        verdict="review",
                        confidence=0.5,
                        category="unknown",
                        reason="synthetic",
                    )
                    for file_id in (broken, healthy)
                ]

                stats = llm.persist_verdicts(self.connection, verdicts, now=NOW)

                self.assertEqual((stats.written, stats.skipped), (1, 1))
                self.assertIsNone(self.decision_row(broken))
                self.assertIsNotNone(self.decision_row(healthy))

    def test_single_override_returns_409_and_writes_nothing(self) -> None:
        for value in self.BAD_SIZES:
            with self.subTest(value=value):
                self.fresh()
                file_id, decision_id = self.seed_review("a.bin")
                self.corrupt_file(file_id, "size_bytes", value)
                before = self.db_dump()
                rules_file = self.root / "operator_rules.jsonl"

                with self.assertRaises(server.ApiError) as raised:
                    server.override_decision(
                        self.connection,
                        decision_id,
                        {"verdict": "keep", "save_rule": True},
                        rules_path=rules_file,
                    )

                self.assertEqual(
                    (raised.exception.status, raised.exception.error),
                    (409, "identity_unavailable"),
                )
                self.assertEqual(self.db_dump(), before)
                self.assertFalse(rules_file.exists())

    def test_bulk_override_refuses_the_whole_request(self) -> None:
        for value in self.BAD_SIZES:
            with self.subTest(value=value):
                self.fresh()
                _healthy, first = self.seed_review("ok.bin")
                file_id, second = self.seed_review("bad.bin")
                selections = [self.selection(first), self.selection(second)]
                self.corrupt_file(file_id, "size_bytes", value)
                before = self.db_dump()
                rules_file = self.root / "operator_rules.jsonl"

                with self.assertRaises(server.ApiError) as raised:
                    server.bulk_override_decisions(
                        self.connection,
                        {
                            "selections": selections,
                            "verdict": "keep",
                            "save_rule": True,
                        },
                        rules_path=rules_file,
                    )

                self.assertEqual(
                    (raised.exception.status, raised.exception.error),
                    (409, "identity_unavailable"),
                )
                self.assertEqual(self.db_dump(), before)
                self.assertFalse(rules_file.exists())


class GenerationReviewTest(BoundaryCase):
    """Stored generations are never truncated; canonical text is one number."""

    seed_pending = ExecuteBoundaryTest.seed_pending
    seed_review = DecisionWriterTest.seed_review
    selection = DecisionWriterTest.selection

    BAD_GENERATIONS = (1.5, float("inf"), "abc")
    CANONICAL_TEXT = ("size_bytes", "nlink", "content_generation")

    def fresh(self) -> None:
        self.doCleanups()
        self.setUp()

    def corrupt_source_generation(self, decision_id: int, value: object) -> None:
        self.connection.execute(
            "UPDATE triage_decisions SET source_content_generation = ? "
            "WHERE decision_id = ?",
            (value, decision_id),
        )
        self.connection.commit()

    def test_bulk_override_refuses_a_malformed_stored_generation(self) -> None:
        for value in self.BAD_GENERATIONS:
            with self.subTest(value=value):
                self.fresh()
                _healthy, first = self.seed_review("ok.bin")
                _file, second = self.seed_review("bad.bin")
                selections = [self.selection(first), self.selection(second)]
                self.corrupt_source_generation(second, value)
                before = self.db_dump()
                rules_file = self.root / "operator_rules.jsonl"

                with self.assertRaises(server.ApiError) as raised:
                    server.bulk_override_decisions(
                        self.connection,
                        {
                            "selections": selections,
                            "verdict": "keep",
                            "save_rule": True,
                        },
                        rules_path=rules_file,
                    )

                self.assertEqual(
                    (raised.exception.status, raised.exception.error),
                    (409, "identity_unavailable"),
                )
                self.assertEqual(self.db_dump(), before)
                self.assertFalse(rules_file.exists())

    def test_review_queue_lists_a_malformed_generation_as_unknown(self) -> None:
        for value in self.BAD_GENERATIONS:
            with self.subTest(value=value):
                self.fresh()
                _file, decision_id = self.seed_review("bad.bin")
                self.corrupt_source_generation(decision_id, value)

                queue = server.query_queue(self.connection, {})

                binding = queue["items"][0]["review_binding"]
                self.assertIsNone(binding["source_content_generation"])
                self.assertEqual(binding["content_generation"], 1)

    def test_canonical_text_numbers_execute_and_purge(self) -> None:
        for name in self.CANONICAL_TEXT:
            with self.subTest(step="execute", name=name):
                self.fresh()
                path, file_id, decision_id = self.seed_pending("Archive/a.bin")
                literal = '"4"' if name == "size_bytes" else '"1"'
                self.poke_snapshot(decision_id, name, literal)

                result = executor.execute_quarantine(
                    self.connection,
                    dry_run=False,
                    drive_root=self.drive,
                    batch_id="batch-x",
                    now=NOW,
                )

                self.assertEqual(
                    [(item.file_id, item.status) for item in result.items],
                    [(file_id, "moved")],
                )
                self.assertFalse(path.exists())
            with self.subTest(step="purge", name=name):
                self.fresh()
                seeded = self.seed_action()
                self.age_action(int(seeded["action_id"]))
                literal = '"4"' if name == "size_bytes" else '"1"'
                self.poke_snapshot(int(seeded["decision_id"]), name, literal)

                result = executor.purge_quarantine(
                    self.connection,
                    batch_id="batch-gate",
                    older_than_days=30,
                    confirm=True,
                    dry_run=False,
                    now=NOW,
                )

                self.assertEqual([item.status for item in result.items], ["purged"])
                self.assertFalse(Path(seeded["quarantine_path"]).exists())

    def test_invalidation_refuses_a_malformed_new_generation(self) -> None:
        file_id, _ = self.seed_review("a.bin")
        before = self.db_dump()
        for value in (1.5, float("inf"), True, 0):
            with self.subTest(value=value), self.assertRaises(ValueError):
                identity.invalidate_stale_decisions(self.connection, file_id, value)
        self.assertEqual(self.db_dump(), before)


if __name__ == "__main__":
    unittest.main()

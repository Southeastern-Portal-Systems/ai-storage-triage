"""Phase 3 tests: folder rollups, redacted snippets, and bounded dossier batches.

All fixtures are synthetic trees under ``.runtime/test-tmp`` or in-memory/temp
SQLite databases.  No live drive is scanned, no ``.env`` file is opened, and no
real file is moved or deleted.
"""

from __future__ import annotations

import builtins
import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import triage_dossier as dossier
import triage_guardrails as guardrails
import triage_schema as schema
from tests.helpers import (
    create_junction,
    insert_file_row,
    insert_scan_run,
    remove_junction,
    utc_days_ago,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = REPO_ROOT / "config" / "triage.config.json"
FIXTURE_PARENT = REPO_ROOT / ".runtime" / "test-tmp"

STALE_MTIME = utc_days_ago(500)
NOW = datetime.now(timezone.utc)


class DossierTestCase(unittest.TestCase):
    def setUp(self) -> None:
        FIXTURE_PARENT.mkdir(parents=True, exist_ok=True)
        self._temp = tempfile.TemporaryDirectory(
            prefix="triage-dossier-", dir=FIXTURE_PARENT
        )
        self.addCleanup(self._temp.cleanup)
        self.root = Path(self._temp.name)
        self.connection = schema.connect_database(self.root / "triage.sqlite3")
        self.addCleanup(self.connection.close)
        self.run_id = insert_scan_run(self.connection)

    # -- helpers ---------------------------------------------------------

    def write(self, relative: str, payload: str | bytes) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(payload, bytes):
            path.write_bytes(payload)
        else:
            path.write_text(payload, encoding="utf-8", newline="\n")
        return path

    def add_row(
        self,
        path: Path,
        *,
        payload: str | bytes | None = None,
        size_bytes: int | None = None,
        mtime_utc: str | None = None,
        inode_id: str | None = None,
    ) -> int:
        if payload is not None:
            size = len(payload.encode("utf-8")) if isinstance(payload, str) else len(payload)
        else:
            size = size_bytes if size_bytes is not None else 16
        return insert_file_row(
            self.connection,
            path,
            run_id=self.run_id,
            size_bytes=size,
            mtime_utc=mtime_utc,
            inode_id=inode_id,
        )

    def json(self, value: object) -> str:
        return json.dumps(value, ensure_ascii=False, sort_keys=True)

    # -- folder rollups --------------------------------------------------

    def test_node_modules_collapses_to_one_folder_dossier(self) -> None:
        project = self.root / "Projects" / "web"
        self.write("Projects/web/package.json", '{"name": "fixture-web"}\n')
        (project / "node_modules" / "left-pad").mkdir(parents=True, exist_ok=True)

        inserted = 0
        for index in range(500):
            path = project / "node_modules" / "left-pad" / f"module{index:03d}.js"
            self.add_row(path, size_bytes=128, mtime_utc=utc_days_ago(2))
            inserted += 1
        # Nested node_modules must still belong to the outer rollup.
        nested = project / "node_modules" / "left-pad" / "nested" / "node_modules"
        self.add_row(nested / "inner" / "index.js", size_bytes=64, mtime_utc=utc_days_ago(2))
        inserted += 1
        # A recent project marker keeps the project itself out of stale rollups.
        self.add_row(project / "package.json", size_bytes=22, mtime_utc=utc_days_ago(1))

        rollups = dossier.collect_folder_rollups(self.connection, now=NOW)
        self.assertEqual(len(rollups), 1, [rollup.path for rollup in rollups])
        rollup = rollups[0]
        self.assertEqual(os.path.basename(rollup.path), "node_modules")
        self.assertEqual(rollup.reason, "artifact_directory")
        self.assertEqual(rollup.total_paths, inserted)
        self.assertEqual(rollup.total_files, inserted)
        self.assertEqual(rollup.total_bytes, 500 * 128 + 64)
        self.assertIn("package.json", rollup.sibling_markers)
        self.assertEqual(dict(rollup.top_extensions)[".js"], inserted)

        built = dossier.build_folder_dossier(rollup)
        self.assertEqual(built["target_type"], "folder")
        self.assertTrue(built["target_id"].startswith("folder:"))
        self.assertEqual(built["stats"]["total_files"], inserted)
        self.assertEqual(built["stats"]["total_bytes"], 500 * 128 + 64)
        self.assertIn("package.json", built["sibling_markers"])
        self.assertLessEqual(len(built["snippets"]), 2)
        self.json(built)  # serializable

    def test_stale_directory_island_with_local_markers(self) -> None:
        old = self.root / "Old_Project"
        self.write(
            "Old_Project/README.md",
            "# Old notes\n\npassword=hunter2\n",
        )
        self.write("Old_Project/src/main.py", "print('old')\n")
        recent = self.root / "Current"
        self.write("Current/notes.md", "recent work\n")
        for relative in ("Old_Project/README.md", "Old_Project/src/main.py"):
            self.add_row(self.root / relative, mtime_utc=STALE_MTIME)
        self.add_row(recent / "notes.md", mtime_utc=utc_days_ago(1))

        rollups = dossier.collect_folder_rollups(self.connection, now=NOW)
        stale = [rollup for rollup in rollups if rollup.reason == "stale_directory"]
        self.assertEqual(len(stale), 1, [rollup.path for rollup in rollups])
        rollup = stale[0]
        self.assertEqual(Path(rollup.path).name, "Old_Project")
        self.assertEqual(rollup.total_paths, 2)
        self.assertIn("README.md", rollup.local_markers)
        self.assertNotIn(str(recent), [item.path for item in rollups])

        built = dossier.build_folder_dossier(rollup)
        self.assertEqual(built["rollup_reason"], "stale_directory")
        self.assertIn("README.md", built["local_markers"])
        serialized = self.json(built)
        self.assertNotIn("hunter2", serialized)
        self.assertIn("[REDACTED]", serialized)

    # -- snippets and redaction -----------------------------------------

    def test_secret_values_are_redacted_in_file_snippets(self) -> None:
        readme = self.write(
            "work/README.md",
            "# Notes\n"
            "OPENAI_API_KEY=sk-live-abc123456789\n"
            "Authorization: Bearer abcdefghijklmnop\n"
            "password=hunter2\n"
            "DATABASE_URL=postgres://user:pass123@example.invalid/db\n",
        )
        self.add_row(readme, mtime_utc=utc_days_ago(1))

        dossiers = dossier.build_dossiers(self.connection, now=NOW)
        self.assertEqual(len(dossiers), 1)
        item = dossiers[0]
        self.assertEqual(item["target_type"], "file")
        snippet = item["snippet"]
        self.assertIsNotNone(snippet)
        text = snippet["text"]
        for secret in ("sk-live-abc123456789", "abcdefghijklmnop", "hunter2", "pass123"):
            self.assertNotIn(secret, text)
        self.assertIn("[REDACTED]", text)
        self.assertEqual(item["verdict"], None)

    def test_json_yaml_and_toml_secrets_are_redacted_in_file_snippets(self) -> None:
        config = self.write(
            "work/config.json",
            '{"name": "web", "api_key": "synthetic-json-placeholder-value"}\n',
        )
        yaml_file = self.write(
            "work/settings.yaml", "api_key: synthetic-yaml-placeholder-value\n"
        )
        toml_file = self.write(
            "work/settings.toml", 'token = "synthetic-toml-placeholder-value"\n'
        )
        notes = self.write(
            "work/notes.md",
            "standalone ghp_synthetic1234567890abcdef\n"
            "aws AKIASYNTH0123456789ABCDEF\n"
            "slack xoxb-000000000000-000000000000-placeholder\n",
        )
        for path in (config, yaml_file, toml_file, notes):
            self.add_row(path, mtime_utc=utc_days_ago(1))

        dossiers = dossier.build_dossiers(self.connection, now=NOW)
        serialized = self.json(dossiers)
        for secret in (
            "synthetic-json-placeholder-value",
            "synthetic-yaml-placeholder-value",
            "synthetic-toml-placeholder-value",
            "ghp_synthetic1234567890abcdef",
            "AKIASYNTH0123456789ABCDEF",
            "xoxb-000000000000-000000000000-placeholder",
        ):
            with self.subTest(secret=secret):
                self.assertNotIn(secret, serialized)
        self.assertIn("[REDACTED]", serialized)

    def test_nested_secret_paths_are_never_opened_by_dossier_build(self) -> None:
        sentinel = "TRIAGE_FIXTURE_SENTINEL_NOT_A_SECRET"
        secret_paths = [
            self.write("work/.env", f"{sentinel}=placeholder-not-a-secret\n"),
            self.write("work/.env.local", f"{sentinel}=placeholder-not-a-secret\n"),
            self.write("work/.envrc", f"export TOKEN={sentinel}\n"),
            self.write("work/.npmrc", f"//registry.invalid/:_authToken={sentinel}\n"),
            self.write(
                "work/.git-credentials", f"https://user:{sentinel}@example.invalid\n"
            ),
            self.write("work/.aws/credentials", f"aws_access_key_id = {sentinel}\n"),
            self.write("work/.aws/config", f"region = {sentinel}\n"),
            self.write("work/.kube/config", f"token: {sentinel}\n"),
            self.write(
                "work/.docker/config.json",
                json.dumps({"auth": sentinel}) + "\n",
            ),
            self.write("work/keys/backup.ppk", f"PuTTY-User-Key-File: {sentinel}\n"),
        ]
        readme = self.write("work/README.md", "# Safe readme\n")
        for path in (*secret_paths, readme):
            self.add_row(path, mtime_utc=utc_days_ago(1))

        secret_names = {str(path).casefold() for path in secret_paths}
        real_open = builtins.open

        def guarded_open(file: object, *args: object, **kwargs: object):
            if str(file).casefold() in secret_names:
                raise AssertionError("dossier builder attempted to open a secret path")
            return real_open(file, *args, **kwargs)

        with mock.patch("builtins.open", side_effect=guarded_open):
            dossiers = dossier.build_dossiers(self.connection, now=NOW)

        serialized = self.json(dossiers)
        self.assertNotIn(sentinel, serialized)
        for path in secret_paths:
            self.assertNotIn(str(path), serialized)
        self.assertEqual(len(dossiers), 1)
        self.assertEqual(dossiers[0]["target_type"], "file")

        with mock.patch(
            "builtins.open", side_effect=AssertionError("must not open secret path")
        ):
            for path in secret_paths:
                with self.subTest(path=path):
                    self.assertIsNone(dossier.extract_text_snippet(path))

    def test_env_files_are_never_opened_by_dossier_build(self) -> None:
        sentinel = "TRIAGE_FIXTURE_SENTINEL_NOT_A_SECRET"
        env_path = self.write("work/.env", f"{sentinel}=placeholder-not-a-secret\n")
        readme = self.write("work/README.md", "# Safe readme\n")
        self.add_row(env_path, mtime_utc=utc_days_ago(1))
        self.add_row(readme, mtime_utc=utc_days_ago(1))

        real_open = builtins.open

        def guarded_open(file: object, *args: object, **kwargs: object):
            if str(file).casefold().endswith(".env"):
                raise AssertionError("dossier builder attempted to open an .env file")
            return real_open(file, *args, **kwargs)

        with mock.patch("builtins.open", side_effect=guarded_open):
            dossiers = dossier.build_dossiers(self.connection, now=NOW)

        serialized = self.json(dossiers)
        self.assertNotIn(sentinel, serialized)
        self.assertNotIn(str(env_path), serialized)
        self.assertEqual(len(dossiers), 1)
        self.assertEqual(dossiers[0]["target_type"], "file")

        with mock.patch("builtins.open", side_effect=AssertionError("must not open .env")):
            self.assertIsNone(dossier.extract_text_snippet(env_path))

    def test_binary_and_non_text_extensions_are_not_opened(self) -> None:
        image = self.write("work/image.png", b"\x89PNG\r\n\x1a\nsynthetic")
        archive = self.write("work/archive.bin", b"\x00\x01\x02")
        for path in (image, archive):
            with mock.patch(
                "builtins.open", side_effect=AssertionError("binary file opened")
            ):
                self.assertIsNone(dossier.extract_text_snippet(path))

    def test_snippet_is_bounded_and_strips_control_characters(self) -> None:
        long_file = self.write("work/long.md", "A" * 5000 + "\x00" + "B" * 10)
        snippet = dossier.extract_text_snippet(long_file)
        self.assertIsNotNone(snippet)
        assert snippet is not None
        self.assertEqual(snippet.bytes_read, 512)
        self.assertTrue(snippet.truncated)
        self.assertLessEqual(len(snippet.text), 512)
        self.assertNotIn("\x00", snippet.text)
        self.assertNotIn("B", snippet.text)

        small = self.write("work/small.txt", "hello\tworld\n")
        small_snippet = dossier.extract_text_snippet(small)
        assert small_snippet is not None
        self.assertEqual(small_snippet.text, "hello\tworld\n")
        self.assertFalse(small_snippet.truncated)

    def test_safe_extension_allow_list(self) -> None:
        for name in ("a.md", "b.txt", "c.json", "d.toml", "e.yaml", "f.yml",
                     "g.py", "h.js", "i.bat", "j.sh", "k.log"):
            path = self.write(f"text/{name}", "safe\n")
            allowed, reason = dossier.is_safe_snippet_file(path)
            self.assertTrue(allowed, f"{name}: {reason}")

        for name in ("image.png", "data.db", "payload.bin", "notes.csv"):
            path = self.write(f"other/{name}", b"\x00")
            allowed, _reason = dossier.is_safe_snippet_file(path)
            self.assertFalse(allowed, name)

    # -- duplicate groups ------------------------------------------------

    def test_ambiguous_duplicate_group_becomes_one_dossier(self) -> None:
        left = self.write("work/left/report.txt", "duplicate payload\n")
        right = self.write("work/right/report-copy.txt", "duplicate payload\n")
        left_id = self.add_row(left, mtime_utc=utc_days_ago(5))
        right_id = self.add_row(right, mtime_utc=utc_days_ago(5))
        stamp = schema.utc_now_iso()
        cursor = self.connection.execute(
            "INSERT INTO duplicate_groups "
            "(full_hash, size_bytes, file_count, reclaimable_bytes, created_at, updated_at) "
            "VALUES (?, ?, 2, ?, ?, ?)",
            ("a" * 64, 18, 18, stamp, stamp),
        )
        group_id = int(cursor.lastrowid)
        for file_id in (left_id, right_id):
            self.connection.execute(
                "INSERT INTO triage_decisions "
                "(file_id, group_id, verdict, confidence, category, reason, "
                " decision_source, status, created_at, updated_at) "
                "VALUES (?, ?, 'unassigned', 0.0, 'ambiguous_data', "
                "'equal priority', 'rule', 'pending', ?, ?)",
                (file_id, group_id, stamp, stamp),
            )
        self.connection.commit()

        groups = dossier.build_duplicate_group_dossiers(self.connection)
        self.assertEqual(len(groups), 1)
        group = groups[0]
        self.assertEqual(group["target_id"], f"group:{group_id}")
        self.assertEqual(group["file_count"], 2)
        self.assertEqual(len(group["copies"]), 2)
        self.json(group)

        dossiers = dossier.build_dossiers(self.connection, now=NOW)
        targets = {item["target_id"] for item in dossiers}
        self.assertIn(f"group:{group_id}", targets)
        self.assertNotIn(f"file:{left_id}", targets)
        self.assertNotIn(f"file:{right_id}", targets)

    # -- batching --------------------------------------------------------

    def test_batches_respect_item_and_token_bounds(self) -> None:
        items = [
            {"target_id": f"file:{index}", "payload": "x" * 2000}
            for index in range(40)
        ]
        settings = dossier.DossierSettings(
            max_items_per_batch=15, max_tokens_per_batch=4000
        )
        batches = dossier.plan_batches(items, settings=settings)
        self.assertGreater(len(batches), 1)
        seen: list[str] = []
        for batch in batches:
            self.assertLessEqual(len(batch.dossiers), 15)
            if not batch.oversized:
                self.assertLessEqual(batch.estimated_tokens, 4000)
            seen.extend(item["target_id"] for item in batch.dossiers)
        self.assertEqual(len(seen), 40)
        self.assertEqual(len(set(seen)), 40)
        self.assertEqual([batch.index for batch in batches], list(range(len(batches))))

    def test_single_oversized_dossier_is_isolated_and_flagged(self) -> None:
        items = [
            {"target_id": "file:huge", "payload": "x" * 100_000},
            {"target_id": "file:small", "payload": "y"},
        ]
        batches = dossier.plan_batches(
            items,
            settings=dossier.DossierSettings(max_items_per_batch=15, max_tokens_per_batch=4000),
        )
        self.assertEqual(len(batches), 2)
        self.assertTrue(batches[0].oversized)
        self.assertEqual(len(batches[0].dossiers), 1)
        self.assertEqual(batches[0].dossiers[0]["target_id"], "file:huge")
        self.assertFalse(batches[1].oversized)
        self.assertEqual(batches[1].dossiers[0]["target_id"], "file:small")

    def test_build_batches_returns_folder_and_file_units(self) -> None:
        project = self.root / "app"
        (project / "node_modules" / "pkg").mkdir(parents=True, exist_ok=True)
        self.write("app/package.json", '{"name": "app"}\n')
        self.add_row(project / "package.json", mtime_utc=utc_days_ago(1))
        for index in range(20):
            self.add_row(
                project / "node_modules" / "pkg" / f"mod{index}.js",
                size_bytes=10,
                mtime_utc=utc_days_ago(2),
            )
        notes = self.write("app/notes.md", "remember to review\n")
        self.add_row(notes, mtime_utc=utc_days_ago(1))

        batches = dossier.build_batches(self.connection, now=NOW)
        self.assertGreaterEqual(len(batches), 1)
        types = [
            item["target_type"]
            for batch in batches
            for item in batch.dossiers
        ]
        self.assertEqual(types.count("folder"), 1)
        self.assertEqual(types.count("file"), 2)  # package.json + notes.md

    def test_rule_resolved_artifact_folder_is_skipped_before_llm(self) -> None:
        project = self.root / "shop" / "node_modules" / "pkg"
        project.mkdir(parents=True, exist_ok=True)
        stamp = schema.utc_now_iso()
        for index in range(2):
            path = project / f"mod{index}.js"
            file_id = self.add_row(path, size_bytes=10, mtime_utc=utc_days_ago(2))
            self.connection.execute(
                "INSERT INTO triage_decisions "
                "(file_id, group_id, verdict, confidence, category, reason, "
                " decision_source, status, created_at, updated_at) "
                "VALUES (?, NULL, 'quarantine', 0.99, 'regenerable_build_artifact', "
                "'ephemeral cache', 'rule', 'pending', ?, ?)",
                (file_id, stamp, stamp),
            )
        self.connection.commit()

        dossiers = dossier.build_dossiers(self.connection, now=NOW)
        self.assertEqual(dossiers, ())
        self.assertEqual(dossier.build_batches(self.connection, now=NOW), ())

    # -- config and protected rows --------------------------------------

    def test_settings_load_from_infisical_first_config(self) -> None:
        settings = dossier.load_dossier_settings(CONFIG_PATH)
        self.assertEqual(settings.max_snippet_bytes, 512)
        self.assertEqual(settings.stale_days, 365)
        self.assertIn(".md", settings.safe_extensions)
        self.assertIn(".py", settings.safe_extensions)
        self.assertNotIn(".env", settings.safe_extensions)
        self.assertEqual(settings.max_items_per_batch, 15)
        self.assertEqual(settings.max_tokens_per_batch, 4000)

        config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        config["dossier"]["max_snippet_bytes"] = 4096
        clamped = dossier.settings_from_config(config)
        self.assertEqual(clamped.max_snippet_bytes, 512)

        config["dossier"]["safe_extensions"] = [".env"]
        with self.assertRaises(dossier.DossierError):
            dossier.settings_from_config(config)

    def test_forged_protected_row_is_skipped(self) -> None:
        blocked = self.write("AppData/Local/secret.txt", "forged secret row\n")
        safe = self.write("work/notes.txt", "safe notes\n")
        self.add_row(blocked, mtime_utc=utc_days_ago(1))
        self.add_row(safe, mtime_utc=utc_days_ago(1))

        dossiers = dossier.build_dossiers(self.connection, now=NOW)
        serialized = self.json(dossiers)
        self.assertNotIn("AppData", serialized)
        self.assertEqual(len(dossiers), 1)
        self.assertEqual(dossiers[0]["name"], "notes.txt")

    def test_custom_policy_and_floor_blocked_at_dossier_boundary(self) -> None:
        custom = self.root / "CustomKeep"
        blocked = self.write("CustomKeep/custom-blocked.md", "custom secret text\n")
        floor_file = self.write("AppData/Local/floor-blocked.md", "floor secret text\n")
        safe = self.write("work/safe-notes.md", "safe notes\n")
        for path in (blocked, floor_file, safe):
            self.add_row(path, mtime_utc=utc_days_ago(1))

        config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        config["scan"]["extra_deny"] = [str(custom)]
        config["deny_list"]["components"].append("CustomProtected")
        guardrails.validate_config(config)
        settings = dossier.settings_from_config(config)
        self.assertIsNotNone(settings.policy)

        dossiers = dossier.build_dossiers(
            self.connection, settings=settings, now=NOW
        )
        serialized = self.json(dossiers)
        self.assertNotIn("custom secret text", serialized)
        self.assertNotIn("floor secret text", serialized)
        self.assertNotIn("custom-blocked.md", serialized)
        self.assertNotIn("floor-blocked.md", serialized)
        self.assertEqual([item["name"] for item in dossiers], ["safe-notes.md"])

        allowed, _reason = dossier.is_safe_snippet_file(blocked, settings)
        self.assertFalse(allowed)
        allowed, _reason = dossier.is_safe_snippet_file(floor_file, settings)
        self.assertFalse(allowed)
        with mock.patch.object(
            guardrails.os, "open", side_effect=AssertionError("must not open")
        ):
            self.assertIsNone(
                dossier.extract_text_snippet(blocked, settings=settings)
            )
            self.assertIsNone(
                dossier.extract_text_snippet(floor_file, settings=settings)
            )

    def test_ancestor_junction_dossier_target_is_refused_before_access(self) -> None:
        real_dir = self.root / "real"
        real_dir.mkdir(parents=True, exist_ok=True)
        target = real_dir / "linked-notes.md"
        target.write_text("linked note content\n", encoding="utf-8")
        link = create_junction(self.root / "linked", real_dir)
        if link is None:
            self.skipTest("host could not create a junction")
        self.addCleanup(remove_junction, link)
        linked_target = link / "linked-notes.md"

        self.add_row(linked_target, size_bytes=target.stat().st_size, mtime_utc=utc_days_ago(1))
        safe = self.write("work/safe.md", "safe notes\n")
        self.add_row(safe, mtime_utc=utc_days_ago(1))

        dossiers = dossier.build_dossiers(self.connection, now=NOW)
        serialized = self.json(dossiers)
        self.assertNotIn("linked note content", serialized)
        self.assertNotIn(str(linked_target), serialized)
        self.assertEqual([item["name"] for item in dossiers], ["safe.md"])

        allowed, reason = dossier.is_safe_snippet_file(linked_target)
        self.assertFalse(allowed)
        self.assertIn("reparse", reason)
        with mock.patch.object(
            guardrails.os, "open", side_effect=AssertionError("must not open")
        ):
            self.assertIsNone(dossier.extract_text_snippet(linked_target))


if __name__ == "__main__":
    unittest.main()

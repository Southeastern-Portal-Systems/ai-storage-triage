# Linux preview existing-DB guard — ground-truth diff artifact

Working tree vs `4541ba7` (uncommitted; local artifact, do not commit).
Existing untracked Windows release artifacts and pre-existing handoffs are excluded.

```diff
diff --git a/README.md b/README.md
index 19894bf..8f7cad0 100644
--- a/README.md
+++ b/README.md
@@ -56,6 +56,55 @@ These boundaries sit beside the install and verification steps on purpose:
 
 Full boundaries: `docs/LIMITATIONS.md`. Security reports: `SECURITY.md`.
 
+## Linux read-only preview (source checkout)
+
+Linux support in this preview is deliberately read-only. Use it for `scan`,
+`analyze`, `triage`, `preview`, `find`, `export-sidecar`, and the loopback
+review console. The mutation commands `execute`, `rollback`,
+`purge-quarantine`, `verify-quarantine-hashes`, `verify-quarantine-roots`, and
+`reconcile` refuse on Linux before reading config or opening the database, and
+the console rollback endpoints return `403 mutation_disabled`. No quarantine
+moves, restores, or purges run on Linux in this release. No separate Linux
+download asset is published yet; run from a source checkout.
+
+Prerequisites: Linux, Python 3.11+, standard library only, and an unprivileged
+user. Entrypoints are plain scripts invoked with `python3` (no shebang or
+executable bit is required). Use a restrictive umask so `.runtime/` databases
+and sidecar output stay private:
+
+```bash
+umask 077
+python3 -m compileall -q .
+cp config/triage.config.linux.example.json config/triage.config.local.json
+# Edit config/triage.config.local.json to set your POSIX scan.roots and
+# drive_priority patterns; the tracked Windows defaults remain inert.
+
+python3 triage_cli.py scan --roots /srv/archive --fresh --no-progress
+python3 triage_cli.py analyze
+infisical run --path=/ai-storage-triage -- python3 triage_cli.py triage
+python3 triage_cli.py preview --group-by folder --limit 25
+python3 triage_cli.py find --q report --page-size 25
+python3 triage_cli.py export-sidecar --output .runtime/triage-sidecar.json
+python3 triage_server.py --db .runtime/triage.sqlite3 --port 8765
+```
+
+The preview console keeps loopback-only binding, read/preview endpoints, and
+pending-decision overrides, but its rollback endpoints are refused.
+`verify-quarantine-hashes` and `verify-quarantine-roots` are refused on Linux as
+well (including `--dry-run`), so no quarantine audit or upgrade flow is offered
+in this preview. Back up existing databases first; do not perform in-place
+migration or mutations on Linux. Any existing database that is not already a
+complete schema-v5 database is refused before any write (with a clear error and
+exit code 1), and existing schema-v5 databases open read-only without a WAL
+upgrade or migration. Inspect a backed-up schema-v5 copy with `preview`, `find`,
+`export-sidecar`, `batches`, or the loopback console read routes; use a fresh
+database under `.runtime/` for new `scan`/`analyze`/`triage` work. Pre-v5 and
+Windows schema migration approval remains a separate decision. Known Linux
+limitations (including the POSIX filename-validation policy and unsupported
+`/`, tmpfs, or network quarantine targets) are in `docs/LIMITATIONS.md`. Draft
+release notes and the Linux checksum entry format are in
+`docs/LINUX_PREVIEW_RELEASE_NOTES.md`.
+
 ## Safety invariants
 
 - No permanent deletion in automated code; quarantine-only moves with rollback. Quarantine
@@ -183,8 +232,10 @@ triage_sidecar.py                read-only triage-sidecar/1 derived-artifact JSO
 triage_sidecar_output.py         create-only, link-safe sidecar output writer
 triage_server.py                  loopback-only review API and static frontend host
 triage_cli.py                    scan, analyze, triage, execute, rollback, purge, batches, find, export
+triage_linux_preview.py          read-only Linux preview mutation-refusal guard
 frontend/                        index.html, app.js, style.css (safe DOM rendering only)
 config/triage.config.json        thresholds, drive priority, deny-list, Infisical references
+config/triage.config.linux.example.json  POSIX local-overlay example (roots, drive_priority)
 tests/helpers.py                 synthetic C_mock / D_mock / E_mock fixture builder
 tests/test_guardrails.py         guardrail, deny-list, reparse, and redaction tests
 tests/test_scanner.py            schema, inventory, rescan, and ancestor-gate tests
@@ -200,6 +251,7 @@ tests/test_adversarial.py        consolidated Phase 7 adversarial and crash-regr
 tests/test_stress_release.py     release stress: resume/--fresh, stale bindings, fail-closed, journal, loopback
 docs/ACCEPTANCE.md               console API, acceptance checklist, live-drive onboarding
 docs/LIMITATIONS.md              platform, CI, LLM, console, and storage scope boundaries
+docs/LINUX_PREVIEW_RELEASE_NOTES.md  draft Linux preview release notes and checksum format
 .github/workflows/ci.yml         windows-latest compileall + unittest workflow
 ```
 
diff --git a/docs/LIMITATIONS.md b/docs/LIMITATIONS.md
index d2cc12c..5a0b585 100644
--- a/docs/LIMITATIONS.md
+++ b/docs/LIMITATIONS.md
@@ -9,6 +9,28 @@ together with `README.md` (safety invariants) and `docs/ACCEPTANCE.md`
 - **Windows-first.** Windows 10/11 with the `py` launcher and Python 3.11+ is the
   supported target. Volume identity comes from `GetVolumeInformationW` (the
   mounted volume serial and label).
+- **Linux read-only preview.** On Linux (Python 3.11+, `python3`, standard
+  library only), only the read-only surface is supported: `scan`, `analyze`,
+  `triage`, `preview`, `find`, `export-sidecar`, and the loopback review
+  console. Mutation commands and console rollback endpoints refuse on POSIX; no
+  quarantine moves, restores, or purges run on Linux in this release.
+  `verify-quarantine-hashes` and `verify-quarantine-roots` also refuse on POSIX
+  (including `--dry-run`), so the preview offers no quarantine audit or upgrade
+  flow. Back up existing databases first; do not perform in-place migration or
+  mutations on Linux. An existing database that is not already complete schema
+  v5 is refused before any write with a clear error and exit code 1; existing
+  schema-v5 databases are opened without a WAL upgrade or schema migration and
+  can be inspected read-only with `preview`, `find`, `export-sidecar`, `batches`,
+  or the console read routes. Use a fresh database under `.runtime/` for new
+  `scan`/`analyze`/`triage` work. Run unprivileged with `umask 077`, and copy
+  `config/triage.config.linux.example.json` to `config/triage.config.local.json`
+  for POSIX roots and drive priority. `/`, tmpfs, and network mounts are not
+  supported quarantine targets.
+- **POSIX filename policy.** The current guardrail validator applies
+  Windows-safe filename rules on every platform (fail closed). On Linux,
+  otherwise valid names containing `:`, `\`, a trailing `.` or space, or a
+  Windows reserved stem are rejected or skipped as invalid path form. This is a
+  known preview limitation to be resolved in later Linux platform work.
 - On non-Windows hosts, an unmounted drive, or any volume-info failure, the
   serial is reported as `NULL` ("unknown"). Scan resume, quarantine moves,
   rollback, and purge **fail closed** when they cannot prove the volume identity;
@@ -39,6 +61,10 @@ together with `README.md` (safety invariants) and `docs/ACCEPTANCE.md`
 - **No live-drive onboarding in automation.** Real-volume onboarding is
   operator-run and documented in `docs/ACCEPTANCE.md`. A green suite proves the
   safety logic, not that a particular drive is a good cleanup candidate.
+- **Linux preview verification is a focused native-Linux smoke run.** CI remains
+  `windows-latest`. The Linux preview is checked with `python3 -m compileall`,
+  focused hermetic suites, and a synthetic read-only workflow; the full Linux
+  suite and Windows+Ubuntu CI matrix are deferred.
 - The loopback console is started on an ephemeral `127.0.0.1` port in tests; all
   requests stay on loopback.
 
diff --git a/tests/test_sidecar.py b/tests/test_sidecar.py
index efa817d..fdc4c84 100644
--- a/tests/test_sidecar.py
+++ b/tests/test_sidecar.py
@@ -9,11 +9,15 @@ and no network/LLM call is made.
 from __future__ import annotations
 
 import json
+import sqlite3
 import unittest
+from pathlib import Path
 from unittest import mock
 
 import triage_guardrails as guardrails
+import triage_platform as platform
 import triage_sidecar as sidecar
+from tests import helpers
 from tests.sidecar_fixtures import (
     FIXTURE_TS,
     SidecarTestCase,
@@ -481,6 +485,128 @@ class ProvenanceContractTests(SidecarTestCase):
         )
 
 
+class PosixLegacyActionJoinTests(SidecarTestCase):
+    """Legacy NULL-file_id actions join by v5 path key, never POSIX NOCASE."""
+
+    def _add_posix_file(self, run_id: int, abs_path: str, rel_path: str) -> int:
+        assert self.connection is not None
+        parent, _separator, filename = abs_path.rpartition("/")
+        ext = "." + filename.rsplit(".", 1)[1] if "." in filename else ""
+        cursor = self.connection.execute(
+            "INSERT INTO files (rel_path, abs_path, path_key, rel_path_key, "
+            "parent_dir, filename, ext, size_bytes, mtime_utc, ctime_utc, "
+            "nlink, is_reparse, scan_run_id, status) "
+            "VALUES (?, ?, ?, ?, ?, ?, ?, 100, ?, ?, 1, 0, ?, 'active')",
+            (
+                rel_path,
+                abs_path,
+                abs_path,
+                rel_path,
+                parent,
+                filename,
+                ext,
+                FIXTURE_TS,
+                FIXTURE_TS,
+                run_id,
+            ),
+        )
+        self.connection.commit()
+        return int(cursor.lastrowid)
+
+    def _seed_posix_case_pair(self) -> tuple[int, int, int]:
+        assert self.connection is not None
+        cursor = self.connection.execute(
+            "INSERT INTO scan_runs (started_at, finished_at, status, platform) "
+            "VALUES (?, ?, 'completed', 'posix')",
+            (FIXTURE_TS, FIXTURE_TS),
+        )
+        self.connection.commit()
+        run_id = int(cursor.lastrowid)
+        self.run_id = run_id
+        upper = self._add_posix_file(run_id, "/mnt/x/Report.txt", "Report.txt")
+        lower = self._add_posix_file(run_id, "/mnt/x/report.txt", "report.txt")
+        action = helpers.insert_quarantine_action_row(
+            self.connection,
+            None,
+            original_path="/mnt/x/Report.txt",
+            batch_id="batch-posix",
+            quarantine_path="/mnt/x/_QUARANTINE/batch-posix/Report.txt",
+            moved_at=FIXTURE_TS,
+            platform_kind="posix",
+        )
+        self.close_writer()
+        return upper, lower, action
+
+    def test_posix_case_variants_do_not_share_legacy_action(self) -> None:
+        _upper, _lower, action = self._seed_posix_case_pair()
+        payload = self.export()
+        by_rel = {item["raw_path"]: item for item in payload["artifacts"]}
+        self.assertEqual(set(by_rel), {"Report.txt", "report.txt"})
+        self.assertEqual(
+            by_rel["Report.txt"]["quarantined_path"],
+            "/mnt/x/_QUARANTINE/batch-posix/Report.txt",
+        )
+        self.assertIsNone(by_rel["report.txt"]["quarantined_path"])
+        action_id = f"{sidecar.QUARANTINE_SNAPSHOT_PREFIX}{action}"
+        self.assertIn(action_id, by_rel["Report.txt"]["input_snapshot_ids"])
+        self.assertNotIn(action_id, by_rel["report.txt"]["input_snapshot_ids"])
+
+        batched = self.export(batch="batch-posix")
+        self.assertEqual(
+            [item["raw_path"] for item in batched["artifacts"]], ["Report.txt"]
+        )
+
+    def test_copied_posix_fixture_exports_read_only_without_wal_upgrade(self) -> None:
+        _upper, _lower, action = self._seed_posix_case_pair()
+        raw = sqlite3.connect(self.db_path)
+        try:
+            raw.execute("PRAGMA journal_mode = DELETE")
+            raw.commit()
+        finally:
+            raw.close()
+        copied = self.tmp / "copied-posix.sqlite3"
+        copied.write_bytes(self.db_path.read_bytes())
+        before_hash = _sha256_file(copied)
+        with mock.patch.object(
+            platform, "platform_kind", return_value=platform.PLATFORM_POSIX
+        ):
+            payload = sidecar.export_from_path(copied)
+        by_rel = {item["raw_path"]: item for item in payload["artifacts"]}
+        self.assertEqual(set(by_rel), {"Report.txt", "report.txt"})
+        self.assertIn(
+            f"{sidecar.QUARANTINE_SNAPSHOT_PREFIX}{action}",
+            by_rel["Report.txt"]["input_snapshot_ids"],
+        )
+        self.assertIsNone(by_rel["report.txt"]["quarantined_path"])
+        self.assertEqual(_sha256_file(copied), before_hash)
+        self.assertFalse(Path(str(copied) + "-wal").exists())
+        self.assertFalse(Path(str(copied) + "-shm").exists())
+
+    def test_windows_legacy_exact_key_still_matches_case_insensitively(self) -> None:
+        self.ensure_scan()
+        self.add_file(r"E:\Archive\Temp.bin", rel_path=r"Archive\Temp.bin")
+        assert self.connection is not None
+        helpers.insert_quarantine_action_row(
+            self.connection,
+            None,
+            original_path=r"E:\Archive\temp.bin",
+            original_path_key=r"E:\Archive\temp.bin",
+            batch_id="batch-win",
+            quarantine_path=r"E:\_QUARANTINE\batch-win\Archive\Temp.bin",
+            moved_at=FIXTURE_TS,
+            platform_kind="windows",
+        )
+        self.close_writer()
+        payload = self.export()
+        entry = payload["artifacts"][0]
+        self.assertEqual(
+            entry["quarantined_path"],
+            r"E:\_QUARANTINE\batch-win\Archive\Temp.bin",
+        )
+        batched = self.export(batch="batch-win")
+        self.assertEqual(len(batched["artifacts"]), 1)
+
+
 class VolumeSerialKindTests(SidecarTestCase):
     """┬º2.4: every entry names its volume-identity format."""
 
diff --git a/triage_cli.py b/triage_cli.py
index 53a2f53..03bab9e 100644
--- a/triage_cli.py
+++ b/triage_cli.py
@@ -17,6 +17,9 @@ Commands:
   transient ``-wal``/``-shm`` read scaffolding, and ``--output`` optionally
   creates a new file, but no inventory, decision, or quarantine row is written.
 
+On Linux this release is a read-only preview: mutation commands refuse before
+reading config or opening the database.
+
 Secrets are never read from files.  Run the LLM commands under
 ``infisical run --path=/ai-storage-triage -- py triage_cli.py triage`` (or inject
 the same variables explicitly) so ``llm.base_url_env`` and the referenced API key
@@ -37,6 +40,7 @@ from typing import Any
 import triage_dedupe as dedupe
 import triage_executor as executor
 import triage_guardrails as guardrails
+import triage_linux_preview as linux_preview
 import triage_lookup as lookup
 import triage_preview as preview
 import triage_rules as rules
@@ -848,6 +852,8 @@ def main(argv: Sequence[str] | None = None) -> int:
     parser = build_parser()
     args = parser.parse_args(list(argv) if argv is not None else None)
     try:
+        if args.command in linux_preview.MUTATION_COMMANDS:
+            linux_preview.require_mutation_allowed(args.command)
         config = _load_config(args)
         handler = _HANDLERS[args.command]
         return handler(args, config)
diff --git a/triage_executor.py b/triage_executor.py
index 41df740..86aab45 100644
--- a/triage_executor.py
+++ b/triage_executor.py
@@ -42,6 +42,7 @@ from typing import Any
 
 import triage_guardrails as guardrails
 import triage_identity as content_identity
+import triage_linux_preview as linux_preview
 import triage_platform as platform
 import triage_scanner as scanner
 import triage_schema as schema
@@ -615,6 +616,8 @@ def execute_quarantine(
     """
 
     dry_run = _require_bool(dry_run, "dry_run")
+    if not dry_run:
+        linux_preview.require_mutation_allowed("execute")
     min_confidence = guardrails.validate_quarantine_min_confidence(
         min_confidence, label="min_confidence"
     )
diff --git a/triage_executor_journal.py b/triage_executor_journal.py
index 6af077b..16ced04 100644
--- a/triage_executor_journal.py
+++ b/triage_executor_journal.py
@@ -19,6 +19,7 @@ from collections.abc import Iterable
 from datetime import datetime
 
 import triage_guardrails as guardrails
+import triage_linux_preview as linux_preview
 import triage_schema as schema
 
 from triage_executor_journal_purge import (
@@ -102,6 +103,7 @@ def reconcile_quarantine_journal(
     are recorded as ``needs_operator`` and block later operations on those paths.
     """
 
+    linux_preview.require_mutation_allowed("reconcile")
     if connection.row_factory is None:
         connection.row_factory = sqlite3.Row
     now_iso = _utc_iso_for(now)
diff --git a/triage_executor_purge.py b/triage_executor_purge.py
index cccc706..c232344 100644
--- a/triage_executor_purge.py
+++ b/triage_executor_purge.py
@@ -11,6 +11,7 @@ from datetime import datetime, timedelta, timezone
 from typing import Any
 
 import triage_guardrails as guardrails
+import triage_linux_preview as linux_preview
 import triage_schema as schema
 
 from triage_executor_fs import _prune_empty_parents
@@ -77,6 +78,8 @@ def purge_quarantine(
 
     confirm = _require_bool(confirm, "confirm")
     dry_run = _require_bool(dry_run, "dry_run")
+    if not dry_run:
+        linux_preview.require_mutation_allowed("purge-quarantine")
     if float(older_than_days) < 0:
         raise ValueError("older_than_days must be non-negative")
     if batch_id is not None:
diff --git a/triage_executor_rollback.py b/triage_executor_rollback.py
index 31e2e15..749e162 100644
--- a/triage_executor_rollback.py
+++ b/triage_executor_rollback.py
@@ -11,6 +11,7 @@ from datetime import datetime, timezone
 from typing import Any
 
 import triage_guardrails as guardrails
+import triage_linux_preview as linux_preview
 import triage_platform as platform
 import triage_schema as schema
 
@@ -535,6 +536,8 @@ def rollback_batch(
     """Restore every live quarantined action in ``batch_id`` to its original path."""
 
     dry_run = _require_bool(dry_run, "dry_run")
+    if not dry_run:
+        linux_preview.require_mutation_allowed("rollback-batch")
     validated_batch = validate_batch_id(batch_id)
     if connection.row_factory is None:
         connection.row_factory = sqlite3.Row
@@ -593,6 +596,8 @@ def rollback_path(
     """Restore one file by its exact original path."""
 
     dry_run = _require_bool(dry_run, "dry_run")
+    if not dry_run:
+        linux_preview.require_mutation_allowed("rollback-path")
     absolute = _absolute(original_path)
     if connection.row_factory is None:
         connection.row_factory = sqlite3.Row
diff --git a/triage_executor_verify.py b/triage_executor_verify.py
index b86211a..749c23e 100644
--- a/triage_executor_verify.py
+++ b/triage_executor_verify.py
@@ -11,6 +11,7 @@ from datetime import datetime
 from typing import Any
 
 import triage_guardrails as guardrails
+import triage_linux_preview as linux_preview
 import triage_schema as schema
 
 from triage_executor_journal import (
@@ -61,6 +62,8 @@ def verify_quarantine_hashes(
     """
 
     dry_run = _require_bool(dry_run, "dry_run")
+    if not dry_run:
+        linux_preview.require_mutation_allowed("verify-quarantine-hashes")
     if batch_id is not None:
         validate_batch_id(batch_id)
     guard = schema.writer_lock(connection) if not dry_run else nullcontext()
@@ -353,6 +356,8 @@ def verify_quarantine_provenance(
     """
 
     dry_run = _require_bool(dry_run, "dry_run")
+    if not dry_run:
+        linux_preview.require_mutation_allowed("verify-quarantine-roots")
     if batch_id is not None:
         validate_batch_id(batch_id)
     explicit_qroot = validate_quarantine_root(drive_root, None)
diff --git a/triage_schema.py b/triage_schema.py
index a2d59b4..6311825 100644
--- a/triage_schema.py
+++ b/triage_schema.py
@@ -42,9 +42,11 @@ from datetime import datetime, timezone
 from pathlib import Path
 from typing import BinaryIO
 
+import triage_linux_preview as linux_preview
 from triage_schema_v5 import (
     SchemaMigrationError,
     migrate_v4_to_v5,
+    structure_problems,
     verify_v5_schema,
 )
 from triage_schema_v5 import compute_path_key as compute_path_key
@@ -53,6 +55,16 @@ from triage_schema_v5 import compute_rel_path_key as compute_rel_path_key
 SCHEMA_VERSION = 5
 MEMORY_DATABASE = ":memory:"
 
+EXISTING_DATABASE_MIGRATION_REFUSED_MESSAGE = (
+    "existing database requires schema v5 migration or repair on the read-only "
+    "Linux preview; back up the database first and use a copy or a fresh "
+    "database under .runtime/ instead of migrating in place"
+)
+
+
+class ExistingDatabaseMigrationRefused(SchemaMigrationError):
+    """Raised before any write when an existing DB needs v5 migration on POSIX."""
+
 FILE_STATUSES: tuple[str, ...] = ("active", "quarantined", "restored", "missing")
 SCAN_RUN_STATUSES: tuple[str, ...] = ("running", "completed", "failed", "aborted")
 JOURNAL_OPERATIONS: tuple[str, ...] = ("move", "rollback", "purge")
@@ -109,6 +121,55 @@ def _is_memory(db_path: str | Path) -> bool:
     return text == MEMORY_DATABASE or text.startswith("file::memory:")
 
 
+def _database_version_stamp(connection: sqlite3.Connection) -> int:
+    user_version = int(connection.execute("PRAGMA user_version").fetchone()[0])
+    recorded = 0
+    try:
+        row = connection.execute(
+            "SELECT value FROM schema_meta WHERE key = 'schema_version'"
+        ).fetchone()
+        if row is not None:
+            recorded = int(row[0])
+    except (sqlite3.Error, TypeError, ValueError):
+        recorded = 0
+    return max(user_version, recorded)
+
+
+def _inspect_existing_database(path: Path, *, timeout: float = 30.0) -> None:
+    """Fail closed when an existing DB is not already a complete v5 database.
+
+    Runs on a separate read-only connection before the caller opens a
+    read-write handle, so a POSIX preview open can never change journal mode,
+    run the v5 migration, or write a pre-v5 backup.  The default
+    ``connect_database`` path keeps its Windows migration behaviour.
+    """
+
+    try:
+        reader = sqlite3.connect(
+            f"{path.as_uri()}?mode=ro", uri=True, timeout=timeout
+        )
+    except sqlite3.Error as error:
+        raise SchemaMigrationError(f"schema v5 inspection failed: {error}") from error
+    try:
+        reader.row_factory = sqlite3.Row
+        reader.execute("PRAGMA busy_timeout = 5000")
+        newest = _database_version_stamp(reader)
+        if newest > SCHEMA_VERSION:
+            raise SchemaMigrationError(
+                f"database schema version {newest} is newer than this build "
+                f"({SCHEMA_VERSION}); upgrade the tool"
+            )
+        problems = structure_problems(reader, include_quarantine=True)
+    except sqlite3.Error as error:
+        raise SchemaMigrationError(f"schema v5 inspection failed: {error}") from error
+    finally:
+        reader.close()
+    if problems:
+        raise ExistingDatabaseMigrationRefused(
+            EXISTING_DATABASE_MIGRATION_REFUSED_MESSAGE
+        )
+
+
 def connect_database(
     db_path: str | Path = MEMORY_DATABASE,
     *,
@@ -123,28 +184,41 @@ def connect_database(
 
     Initialization runs the single-transaction v5 migration
     (:func:`triage_schema_v5.migrate_v4_to_v5`).  A refused, locked or corrupt
-    migration closes the handle before re-raising, so a failed open never leaks a
-    SQLite file handle on Windows.  ``locked``/``busy`` failures surface as
+    migration closes the handle before re-raising, so a failed open never leaks
+    a SQLite file handle on Windows.  ``locked``/``busy`` failures surface as
     :class:`SchemaMigrationError` with an :class:`sqlite3.OperationalError` cause.
+
+    On the read-only POSIX preview, an existing database is inspected read-only
+    first: if it is not already complete schema v5 the open is refused before
+    any journal-mode, WAL, migration, or backup write.  An existing complete v5
+    database is opened without a WAL upgrade or schema initialization.
     """
 
+    resolved: Path | None = None
+    guarded_existing = False
     if not _is_memory(db_path):
-        Path(db_path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
+        resolved = Path(db_path).expanduser().resolve()
+        exists = resolved.is_file()
+        resolved.parent.mkdir(parents=True, exist_ok=True)
+        guarded_existing = exists and linux_preview.is_read_only_preview_host()
+        if guarded_existing and resolved is not None:
+            _inspect_existing_database(resolved, timeout=timeout)
 
     connection = sqlite3.connect(str(db_path), timeout=timeout)
     try:
         connection.row_factory = sqlite3.Row
         connection.execute("PRAGMA busy_timeout = 5000")
         connection.execute("PRAGMA foreign_keys = ON")
-        try:
-            connection.execute("PRAGMA journal_mode = WAL")
-        except sqlite3.DatabaseError as error:
-            # A non-SQLite file fails here before the migration can inspect it.
-            raise SchemaMigrationError(
-                f"schema v5 inspection failed: {error}"
-            ) from error
+        if not guarded_existing:
+            try:
+                connection.execute("PRAGMA journal_mode = WAL")
+            except sqlite3.DatabaseError as error:
+                # A non-SQLite file fails here before the migration can inspect it.
+                raise SchemaMigrationError(
+                    f"schema v5 inspection failed: {error}"
+                ) from error
         connection.execute("PRAGMA synchronous = NORMAL")
-        if initialize:
+        if initialize and not guarded_existing:
             initialize_schema(connection)
     except BaseException:
         connection.close()
@@ -158,12 +232,16 @@ def connect_readonly_database(
     """Open an existing database in SQLite read-only mode.
 
     Used by read-only preview commands so they cannot create a database, write
-    schema metadata, or change journal mode.  The caller closes the connection.
+    schema metadata, or change journal mode.  On the read-only POSIX preview an
+    existing database that still needs v5 migration or repair is refused with a
+    copy-first error before any query runs.  The caller closes the connection.
     """
 
     path = Path(db_path).expanduser().resolve()
     if not path.is_file():
         raise FileNotFoundError(f"database not found: {path}")
+    if linux_preview.is_read_only_preview_host():
+        _inspect_existing_database(path, timeout=timeout)
     connection = sqlite3.connect(
         f"{path.as_uri()}?mode=ro", uri=True, timeout=timeout
     )
diff --git a/triage_server.py b/triage_server.py
index 40a93e0..c6c1d17 100644
--- a/triage_server.py
+++ b/triage_server.py
@@ -26,7 +26,9 @@ Endpoints
 * ``GET  /api/quarantine/batches/<id>`` ΓÇö every action in one batch.
 * ``POST /api/quarantine/batches/<id>/rollback`` ΓÇö preview (default) or restore a
   whole batch.  A real restore requires ``{"dry_run": false, "confirm": true}``.
+  Refused with HTTP 403 on POSIX in the read-only Linux preview.
 * ``POST /api/quarantine/actions/<id>/rollback`` ΓÇö restore one quarantined file.
+  Refused with HTTP 403 on POSIX in the read-only Linux preview.
 
 The frontend lives in ``frontend/`` and is served from a fixed allow-list.  It uses
 only safe DOM APIs (``createElement``/``textContent``) so filenames and LLM text can
@@ -58,6 +60,7 @@ from urllib.parse import parse_qs, unquote, unquote_plus, urlsplit
 import triage_executor as executor
 import triage_guardrails as guardrails
 import triage_identity as content_identity
+import triage_linux_preview as linux_preview
 import triage_lookup as lookup
 import triage_platform as platform
 import triage_preview as preview
@@ -149,6 +152,12 @@ class ApiError(Exception):
 # --------------------------------------------------------------------------- #
 
 
+def _require_rollback_allowed(operation: str) -> None:
+    reason = linux_preview.mutation_refusal_reason()
+    if reason:
+        raise ApiError(403, "mutation_disabled", f"{operation}: {reason}")
+
+
 def _clean_text(value: Any, limit: int = MAX_REASON_CHARS) -> str:
     if not isinstance(value, str):
         return ""
@@ -1190,6 +1199,7 @@ def rollback_batch(
     *,
     policy: guardrails.GuardrailPolicy | None = None,
 ) -> dict[str, Any]:
+    _require_rollback_allowed("rollback-batch")
     validated_batch = _validated_batch_id(batch_id)
     dry_run, _confirm = _rollback_options(payload)
     try:
@@ -1208,6 +1218,7 @@ def rollback_action(
     *,
     policy: guardrails.GuardrailPolicy | None = None,
 ) -> dict[str, Any]:
+    _require_rollback_allowed("rollback-action")
     dry_run, _confirm = _rollback_options(payload)
     row = connection.execute(
         "SELECT * FROM quarantine_actions WHERE action_id = ? AND status = 'quarantined'",
@@ -1531,6 +1542,7 @@ class TriageRequestHandler(BaseHTTPRequestHandler):
 
         match = _BATCH_ROLLBACK_RE.fullmatch(path)
         if match:
+            _require_rollback_allowed("rollback-batch")
             batch_id = _validated_batch_id(match.group(1))
             with open_database(self.server.db_path) as connection:
                 response = rollback_batch(
@@ -1544,6 +1556,7 @@ class TriageRequestHandler(BaseHTTPRequestHandler):
 
         match = _ACTION_ROLLBACK_RE.fullmatch(path)
         if match:
+            _require_rollback_allowed("rollback-action")
             with open_database(self.server.db_path) as connection:
                 response = rollback_action(
                     connection,
@@ -1760,7 +1773,13 @@ def main(argv: Sequence[str] | None = None) -> int:
             rules_path=rules_path,
             policy=policy,
         )
-    except (guardrails.ConfigError, FileNotFoundError, ValueError, OSError) as error:
+    except (
+        guardrails.ConfigError,
+        FileNotFoundError,
+        schema.SchemaMigrationError,
+        ValueError,
+        OSError,
+    ) as error:
         print(f"error: {guardrails.redact_text(str(error))}", file=sys.stderr)
         return 1
 
diff --git a/triage_sidecar.py b/triage_sidecar.py
index be81403..ce37738 100644
--- a/triage_sidecar.py
+++ b/triage_sidecar.py
@@ -90,28 +90,59 @@ _AUTHORITATIVE_DECISION_STATUSES: frozenset[str] = frozenset(
     {"pending", "applied"}
 )
 
-_SELECT_SQL = (
-    "SELECT f.file_id, f.scan_run_id, f.drive_serial, f.rel_path, f.abs_path, "
-    "       f.size_bytes, f.mtime_utc, f.ctime_utc, f.inode_id, f.nlink, "
-    "       f.full_hash, f.content_generation, "
-    "       d.decision_id, d.verdict, d.confidence, d.category, "
-    "       d.decision_source, d.status AS decision_status, "
-    "       d.source_content_generation, d.source_content_identity, "
-    "       q.action_id AS quarantine_action_id, "
-    "       q.status AS quarantine_status, "
-    "       q.quarantine_path AS quarantined_path "
-    "FROM files f "
-    "LEFT JOIN triage_decisions d ON d.file_id = f.file_id "
-    "LEFT JOIN quarantine_actions q ON q.action_id = ("
-    "    SELECT qa.action_id FROM quarantine_actions qa "
-    "    WHERE qa.file_id = f.file_id "
-    "       OR (qa.file_id IS NULL "
-    "           AND qa.original_path = f.abs_path COLLATE NOCASE) "
-    "    ORDER BY qa.action_id DESC LIMIT 1"
-    ") "
-    "WHERE f.status <> 'missing'"
+# Legacy quarantine rows without ``file_id`` match by the v5 identity key:
+# BINARY-exact on POSIX and ASCII-folded on Windows.  The platform-gated
+# ``lower()`` fallback preserves Windows case-insensitive matches for a legacy
+# action whose key was stored un-folded; on POSIX it never folds distinct paths.
+_LEGACY_ACTION_MATCH = (
+    "qa.original_path_key = f.path_key "
+    "OR (COALESCE((SELECT r.platform FROM scan_runs r "
+    "WHERE r.run_id = f.scan_run_id), 'windows') = 'windows' "
+    "AND lower(qa.original_path_key) COLLATE BINARY = f.path_key)"
 )
 
+_LEGACY_V4_ACTION_MATCH = "qa.original_path = f.abs_path COLLATE NOCASE"
+
+
+def _has_v5_path_keys(connection: sqlite3.Connection) -> bool:
+    file_columns = {
+        str(row[1]) for row in connection.execute("PRAGMA table_info(files)")
+    }
+    action_columns = {
+        str(row[1])
+        for row in connection.execute("PRAGMA table_info(quarantine_actions)")
+    }
+    return (
+        {"path_key", "rel_path_key"} <= file_columns
+        and "original_path_key" in action_columns
+    )
+
+
+def _select_sql(*, use_v5_keys: bool) -> str:
+    action_match = (
+        _LEGACY_ACTION_MATCH if use_v5_keys else _LEGACY_V4_ACTION_MATCH
+    )
+    return (
+        "SELECT f.file_id, f.scan_run_id, f.drive_serial, f.rel_path, f.abs_path, "
+        "       f.size_bytes, f.mtime_utc, f.ctime_utc, f.inode_id, f.nlink, "
+        "       f.full_hash, f.content_generation, "
+        "       d.decision_id, d.verdict, d.confidence, d.category, "
+        "       d.decision_source, d.status AS decision_status, "
+        "       d.source_content_generation, d.source_content_identity, "
+        "       q.action_id AS quarantine_action_id, "
+        "       q.status AS quarantine_status, "
+        "       q.quarantine_path AS quarantined_path "
+        "FROM files f "
+        "LEFT JOIN triage_decisions d ON d.file_id = f.file_id "
+        "LEFT JOIN quarantine_actions q ON q.action_id = ("
+        "    SELECT qa.action_id FROM quarantine_actions qa "
+        "    WHERE qa.file_id = f.file_id "
+        "       OR (qa.file_id IS NULL AND (" + action_match + ")) "
+        "    ORDER BY qa.action_id DESC LIMIT 1"
+        ") "
+        "WHERE f.status <> 'missing'"
+    )
+
 _ORDER_BY = " ORDER BY f.abs_path COLLATE NOCASE ASC, f.file_id ASC"
 
 # Tables that make up the logical database snapshot.  ``user_version`` and the
@@ -517,14 +548,16 @@ def _validate_path_filter(value: str | None, label: str) -> str | None:
     return guardrails.validate_path_form(value)
 
 
-def _batch_clause(batch: str) -> tuple[str, list[Any]]:
+def _batch_clause(batch: str, *, use_v5_keys: bool) -> tuple[str, list[Any]]:
+    action_match = (
+        _LEGACY_ACTION_MATCH if use_v5_keys else _LEGACY_V4_ACTION_MATCH
+    )
     return (
         "EXISTS ("
-        "SELECT 1 FROM quarantine_actions qb "
-        "WHERE qb.batch_id = ? AND ("
-        "qb.file_id = f.file_id OR ("
-        "qb.file_id IS NULL "
-        "AND qb.original_path = f.abs_path COLLATE NOCASE)))",
+        "SELECT 1 FROM quarantine_actions qa "
+        "WHERE qa.batch_id = ? AND ("
+        "qa.file_id = f.file_id OR ("
+        "qa.file_id IS NULL AND (" + action_match + "))))",
         [validate_batch_id(batch)],
     )
 
@@ -538,10 +571,13 @@ def _collect_artifacts(
     root: str | None,
     db_snapshot_id: str,
 ) -> list[dict[str, Any]]:
-    sql = _SELECT_SQL
+    use_v5_keys = _has_v5_path_keys(connection)
+    sql = _select_sql(use_v5_keys=use_v5_keys)
     params: list[Any] = []
     if batch is not None:
-        clause, batch_params = _batch_clause(batch)
+        clause, batch_params = _batch_clause(
+            batch, use_v5_keys=use_v5_keys
+        )
         sql = f"{sql} AND {clause}"
         params.extend(batch_params)
     sql = f"{sql}{_ORDER_BY}"
diff --git a/triage_linux_preview.py b/triage_linux_preview.py
new file mode 100644
index 0000000..ef48be9
--- /dev/null
+++ b/triage_linux_preview.py
@@ -0,0 +1,62 @@
+"""Read-only Linux preview guard for quarantine and mutation surfaces.
+
+The Linux preview release intentionally exposes only the read-only pipeline:
+``scan``, ``analyze``, ``triage``, ``preview``, ``find``, ``export-sidecar``,
+and the loopback review console's read/preview endpoints.  Filesystem mutation
+and executor journal commands are not enabled on POSIX until the M3 executor,
+placement, and per-mutation mount-safety work is complete.
+
+Every refusal is fail-closed: unsupported platforms are refused as well, and
+Windows keeps its existing behaviour.
+"""
+
+from __future__ import annotations
+
+import triage_platform as platform
+
+MUTATION_DISABLED_MESSAGE = (
+    "mutation is disabled in the read-only Linux preview; use scan, analyze, "
+    "triage, preview, find, export-sidecar, or the loopback console"
+)
+
+#: CLI subcommands that mutate quarantine state or the filesystem.
+MUTATION_COMMANDS: frozenset[str] = frozenset(
+    {
+        "execute",
+        "rollback",
+        "purge-quarantine",
+        "verify-quarantine-hashes",
+        "verify-quarantine-roots",
+        "reconcile",
+    }
+)
+
+
+def is_read_only_preview_host() -> bool:
+    """Return true on POSIX and on unsupported hosts (fail closed)."""
+
+    try:
+        kind = platform.platform_kind()
+    except platform.PlatformError:
+        return True
+    return kind != platform.PLATFORM_WINDOWS
+
+
+def mutation_refusal_reason() -> str:
+    """Return a safe refusal message when mutation is disabled, else ``""``."""
+
+    try:
+        kind = platform.platform_kind()
+    except platform.PlatformError:
+        return "mutation is disabled on this platform; only the read-only preview is supported"
+    if kind == platform.PLATFORM_POSIX:
+        return MUTATION_DISABLED_MESSAGE
+    return ""
+
+
+def require_mutation_allowed(operation: str = "mutation") -> None:
+    """Raise ``ValueError`` before any mutation on a read-only preview host."""
+
+    reason = mutation_refusal_reason()
+    if reason:
+        raise ValueError(f"{operation}: {reason}")
diff --git a/tests/test_linux_preview_guard.py b/tests/test_linux_preview_guard.py
new file mode 100644
index 0000000..e13d4ae
--- /dev/null
+++ b/tests/test_linux_preview_guard.py
@@ -0,0 +1,259 @@
+"""Read-only Linux preview: mutation-refusal guard and entrypoint tests.
+
+These tests patch the host platform sympathetically so they exercise the POSIX
+refusal on any developer host without touching a real volume or moving a file.
+"""
+
+from __future__ import annotations
+
+import contextlib
+import http.client
+import io
+import json
+import tempfile
+import threading
+import unittest
+from pathlib import Path
+from unittest import mock
+
+import triage_cli as cli
+import triage_executor as executor
+import triage_linux_preview as linux_preview
+import triage_platform as platform
+import triage_schema as schema
+import triage_server as server
+
+REPO_ROOT = Path(__file__).resolve().parents[1]
+FRONTEND = REPO_ROOT / "frontend"
+FIXTURE_PARENT = REPO_ROOT / ".runtime" / "test-tmp"
+
+
+def _posix_host():
+    return mock.patch.object(
+        platform, "platform_kind", return_value=platform.PLATFORM_POSIX
+    )
+
+
+def _run_cli(argv: list[str]) -> tuple[int, str, str]:
+    stdout = io.StringIO()
+    stderr = io.StringIO()
+    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
+        code = cli.main(argv)
+    return code, stdout.getvalue(), stderr.getvalue()
+
+
+class LinuxPreviewGuardTests(unittest.TestCase):
+    def test_windows_host_keeps_mutations_allowed(self) -> None:
+        with mock.patch.object(
+            platform, "platform_kind", return_value=platform.PLATFORM_WINDOWS
+        ):
+            self.assertEqual(linux_preview.mutation_refusal_reason(), "")
+            linux_preview.require_mutation_allowed("execute")
+
+    def test_posix_host_and_unsupported_host_fail_closed(self) -> None:
+        with _posix_host():
+            self.assertIn(
+                "read-only Linux preview", linux_preview.mutation_refusal_reason()
+            )
+            with self.assertRaisesRegex(ValueError, "read-only Linux preview"):
+                linux_preview.require_mutation_allowed("execute")
+        with mock.patch.object(
+            platform,
+            "platform_kind",
+            side_effect=platform.UnsupportedPlatform("unsupported"),
+        ):
+            self.assertTrue(linux_preview.mutation_refusal_reason())
+            with self.assertRaisesRegex(ValueError, "disabled"):
+                linux_preview.require_mutation_allowed("execute")
+
+    def test_mutation_command_set_covers_mutating_executor_commands(self) -> None:
+        self.assertEqual(
+            linux_preview.MUTATION_COMMANDS,
+            frozenset(
+                {
+                    "execute",
+                    "rollback",
+                    "purge-quarantine",
+                    "verify-quarantine-hashes",
+                    "verify-quarantine-roots",
+                    "reconcile",
+                }
+            ),
+        )
+        self.assertTrue(
+            linux_preview.MUTATION_COMMANDS.isdisjoint(
+                {
+                    "scan",
+                    "analyze",
+                    "triage",
+                    "preview",
+                    "find",
+                    "export-sidecar",
+                    "batches",
+                }
+            )
+        )
+
+    def test_cli_refuses_mutation_commands_before_config_or_database(self) -> None:
+        cases = {
+            "execute": ["execute", "--apply"],
+            "rollback": ["rollback", "--batch", "batch-preview", "--apply"],
+            "purge-quarantine": ["purge-quarantine", "--confirm", "--apply"],
+            "verify-quarantine-hashes": ["verify-quarantine-hashes", "--apply"],
+            "verify-quarantine-roots": ["verify-quarantine-roots", "--apply"],
+            "reconcile": ["reconcile"],
+        }
+        with tempfile.TemporaryDirectory(prefix="triage-linux-preview-") as temp:
+            root = Path(temp)
+            missing_config = root / "missing.config.json"
+            database = root / "triage.sqlite3"
+            for command in sorted(linux_preview.MUTATION_COMMANDS):
+                with self.subTest(command=command), _posix_host():
+                    code, stdout, stderr = _run_cli(
+                        [
+                            *cases[command],
+                            "--config",
+                            str(missing_config),
+                            "--db",
+                            str(database),
+                        ]
+                    )
+                self.assertEqual(code, 1)
+                self.assertEqual(stdout, "")
+                self.assertIn("read-only Linux preview", stderr)
+                self.assertFalse(missing_config.exists())
+                self.assertFalse(database.exists())
+
+    def test_cli_refuses_dry_run_executor_previews_on_posix(self) -> None:
+        with tempfile.TemporaryDirectory(prefix="triage-linux-preview-") as temp:
+            root = Path(temp)
+            for argv in (
+                ["execute"],
+                ["rollback", "--batch", "batch-preview"],
+            ):
+                with self.subTest(argv=argv), _posix_host():
+                    code, stdout, stderr = _run_cli(
+                        [
+                            *argv,
+                            "--config",
+                            str(root / "missing.config.json"),
+                            "--db",
+                            str(root / "triage.sqlite3"),
+                        ]
+                    )
+                self.assertEqual(code, 1)
+                self.assertEqual(stdout, "")
+                self.assertIn("read-only Linux preview", stderr)
+
+    def test_executor_mutation_apis_refuse_before_touching_connection(self) -> None:
+        calls = {
+            "execute": lambda: executor.execute_quarantine(None, dry_run=False),
+            "rollback-batch": lambda: executor.rollback_batch(
+                None, "batch-preview", dry_run=False
+            ),
+            "rollback-path": lambda: executor.rollback_path(
+                None, "/tmp/example.txt", dry_run=False
+            ),
+            "purge": lambda: executor.purge_quarantine(
+                None, confirm=True, dry_run=False
+            ),
+            "verify-hashes": lambda: executor.verify_quarantine_hashes(
+                None, dry_run=False
+            ),
+            "verify-roots": lambda: executor.verify_quarantine_provenance(
+                None, dry_run=False
+            ),
+            "reconcile": lambda: executor.reconcile_quarantine_journal(None),
+        }
+        with _posix_host():
+            for name, call in calls.items():
+                with self.subTest(operation=name):
+                    with self.assertRaisesRegex(
+                        ValueError, "read-only Linux preview"
+                    ):
+                        call()
+
+
+class LinuxPreviewServerTests(unittest.TestCase):
+    def setUp(self) -> None:
+        FIXTURE_PARENT.mkdir(parents=True, exist_ok=True)
+        self._temp = tempfile.TemporaryDirectory(
+            prefix="triage-linux-preview-", dir=FIXTURE_PARENT
+        )
+        self.addCleanup(self._temp.cleanup)
+        self.root = Path(self._temp.name)
+        self.db_path = self.root / "triage.sqlite3"
+        connection = schema.connect_database(self.db_path)
+        connection.close()
+        self.server = server.create_server(
+            self.db_path,
+            port=0,
+            static_dir=FRONTEND,
+            rules_path=self.root / "operator_rules.jsonl",
+        )
+        self.port = self.server.server_address[1]
+        self.thread = threading.Thread(
+            target=self.server.serve_forever,
+            kwargs={"poll_interval": 0.01},
+            daemon=True,
+        )
+        self.thread.start()
+        self.addCleanup(self._stop_server)
+
+    def _stop_server(self) -> None:
+        self.server.shutdown()
+        self.server.server_close()
+
+    def _request(
+        self, method: str, path: str, payload: dict | None = None
+    ) -> tuple[int, dict]:
+        body = json.dumps(payload).encode("utf-8") if payload is not None else None
+        headers = {"Accept": "application/json"}
+        if body is not None:
+            headers["Content-Type"] = "application/json"
+            headers["Origin"] = f"http://127.0.0.1:{self.port}"
+        connection = http.client.HTTPConnection(
+            "127.0.0.1", self.port, timeout=10
+        )
+        try:
+            connection.request(method, path, body=body, headers=headers)
+            response = connection.getresponse()
+            raw = response.read()
+            return response.status, json.loads(raw.decode("utf-8")) if raw else {}
+        finally:
+            connection.close()
+
+    def test_rollback_endpoints_refuse_on_posix_while_health_still_works(self) -> None:
+        with _posix_host():
+            status, payload = self._request("GET", "/api/health")
+            self.assertEqual(status, 200)
+            self.assertEqual(payload["status"], "ok")
+            for path in (
+                "/api/quarantine/batches/batch-preview/rollback",
+                "/api/quarantine/actions/1/rollback",
+            ):
+                with self.subTest(path=path):
+                    status, payload = self._request(
+                        "POST", path, {"dry_run": True}
+                    )
+                    self.assertEqual(status, 403)
+                    self.assertEqual(payload["error"], "mutation_disabled")
+                    self.assertIn(
+                        "read-only Linux preview", payload["detail"]
+                    )
+        self.assertFalse((self.root / "operator_rules.jsonl").exists())
+
+    def test_rollback_functions_refuse_direct_api_calls_on_posix(self) -> None:
+        with _posix_host():
+            with self.assertRaises(server.ApiError) as batch_error:
+                server.rollback_batch(None, "batch-preview", {})
+            self.assertEqual(batch_error.exception.status, 403)
+            self.assertEqual(batch_error.exception.error, "mutation_disabled")
+            with self.assertRaises(server.ApiError) as action_error:
+                server.rollback_action(None, 1, {})
+            self.assertEqual(action_error.exception.status, 403)
+            self.assertEqual(action_error.exception.error, "mutation_disabled")
+
+
+if __name__ == "__main__":
+    unittest.main()
diff --git a/tests/test_linux_existing_db_guard.py b/tests/test_linux_existing_db_guard.py
new file mode 100644
index 0000000..17e9ec5
--- /dev/null
+++ b/tests/test_linux_existing_db_guard.py
@@ -0,0 +1,334 @@
+"""POSIX preview guard: existing databases never migrate, WAL-upgrade, or backup.
+
+Synthetic SQLite fixtures only; no live volume or real database is touched.
+"""
+
+from __future__ import annotations
+
+import contextlib
+import hashlib
+import http.client
+import io
+import json
+import sqlite3
+import tempfile
+import threading
+import unittest
+from pathlib import Path
+from unittest import mock
+
+import triage_cli as cli
+import triage_platform as platform
+import triage_schema as schema
+import triage_schema_v5 as schema_v5
+import triage_server as server
+
+REPO_ROOT = Path(__file__).resolve().parents[1]
+FRONTEND = REPO_ROOT / "frontend"
+CONFIG = REPO_ROOT / "config" / "triage.config.json"
+SCHEMA_V4_PATH = REPO_ROOT / "tests" / "fixtures" / "schema_v4.sql"
+FIXTURE_PARENT = REPO_ROOT / ".runtime" / "test-tmp"
+
+
+def _posix_host():
+    return mock.patch.object(
+        platform, "platform_kind", return_value=platform.PLATFORM_POSIX
+    )
+
+
+def _sha256(path: Path) -> str:
+    return hashlib.sha256(path.read_bytes()).hexdigest()
+
+
+def _file_names(root: Path) -> list[str]:
+    return sorted(path.name for path in root.iterdir() if path.is_file())
+
+
+def _build_v4_database(path: Path) -> None:
+    connection = sqlite3.connect(path)
+    try:
+        connection.executescript(SCHEMA_V4_PATH.read_text(encoding="utf-8"))
+        connection.execute(
+            "INSERT INTO schema_meta(key, value) VALUES ('schema_version', '4')"
+        )
+        connection.execute(
+            "INSERT INTO scan_runs(run_id, started_at, status) "
+            "VALUES (1, '2026-01-01T00:00:00.000000Z', 'completed')"
+        )
+        connection.execute(
+            "INSERT INTO files (file_id, rel_path, abs_path, parent_dir, filename, "
+            "size_bytes, mtime_utc, ctime_utc, scan_run_id) VALUES "
+            "(1, 'Old\\a.txt', 'C:\\Old\\a.txt', 'C:\\Old', 'a.txt', 3, "
+            "'2026-01-01T00:00:00.000000Z', '2026-01-01T00:00:00.000000Z', 1)"
+        )
+        connection.execute(
+            "INSERT INTO quarantine_actions (batch_id, file_id, original_path, "
+            "quarantine_path, size_bytes, decision_source, confidence, reason, "
+            "status, moved_at) VALUES ('batch-v4', 1, 'C:\\Old\\a.txt', "
+            "'C:\\_QUARANTINE\\batch-v4\\Old\\a.txt', 3, 'rule', 1.0, 'legacy', "
+            "'quarantined', '2026-01-01T00:00:00.000000Z')"
+        )
+        connection.execute("PRAGMA user_version = 4")
+        connection.commit()
+    finally:
+        connection.close()
+
+
+def _build_v5_delete_mode_database(path: Path) -> None:
+    connection = schema.connect_database(path)
+    connection.close()
+    raw = sqlite3.connect(path)
+    try:
+        raw.execute("PRAGMA journal_mode = DELETE")
+        raw.commit()
+    finally:
+        raw.close()
+
+
+class ExistingDatabaseGuardTests(unittest.TestCase):
+    def setUp(self) -> None:
+        FIXTURE_PARENT.mkdir(parents=True, exist_ok=True)
+        self._temp = tempfile.TemporaryDirectory(
+            prefix="triage-linux-db-guard-", dir=FIXTURE_PARENT
+        )
+        self.addCleanup(self._temp.cleanup)
+        self.root = Path(self._temp.name)
+
+    def test_posix_refuses_existing_v4_before_backup_or_migration(self) -> None:
+        db = self.root / "legacy-v4.sqlite3"
+        _build_v4_database(db)
+        before_hash = _sha256(db)
+        before_names = _file_names(self.root)
+        with _posix_host(), \
+                mock.patch.object(
+                    schema_v5,
+                    "migrate_v4_to_v5",
+                    side_effect=AssertionError("migration must not run on POSIX"),
+                ), \
+                mock.patch.object(
+                    schema_v5,
+                    "_backup_before_migration",
+                    side_effect=AssertionError("backup must not run on POSIX"),
+                ), \
+                mock.patch.object(
+                    schema_v5.os,
+                    "replace",
+                    side_effect=AssertionError("os.replace must not run on POSIX"),
+                ):
+            with self.assertRaises(schema.ExistingDatabaseMigrationRefused) as caught:
+                schema.connect_database(db)
+        message = str(caught.exception)
+        self.assertIn("read-only Linux preview", message)
+        self.assertIn("back up", message)
+        self.assertIn("migrating in place", message)
+        self.assertEqual(_sha256(db), before_hash)
+        self.assertEqual(_file_names(self.root), before_names)
+        self.assertEqual(list(self.root.glob("*.pre-v5-*")), [])
+        self.assertFalse(Path(str(db) + "-wal").exists())
+        self.assertFalse(Path(str(db) + "-shm").exists())
+
+    def test_posix_readonly_open_refuses_existing_v4_with_same_error(self) -> None:
+        db = self.root / "legacy-v4.sqlite3"
+        _build_v4_database(db)
+        before_hash = _sha256(db)
+        before_names = _file_names(self.root)
+        with _posix_host():
+            with self.assertRaises(schema.ExistingDatabaseMigrationRefused) as caught:
+                schema.connect_readonly_database(db)
+        self.assertIn("read-only Linux preview", str(caught.exception))
+        self.assertEqual(_sha256(db), before_hash)
+        self.assertEqual(_file_names(self.root), before_names)
+        self.assertEqual(list(self.root.glob("*.pre-v5-*")), [])
+
+    def test_posix_existing_v5_skips_wal_upgrade_and_schema_init(self) -> None:
+        db = self.root / "v5.sqlite3"
+        _build_v5_delete_mode_database(db)
+        before_hash = _sha256(db)
+        before_names = _file_names(self.root)
+        with _posix_host(), mock.patch.object(
+            schema,
+            "initialize_schema",
+            side_effect=AssertionError("schema init must not run for existing DB"),
+        ):
+            connection = schema.connect_database(db)
+            try:
+                schema.verify_schema(connection)
+                journal_mode = connection.execute(
+                    "PRAGMA journal_mode"
+                ).fetchone()[0]
+            finally:
+                connection.close()
+            observer = schema.connect_database(db, initialize=False)
+            try:
+                observer_mode = observer.execute(
+                    "PRAGMA journal_mode"
+                ).fetchone()[0]
+            finally:
+                observer.close()
+            reader = schema.connect_readonly_database(db)
+            try:
+                reader_mode = reader.execute(
+                    "PRAGMA journal_mode"
+                ).fetchone()[0]
+            finally:
+                reader.close()
+        self.assertEqual(journal_mode, "delete")
+        self.assertEqual(observer_mode, "delete")
+        self.assertEqual(reader_mode, "delete")
+        self.assertEqual(_sha256(db), before_hash)
+        self.assertEqual(_file_names(self.root), before_names)
+        self.assertEqual(list(self.root.glob("*.pre-v5-*")), [])
+
+    def test_posix_fresh_database_is_still_created(self) -> None:
+        db = self.root / "fresh.sqlite3"
+        with _posix_host():
+            connection = schema.connect_database(db)
+            try:
+                schema.verify_schema(connection)
+                journal_mode = connection.execute(
+                    "PRAGMA journal_mode"
+                ).fetchone()[0]
+            finally:
+                connection.close()
+        self.assertEqual(journal_mode, "wal")
+        self.assertTrue(db.is_file())
+        self.assertEqual(list(self.root.glob("*.pre-v5-*")), [])
+
+    def test_cli_read_and_write_commands_refuse_v4_with_clear_exit(self) -> None:
+        cases = {
+            "scan": [
+                "scan",
+                "--roots",
+                str(self.root / "synthetic-root"),
+                "--fresh",
+                "--no-progress",
+            ],
+            "analyze": ["analyze"],
+            "preview": ["preview"],
+            "find": ["find"],
+            "export-sidecar": ["export-sidecar"],
+            "batches": ["batches"],
+        }
+        for label, argv in cases.items():
+            with self.subTest(command=label):
+                case_dir = self.root / label
+                case_dir.mkdir()
+                db = case_dir / "legacy-v4.sqlite3"
+                _build_v4_database(db)
+                before_hash = _sha256(db)
+                before_names = _file_names(case_dir)
+                stdout = io.StringIO()
+                stderr = io.StringIO()
+                with _posix_host(), contextlib.redirect_stdout(
+                    stdout
+                ), contextlib.redirect_stderr(stderr):
+                    code = cli.main(
+                        [
+                            *argv,
+                            "--config",
+                            str(CONFIG),
+                            "--db",
+                            str(db),
+                        ]
+                    )
+                self.assertEqual(code, 1)
+                self.assertEqual(stdout.getvalue(), "")
+                self.assertIn("read-only Linux preview", stderr.getvalue())
+                self.assertIn("back up", stderr.getvalue())
+                self.assertEqual(_sha256(db), before_hash)
+                self.assertEqual(_file_names(case_dir), before_names)
+                self.assertEqual(list(case_dir.glob("*.pre-v5-*")), [])
+
+
+class ExistingDatabaseServerGuardTests(unittest.TestCase):
+    def setUp(self) -> None:
+        FIXTURE_PARENT.mkdir(parents=True, exist_ok=True)
+        self._temp = tempfile.TemporaryDirectory(
+            prefix="triage-linux-db-server-", dir=FIXTURE_PARENT
+        )
+        self.addCleanup(self._temp.cleanup)
+        self.root = Path(self._temp.name)
+        self.rules = self.root / "operator_rules.jsonl"
+
+    def _request(
+        self, port: int, method: str, path: str, payload: dict | None = None
+    ) -> tuple[int, dict]:
+        body = json.dumps(payload).encode("utf-8") if payload is not None else None
+        headers = {"Accept": "application/json"}
+        if body is not None:
+            headers["Content-Type"] = "application/json"
+            headers["Origin"] = f"http://127.0.0.1:{port}"
+        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
+        try:
+            connection.request(method, path, body=body, headers=headers)
+            response = connection.getresponse()
+            raw = response.read()
+            return response.status, json.loads(raw.decode("utf-8")) if raw else {}
+        finally:
+            connection.close()
+
+    def test_console_startup_refuses_v4_before_any_write(self) -> None:
+        db = self.root / "legacy-v4.sqlite3"
+        _build_v4_database(db)
+        before_hash = _sha256(db)
+        before_names = _file_names(self.root)
+        with _posix_host():
+            with self.assertRaises(schema.ExistingDatabaseMigrationRefused) as caught:
+                server.create_server(
+                    db,
+                    port=0,
+                    static_dir=FRONTEND,
+                    rules_path=self.rules,
+                )
+        self.assertIn("read-only Linux preview", str(caught.exception))
+        self.assertEqual(_sha256(db), before_hash)
+        self.assertEqual(_file_names(self.root), before_names)
+        self.assertEqual(list(self.root.glob("*.pre-v5-*")), [])
+
+    def test_console_reads_keep_existing_v5_non_wal_mode_untouched(self) -> None:
+        db = self.root / "v5.sqlite3"
+        _build_v5_delete_mode_database(db)
+        before_hash = _sha256(db)
+        before_names = _file_names(self.root)
+        with _posix_host():
+            created = server.create_server(
+                db,
+                port=0,
+                static_dir=FRONTEND,
+                rules_path=self.rules,
+            )
+            port = created.server_address[1]
+            thread = threading.Thread(
+                target=created.serve_forever,
+                kwargs={"poll_interval": 0.01},
+                daemon=True,
+            )
+            thread.start()
+            try:
+                statuses = {}
+                for path in (
+                    "/api/health",
+                    "/api/summary",
+                    "/api/queue",
+                    "/api/find",
+                    "/api/preview",
+                    "/api/quarantine/batches",
+                ):
+                    status, payload = self._request(port, "GET", path)
+                    statuses[path] = status
+                    self.assertEqual(
+                        status,
+                        200,
+                        f"{path}: {payload}",
+                    )
+            finally:
+                created.shutdown()
+                created.server_close()
+        self.assertEqual(set(statuses.values()), {200})
+        self.assertEqual(_sha256(db), before_hash)
+        self.assertEqual(_file_names(self.root), before_names)
+        self.assertEqual(list(self.root.glob("*.pre-v5-*")), [])
+
+
+if __name__ == "__main__":
+    unittest.main()
diff --git a/config/triage.config.linux.example.json b/config/triage.config.linux.example.json
new file mode 100644
index 0000000..d144a0d
--- /dev/null
+++ b/config/triage.config.linux.example.json
@@ -0,0 +1,16 @@
+{
+  "scan": {
+    "roots": [],
+    "exclude_drive_letters": []
+  },
+  "drive_priority": [
+    {
+      "pattern": "/srv/archive",
+      "rank": 10
+    },
+    {
+      "pattern": "/mnt/backup",
+      "rank": 90
+    }
+  ]
+}
diff --git a/docs/LINUX_PREVIEW_RELEASE_NOTES.md b/docs/LINUX_PREVIEW_RELEASE_NOTES.md
new file mode 100644
index 0000000..98c2d06
--- /dev/null
+++ b/docs/LINUX_PREVIEW_RELEASE_NOTES.md
@@ -0,0 +1,172 @@
+# Draft Release Notes ΓÇö Linux Read-Only Preview
+
+> **Draft, not published.** Replace `<version>` and `<sha256>` only after the
+> release commit is tagged and the Linux archive is built. Leave existing
+> Windows assets (including `ai-storage-triage-v0.1.1.zip`) and their checksum
+> lines untouched.
+
+## Release summary
+
+This preview adds a **read-only Linux** surface for the AI Storage Hygiene &
+Semantic Triage Engine. Operators can inventory POSIX roots, run deterministic
+dedupe and rules, optionally run LLM triage, review grouped cleanup previews,
+search metadata, export the `triage-sidecar/1` JSON artifact, and use the
+loopback-only review console.
+
+Filesystem mutation and quarantine maintenance are intentionally disabled on
+Linux in this release. Quarantine moves, rollback, purge, hash/root verification
+and upgrades (`verify-quarantine-hashes`, `verify-quarantine-roots`), and journal
+reconciliation require later executor/placement/mount-safety work and are not
+part of this preview. There is no quarantine audit flow on Linux.
+
+## Included commands
+
+- `python3 triage_cli.py scan`
+- `python3 triage_cli.py analyze`
+- `python3 triage_cli.py triage` (Infisical- or environment-injected secrets only)
+- `python3 triage_cli.py preview`
+- `python3 triage_cli.py find`
+- `python3 triage_cli.py export-sidecar`
+- `python3 triage_cli.py batches`
+- `python3 triage_server.py` (loopback `127.0.0.1` console; read/preview routes
+  and pending-decision overrides)
+
+## Refused on Linux
+
+The following CLI commands refuse before reading config or opening the database:
+
+- `execute` (both dry-run and `--apply`)
+- `rollback` (both preview and `--apply`)
+- `purge-quarantine`
+- `verify-quarantine-hashes` (including dry-run)
+- `verify-quarantine-roots` (including dry-run)
+- `reconcile`
+
+On Windows those two verification commands are quarantine-maintenance checks:
+dry-run inspects metadata and hashes, while `--apply` can write baseline hashes
+or root provenance. Neither command runs in this Linux preview, even as a
+read-only dry-run, so do not expect a full quarantine audit or upgrade flow.
+
+The console rollback endpoints
+(`POST /api/quarantine/batches/<id>/rollback` and
+`POST /api/quarantine/actions/<id>/rollback`) return HTTP `403` with
+`{"error": "mutation_disabled"}` on POSIX. Direct mutation calls into the
+executor API also fail closed on POSIX.
+
+## Requirements and quickstart
+
+- Linux, Python 3.11+, standard library only, unprivileged user.
+- Entrypoints are plain scripts; invoke them with `python3` (no executable bit
+  or shebang is required).
+- Run from the extracted archive root with a private umask:
+
+```bash
+umask 077
+python3 -m compileall -q .
+cp config/triage.config.linux.example.json config/triage.config.local.json
+# Edit roots and drive_priority patterns for your POSIX layout.
+python3 triage_cli.py scan --roots /srv/archive --fresh --no-progress
+python3 triage_cli.py analyze
+python3 triage_cli.py preview --group-by folder --limit 25
+python3 triage_cli.py find --q report --page-size 25
+python3 triage_cli.py export-sidecar --output .runtime/triage-sidecar.json
+python3 triage_server.py --db .runtime/triage.sqlite3 --port 8765
+```
+
+Back up existing databases first; do not perform in-place migration or
+mutations on Linux. Existing schema-v5 databases can be inspected without a WAL
+upgrade or schema migration: back up the database, then inspect the copy with
+`preview`, `find`, `export-sidecar`, `batches`, or the loopback console read
+routes. Any existing database that is not already complete schema v5 is refused
+before any write with a clear error and exit code 1; pre-v5 and Windows schema
+migration approval remains a separate decision. Use a fresh database under
+`.runtime/` for new `scan`/`analyze`/`triage` work. Secret values come from
+Infisical or an explicitly injected process environment; `.env*` files are
+never read or opened. The sidecar writer creates a new output file only, with
+mode `0600` and LF newlines.
+
+## Known limitations
+
+- **Read-only only.** No Linux quarantine, rollback, purge, or journal
+  reconciliation. `/`, tmpfs, and network mounts are not supported quarantine
+  targets.
+- **POSIX filename policy.** The current guardrail validator applies
+  Windows-safe filename rules on Linux: names containing `:`, `\`, a trailing
+  `.` or space, or Windows reserved stems are rejected/skipped as invalid path
+  form (fail closed).
+- **Config defaults.** `config/triage.config.json` keeps Windows drive-priority
+  patterns and `exclude_drive_letters: ["C"]`; provide the POSIX overlay shown
+  above for Linux roots and priority ranks.
+- **Existing databases and schema v5.** The preview expects the v5 inventory
+  schema. Back up existing databases first; do not perform in-place migration
+  or mutations on Linux. Opening an existing database that is not already
+  complete schema v5 fails closed before any WAL upgrade, migration write, or
+  pre-v5 backup rewrite. Existing schema-v5 databases can be inspected with the
+  read-only surface; pre-v5 or Windows databases require separate
+  migration/backup approval before any in-place upgrade. Use a fresh database
+  under `.runtime/` for new scans or triage.
+- **CI.** The GitHub Actions workflow remains `windows-latest`; Linux preview
+  checks are a native-Linux operator smoke run, not full-suite promotion.
+- **Loopback console.** No authentication and no `--host` option; do not expose
+  it through a reverse proxy or tunnel.
+
+## Asset naming
+
+Publish the Linux build as a separate release asset, for example:
+
+```text
+ai-storage-triage-<version>-linux.tar.gz
+```
+
+Download link shape:
+
+```text
+https://github.com/Southeastern-Portal-Systems/ai-storage-triage/releases/download/<version>/ai-storage-triage-<version>-linux.tar.gz
+```
+
+The archive should contain the runtime `triage_*.py` modules, `frontend/`,
+`config/triage.config.json`, `config/triage.config.linux.example.json`, `docs/`,
+`README.md`, and `LICENSE`. Do not bundle `.runtime/`, `data/`, `keys/`,
+databases, logs, or `.env*` files.
+
+## SHA256SUMS entry format
+
+The manifest format is one lowercase 64-character SHA-256 digest, two spaces,
+then the asset filename (the same format `sha256sum -c` expects):
+
+```text
+<sha256>  ai-storage-triage-<version>-linux.tar.gz
+```
+
+Example template only ΓÇö replace both placeholders after building the archive:
+
+```text
+<64-lowercase-hex-sha256>  ai-storage-triage-vX.Y.Z-linux.tar.gz
+```
+
+Generate and verify the line on Linux:
+
+```bash
+sha256sum ai-storage-triage-vX.Y.Z-linux.tar.gz >> SHA256SUMS.txt
+grep ' ai-storage-triage-vX.Y.Z-linux.tar.gz$' SHA256SUMS.txt | sha256sum -c -
+```
+
+Append the new line alongside the existing Windows asset line; do not rewrite
+or remove existing entries. Verify the downloaded archive before extracting:
+
+```bash
+grep ' ai-storage-triage-vX.Y.Z-linux.tar.gz$' SHA256SUMS.txt | sha256sum -c -
+tar -xzf ai-storage-triage-vX.Y.Z-linux.tar.gz
+```
+
+## Verification checklist before publishing
+
+- [ ] Asset built from a deliberate release commit/tag, not a mid-remediation
+      branch.
+- [ ] Native Linux smoke: `python3 -m compileall -q .`, focused hermetic
+      suites, and synthetic read-only workflow under `.runtime/`.
+- [ ] Linux mutation refusal confirmed for every listed CLI command and both
+      console rollback endpoints.
+- [ ] POSIX overlay example loads and `export-sidecar` output is mode `0600`.
+- [ ] `SHA256SUMS.txt` line matches the published Linux archive and existing
+      Windows lines are unchanged.
```

"""Phase 6 tests: loopback server, safe rendering, overrides, and rollback.

Every test uses a temporary SQLite database and synthetic fixture trees under
``.runtime/test-tmp``.  No live drive is scanned, no ``.env`` is read, and no
network request leaves ``127.0.0.1``.  The end-to-end test replays a recorded LLM
response through an in-process transport, so it never contacts a model endpoint.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import socket
import stat
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest import mock

import triage_dedupe as dedupe
import triage_dossier as dossier
import triage_executor as executor
import triage_guardrails as guardrails
import triage_identity as identity
import triage_llm as llm
import triage_lookup as lookup
import triage_rules as rules
import triage_scanner as scanner
import triage_schema as schema
import triage_server as server
from tests.helpers import (
    create_junction,
    insert_file_row,
    insert_quarantine_action_row,
    insert_scan_run,
    remove_junction,
    synthetic_drives,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = REPO_ROOT / "config" / "triage.config.json"
FRONTEND = REPO_ROOT / "frontend"
FIXTURE_PARENT = REPO_ROOT / ".runtime" / "test-tmp"
NOW = datetime(2026, 11, 30, 12, 0, 0, tzinfo=timezone.utc)
_AUTO = object()

EVIL_FILENAME = "<img src=x onerror=alert(1)>.txt"
EVIL_REASON = '<script>alert("review me")</script>'


class CrashInjected(BaseException):
    """Simulate process loss between durable journal steps."""


class ReplayTransport:
    """In-process LLM transport that replays queued responses."""

    def __init__(self, responses: list[llm.HttpResponse]) -> None:
        self.responses = list(responses)
        self.requests: list[llm.HttpRequest] = []

    def __call__(self, request: llm.HttpRequest) -> llm.HttpResponse:
        self.requests.append(request)
        if not self.responses:
            raise AssertionError("transport received more requests than expected")
        return self.responses.pop(0)


class ServerTestCase(unittest.TestCase):
    def setUp(self) -> None:
        FIXTURE_PARENT.mkdir(parents=True, exist_ok=True)
        self._temp = tempfile.TemporaryDirectory(
            prefix="triage-server-", dir=FIXTURE_PARENT
        )
        self.addCleanup(self._temp.cleanup)
        self.root = Path(self._temp.name)
        self.drive = self.root / "D_mock"
        self.drive.mkdir(parents=True, exist_ok=True)
        self.db_path = self.root / "triage.sqlite3"
        self.connection = schema.connect_database(self.db_path)
        self.addCleanup(self.connection.close)
        self.run_id = insert_scan_run(self.connection)
        self.server: server.TriageHTTPServer | None = None
        self.base = ""
        self._volume_patch = mock.patch.object(
            executor,
            "_resolve_volume",
            side_effect=self.resolve_synthetic_volume,
        )
        self._volume_patch.start()
        self.addCleanup(self._volume_patch.stop)

    # -- fixture helpers --------------------------------------------------

    def resolve_synthetic_volume(self, path: Path | str) -> scanner.VolumeIdentity:
        text = os.fspath(path)
        upper = text.upper()
        for letter in ("C", "D", "E"):
            if f"{letter}_MOCK" in upper:
                return scanner.VolumeIdentity(
                    root=str(path),
                    serial=f"FAKE-{letter}",
                    label=f"{letter}_mock",
                )
        return scanner.VolumeIdentity(
            root=str(path), serial="FAKE-D", label="D_mock"
        )

    def add_file(
        self,
        name: str,
        *,
        parent: str = "Loose",
        content: bytes | None = None,
        size_bytes: int | None = None,
        status: str = "active",
        mtime_utc: str | None = None,
        filename: str | None = None,
        drive_serial: object = _AUTO,
    ) -> tuple[int, Path]:
        path = self.drive / parent / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if content is not None:
            path.write_bytes(content)
        resolved_serial = (
            "FAKE-D" if drive_serial is _AUTO else drive_serial
        )
        file_id = insert_file_row(
            self.connection,
            path,
            run_id=self.run_id,
            size_bytes=size_bytes,
            status=status,
            mtime_utc=mtime_utc,
            filename=filename,
            drive_serial=resolved_serial,  # type: ignore[arg-type]
        )
        return file_id, path

    def add_file_row(self, abs_path: str, *, filename: str | None = None) -> int:
        return insert_file_row(
            self.connection,
            abs_path,
            run_id=self.run_id,
            size_bytes=64,
            filename=filename,
        )

    def add_decision(
        self,
        file_id: int,
        *,
        verdict: str = "review",
        confidence: float = 0.4,
        category: str = "ambiguous_data",
        reason: str = "fixture reason",
        source: str = "llm",
        status: str = "pending",
        group_id: int | None = None,
        target_type: str | None = "file",
    ) -> int:
        file_row = self.connection.execute(
            "SELECT * FROM files WHERE file_id = ?", (int(file_id),)
        ).fetchone()
        if file_row is None:
            raise RuntimeError("decision file row is missing")
        source_generation, source_identity = identity.decision_binding(file_row)
        cursor = self.connection.execute(
            "INSERT INTO triage_decisions ("
            "file_id, group_id, verdict, confidence, category, reason, "
            "decision_source, status, created_at, updated_at, target_type, "
            "source_content_generation, source_content_identity"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                file_id,
                group_id,
                verdict,
                confidence,
                category,
                reason,
                source,
                status,
                schema.utc_now_iso(),
                schema.utc_now_iso(),
                target_type,
                source_generation,
                source_identity,
            ),
        )
        self.connection.commit()
        decision_id = cursor.lastrowid
        if decision_id is None:
            raise RuntimeError("SQLite did not return a decision id")
        return int(decision_id)

    def bulk_selection(self, decision_id: int) -> dict[str, Any]:
        """Return the reviewed content binding a browser would submit."""

        row = self.connection.execute(
            "SELECT d.decision_id, d.updated_at AS decision_updated_at, "
            "       d.source_content_generation, d.source_content_identity, "
            "       f.content_generation "
            "FROM triage_decisions d JOIN files f ON f.file_id = d.file_id "
            "WHERE d.decision_id = ?",
            (int(decision_id),),
        ).fetchone()
        if row is None:
            raise RuntimeError(f"decision {decision_id} is missing")
        raw_identity = row["source_content_identity"]
        digest = (
            hashlib.sha256(raw_identity.encode("utf-8")).hexdigest()
            if isinstance(raw_identity, str) and raw_identity
            else None
        )
        source_generation = row["source_content_generation"]
        return {
            "decision_id": int(row["decision_id"]),
            "content_generation": int(row["content_generation"]),
            "source_content_generation": (
                int(source_generation) if source_generation is not None else None
            ),
            "source_content_identity_sha256": digest,
            "decision_updated_at": str(row["decision_updated_at"]),
        }

    def add_duplicate_group(self, file_ids: list[int], *, size: int = 128) -> int:
        group_id = int(
            self.connection.execute(
                "INSERT INTO duplicate_groups ("
                "full_hash, size_bytes, file_count, reclaimable_bytes, "
                "created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    f"fixture-{file_ids[0]}-{len(file_ids)}",
                    size,
                    len(file_ids),
                    size * (len(file_ids) - 1),
                    schema.utc_now_iso(),
                    schema.utc_now_iso(),
                ),
            ).lastrowid
        )
        self.connection.commit()
        return group_id

    def add_quarantine_action(
        self,
        *,
        file_id: int | None,
        original_path: str,
        quarantine_path: str,
        size_bytes: int = 100,
        batch_id: str = "fixture-batch",
        status: str = "quarantined",
        sha256: str | None = None,
        drive_root: object = _AUTO,
        drive_serial: object = _AUTO,
        quarantine_root: object = _AUTO,
        batch_rel_path: object = _AUTO,
    ) -> int:
        if drive_root is _AUTO:
            resolved_root: str | None = str(self.drive)
        elif drive_root is None:
            resolved_root = None
        else:
            resolved_root = str(drive_root)
        if resolved_root is not None and quarantine_root is _AUTO:
            resolved_qroot: str | None = os.path.join(
                resolved_root, executor.QUARANTINE_FOLDER_NAME
            )
        else:
            resolved_qroot = (
                str(quarantine_root) if quarantine_root is not None else None
            )
        if resolved_root is not None and batch_rel_path is _AUTO:
            relative = os.path.relpath(
                os.path.abspath(original_path), os.path.abspath(resolved_root)
            )
            resolved_rel: str | None = relative.replace(os.sep, "/")
        else:
            resolved_rel = (
                str(batch_rel_path) if batch_rel_path is not None else None
            )
        resolved_serial = (
            "FAKE-D" if drive_serial is _AUTO else drive_serial
        )
        return insert_quarantine_action_row(
            self.connection,
            file_id,
            original_path=original_path,
            batch_id=batch_id,
            moved_at=schema.utc_now_iso(),
            quarantine_path=quarantine_path,
            status=status,
            size_bytes=size_bytes,
            source="llm",
            confidence=0.97,
            reason="fixture",
            sha256=sha256,
            drive_root=resolved_root,
            drive_serial=resolved_serial,
            quarantine_root=resolved_qroot,
            batch_rel_path=resolved_rel,
        )

    def start_server(
        self, *, policy: guardrails.GuardrailPolicy | None = None
    ) -> None:
        self.server = server.create_server(
            self.db_path,
            port=0,
            static_dir=FRONTEND,
            rules_path=self.root / "operator_rules.jsonl",
            policy=policy,
        )
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.01},
            daemon=True,
        )
        thread.start()
        self.addCleanup(self._stop_server)

    def _stop_server(self) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None

    # -- HTTP helpers -----------------------------------------------------

    def call(
        self,
        method: str,
        path: str,
        payload: Any = None,
        *,
        headers: dict[str, str] | None = None,
        include_origin: bool = True,
    ) -> tuple[int, dict[str, str], bytes]:
        body: bytes | None = None
        request_headers = {"Accept": "application/json"}
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            request_headers["Content-Type"] = "application/json"
        if include_origin and method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
            request_headers["Origin"] = self.base
        if headers:
            request_headers.update(headers)
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.server.server_address[1], timeout=10
        )
        try:
            connection.request(method, path, body=body, headers=request_headers)
            response = connection.getresponse()
            raw = response.read()
            response_headers = {
                key.lower(): value for key, value in response.getheaders()
            }
            return response.status, response_headers, raw
        finally:
            connection.close()

    def json_call(
        self,
        method: str,
        path: str,
        payload: Any = None,
        *,
        headers: dict[str, str] | None = None,
        include_origin: bool = True,
    ) -> tuple[int, dict[str, str], Any]:
        status, response_headers, raw = self.call(
            method, path, payload, headers=headers, include_origin=include_origin
        )
        parsed = json.loads(raw.decode("utf-8")) if raw else None
        return status, response_headers, parsed

    # -- tests ------------------------------------------------------------

    def test_server_binds_to_loopback_only(self) -> None:
        self.assertEqual(server.DEFAULT_HOST, "127.0.0.1")
        self.start_server()
        assert self.server is not None
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        self.assertTrue(self.server.server_address[1] > 0)

        with self.assertRaises(ValueError):
            server.create_server(self.db_path, host="0.0.0.0", port=0)
        with self.assertRaises(ValueError):
            server.create_server(self.db_path, host="localhost", port=0)
        with self.assertRaises(ValueError):
            server.create_server(self.db_path, host="192.168.1.10", port=0)

        status, _headers, payload = self.json_call("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(payload["host"], "127.0.0.1")
        self.assertEqual(payload["status"], "ok")

    def test_host_header_rebinding_is_rejected(self) -> None:
        self.start_server()
        assert self.server is not None
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.server.server_address[1], timeout=10
        )
        try:
            connection.putrequest("GET", "/api/summary", skip_host=True)
            connection.putheader("Host", "evil.example")
            connection.endheaders()
            response = connection.getresponse()
            body = json.loads(response.read().decode("utf-8"))
            self.assertEqual(response.status, 403)
            self.assertEqual(body["error"], "forbidden_host")
        finally:
            connection.close()

    def test_static_files_are_allow_listed_and_never_traversed(self) -> None:
        self.start_server()
        status, headers, raw = self.call("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers["content-type"])
        self.assertIn("script-src 'self'", headers["content-security-policy"])
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        html = raw.decode("utf-8")
        self.assertIn('<script src="/app.js" defer></script>', html)
        self.assertNotIn("onclick=", html.lower())
        self.assertNotIn("onerror=", html.lower())

        status, headers, raw = self.call("GET", "/app.js")
        self.assertEqual(status, 200)
        self.assertIn("javascript", headers["content-type"])
        app_js = raw.decode("utf-8")
        for sink in (
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
        ):
            self.assertNotIn(sink, app_js)
        self.assertIn("textContent", app_js)
        self.assertIn("createElement", app_js)
        self.assertIn("review_binding", app_js)
        self.assertIn("content_generation", app_js)
        self.assertIn("source_content_identity_sha256", app_js)
        self.assertNotIn("decision_ids", app_js)

        for path in (
            "/../triage_server.py",
            "/%2e%2e/triage_server.py",
            "/app.js/../../triage_server.py",
            "/server.py",
        ):
            status, _headers, _raw = self.call("GET", path)
            self.assertEqual(status, 404, path)

    def test_special_filename_and_llm_text_round_trip_as_data(self) -> None:
        file_id, _path = self.add_file(
            "evil.txt", content=b"fixture", filename=EVIL_FILENAME
        )
        self.add_decision(file_id, reason=EVIL_REASON)
        self.start_server()

        status, _headers, payload = self.json_call(
            "GET", "/api/queue?verdict=review&q=onerror"
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["total"], 1)
        item = payload["items"][0]
        self.assertEqual(item["filename"], EVIL_FILENAME)
        self.assertEqual(item["reason"], EVIL_REASON)

        # The frontend consumes these as textContent; the JSON response preserves
        # the exact characters and the static-file assertions above prove no markup
        # sink exists in app.js.
        self.assertIn("<img", item["filename"])
        self.assertIn("<script>", item["reason"])

    def test_summary_reports_inventory_duplicate_and_quarantine_totals(self) -> None:
        first_id, _first = self.add_file("one.bin", content=b"a" * 100, size_bytes=100)
        second_id, _second = self.add_file(
            "two.bin", content=b"b" * 200, size_bytes=200
        )
        group_id = self.add_duplicate_group([first_id, second_id], size=100)
        self.add_quarantine_action(
            file_id=first_id,
            original_path=str(self.drive / "Loose" / "one.bin"),
            quarantine_path=str(
                self.drive / "_QUARANTINE" / "fixture-batch" / "Loose" / "one.bin"
            ),
            size_bytes=100,
        )
        self.add_decision(first_id, verdict="review", confidence=0.3)
        self.add_decision(
            second_id,
            verdict="quarantine",
            confidence=0.95,
            group_id=group_id,
        )
        self.start_server()

        status, _headers, payload = self.json_call("GET", "/api/summary")
        self.assertEqual(status, 200)
        totals = payload["totals"]
        self.assertEqual(totals["active_files"], 2)
        self.assertEqual(totals["scanned_bytes"], 300)
        self.assertEqual(totals["duplicate_groups"], 1)
        self.assertEqual(totals["reclaimable_bytes"], 100)
        self.assertEqual(totals["quarantined_files"], 1)
        self.assertEqual(totals["quarantined_bytes"], 100)
        self.assertEqual(totals["decisions"], 2)
        self.assertEqual(totals["pending_review"], 1)
        self.assertEqual(payload["by_verdict"]["review"], 1)
        self.assertEqual(payload["by_verdict"]["quarantine"], 1)
        self.assertIsNotNone(payload["latest_scan"])
        self.assertEqual(payload["latest_scan"]["run_id"], self.run_id)

    def test_queue_filters_pagination_and_duplicate_comparison(self) -> None:
        first_id, first_path = self.add_file("alpha.bin", content=b"a" * 10)
        second_id, second_path = self.add_file("beta.bin", content=b"a" * 10)
        third_id, _third_path = self.add_file("gamma.bin", content=b"g" * 10)
        fixture_drive = self.root.drive.rstrip(":\\").upper()
        winner_drive = "Z" if fixture_drive != "Z" else "Y"
        winner_id = self.add_file_row(f"{winner_drive}:\\Archive\\gamma.bin")
        group_id = self.add_duplicate_group([first_id, second_id], size=10)
        self.add_decision(first_id, group_id=group_id, verdict="quarantine", confidence=0.9)
        self.add_decision(second_id, group_id=group_id, verdict="review", confidence=0.2)
        self.add_decision(third_id, verdict="review", confidence=0.7, category="active_project")
        self.add_decision(winner_id, group_id=group_id, verdict="keep", confidence=1.0)
        self.start_server()

        status, _headers, payload = self.json_call(
            "GET", "/api/queue?verdict=review&page_size=1&sort=confidence&order=desc"
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["total"], 2)
        self.assertEqual(payload["total_pages"], 2)
        self.assertEqual(len(payload["items"]), 1)
        self.assertEqual(payload["items"][0]["decision_id"], self.connection.execute(
            "SELECT decision_id FROM triage_decisions WHERE file_id = ?", (third_id,)
        ).fetchone()["decision_id"])

        status, _headers, page_two = self.json_call(
            "GET", "/api/queue?verdict=review&page_size=1&page=2&sort=confidence"
        )
        self.assertEqual(status, 200)
        self.assertEqual(page_two["page"], 2)
        self.assertEqual(len(page_two["items"]), 1)
        self.assertEqual(page_two["items"][0]["group_id"], group_id)
        group = page_two["items"][0]["group"]
        self.assertEqual(group["file_count"], 2)
        self.assertEqual(len(group["copies"]), 3)
        kept = [copy for copy in group["copies"] if copy["kept"]]
        self.assertEqual(len(kept), 1)
        self.assertTrue(
            kept[0]["abs_path"].lower().startswith(f"{winner_drive.lower()}:\\archive")
        )

        status, _headers, by_category = self.json_call(
            "GET", "/api/queue?verdict=review&category=active_project"
        )
        self.assertEqual(status, 200)
        self.assertEqual(by_category["total"], 1)
        self.assertEqual(by_category["items"][0]["filename"], "gamma.bin")

        status, _headers, by_drive = self.json_call(
            "GET", f"/api/queue?drive={winner_drive}"
        )
        self.assertEqual(status, 200)
        self.assertEqual(by_drive["total"], 1)
        self.assertEqual(by_drive["items"][0]["verdict"], "keep")

        status, _headers, by_search = self.json_call("GET", "/api/queue?q=beta")
        self.assertEqual(status, 200)
        self.assertEqual(by_search["total"], 1)
        self.assertEqual(by_search["items"][0]["filename"], "beta.bin")

        status, _headers, bad = self.json_call("GET", "/api/queue?verdict=delete")
        self.assertEqual(status, 400)
        self.assertEqual(bad["error"], "invalid_filter")

        # The two files are real; paths are only used for display/filtering.
        self.assertTrue(first_path.exists())
        self.assertTrue(second_path.exists())

    def test_api_queue_rejects_confidence_filter_below_floor(self) -> None:
        first_id, _first_path = self.add_file("floor-first.bin", content=b"first")
        second_id, _second_path = self.add_file("floor-second.bin", content=b"second")
        self.add_decision(first_id, verdict="quarantine", confidence=0.90)
        self.add_decision(second_id, verdict="quarantine", confidence=0.95)
        self.start_server()

        for value in ("0.0", "0.5", "0.899"):
            with self.subTest(value=value):
                status, _headers, payload = self.json_call(
                    "GET", f"/api/queue?min_confidence={value}"
                )
                self.assertEqual(status, 400)
                self.assertEqual(payload["error"], "invalid_filter")
                self.assertIn("0.90", payload["detail"])

        status, _headers, payload = self.json_call(
            "GET", "/api/queue?min_confidence=0.90"
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["total"], 2)
        self.assertEqual(payload["filters"]["min_confidence"], 0.90)

        status, _headers, payload = self.json_call(
            "GET", "/api/queue?min_confidence=0.95"
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["total"], 1)
        self.assertEqual(payload["items"][0]["confidence"], 0.95)

    def test_override_persists_operator_decision_and_rule(self) -> None:
        file_id, _path = self.add_file("review-me.txt", content=b"review")
        decision_id = self.add_decision(file_id, verdict="review", confidence=0.2)
        self.start_server()

        status, _headers, payload = self.json_call(
            "POST",
            f"/api/decisions/{decision_id}/override",
            {
                "verdict": "quarantine",
                "reason": "operator verified it is a stale download",
                "save_rule": True,
            },
        )
        self.assertEqual(status, 200)
        self.assertTrue(payload["rule_saved"])
        decision = payload["decision"]
        self.assertEqual(decision["verdict"], "quarantine")
        self.assertEqual(decision["confidence"], 1.0)
        self.assertEqual(decision["decision_source"], "operator")
        self.assertEqual(decision["decision_status"], "pending")
        self.assertIn("operator verified", decision["reason"])

        row = self.connection.execute(
            "SELECT d.verdict, d.confidence, d.decision_source, d.status, "
            "       d.source_content_generation, d.source_content_identity, "
            "       f.content_generation, f.drive_serial, f.rel_path, "
            "       f.size_bytes, f.mtime_utc, f.inode_id, f.full_hash "
            "FROM triage_decisions d JOIN files f ON f.file_id = d.file_id "
            "WHERE d.decision_id = ?",
            (decision_id,),
        ).fetchone()
        self.assertEqual(row["verdict"], "quarantine")
        self.assertEqual(row["decision_source"], "operator")
        self.assertEqual(row["source_content_generation"], 1)
        self.assertEqual(row["source_content_generation"], row["content_generation"])
        snapshot = identity.parse_content_identity(row["source_content_identity"])
        self.assertIsNotNone(snapshot)
        assert snapshot is not None
        self.assertEqual(snapshot["drive_serial"], row["drive_serial"])
        self.assertEqual(snapshot["rel_path"], row["rel_path"])
        self.assertEqual(snapshot["size_bytes"], row["size_bytes"])
        self.assertEqual(snapshot["mtime_utc"], row["mtime_utc"])
        self.assertEqual(snapshot["inode_id"], row["inode_id"])
        self.assertEqual(snapshot["full_hash"], row["full_hash"])
        self.assertEqual(snapshot["content_generation"], 1)

        rules_file = self.root / "operator_rules.jsonl"
        self.assertTrue(rules_file.is_file())
        record = json.loads(rules_file.read_text(encoding="utf-8").strip())
        self.assertEqual(record["verdict"], "quarantine")
        self.assertEqual(record["source_decision_id"], decision_id)
        self.assertIn("Loose", record["path_prefix"])

    def test_operator_overrides_approve_ai_folder_and_high_risk_quarantine(self) -> None:
        folder_id, folder_path = self.add_file(
            "tool.bin", parent="OldFolder", content=b"folder member"
        )
        photo_id, photo_path = self.add_file(
            "family.jpg", parent="Photos", content=b"family photo"
        )
        folder_decision = self.add_decision(
            folder_id,
            verdict="review",
            confidence=0.95,
            category="stale_installer_or_download",
            target_type="folder",
        )
        photo_decision = self.add_decision(
            photo_id,
            verdict="review",
            confidence=0.95,
            category="personal_archive",
            target_type="file",
        )
        self.start_server()

        for decision_id, target_type in (
            (folder_decision, "folder"),
            (photo_decision, "file"),
        ):
            with self.subTest(decision_id=decision_id):
                status, _headers, payload = self.json_call(
                    "POST",
                    f"/api/decisions/{decision_id}/override",
                    {
                        "verdict": "quarantine",
                        "reason": "operator approved AI cleanup candidate",
                    },
                )
                self.assertEqual(status, 200)
                decision = payload["decision"]
                self.assertEqual(decision["verdict"], "quarantine")
                self.assertEqual(decision["decision_source"], "operator")
                self.assertEqual(decision["target_type"], target_type)

        result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-operator-approved",
            now=NOW,
        )
        self.assertEqual(result.moved, 2)
        self.assertEqual(result.blocked, 0)
        self.assertFalse(folder_path.exists())
        self.assertFalse(photo_path.exists())
        actions = self.connection.execute(
            "SELECT decision_source FROM quarantine_actions WHERE batch_id = ?",
            ("batch-operator-approved",),
        ).fetchall()
        self.assertEqual(len(actions), 2)
        self.assertTrue(all(row["decision_source"] == "operator" for row in actions))

    def test_override_refreshes_content_identity_binding(self) -> None:
        file_id, _path = self.add_file("refresh-binding.txt", content=b"refreshed")
        decision_id = self.add_decision(file_id, verdict="review", confidence=0.2)
        self.connection.execute(
            "UPDATE files SET content_generation = 4 WHERE file_id = ?", (file_id,)
        )
        self.connection.commit()
        self.start_server()

        status, _headers, payload = self.json_call(
            "POST",
            f"/api/decisions/{decision_id}/override",
            {"verdict": "quarantine", "reason": "approved after later scan"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["decision"]["verdict"], "quarantine")
        row = self.connection.execute(
            "SELECT source_content_generation, source_content_identity "
            "FROM triage_decisions WHERE decision_id = ?",
            (decision_id,),
        ).fetchone()
        self.assertEqual(row["source_content_generation"], 4)
        snapshot = identity.parse_content_identity(row["source_content_identity"])
        self.assertIsNotNone(snapshot)
        assert snapshot is not None
        self.assertEqual(snapshot["content_generation"], 4)
        self.assertEqual(snapshot["rel_path"], str(_path))

    def test_override_rejects_protected_paths_and_applied_rows(self) -> None:
        protected_id = self.add_file_row(r"C:\Windows\win.ini")
        protected_decision = self.add_decision(protected_id, verdict="review")
        applied_id, _path = self.add_file("already.txt", content=b"applied")
        applied_decision = self.add_decision(
            applied_id, verdict="quarantine", status="applied"
        )
        self.start_server()

        status, _headers, payload = self.json_call(
            "POST",
            f"/api/decisions/{protected_decision}/override",
            {"verdict": "quarantine"},
        )
        self.assertEqual(status, 409)
        self.assertEqual(payload["error"], "blocked_by_guardrail")
        row = self.connection.execute(
            "SELECT verdict, decision_source FROM triage_decisions WHERE decision_id = ?",
            (protected_decision,),
        ).fetchone()
        self.assertEqual(row["verdict"], "review")
        self.assertEqual(row["decision_source"], "llm")

        status, _headers, payload = self.json_call(
            "POST",
            f"/api/decisions/{applied_decision}/override",
            {"verdict": "keep"},
        )
        self.assertEqual(status, 409)
        self.assertEqual(payload["error"], "already_applied")

        status, _headers, payload = self.json_call(
            "POST",
            f"/api/decisions/{protected_decision}/override",
            {"verdict": "delete"},
        )
        self.assertEqual(status, 400)
        self.assertEqual(payload["error"], "invalid_verdict")

    def test_preview_endpoint_groups_buckets_and_is_read_only(self) -> None:
        move_id, move_path = self.add_file(
            "move.bin", parent="Archive", content=b"move payload" * 4
        )
        stay_id, _stay_path = self.add_file(
            "keep.bin", parent="Archive", content=b"keep payload"
        )
        stale_id, stale_path = self.add_file(
            "stale.bin", parent="Archive", content=b"stale original"
        )
        applied_id, _applied_path = self.add_file(
            "applied.bin", parent="Other", content=b"applied payload"
        )
        self.add_decision(
            move_id,
            verdict="quarantine",
            confidence=0.95,
            category="stale_installer_or_download",
        )
        self.add_decision(
            stay_id,
            verdict="keep",
            confidence=1.0,
            source="rule",
            category="active_project",
        )
        self.add_decision(
            stale_id,
            verdict="quarantine",
            confidence=0.95,
            source="rule",
            category="regenerable_build_artifact",
        )
        self.add_decision(
            applied_id,
            verdict="quarantine",
            confidence=0.95,
            status="applied",
            category="personal_archive",
        )
        stale_path.write_bytes(b"stale content replaced after analysis")
        tables = (
            "files",
            "triage_decisions",
            "quarantine_actions",
            "quarantine_journal",
        )
        before = {
            table: int(
                self.connection.execute(
                    f"SELECT COUNT(*) AS n FROM {table}"
                ).fetchone()["n"]
            )
            for table in tables
        }
        self.start_server()

        status, _headers, payload = self.json_call("GET", "/api/preview")
        self.assertEqual(status, 200)
        self.assertTrue(payload["dry_run"])
        self.assertEqual(len(payload["preview_id"]), 64)
        self.assertEqual(payload["buckets"]["move"]["count"], 1)
        self.assertEqual(payload["buckets"]["stay"]["count"], 1)
        self.assertEqual(payload["buckets"]["stale"]["count"], 1)
        self.assertEqual(payload["buckets"]["already_applied"]["count"], 1)
        self.assertEqual(payload["total"]["decisions"], 4)
        self.assertEqual(
            set(payload["groups"]),
            {"folder", "category", "decision_source", "duplicate_group"},
        )
        archive_key = str(move_path.parent)
        folders = {group["key"]: group for group in payload["groups"]["folder"]}
        self.assertEqual(folders[archive_key]["counts"]["move"], 1)
        self.assertEqual(folders[archive_key]["counts"]["stay"], 1)
        self.assertEqual(folders[archive_key]["counts"]["stale"], 1)
        for table in tables:
            after = int(
                self.connection.execute(
                    f"SELECT COUNT(*) AS n FROM {table}"
                ).fetchone()["n"]
            )
            self.assertEqual(after, before[table])
        self.assertFalse((self.drive / "_QUARANTINE").exists())
        self.assertTrue(move_path.exists())
        self.assertEqual(
            stale_path.read_bytes(), b"stale content replaced after analysis"
        )

        status, _headers, grouped = self.json_call(
            "GET", "/api/preview?group_by=category"
        )
        self.assertEqual(status, 200)
        self.assertEqual(list(grouped["groups"]), ["category"])

        for query in (
            "min_confidence=0.5",
            "group_by=not-a-dimension",
        ):
            with self.subTest(query=query):
                status, _headers, error = self.json_call(
                    "GET", f"/api/preview?{query}"
                )
                self.assertEqual(status, 400)
                self.assertEqual(error["error"], "invalid_filter")

    def test_bulk_override_is_all_or_nothing_and_validates_pending_ids(
        self,
    ) -> None:
        good1_file, good1_path = self.add_file(
            "bulk-good-1.txt", content=b"first payload"
        )
        good2_file, good2_path = self.add_file(
            "bulk-good-2.txt", content=b"second payload"
        )
        protected_file = self.add_file_row(r"C:\Windows\win.ini")
        good1 = self.add_decision(good1_file, verdict="review", confidence=0.2)
        good2 = self.add_decision(good2_file, verdict="review", confidence=0.3)
        protected = self.add_decision(
            protected_file, verdict="review", confidence=0.1
        )
        self.start_server()
        rules_file = self.root / "operator_rules.jsonl"

        status, _headers, payload = self.json_call(
            "POST",
            "/api/decisions/bulk-override",
            {
                "selections": [
                    self.bulk_selection(decision_id)
                    for decision_id in (good1, protected, good2)
                ],
                "verdict": "quarantine",
                "save_rule": True,
            },
        )
        self.assertEqual(status, 409)
        self.assertEqual(payload["error"], "blocked_by_guardrail")
        self.assertEqual(payload["decision_id"], protected)
        for decision_id in (good1, protected, good2):
            row = self.connection.execute(
                "SELECT verdict, decision_source, status FROM triage_decisions "
                "WHERE decision_id = ?",
                (decision_id,),
            ).fetchone()
            self.assertEqual(row["verdict"], "review")
            self.assertEqual(row["decision_source"], "llm")
            self.assertEqual(row["status"], "pending")
        self.assertFalse(rules_file.exists())
        self.assertEqual(
            int(
                self.connection.execute(
                    "SELECT COUNT(*) AS n FROM quarantine_actions"
                ).fetchone()["n"]
            ),
            0,
        )
        self.assertTrue(good1_path.exists())
        self.assertTrue(good2_path.exists())

        dismissed_file, _ = self.add_file("dismissed.txt", content=b"dismissed")
        dismissed = self.add_decision(
            dismissed_file, verdict="review", status="dismissed"
        )
        applied_file, _ = self.add_file("applied-bulk.txt", content=b"applied")
        applied = self.add_decision(applied_file, verdict="quarantine", status="applied")

        status, _headers, payload = self.json_call(
            "POST",
            "/api/decisions/bulk-override",
            {
                "selections": [
                    self.bulk_selection(good1),
                    self.bulk_selection(dismissed),
                ],
                "verdict": "keep",
            },
        )
        self.assertEqual(status, 409)
        self.assertEqual(payload["error"], "not_pending")
        self.assertEqual(payload["decision_id"], dismissed)

        status, _headers, payload = self.json_call(
            "POST",
            "/api/decisions/bulk-override",
            {
                "selections": [
                    self.bulk_selection(good1),
                    self.bulk_selection(applied),
                ],
                "verdict": "keep",
            },
        )
        self.assertEqual(status, 409)
        self.assertEqual(payload["error"], "already_applied")
        self.assertEqual(payload["decision_id"], applied)

        missing_selection = self.bulk_selection(good1)
        missing_selection["decision_id"] = 999_999
        status, _headers, payload = self.json_call(
            "POST",
            "/api/decisions/bulk-override",
            {
                "selections": [self.bulk_selection(good1), missing_selection],
                "verdict": "keep",
            },
        )
        self.assertEqual(status, 404)
        self.assertEqual(payload["error"], "not_found")
        self.assertEqual(payload["missing_ids"], [999_999])
        unchanged = self.connection.execute(
            "SELECT verdict, decision_source FROM triage_decisions "
            "WHERE decision_id = ?",
            (good1,),
        ).fetchone()
        self.assertEqual(unchanged["verdict"], "review")
        self.assertEqual(unchanged["decision_source"], "llm")

        good_selection = self.bulk_selection(good1)
        incomplete_selection = dict(good_selection)
        incomplete_selection.pop("content_generation")
        bad_digest_selection = dict(good_selection)
        bad_digest_selection["source_content_identity_sha256"] = "not-a-digest"
        bad_selection_cases = [
            [],
            ["not-an-object"],
            [{"decision_id": True}],
            [good_selection, good_selection],
            [incomplete_selection],
            [bad_digest_selection],
        ]
        for bad_selections in bad_selection_cases:
            with self.subTest(bad_selections=bad_selections):
                status, _headers, error = self.json_call(
                    "POST",
                    "/api/decisions/bulk-override",
                    {"selections": bad_selections, "verdict": "keep"},
                )
                self.assertEqual(status, 400)
                self.assertEqual(error["error"], "invalid_selections")

        # Legacy decision_ids-only requests are intentionally refused: a bulk
        # approval must be bound to the content generation the operator saw.
        status, _headers, error = self.json_call(
            "POST",
            "/api/decisions/bulk-override",
            {"decision_ids": [good1, good2], "verdict": "keep"},
        )
        self.assertEqual(status, 400)
        self.assertEqual(error["error"], "invalid_selections")

        status, _headers, payload = self.json_call(
            "POST",
            "/api/decisions/bulk-override",
            {
                "selections": [
                    self.bulk_selection(good1),
                    self.bulk_selection(good2),
                ],
                "verdict": "quarantine",
                "reason": "bulk verified stale downloads",
                "save_rule": True,
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["count"], 2)
        self.assertTrue(payload["rule_saved"])
        self.assertEqual(len(payload["decisions"]), 2)
        for decision in payload["decisions"]:
            self.assertEqual(decision["verdict"], "quarantine")
            self.assertEqual(decision["confidence"], 1.0)
            self.assertEqual(decision["decision_source"], "operator")
            self.assertEqual(decision["decision_status"], "pending")
            self.assertIn("bulk verified", decision["reason"])
        rows = self.connection.execute(
            "SELECT d.decision_id, d.source_content_generation, "
            "       f.content_generation, d.source_content_identity "
            "FROM triage_decisions d JOIN files f ON f.file_id = d.file_id "
            "WHERE d.decision_id IN (?, ?)",
            (good1, good2),
        ).fetchall()
        for row in rows:
            self.assertEqual(
                row["source_content_generation"], row["content_generation"]
            )
            self.assertIsNotNone(row["source_content_identity"])
        records = [
            json.loads(line)
            for line in rules_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(
            {record["source_decision_id"] for record in records}, {good1, good2}
        )
        self.assertTrue(all(record["verdict"] == "quarantine" for record in records))
        self.assertTrue(good1_path.exists())
        self.assertTrue(good2_path.exists())
        self.assertEqual(
            int(
                self.connection.execute(
                    "SELECT COUNT(*) AS n FROM quarantine_actions"
                ).fetchone()["n"]
            ),
            0,
        )

    def test_bulk_override_refuses_selection_after_replacement_and_rescan(
        self,
    ) -> None:
        target = self.drive / "Loose" / "replace-me.txt"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"original reviewed content")

        def resolve(_path: str) -> scanner.VolumeIdentity:
            return scanner.VolumeIdentity(
                root=str(self.drive), serial="FAKE-D", label="D_mock"
            )

        inventory = scanner.InventoryScanner(
            self.connection, volume_resolver=resolve, checkpoint_batch_size=2
        )
        first = inventory.scan([str(self.drive)], resume=False)
        self.assertEqual(first.files_scanned, 1)
        file_row = self.connection.execute(
            "SELECT file_id, content_generation FROM files "
            "WHERE filename = 'replace-me.txt'"
        ).fetchone()
        self.assertEqual(int(file_row["content_generation"]), 1)
        decision_id = self.add_decision(
            int(file_row["file_id"]), verdict="review", confidence=0.2
        )
        self.start_server()

        status, _headers, queue = self.json_call(
            "GET", "/api/queue?q=replace-me"
        )
        self.assertEqual(status, 200)
        self.assertEqual(queue["total"], 1)
        item = queue["items"][0]
        self.assertEqual(
            set(item["review_binding"]),
            {
                "content_generation",
                "source_content_generation",
                "source_content_identity_sha256",
                "decision_updated_at",
            },
        )
        stale_selection = {
            "decision_id": item["decision_id"],
            **item["review_binding"],
        }
        self.assertEqual(stale_selection["content_generation"], 1)
        self.assertEqual(stale_selection["source_content_generation"], 1)

        # Replace the reviewed file, then rescan.  The file generation advances
        # and the pending decision is returned to review for the old content.
        target.write_bytes(b"replacement content that must be reviewed again")
        second = inventory.scan([str(self.drive)], resume=False)
        self.assertEqual(second.updated, 1)
        refreshed = self.connection.execute(
            "SELECT f.content_generation, d.verdict, d.status, "
            "       d.decision_source, d.source_content_generation "
            "FROM triage_decisions d JOIN files f ON f.file_id = d.file_id "
            "WHERE d.decision_id = ?",
            (decision_id,),
        ).fetchone()
        self.assertEqual(int(refreshed["content_generation"]), 2)
        self.assertEqual(refreshed["verdict"], "review")
        self.assertEqual(refreshed["status"], "pending")
        self.assertEqual(refreshed["decision_source"], "llm")
        self.assertEqual(int(refreshed["source_content_generation"]), 1)

        status, _headers, payload = self.json_call(
            "POST",
            "/api/decisions/bulk-override",
            {
                "selections": [stale_selection],
                "verdict": "quarantine",
                "reason": "stale browser selection must not approve replacement",
            },
        )
        self.assertEqual(status, 409)
        self.assertEqual(payload["error"], "stale_selection")
        self.assertEqual(payload["decision_id"], decision_id)
        after_refusal = self.connection.execute(
            "SELECT d.verdict, d.status, d.decision_source, "
            "       d.source_content_generation, f.content_generation "
            "FROM triage_decisions d JOIN files f ON f.file_id = d.file_id "
            "WHERE d.decision_id = ?",
            (decision_id,),
        ).fetchone()
        self.assertEqual(after_refusal["verdict"], "review")
        self.assertEqual(after_refusal["status"], "pending")
        self.assertEqual(after_refusal["decision_source"], "llm")
        self.assertEqual(int(after_refusal["source_content_generation"]), 1)
        self.assertEqual(int(after_refusal["content_generation"]), 2)
        self.assertEqual(
            int(
                self.connection.execute(
                    "SELECT COUNT(*) AS n FROM quarantine_actions"
                ).fetchone()["n"]
            ),
            0,
        )
        self.assertEqual(
            target.read_bytes(), b"replacement content that must be reviewed again"
        )

        # After a fresh queue load and review, a new selection binds to the
        # replacement generation and succeeds.
        status, _headers, queue = self.json_call(
            "GET", "/api/queue?q=replace-me"
        )
        self.assertEqual(status, 200)
        fresh_selection = {
            "decision_id": queue["items"][0]["decision_id"],
            **queue["items"][0]["review_binding"],
        }
        self.assertEqual(fresh_selection["content_generation"], 2)
        status, _headers, payload = self.json_call(
            "POST",
            "/api/decisions/bulk-override",
            {
                "selections": [fresh_selection],
                "verdict": "keep",
                "reason": "re-reviewed replacement content",
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["count"], 1)
        rebound = self.connection.execute(
            "SELECT d.verdict, d.source_content_generation, f.content_generation "
            "FROM triage_decisions d JOIN files f ON f.file_id = d.file_id "
            "WHERE d.decision_id = ?",
            (decision_id,),
        ).fetchone()
        self.assertEqual(rebound["verdict"], "keep")
        self.assertEqual(int(rebound["source_content_generation"]), 2)
        self.assertEqual(int(rebound["content_generation"]), 2)
        self.assertTrue(target.exists())

    def test_bulk_override_rechecks_policy_and_writer_lock(self) -> None:
        good_file, good_path = self.add_file(
            "policy-good.txt", content=b"policy good"
        )
        custom_file, custom_path = self.add_file(
            "kept.txt", parent="CustomKeep", content=b"policy custom"
        )
        good_decision = self.add_decision(good_file, verdict="review")
        custom_decision = self.add_decision(custom_file, verdict="review")
        policy = guardrails.GuardrailPolicy(
            extra_deny=(str(self.drive / "CustomKeep"),)
        )
        self.start_server(policy=policy)

        status, _headers, payload = self.json_call(
            "POST",
            "/api/decisions/bulk-override",
            {
                "selections": [
                    self.bulk_selection(good_decision),
                    self.bulk_selection(custom_decision),
                ],
                "verdict": "quarantine",
            },
        )
        self.assertEqual(status, 409)
        self.assertEqual(payload["error"], "blocked_by_guardrail")
        self.assertEqual(payload["decision_id"], custom_decision)
        for decision_id in (good_decision, custom_decision):
            row = self.connection.execute(
                "SELECT verdict, decision_source FROM triage_decisions "
                "WHERE decision_id = ?",
                (decision_id,),
            ).fetchone()
            self.assertEqual(row["verdict"], "review")
            self.assertEqual(row["decision_source"], "llm")
        self.assertTrue(good_path.exists())
        self.assertTrue(custom_path.exists())

        with schema.writer_lock(self.connection):
            status, _headers, payload = self.json_call(
                "POST",
                "/api/decisions/bulk-override",
                {
                    "selections": [self.bulk_selection(good_decision)],
                    "verdict": "keep",
                },
            )
            self.assertEqual(status, 409)
            self.assertEqual(payload["error"], "busy")
            unchanged = self.connection.execute(
                "SELECT verdict, decision_source FROM triage_decisions "
                "WHERE decision_id = ?",
                (good_decision,),
            ).fetchone()
            self.assertEqual(unchanged["verdict"], "review")
            self.assertEqual(unchanged["decision_source"], "llm")

        status, _headers, payload = self.json_call(
            "POST",
            "/api/decisions/bulk-override",
            {
                "selections": [self.bulk_selection(good_decision)],
                "verdict": "keep",
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["decisions"][0]["verdict"], "keep")
        self.assertEqual(payload["decisions"][0]["decision_source"], "operator")

    def test_override_guard_uses_shared_contract_and_custom_policy(self) -> None:
        target = self.root / "OverrideTarget"
        target.mkdir(parents=True, exist_ok=True)
        (target / "linked.txt").write_bytes(b"linked")
        junction = create_junction(self.drive / "LinkedLoose", target)
        if junction is None:
            self.skipTest("host could not create a junction")
        self.addCleanup(remove_junction, junction)

        linked_id = self.add_file_row(str(junction / "linked.txt"))
        linked_decision = self.add_decision(linked_id, verdict="review")
        custom_id, custom_path = self.add_file(
            "kept.txt", parent="CustomKeep", content=b"kept"
        )
        custom_decision = self.add_decision(custom_id, verdict="review")
        floor_id = self.add_file_row(str(self.drive / "Windows" / "win.ini"))
        floor_decision = self.add_decision(floor_id, verdict="review")

        config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        config["scan"]["extra_deny"] = [str(self.drive / "CustomKeep")]
        policy = guardrails.policy_from_config(config)
        self.start_server(policy=policy)

        for decision_id in (linked_decision, custom_decision, floor_decision):
            with self.subTest(decision_id=decision_id):
                status, _headers, payload = self.json_call(
                    "POST",
                    f"/api/decisions/{decision_id}/override",
                    {"verdict": "quarantine"},
                )
                self.assertEqual(status, 409)
                self.assertEqual(payload["error"], "blocked_by_guardrail")
                row = self.connection.execute(
                    "SELECT verdict, decision_source, status FROM triage_decisions "
                    "WHERE decision_id = ?",
                    (decision_id,),
                ).fetchone()
                self.assertEqual(row["verdict"], "review")
                self.assertEqual(row["decision_source"], "llm")
                self.assertEqual(row["status"], "pending")
        self.assertTrue(custom_path.exists())

    def test_rollback_endpoints_use_shared_contract_and_policy(self) -> None:
        batch_source = (
            self.drive
            / "_QUARANTINE"
            / "batch-server-policy"
            / "Archive"
            / "kept.bin"
        )
        batch_source.parent.mkdir(parents=True, exist_ok=True)
        batch_source.write_bytes(b"quarantined batch")
        batch_original = self.drive / "CustomKeep" / "kept.bin"
        self.add_quarantine_action(
            file_id=None,
            original_path=str(batch_original),
            quarantine_path=str(batch_source),
            size_bytes=len(b"quarantined batch"),
            batch_id="batch-server-policy",
            sha256=hashlib.sha256(b"quarantined batch").hexdigest(),
        )

        action_source = (
            self.drive
            / "_QUARANTINE"
            / "batch-server-action"
            / "Archive"
            / "restore.bin"
        )
        action_source.parent.mkdir(parents=True, exist_ok=True)
        action_source.write_bytes(b"quarantined action")
        outside = self.root / "ServerRestoreTarget"
        outside.mkdir(parents=True, exist_ok=True)
        junction = create_junction(self.drive / "LinkedRestore", outside)
        if junction is None:
            self.skipTest("host could not create a junction")
        self.addCleanup(remove_junction, junction)
        action_original = junction / "restore.bin"
        action_id = self.add_quarantine_action(
            file_id=None,
            original_path=str(action_original),
            quarantine_path=str(action_source),
            size_bytes=len(b"quarantined action"),
            batch_id="batch-server-action",
            sha256=hashlib.sha256(b"quarantined action").hexdigest(),
        )
        policy = guardrails.GuardrailPolicy(
            extra_deny=(str(self.drive / "CustomKeep"),)
        )
        self.start_server(policy=policy)

        status, _headers, payload = self.json_call(
            "POST",
            "/api/quarantine/batches/batch-server-policy/rollback",
            {"dry_run": False, "confirm": True},
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["result"]["counts"]["blocked"], 1)
        self.assertEqual(payload["result"]["counts"]["restored"], 0)
        self.assertTrue(batch_source.exists())
        self.assertFalse(batch_original.exists())
        self.assertFalse((self.drive / "CustomKeep").exists())

        status, _headers, payload = self.json_call(
            "POST",
            f"/api/quarantine/actions/{action_id}/rollback",
            {"dry_run": False, "confirm": True},
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["result"]["counts"]["blocked"], 1)
        self.assertEqual(payload["result"]["counts"]["restored"], 0)
        self.assertTrue(action_source.exists())
        self.assertFalse((outside / "restore.bin").exists())

    def test_rollback_endpoint_blocks_quarantine_source_ancestor_junction(
        self,
    ) -> None:
        outside = self.root / "ServerQuarantineOutside"
        outside.mkdir(parents=True, exist_ok=True)
        payload = outside / "aged.bin"
        payload.write_bytes(b"quarantined")
        batch_root = self.drive / "_QUARANTINE" / "batch-server-source-link"
        batch_root.mkdir(parents=True, exist_ok=True)
        junction = create_junction(batch_root / "Archive", outside)
        if junction is None:
            self.skipTest("host could not create a junction")
        self.addCleanup(remove_junction, junction)
        original = self.drive / "Archive" / "aged.bin"
        self.add_quarantine_action(
            file_id=None,
            original_path=str(original),
            quarantine_path=str(junction / "aged.bin"),
            size_bytes=len(b"quarantined"),
            batch_id="batch-server-source-link",
            sha256=hashlib.sha256(b"quarantined").hexdigest(),
        )
        self.start_server()

        status, _headers, response = self.json_call(
            "POST",
            "/api/quarantine/batches/batch-server-source-link/rollback",
            {"dry_run": False, "confirm": True},
        )
        self.assertEqual(status, 200)
        self.assertEqual(response["result"]["counts"]["blocked"], 1)
        self.assertEqual(response["result"]["counts"]["restored"], 0)
        self.assertTrue(payload.exists())
        self.assertFalse(original.exists())

    def test_rollback_endpoints_block_forged_quarantine_root_provenance(self) -> None:
        payload = b"forged server root payload"
        elsewhere = (
            self.root
            / "Elsewhere"
            / "_QUARANTINE"
            / "batch-server-forged"
            / "Archive"
            / "forged.bin"
        )
        elsewhere.parent.mkdir(parents=True, exist_ok=True)
        elsewhere.write_bytes(payload)
        original = self.drive / "Archive" / "forged.bin"
        action_id = self.add_quarantine_action(
            file_id=None,
            original_path=str(original),
            quarantine_path=str(elsewhere),
            size_bytes=len(payload),
            batch_id="batch-server-forged",
            sha256=hashlib.sha256(payload).hexdigest(),
        )
        self.start_server()

        for path, body in (
            (
                "/api/quarantine/batches/batch-server-forged/rollback",
                {"dry_run": False, "confirm": True},
            ),
            (
                f"/api/quarantine/actions/{action_id}/rollback",
                {"dry_run": False, "confirm": True},
            ),
            (
                "/api/quarantine/batches/batch-server-forged/rollback",
                {},
            ),
        ):
            with self.subTest(path=path, body=body):
                status, _headers, payload_response = self.json_call(
                    "POST", path, body
                )
                self.assertEqual(status, 200)
                result = payload_response["result"]
                self.assertEqual(result["counts"]["blocked"], 1)
                self.assertEqual(result["counts"]["planned"], 0)
                self.assertEqual(result["counts"]["restored"], 0)
                self.assertTrue(elsewhere.exists())
                self.assertFalse(original.exists())
                row = self.connection.execute(
                    "SELECT status, restored_at FROM quarantine_actions "
                    "WHERE action_id = ?",
                    (action_id,),
                ).fetchone()
                self.assertEqual(row["status"], "quarantined")
                self.assertIsNone(row["restored_at"])

    def test_rollback_returns_busy_when_writer_lock_is_held(self) -> None:
        source = (
            self.drive
            / "_QUARANTINE"
            / "batch-server-busy"
            / "Archive"
            / "busy.bin"
        )
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(b"quarantined while locked")
        original = self.drive / "Archive" / "busy.bin"
        action_id = self.add_quarantine_action(
            file_id=None,
            original_path=str(original),
            quarantine_path=str(source),
            size_bytes=len(b"quarantined while locked"),
            batch_id="batch-server-busy",
            sha256=hashlib.sha256(b"quarantined while locked").hexdigest(),
        )
        self.start_server()

        with schema.writer_lock(self.connection):
            status, _headers, preview = self.json_call(
                "POST",
                "/api/quarantine/batches/batch-server-busy/rollback",
                {},
            )
            self.assertEqual(status, 200)
            self.assertEqual(preview["result"]["counts"]["planned"], 1)

            status, _headers, payload = self.json_call(
                "POST",
                "/api/quarantine/batches/batch-server-busy/rollback",
                {"dry_run": False, "confirm": True},
            )
            self.assertEqual(status, 409)
            self.assertEqual(payload["error"], "busy")
            self.assertTrue(source.exists())
            self.assertFalse(original.exists())
            row = self.connection.execute(
                "SELECT status FROM quarantine_actions WHERE action_id = ?",
                (action_id,),
            ).fetchone()
            self.assertEqual(row["status"], "quarantined")

        status, _headers, payload = self.json_call(
            "POST",
            f"/api/quarantine/actions/{action_id}/rollback",
            {"dry_run": False, "confirm": True},
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["result"]["counts"]["restored"], 1)
        self.assertEqual(original.read_bytes(), b"quarantined while locked")

    def test_override_returns_busy_when_writer_lock_is_held(self) -> None:
        file_id, _path = self.add_file("locked.txt", content=b"locked")
        decision_id = self.add_decision(
            file_id, verdict="review", confidence=0.4
        )
        self.start_server()

        with schema.writer_lock(self.connection):
            status, _headers, payload = self.json_call(
                "POST",
                f"/api/decisions/{decision_id}/override",
                {"verdict": "keep"},
            )
            self.assertEqual(status, 409)
            self.assertEqual(payload["error"], "busy")
            row = self.connection.execute(
                "SELECT verdict, decision_source FROM triage_decisions "
                "WHERE decision_id = ?",
                (decision_id,),
            ).fetchone()
            self.assertEqual(row["verdict"], "review")
            self.assertEqual(row["decision_source"], "llm")

        status, _headers, payload = self.json_call(
            "POST",
            f"/api/decisions/{decision_id}/override",
            {"verdict": "keep"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["decision"]["verdict"], "keep")
        self.assertEqual(payload["decision"]["decision_source"], "operator")

    def test_server_rollback_reconciles_prepared_move_before_restoring(self) -> None:
        payload = b"server reconcile payload"
        file_id, original = self.add_file(
            "recover.bin", parent="Archive", content=payload
        )
        self.add_decision(file_id, verdict="quarantine", confidence=0.95)
        destination = (
            self.drive
            / "_QUARANTINE"
            / "batch-server-recover"
            / "Archive"
            / "recover.bin"
        )
        with mock.patch.object(
            executor, "_finalize_move_audit", side_effect=CrashInjected("before finalize")
        ):
            with self.assertRaises(CrashInjected):
                executor.execute_quarantine(
                    self.connection,
                    dry_run=False,
                    drive_root=self.drive,
                    batch_id="batch-server-recover",
                    now=NOW,
                )
        self.assertFalse(original.exists())
        self.assertEqual(destination.read_bytes(), payload)
        self.assertEqual(self.connection.execute(
            "SELECT COUNT(*) AS count FROM quarantine_actions"
        ).fetchone()["count"], 0)
        self.start_server()

        status, _headers, response = self.json_call(
            "POST",
            "/api/quarantine/batches/batch-server-recover/rollback",
            {"dry_run": False, "confirm": True},
        )
        self.assertEqual(status, 200)
        self.assertEqual(response["result"]["counts"]["restored"], 1)
        self.assertEqual(original.read_bytes(), payload)
        self.assertFalse(destination.exists())
        action = self.connection.execute(
            "SELECT status FROM quarantine_actions WHERE batch_id = 'batch-server-recover'"
        ).fetchone()
        self.assertEqual(action["status"], "restored")
        journal = self.connection.execute(
            "SELECT phase FROM quarantine_journal WHERE batch_id = 'batch-server-recover' "
            "AND operation = 'move'"
        ).fetchone()
        self.assertEqual(journal["phase"], "moved")

    def test_cross_origin_and_content_type_are_rejected(self) -> None:
        file_id, _path = self.add_file("origin.txt", content=b"origin")
        decision_id = self.add_decision(file_id)
        self.start_server()

        status, _headers, payload = self.json_call(
            "POST",
            f"/api/decisions/{decision_id}/override",
            {"verdict": "keep"},
            include_origin=False,
        )
        self.assertEqual(status, 403)
        self.assertEqual(payload["error"], "forbidden_origin")

        status, _headers, payload = self.json_call(
            "POST",
            f"/api/decisions/{decision_id}/override",
            {"verdict": "keep"},
            headers={"Origin": "http://evil.example"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(payload["error"], "forbidden_origin")

        status, _headers, payload = self.json_call(
            "POST",
            f"/api/decisions/{decision_id}/override",
            {"verdict": "keep"},
            headers={"Content-Type": "text/plain"},
        )
        self.assertEqual(status, 415)
        self.assertEqual(payload["error"], "unsupported_media_type")

    def test_rejected_post_drains_request_body_before_closing(self) -> None:
        self.add_file("drain.txt", content=b"drain")
        self.start_server()
        assert self.server is not None
        body = b'{"verdict": "keep"}'
        head = (
            b"POST /api/decisions/1/override HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Origin: http://evil.example\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n"
            b"Connection: close\r\n\r\n"
        )
        sock = socket.create_connection(
            ("127.0.0.1", self.server.server_address[1]), timeout=5
        )
        try:
            sock.sendall(head)
            # Delay the body so the server rejects while it is still unread;
            # an undrained close resets the connection and loses the 403.
            time.sleep(0.05)
            sock.sendall(body)
            chunks = []
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        finally:
            sock.close()
        response = b"".join(chunks)
        self.assertTrue(response.startswith(b"HTTP/1.1 403"), response[:80])
        self.assertIn(b"forbidden_origin", response)

    def test_quarantine_batches_preview_then_restore(self) -> None:
        file_id, path = self.add_file(
            "old.iso", content=b"quarantine payload" * 8
        )
        self.add_decision(file_id, verdict="quarantine", confidence=0.95)
        result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-ui",
        )
        self.assertEqual(result.moved, 1)
        self.assertFalse(path.exists())
        self.start_server()

        status, _headers, payload = self.json_call("GET", "/api/quarantine/batches")
        self.assertEqual(status, 200)
        batch = next(item for item in payload["batches"] if item["batch_id"] == "batch-ui")
        self.assertEqual(batch["live_count"], 1)
        self.assertGreater(batch["live_bytes"], 0)

        status, _headers, detail = self.json_call(
            "GET", "/api/quarantine/batches/batch-ui"
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(detail["actions"]), 1)
        self.assertEqual(detail["actions"][0]["status"], "quarantined")

        status, _headers, preview = self.json_call(
            "POST", "/api/quarantine/batches/batch-ui/rollback", {}
        )
        self.assertEqual(status, 200)
        self.assertTrue(preview["dry_run"])
        self.assertEqual(preview["result"]["counts"]["planned"], 1)
        self.assertFalse(path.exists())

        status, _headers, refused = self.json_call(
            "POST",
            "/api/quarantine/batches/batch-ui/rollback",
            {"dry_run": False},
        )
        self.assertEqual(status, 400)
        self.assertEqual(refused["error"], "approval_required")
        self.assertFalse(path.exists())

        status, _headers, restored = self.json_call(
            "POST",
            "/api/quarantine/batches/batch-ui/rollback",
            {"dry_run": False, "confirm": True},
        )
        self.assertEqual(status, 200)
        self.assertEqual(restored["result"]["counts"]["restored"], 1)
        self.assertTrue(path.exists())
        action = self.connection.execute(
            "SELECT status FROM quarantine_actions WHERE batch_id = 'batch-ui'"
        ).fetchone()
        self.assertEqual(action["status"], "restored")

    def test_invalid_batch_ids_are_rejected_by_batch_routes(self) -> None:
        self.start_server()
        for path in (
            "/api/quarantine/batches/..",
            "/api/quarantine/batches/CON",
            "/api/quarantine/batches/bad%2Fid",
        ):
            with self.subTest(path=path):
                status, _headers, payload = self.json_call("GET", path)
                self.assertEqual(status, 400)
                self.assertEqual(payload["error"], "invalid_batch")
        for path in (
            "/api/quarantine/batches/../rollback",
            "/api/quarantine/batches/CON/rollback",
            "/api/quarantine/batches/bad%2Fid/rollback",
        ):
            with self.subTest(path=path):
                status, _headers, payload = self.json_call(
                    "POST",
                    path,
                    {"dry_run": False, "confirm": True},
                )
                self.assertEqual(status, 400)
                self.assertEqual(payload["error"], "invalid_batch")

    def test_single_file_rollback_endpoint(self) -> None:
        file_id, path = self.add_file("single.txt", content=b"single file")
        self.add_decision(file_id, verdict="quarantine", confidence=0.96)
        executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=self.drive,
            batch_id="batch-single",
        )
        action_id = int(
            self.connection.execute(
                "SELECT action_id FROM quarantine_actions WHERE batch_id = 'batch-single'"
            ).fetchone()["action_id"]
        )
        self.start_server()

        status, _headers, payload = self.json_call(
            "POST",
            f"/api/quarantine/actions/{action_id}/rollback",
            {"dry_run": False, "confirm": True},
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["result"]["counts"]["restored"], 1)
        self.assertTrue(path.exists())

    def test_end_to_end_fixture_workflow(self) -> None:
        with synthetic_drives() as fixtures:
            self._run_end_to_end(fixtures)

    def _run_end_to_end(self, fixtures: Any) -> None:
        # Extra standalone files are created before the scan so the whole pipeline
        # sees them exactly like an operator's stray downloads.
        loose = fixtures.d_mock / "Loose"
        loose.mkdir(parents=True, exist_ok=True)
        quarantine_me = loose / "quarantine-me.txt"
        quarantine_me.write_text("stale installer notes\n", encoding="utf-8")
        review_me = loose / "review-me.txt"
        review_me.write_text("ambiguous fixture notes\n", encoding="utf-8")

        def resolver(path: Any) -> scanner.VolumeIdentity:
            name = Path(path).name
            letter = name.split("_", 1)[0]
            return scanner.VolumeIdentity(
                root=str(path), serial=f"FAKE-{letter}", label=f"{letter}_mock"
            )

        # 1. scan
        inventory = scanner.InventoryScanner(
            self.connection, volume_resolver=resolver
        )
        stats = inventory.scan(
            [str(fixtures.c_mock), str(fixtures.d_mock), str(fixtures.e_mock)]
        )
        self.assertGreater(stats.files_scanned, 10)

        # 2. dedupe
        dedupe_stats = dedupe.dedupe_configured(self.db_path, CONFIG_PATH)
        self.assertGreaterEqual(dedupe_stats.duplicate_groups, 1)

        # 3. deterministic analysis
        rule_stats = rules.apply_rules(
            self.connection, settings=rules.load_rule_settings(CONFIG_PATH)
        )
        self.assertGreater(rule_stats.decisions_written, 0)

        # 4. dossiers / batches
        dossier_settings = dossier.load_dossier_settings(CONFIG_PATH)
        batches = dossier.build_batches(
            self.connection, settings=dossier_settings, now=NOW
        )
        self.assertTrue(batches)

        # 5. LLM verdicts replayed in-process (zero network)
        responses: list[llm.HttpResponse] = []
        for batch in batches:
            verdicts: list[dict[str, Any]] = []
            for unit in batch.dossiers:
                path = str(unit.get("path", "")).lower()
                if "quarantine-me.txt" in path:
                    verdict = {
                        "target_id": unit["target_id"],
                        "verdict": "quarantine",
                        "confidence": 0.97,
                        "category": "stale_installer_or_download",
                        "reason": "fixture stale installer",
                    }
                elif "review-me.txt" in path:
                    verdict = {
                        "target_id": unit["target_id"],
                        "verdict": "review",
                        "confidence": 0.35,
                        "category": "ambiguous_data",
                        "reason": "fixture ambiguity needs an operator",
                    }
                else:
                    verdict = {
                        "target_id": unit["target_id"],
                        "verdict": "keep",
                        "confidence": 0.99,
                        "category": "active_project",
                        "reason": "fixture active content",
                    }
                verdicts.append(verdict)
            responses.append(
                llm.HttpResponse(
                    status=200,
                    headers={},
                    body=json.dumps(
                        {
                            "choices": [
                                {
                                    "message": {
                                        "content": json.dumps({"verdicts": verdicts})
                                    }
                                }
                            ]
                        }
                    ).encode("utf-8"),
                )
            )

        settings = llm.LlmSettings(
            base_url="http://127.0.0.1:11434/v1",
            model="fixture-model",
            max_retries=0,
        )
        transport = ReplayTransport(responses)
        client = llm.TriageClient(settings, transport=transport)
        llm_result = llm.triage_batches(
            self.connection,
            batches,
            settings=settings,
            client=client,
            dossier_settings=dossier_settings,
            now=NOW,
        )
        self.assertGreater(llm_result.decisions_written, 0)

        review_row = self.connection.execute(
            "SELECT d.decision_id, d.verdict, f.file_id FROM triage_decisions d "
            "JOIN files f ON f.file_id = d.file_id WHERE f.abs_path = ?",
            (str(review_me.resolve()),),
        ).fetchone()
        self.assertIsNotNone(review_row)
        self.assertEqual(review_row["verdict"], "review")

        # 6. execute the high-confidence quarantine inside the mock drive only
        execute_result = executor.execute_quarantine(
            self.connection,
            dry_run=False,
            drive_root=fixtures.d_mock,
            batch_id="e2e-batch",
        )
        self.assertGreaterEqual(execute_result.moved, 1)
        self.assertFalse(quarantine_me.exists())
        quarantined_copy = (
            fixtures.d_mock
            / "_QUARANTINE"
            / "e2e-batch"
            / "Loose"
            / "quarantine-me.txt"
        )
        self.assertTrue(quarantined_copy.exists())

        # 7. review override through the live API
        self.start_server()
        status, _headers, queue = self.json_call(
            "GET", "/api/queue?verdict=review&q=review-me"
        )
        self.assertEqual(status, 200)
        self.assertEqual(queue["total"], 1)
        review_decision = queue["items"][0]["decision_id"]
        status, _headers, override = self.json_call(
            "POST",
            f"/api/decisions/{review_decision}/override",
            {"verdict": "quarantine", "reason": "fixture operator accepted"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(override["decision"]["verdict"], "quarantine")
        self.assertEqual(override["decision"]["decision_source"], "operator")

        status, _headers, batches_payload = self.json_call(
            "GET", "/api/quarantine/batches"
        )
        self.assertEqual(status, 200)
        self.assertIn(
            "e2e-batch",
            [item["batch_id"] for item in batches_payload["batches"]],
        )

        # 8. rollback the executed batch
        status, _headers, rollback = self.json_call(
            "POST",
            "/api/quarantine/batches/e2e-batch/rollback",
            {"dry_run": False, "confirm": True},
        )
        self.assertEqual(status, 200)
        self.assertEqual(rollback["result"]["counts"]["restored"], 1)
        self.assertTrue(quarantine_me.exists())
        self.assertFalse(quarantined_copy.exists())

        action = self.connection.execute(
            "SELECT status FROM quarantine_actions WHERE batch_id = 'e2e-batch'"
        ).fetchone()
        self.assertEqual(action["status"], "restored")

    # -- Slice B3: read-only GET /api/find -------------------------------- #

    _FIND_UTC = "%Y-%m-%dT%H:%M:%S.%fZ"

    def seed_find_rows(self) -> dict[str, int]:
        now = datetime.now(timezone.utc)
        old = (now - timedelta(days=10)).strftime(self._FIND_UTC)
        recent = (now - timedelta(days=1)).strftime(self._FIND_UTC)
        ids: dict[str, int] = {}

        def add(
            path: str,
            *,
            size_bytes: int = 100,
            mtime_utc: str = recent,
            status: str = "active",
            partial: str | None = None,
            full: str | None = None,
        ) -> int:
            return insert_file_row(
                self.connection,
                path,
                run_id=self.run_id,
                size_bytes=size_bytes,
                mtime_utc=mtime_utc,
                status=status,
                partial_hash=partial,
                full_hash=full,
            )

        ids["report"] = add(
            r"E:\Archive\docs\report.pdf",
            size_bytes=1000,
            partial="a" * 64,
            full=None,
        )
        ids["summary"] = add(
            r"E:\Archive\docs\summary.txt",
            size_bytes=500,
            mtime_utc=old,
        )
        ids["photo"] = add(
            r"D:\Archive\media\photo.JPG",
            size_bytes=2000,
        )
        ids["underscore"] = add(r"E:\Archive\notes\a_b.txt", size_bytes=120)
        ids["axb"] = add(r"E:\Archive\notes\axb.txt", size_bytes=120)
        ids["percent"] = add(
            r"E:\Archive\notes\100%done.txt", size_bytes=120
        )
        ids["percent_x"] = add(
            r"E:\Archive\notes\100Xdone.txt", size_bytes=120
        )
        ids["quarantined"] = add(
            r"E:\Archive\misc\old.log",
            size_bytes=300,
            status="quarantined",
        )
        ids["missing"] = add(
            r"E:\Archive\gone.txt",
            size_bytes=10,
            status="missing",
        )
        ids["protected"] = add(
            r"C:\Windows\System32\cmd.exe",
            size_bytes=10,
        )
        ids["secret"] = add(r"E:\Archive\.env", size_bytes=10)
        ids["blocked"] = add(r"E:\Archive\blocked.txt", size_bytes=50)
        self.add_decision(
            ids["blocked"],
            verdict="review",
            confidence=0.4,
            category=None,
            status="blocked_by_guardrail",
        )
        return ids

    def test_api_find_filters_pagination_and_row_exclusions(self) -> None:
        self.seed_find_rows()
        self.start_server()

        status, _headers, payload = self.json_call("GET", "/api/find")
        self.assertEqual(status, 200)
        self.assertEqual(
            set(payload),
            {
                "query",
                "freshness",
                "items",
                "total",
                "page",
                "page_size",
                "total_pages",
            },
        )
        self.assertEqual(payload["freshness"]["state"], "current")
        self.assertTrue(payload["freshness"]["is_current"])
        self.assertFalse(payload["freshness"]["is_stale"])
        self.assertEqual(payload["query"]["status"], "active")
        self.assertEqual(payload["query"]["sort"], "path")
        self.assertEqual(payload["query"]["order"], "asc")
        self.assertEqual(payload["page"], 1)
        self.assertEqual(payload["page_size"], 50)
        names = [item["name"] for item in payload["items"]]
        self.assertEqual(payload["total"], 8)
        self.assertEqual(payload["total_pages"], 1)
        self.assertEqual(
            names,
            [
                "photo.JPG",
                "blocked.txt",
                "report.pdf",
                "summary.txt",
                "100%done.txt",
                "100Xdone.txt",
                "a_b.txt",
                "axb.txt",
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

        status, _headers, blocked_only = self.json_call(
            "GET", "/api/find?decision_status=blocked_by_guardrail"
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            [item["name"] for item in blocked_only["items"]],
            ["blocked.txt"],
        )
        status, _headers, missing = self.json_call(
            "GET", "/api/find?status=missing"
        )
        self.assertEqual(status, 200)
        self.assertEqual(missing["items"], [])
        self.assertEqual(missing["total"], 0)
        status, _headers, quarantined = self.json_call(
            "GET", "/api/find?status=quarantined"
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            [item["name"] for item in quarantined["items"]],
            ["old.log"],
        )

        status, _headers, search = self.json_call(
            "GET", "/api/find?q=report"
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            [item["name"] for item in search["items"]], ["report.pdf"]
        )
        status, _headers, underscore = self.json_call(
            "GET", "/api/find?q=a_b"
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            [item["name"] for item in underscore["items"]], ["a_b.txt"]
        )
        status, _headers, percent = self.json_call(
            "GET", "/api/find?q=100%25"
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            [item["name"] for item in percent["items"]], ["100%done.txt"]
        )
        status, _headers, extension = self.json_call(
            "GET", "/api/find?extension=PDF"
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            [item["name"] for item in extension["items"]], ["report.pdf"]
        )
        self.assertEqual(extension["query"]["extension"], ".pdf")
        status, _headers, sized = self.json_call(
            "GET", "/api/find?min_size=1000&max_size=2000&sort=size&order=desc"
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            [item["name"] for item in sized["items"]],
            ["photo.JPG", "report.pdf"],
        )
        status, _headers, aged = self.json_call(
            "GET", "/api/find?min_age_days=5"
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            [item["name"] for item in aged["items"]], ["summary.txt"]
        )
        status, _headers, page_two = self.json_call(
            "GET", "/api/find?sort=name&order=asc&page=2&page_size=2"
        )
        self.assertEqual(status, 200)
        self.assertEqual(page_two["total"], 8)
        self.assertEqual(page_two["page"], 2)
        self.assertEqual(page_two["page_size"], 2)
        self.assertEqual(page_two["total_pages"], 4)
        self.assertEqual(
            [item["name"] for item in page_two["items"]],
            ["a_b.txt", "axb.txt"],
        )
        status, _headers, stale = self.json_call(
            "GET", "/api/find?stale_after_days=0"
        )
        self.assertEqual(status, 200)
        self.assertEqual(stale["freshness"]["state"], "stale")
        self.assertTrue(stale["freshness"]["is_stale"])
        self.assertEqual(stale["freshness"]["stale_after_days"], 0.0)

    def test_api_find_invalid_parameters_return_400_with_param(self) -> None:
        self.seed_find_rows()
        self.start_server()
        cases = [
            ("bogus=1", "bogus"),
            ("page=0", "page"),
            ("page=abc", "page"),
            ("page_size=0", "page_size"),
            ("page_size=201", "page_size"),
            ("min_confidence=2", "min_confidence"),
            ("max_confidence=nan", "max_confidence"),
            ("min_size=100&max_size=50", "min_size"),
            ("sort=bogus", "sort"),
            ("order=up", "order"),
            (
                "status=blocked_by_guardrail",
                "status",
            ),
            ("decision_status=bogus", "decision_status"),
            ("extension=bad%20ext", "extension"),
            ("drive=%3F%3F", "drive"),
            ("stale_after_days=-1", "stale_after_days"),
            ("stale_after_days=nope", "stale_after_days"),
        ]
        for query, expected_param in cases:
            with self.subTest(query=query):
                status, _headers, payload = self.json_call(
                    "GET", f"/api/find?{query}"
                )
                self.assertEqual(status, 400)
                self.assertEqual(payload["error"], "invalid_query")
                self.assertEqual(payload["param"], expected_param)
                self.assertTrue(payload["detail"])
        status, _headers, payload = self.json_call(
            "GET", "/api/find?status=blocked_by_guardrail"
        )
        self.assertEqual(status, 400)
        self.assertIn("decision_status", payload["detail"])

    def test_api_find_requires_loopback_host_and_is_get_only(self) -> None:
        self.start_server()
        assert self.server is not None
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.server.server_address[1], timeout=10
        )
        try:
            connection.putrequest("GET", "/api/find", skip_host=True)
            connection.putheader("Host", "evil.example")
            connection.endheaders()
            response = connection.getresponse()
            body = json.loads(response.read().decode("utf-8"))
            self.assertEqual(response.status, 403)
            self.assertEqual(body["error"], "forbidden_host")
        finally:
            connection.close()

        before = self.connection.execute(
            "SELECT COUNT(*) AS count FROM files"
        ).fetchone()["count"]
        status, _headers, payload = self.json_call("POST", "/api/find", {})
        self.assertEqual(status, 404)
        self.assertEqual(payload["error"], "not_found")
        after = self.connection.execute(
            "SELECT COUNT(*) AS count FROM files"
        ).fetchone()["count"]
        self.assertEqual(after, before)

    def test_api_find_missing_database_returns_clean_error_without_creation(
        self,
    ) -> None:
        self.start_server()
        assert self.server is not None
        missing = self.root / "missing-dir" / "absent.sqlite3"
        self.server.db_path = missing

        status, _headers, payload = self.json_call("GET", "/api/find")
        self.assertEqual(status, 404)
        self.assertEqual(payload["error"], "database_not_found")
        self.assertFalse(missing.exists())
        self.assertFalse(missing.parent.exists())

    def test_api_find_empty_and_no_scan_freshness_states(self) -> None:
        no_scan_db = self.root / "no-scan.sqlite3"
        schema.connect_database(no_scan_db).close()
        empty_db = self.root / "empty.sqlite3"
        empty_connection = schema.connect_database(empty_db)
        try:
            insert_scan_run(empty_connection)
        finally:
            empty_connection.close()

        self.db_path = no_scan_db
        self.start_server()
        status, _headers, no_scan = self.json_call("GET", "/api/find")
        self.assertEqual(status, 200)
        self.assertEqual(no_scan["items"], [])
        self.assertEqual(no_scan["total"], 0)
        self.assertEqual(no_scan["total_pages"], 0)
        self.assertEqual(no_scan["freshness"]["state"], "no-scan")
        self.assertIsNone(no_scan["freshness"]["latest_completed_scan"])
        self._stop_server()

        self.db_path = empty_db
        self.start_server()
        status, _headers, empty = self.json_call("GET", "/api/find")
        self.assertEqual(status, 200)
        self.assertEqual(empty["items"], [])
        self.assertEqual(empty["total"], 0)
        self.assertEqual(empty["freshness"]["state"], "empty")
        self.assertIsNotNone(empty["freshness"]["latest_completed_scan"])
        self.assertEqual(empty["freshness"]["active_file_count"], 0)
        self.assertEqual(empty["freshness"]["active_bytes"], 0)

    def test_api_find_is_read_only_and_returns_metadata_only(self) -> None:
        now = datetime.now(timezone.utc)
        insert_file_row(
            self.connection,
            r"E:\Archive\docs\report.pdf",
            run_id=self.run_id,
            size_bytes=1000,
            mtime_utc=(now - timedelta(days=1)).strftime(self._FIND_UTC),
            partial_hash="a" * 64,
            full_hash=None,
        )
        self.connection.commit()
        self.connection.close()
        self.start_server()

        before_bytes = self.db_path.read_bytes()
        before_hash = hashlib.sha256(before_bytes).hexdigest()
        before_size = self.db_path.stat().st_size
        original_mode = self.db_path.stat().st_mode
        try:
            os.chmod(self.db_path, stat.S_IREAD)
            status, _headers, payload = self.json_call(
                "GET", "/api/find?q=report"
            )
        finally:
            os.chmod(self.db_path, original_mode)

        self.assertEqual(status, 200)
        self.assertEqual(
            [item["name"] for item in payload["items"]], ["report.pdf"]
        )
        item = payload["items"][0]
        self.assertEqual(item["path"], r"E:\Archive\docs\report.pdf")
        self.assertIsNone(item["hashes"]["full"])
        self.assertNotIn("snippet", item)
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
        extras = {
            path.name
            for path in self.db_path.parent.iterdir()
            if path.is_file()
        } - allowed
        self.assertEqual(extras, set())


    def test_api_find_applies_configured_guardrail_policy(self) -> None:
        now = datetime.now(timezone.utc)
        stamp = now.strftime(self._FIND_UTC)
        for path in (
            r"E:\Archive\notes\ok.txt",
            r"E:\Archive\CustomKeep\kept.txt",
            r"E:\Archive\DeniedPrefix\denied.txt",
            r"E:\Archive\notes\vault.custom-secret",
        ):
            insert_file_row(
                self.connection,
                path,
                run_id=self.run_id,
                size_bytes=10,
                mtime_utc=stamp,
            )
        self.connection.commit()
        policy = guardrails.GuardrailPolicy(
            extra_deny=(r"E:\Archive\DeniedPrefix",),
            extra_components=("CustomKeep",),
            extra_secret_patterns=("*.custom-secret",),
        )
        self.start_server(policy=policy)

        status, _headers, payload = self.json_call(
            "GET", "/api/find?page_size=200"
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            [item["name"] for item in payload["items"]], ["ok.txt"]
        )
        self.assertEqual(payload["total"], 1)
        self.assertEqual(payload["freshness"]["state"], "current")

    def test_api_find_redacts_output_and_error_payloads(self) -> None:
        now = datetime.now(timezone.utc)
        stamp = now.strftime(self._FIND_UTC)
        file_id = insert_file_row(
            self.connection,
            r"E:\Archive\notes\api_key=placeholder-not-a-secret.txt",
            run_id=self.run_id,
            size_bytes=10,
            mtime_utc=stamp,
            partial_hash="a" * 64,
            full_hash=None,
        )
        self.add_decision(
            file_id,
            verdict="keep",
            confidence=1.0,
            category="token=placeholder-not-a-secret",
            status="pending",
        )
        self.start_server()

        status, _headers, payload = self.json_call(
            "GET", "/api/find?q=api_key%3Dplaceholder-not-a-secret"
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["query"]["q"], "api_key=[REDACTED]")
        self.assertEqual(payload["total"], 1)
        item = payload["items"][0]
        self.assertEqual(item["name"], "api_key=[REDACTED]")
        self.assertEqual(item["path"], r"E:\Archive\notes\api_key=[REDACTED]")
        self.assertEqual(item["decision"]["category"], "token=[REDACTED]")
        self.assertIsNone(item["hashes"]["full"])
        self.assertEqual(item["hashes"]["partial"], "a" * 64)
        self.assertEqual(payload["freshness"]["state"], "current")
        self.assertNotIn(
            "placeholder-not-a-secret", json.dumps(payload)
        )

        status, _headers, query_echo = self.json_call(
            "GET", "/api/find?q=Bearer%20placeholder-token-1234"
        )
        self.assertEqual(status, 200)
        self.assertEqual(query_echo["query"]["q"], "Bearer [REDACTED]")
        self.assertNotIn(
            "placeholder-token-1234", json.dumps(query_echo)
        )

        status, _headers, error_payload = self.json_call(
            "GET", "/api/find?Bearer%20placeholder-token-1234=1"
        )
        self.assertEqual(status, 400)
        self.assertEqual(error_payload["error"], "invalid_query")
        self.assertEqual(error_payload["param"], "Bearer [REDACTED]")
        self.assertNotIn(
            "placeholder-token-1234", json.dumps(error_payload)
        )

    def test_api_find_redacts_dotted_names_and_extensions(self) -> None:
        now = datetime.now(timezone.utc)
        stamp = now.strftime(self._FIND_UTC)
        secret = "placeholder-not-a-secret"
        insert_file_row(
            self.connection,
            rf"E:\Archive\notes\report.api_key={secret}.txt",
            run_id=self.run_id,
            size_bytes=10,
            mtime_utc=stamp,
        )
        self.connection.commit()
        self.start_server()

        status, _headers, payload = self.json_call(
            "GET", f"/api/find?q=report.api_key%3D{secret}"
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["query"]["q"], "report.api_key=[REDACTED]")
        self.assertEqual(
            payload["items"][0]["name"], "report.api_key=[REDACTED]"
        )
        self.assertNotIn(secret, json.dumps(payload))

        status, _headers, extension = self.json_call(
            "GET", f"/api/find?extension=.token%3D{secret}"
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            extension["query"]["extension"], ".token=[REDACTED]"
        )
        self.assertNotIn(secret, json.dumps(extension))

    def test_api_summary_redacts_db_keys_and_preserves_counts(self) -> None:
        first_id, _first = self.add_file("one.txt", content=b"a")
        second_id, _second = self.add_file("two.txt", content=b"b")
        self.add_decision(
            first_id, category="token=placeholder-one", confidence=0.2
        )
        self.add_decision(
            second_id, category="token=placeholder-two", confidence=0.2
        )
        self.start_server()

        status, _headers, payload = self.json_call("GET", "/api/summary")
        self.assertEqual(status, 200)
        self.assertEqual(
            payload["by_category"],
            {"token=[REDACTED]": 2},
        )
        self.assertEqual(sum(payload["by_category"].values()), 2)
        serialized = json.dumps(payload)
        self.assertNotIn("placeholder-one", serialized)
        self.assertNotIn("placeholder-two", serialized)

    def test_custom_safe_batch_ids_are_preserved_for_listing_and_detail(
        self,
    ) -> None:
        batch_id = "batch-custom-2026"
        self.add_quarantine_action(
            file_id=None,
            original_path=str(self.drive / "Loose" / "note.txt"),
            quarantine_path=str(
                self.drive / executor.QUARANTINE_FOLDER_NAME / batch_id / "Loose" / "note.txt"
            ),
            batch_id=batch_id,
        )
        self.start_server()

        status, _headers, listed = self.json_call(
            "GET", "/api/quarantine/batches"
        )
        self.assertEqual(status, 200)
        self.assertIn(batch_id, [item["batch_id"] for item in listed["batches"]])

        status, _headers, detail = self.json_call(
            "GET", f"/api/quarantine/batches/{batch_id}"
        )
        self.assertEqual(status, 200)
        self.assertEqual(detail["batch_id"], batch_id)

    def test_credential_shaped_batch_ids_are_redacted_for_listing_and_detail(
        self,
    ) -> None:
        batch_id = "report.sk-1234567890"
        self.add_quarantine_action(
            file_id=None,
            original_path=str(self.drive / "Loose" / "note.txt"),
            quarantine_path=str(
                self.drive / executor.QUARANTINE_FOLDER_NAME / batch_id / "Loose" / "note.txt"
            ),
            batch_id=batch_id,
        )
        self.start_server()

        status, _headers, listed = self.json_call(
            "GET", "/api/quarantine/batches"
        )
        self.assertEqual(status, 200)
        self.assertIn(
            "report.[REDACTED]",
            [item["batch_id"] for item in listed["batches"]],
        )
        self.assertNotIn("sk-1234567890", json.dumps(listed))

        status, _headers, detail = self.json_call(
            "GET", f"/api/quarantine/batches/{batch_id}"
        )
        self.assertEqual(status, 200)
        self.assertEqual(detail["batch_id"], "report.[REDACTED]")
        self.assertEqual(
            detail["actions"][0]["batch_id"], "report.[REDACTED]"
        )
        self.assertNotIn("sk-1234567890", json.dumps(detail))

    def test_api_find_validation_rejects_oversized_and_blank_edges(self) -> None:
        self.add_file("x.txt", content=b"x")
        self.start_server()
        cases = [
            ("page=" + "9" * 100, "page"),
            ("min_size=" + "9" * 100, "min_size"),
            ("max_age_days=1e12", "max_age_days"),
            ("min_age_days=1e12", "min_age_days"),
            ("stale_days=1e12", "stale_days"),
            ("stale_after_days=1e12", "stale_after_days"),
        ]
        for query, expected_param in cases:
            with self.subTest(query=query[:40]):
                status, _headers, payload = self.json_call(
                    "GET", f"/api/find?{query}"
                )
                self.assertEqual(status, 400)
                self.assertEqual(payload["error"], "invalid_query")
                self.assertEqual(payload["param"], expected_param)

        for blank in ("", "%20%20%20", "+"):
            with self.subTest(stale_after_days=blank):
                status, _headers, blank_payload = self.json_call(
                    "GET", f"/api/find?stale_after_days={blank}"
                )
                self.assertEqual(status, 200)
                self.assertEqual(
                    blank_payload["freshness"]["stale_after_days"],
                    server.lookup.DEFAULT_STALE_AFTER_DAYS,
                )

    def test_access_log_redacts_url_encoded_credentials(self) -> None:
        self.start_server()
        secret = "placeholder-not-a-secret"
        queries = (
            f"q=api_key%3D{secret}",
            f"q=Bearer+{secret}",
            f"q=Bearer%2B{secret}",
            f"q=Bearer%00{secret}",
            f"q=Bearer%0d%0a{secret}",
        )
        for query in queries:
            with self.subTest(query=query):
                with self.assertLogs("triage_server", level="INFO") as captured:
                    status, _headers, payload = self.json_call(
                        "GET", f"/api/find?{query}"
                    )
                self.assertEqual(status, 200)
                self.assertNotIn(secret, json.dumps(payload))
                logged = "\n".join(captured.output)
                self.assertNotIn(secret, logged)
                self.assertIn("[REDACTED]", logged)
                self.assertNotIn("\x00", logged)
                self.assertNotIn("\r", logged)
                single_line = captured.output[0].rstrip("\n").splitlines()
                self.assertEqual(len(single_line), 1)

    def test_head_and_options_require_loopback_host(self) -> None:
        self.start_server()
        assert self.server is not None
        for method in ("HEAD", "OPTIONS"):
            connection = http.client.HTTPConnection(
                "127.0.0.1", self.server.server_address[1], timeout=10
            )
            try:
                connection.putrequest(method, "/api/find", skip_host=True)
                connection.putheader("Host", "evil.example")
                connection.endheaders()
                response = connection.getresponse()
                body = response.read()
                self.assertEqual(response.status, 403, method)
                if method == "OPTIONS":
                    payload = json.loads(body.decode("utf-8"))
                    self.assertEqual(payload["error"], "forbidden_host")
            finally:
                connection.close()

        for method in ("HEAD", "OPTIONS"):
            status, _headers, _raw = self.call(method, "/api/find")
            self.assertEqual(status, 405, method)

    def test_api_error_sanitizes_args_and_stringification(self) -> None:
        secret = "placeholder-not-a-secret"
        error = server.ApiError(
            400,
            f"bad token={secret}",
            f"detail foo.token={secret}",
            extra={
                "param": f"api_key={secret}",
                f"foo.token={secret}": 2,
            },
        )
        self.assertEqual(error.error, "bad token=[REDACTED]")
        self.assertEqual(error.detail, "detail foo.token=[REDACTED]")
        self.assertEqual(
            error.extra, {"param": "api_key=[REDACTED]", "foo.token=[REDACTED]": 2}
        )
        for rendered in (str(error), repr(error), repr(error.args)):
            self.assertNotIn(secret, rendered)
        self.assertNotIn(secret, json.dumps(error.as_dict()))


class PathCollationParityTest(unittest.TestCase):
    """D2-C: read-surface sorts follow the pinned inventory platform."""

    def setUp(self) -> None:
        FIXTURE_PARENT.mkdir(parents=True, exist_ok=True)
        self._temp = tempfile.TemporaryDirectory(
            prefix="triage-collation-", dir=FIXTURE_PARENT
        )
        self.addCleanup(self._temp.cleanup)
        self.db_path = Path(self._temp.name) / "triage.sqlite3"
        self.connection = schema.connect_database(self.db_path)
        self.addCleanup(self.connection.close)

    def _seed(self, platform_kind: str, names: list[str]) -> None:
        cursor = self.connection.execute(
            "INSERT INTO scan_runs (started_at, finished_at, status, platform) "
            "VALUES (?, ?, 'completed', ?)",
            (
                "2026-12-29T00:00:00.000000Z",
                "2026-12-29T00:00:00.000000Z",
                platform_kind,
            ),
        )
        self.connection.commit()
        run_id = int(cursor.lastrowid)
        for name in names:
            insert_file_row(
                self.connection,
                "C:\\Archive\\" + name,
                run_id=run_id,
                size_bytes=1,
                mtime_utc="2026-12-29T00:00:00.000000Z",
            )

    def test_windows_order_by_is_byte_identical_to_the_baseline(self) -> None:
        path_query = lookup.parse_find_query({"sort": "path"})
        name_query = lookup.parse_find_query({"sort": "name"})
        self.assertEqual(
            lookup._build_order(path_query, "windows"),
            " ORDER BY f.abs_path ASC, f.file_id ASC",
        )
        self.assertEqual(
            lookup._build_order(name_query, "windows"),
            " ORDER BY f.filename COLLATE NOCASE ASC, f.file_id ASC",
        )

    def test_posix_order_by_uses_binary_collation(self) -> None:
        path_query = lookup.parse_find_query({"sort": "path"})
        name_query = lookup.parse_find_query({"sort": "name"})
        self.assertEqual(
            lookup._build_order(path_query, "posix"),
            " ORDER BY f.abs_path COLLATE BINARY ASC, f.file_id ASC",
        )
        self.assertEqual(
            lookup._build_order(name_query, "posix"),
            " ORDER BY f.filename COLLATE BINARY ASC, f.file_id ASC",
        )

    def test_lookup_sorts_case_insensitively_on_windows_and_binary_on_posix(
        self,
    ) -> None:
        self._seed("windows", ["alpha.txt", "Beta.txt", "gamma.txt"])
        windows = lookup.find_files(
            self.connection, {"sort": "name"}, platform_kind="windows"
        )
        self.assertEqual(
            [item["name"] for item in windows["items"]],
            ["alpha.txt", "Beta.txt", "gamma.txt"],
        )
        posix = lookup.find_files(
            self.connection, {"sort": "name"}, platform_kind="posix"
        )
        self.assertEqual(
            [item["name"] for item in posix["items"]],
            ["Beta.txt", "alpha.txt", "gamma.txt"],
        )


class QueueCollationTests(unittest.TestCase):
    """D2-C: the console queue and its copy lists take the same collation."""

    def setUp(self) -> None:
        FIXTURE_PARENT.mkdir(parents=True, exist_ok=True)
        self._temp = tempfile.TemporaryDirectory(
            prefix="triage-queue-collation-", dir=FIXTURE_PARENT
        )
        self.addCleanup(self._temp.cleanup)
        self.root = Path(self._temp.name)
        self.db_path = self.root / "triage.sqlite3"
        self.connection = schema.connect_database(self.db_path)
        self.addCleanup(self.connection.close)
        self.run_id = insert_scan_run(self.connection)

    def _add_file(self, name: str) -> int:
        return insert_file_row(
            self.connection,
            str(self.root / name),
            run_id=self.run_id,
            size_bytes=64,
            mtime_utc="2026-12-29T00:00:00.000000Z",
        )

    def _add_decision(self, file_id: int, *, group_id: int | None = None) -> None:
        row = self.connection.execute(
            "SELECT * FROM files WHERE file_id = ?", (file_id,)
        ).fetchone()
        generation, binding = identity.decision_binding(row)
        self.connection.execute(
            "INSERT INTO triage_decisions ("
            "file_id, group_id, verdict, confidence, category, reason, "
            "decision_source, status, created_at, updated_at, target_type, "
            "source_content_generation, source_content_identity"
            ") VALUES (?, ?, 'review', 0.4, 'ambiguous_data', 'fixture', "
            "'llm', 'pending', ?, ?, 'file', ?, ?)",
            (
                file_id,
                group_id,
                schema.utc_now_iso(),
                schema.utc_now_iso(),
                generation,
                binding,
            ),
        )
        self.connection.commit()

    def _duplicate_group(self) -> int:
        group_id = self.connection.execute(
            "INSERT INTO duplicate_groups (full_hash, size_bytes, file_count, "
            "reclaimable_bytes, created_at, updated_at) "
            "VALUES ('fixture', 100, 2, 100, ?, ?)",
            (schema.utc_now_iso(), schema.utc_now_iso()),
        ).lastrowid
        self.connection.commit()
        return int(group_id)

    def test_queue_path_sort_follows_the_explicit_kind(self) -> None:
        for name in ("alpha.txt", "Beta.txt", "gamma.txt"):
            self._add_decision(self._add_file(name))
        windows = server.query_queue(
            self.connection,
            {"sort": ["path"], "order": ["asc"]},
            platform_kind="windows",
        )
        self.assertEqual(
            [item["filename"] for item in windows["items"]],
            ["alpha.txt", "Beta.txt", "gamma.txt"],
        )
        posix = server.query_queue(
            self.connection,
            {"sort": ["path"], "order": ["asc"]},
            platform_kind="posix",
        )
        self.assertEqual(
            [item["filename"] for item in posix["items"]],
            ["Beta.txt", "alpha.txt", "gamma.txt"],
        )

    def test_group_copy_sort_follows_the_explicit_kind(self) -> None:
        first = self._add_file("alpha.txt")
        second = self._add_file("Beta.txt")
        group_id = self._duplicate_group()
        self._add_decision(first, group_id=group_id)
        self._add_decision(second, group_id=group_id)
        windows = server._group_payloads(
            self.connection, [group_id], platform_kind="windows"
        )
        self.assertEqual(
            [copy["filename"] for copy in windows[group_id]["copies"]],
            ["alpha.txt", "Beta.txt"],
        )
        posix = server._group_payloads(
            self.connection, [group_id], platform_kind="posix"
        )
        self.assertEqual(
            [copy["filename"] for copy in posix[group_id]["copies"]],
            ["Beta.txt", "alpha.txt"],
        )


if __name__ == "__main__":
    unittest.main()

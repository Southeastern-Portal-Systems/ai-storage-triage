"""Read-only Linux preview: mutation-refusal guard and entrypoint tests.

These tests patch the host platform sympathetically so they exercise the POSIX
refusal on any developer host without touching a real volume or moving a file.
"""

from __future__ import annotations

import contextlib
import http.client
import io
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import triage_cli as cli
import triage_executor as executor
import triage_linux_preview as linux_preview
import triage_platform as platform
import triage_schema as schema
import triage_server as server

REPO_ROOT = Path(__file__).resolve().parents[1]
FRONTEND = REPO_ROOT / "frontend"
FIXTURE_PARENT = REPO_ROOT / ".runtime" / "test-tmp"


def _posix_host():
    return mock.patch.object(
        platform, "platform_kind", return_value=platform.PLATFORM_POSIX
    )


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = cli.main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


class LinuxPreviewGuardTests(unittest.TestCase):
    def test_windows_host_keeps_mutations_allowed(self) -> None:
        with mock.patch.object(
            platform, "platform_kind", return_value=platform.PLATFORM_WINDOWS
        ):
            self.assertEqual(linux_preview.mutation_refusal_reason(), "")
            linux_preview.require_mutation_allowed("execute")

    def test_posix_host_and_unsupported_host_fail_closed(self) -> None:
        with _posix_host():
            self.assertIn(
                "read-only Linux preview", linux_preview.mutation_refusal_reason()
            )
            with self.assertRaisesRegex(ValueError, "read-only Linux preview"):
                linux_preview.require_mutation_allowed("execute")
        with mock.patch.object(
            platform,
            "platform_kind",
            side_effect=platform.UnsupportedPlatform("unsupported"),
        ):
            self.assertTrue(linux_preview.mutation_refusal_reason())
            with self.assertRaisesRegex(ValueError, "disabled"):
                linux_preview.require_mutation_allowed("execute")

    def test_mutation_command_set_covers_mutating_executor_commands(self) -> None:
        self.assertEqual(
            linux_preview.MUTATION_COMMANDS,
            frozenset(
                {
                    "execute",
                    "rollback",
                    "purge-quarantine",
                    "verify-quarantine-hashes",
                    "verify-quarantine-roots",
                    "reconcile",
                }
            ),
        )
        self.assertTrue(
            linux_preview.MUTATION_COMMANDS.isdisjoint(
                {
                    "scan",
                    "analyze",
                    "triage",
                    "preview",
                    "find",
                    "export-sidecar",
                    "batches",
                }
            )
        )

    def test_cli_refuses_mutation_commands_before_config_or_database(self) -> None:
        cases = {
            "execute": ["execute", "--apply"],
            "rollback": ["rollback", "--batch", "batch-preview", "--apply"],
            "purge-quarantine": ["purge-quarantine", "--confirm", "--apply"],
            "verify-quarantine-hashes": ["verify-quarantine-hashes", "--apply"],
            "verify-quarantine-roots": ["verify-quarantine-roots", "--apply"],
            "reconcile": ["reconcile"],
        }
        with tempfile.TemporaryDirectory(prefix="triage-linux-preview-") as temp:
            root = Path(temp)
            missing_config = root / "missing.config.json"
            database = root / "triage.sqlite3"
            for command in sorted(linux_preview.MUTATION_COMMANDS):
                with self.subTest(command=command), _posix_host():
                    code, stdout, stderr = _run_cli(
                        [
                            *cases[command],
                            "--config",
                            str(missing_config),
                            "--db",
                            str(database),
                        ]
                    )
                self.assertEqual(code, 1)
                self.assertEqual(stdout, "")
                self.assertIn("read-only Linux preview", stderr)
                self.assertFalse(missing_config.exists())
                self.assertFalse(database.exists())

    def test_cli_refuses_dry_run_executor_previews_on_posix(self) -> None:
        with tempfile.TemporaryDirectory(prefix="triage-linux-preview-") as temp:
            root = Path(temp)
            for argv in (
                ["execute"],
                ["rollback", "--batch", "batch-preview"],
            ):
                with self.subTest(argv=argv), _posix_host():
                    code, stdout, stderr = _run_cli(
                        [
                            *argv,
                            "--config",
                            str(root / "missing.config.json"),
                            "--db",
                            str(root / "triage.sqlite3"),
                        ]
                    )
                self.assertEqual(code, 1)
                self.assertEqual(stdout, "")
                self.assertIn("read-only Linux preview", stderr)

    def test_executor_mutation_apis_refuse_before_touching_connection(self) -> None:
        calls = {
            "execute": lambda: executor.execute_quarantine(None, dry_run=False),
            "rollback-batch": lambda: executor.rollback_batch(
                None, "batch-preview", dry_run=False
            ),
            "rollback-path": lambda: executor.rollback_path(
                None, "/tmp/example.txt", dry_run=False
            ),
            "purge": lambda: executor.purge_quarantine(
                None, confirm=True, dry_run=False
            ),
            "verify-hashes": lambda: executor.verify_quarantine_hashes(
                None, dry_run=False
            ),
            "verify-roots": lambda: executor.verify_quarantine_provenance(
                None, dry_run=False
            ),
            "reconcile": lambda: executor.reconcile_quarantine_journal(None),
        }
        with _posix_host():
            for name, call in calls.items():
                with self.subTest(operation=name):
                    with self.assertRaisesRegex(
                        ValueError, "read-only Linux preview"
                    ):
                        call()


class LinuxPreviewServerTests(unittest.TestCase):
    def setUp(self) -> None:
        FIXTURE_PARENT.mkdir(parents=True, exist_ok=True)
        self._temp = tempfile.TemporaryDirectory(
            prefix="triage-linux-preview-", dir=FIXTURE_PARENT
        )
        self.addCleanup(self._temp.cleanup)
        self.root = Path(self._temp.name)
        self.db_path = self.root / "triage.sqlite3"
        connection = schema.connect_database(self.db_path)
        connection.close()
        self.server = server.create_server(
            self.db_path,
            port=0,
            static_dir=FRONTEND,
            rules_path=self.root / "operator_rules.jsonl",
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.01},
            daemon=True,
        )
        self.thread.start()
        self.addCleanup(self._stop_server)

    def _stop_server(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def _request(
        self, method: str, path: str, payload: dict | None = None
    ) -> tuple[int, dict]:
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
            headers["Origin"] = f"http://127.0.0.1:{self.port}"
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.port, timeout=10
        )
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            raw = response.read()
            return response.status, json.loads(raw.decode("utf-8")) if raw else {}
        finally:
            connection.close()

    def test_rollback_endpoints_refuse_on_posix_while_health_still_works(self) -> None:
        with _posix_host():
            status, payload = self._request("GET", "/api/health")
            self.assertEqual(status, 200)
            self.assertEqual(payload["status"], "ok")
            for path in (
                "/api/quarantine/batches/batch-preview/rollback",
                "/api/quarantine/actions/1/rollback",
            ):
                with self.subTest(path=path):
                    status, payload = self._request(
                        "POST", path, {"dry_run": True}
                    )
                    self.assertEqual(status, 403)
                    self.assertEqual(payload["error"], "mutation_disabled")
                    self.assertIn(
                        "read-only Linux preview", payload["detail"]
                    )
        self.assertFalse((self.root / "operator_rules.jsonl").exists())

    def test_rollback_functions_refuse_direct_api_calls_on_posix(self) -> None:
        with _posix_host():
            with self.assertRaises(server.ApiError) as batch_error:
                server.rollback_batch(None, "batch-preview", {})
            self.assertEqual(batch_error.exception.status, 403)
            self.assertEqual(batch_error.exception.error, "mutation_disabled")
            with self.assertRaises(server.ApiError) as action_error:
                server.rollback_action(None, 1, {})
            self.assertEqual(action_error.exception.status, 403)
            self.assertEqual(action_error.exception.error, "mutation_disabled")


if __name__ == "__main__":
    unittest.main()

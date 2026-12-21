"""Guardrail tests for Phase 0.

All fixtures live under ``tempfile.TemporaryDirectory``.  These tests must never scan
a live drive, read ``.env`` content, or mutate real files.
"""

from __future__ import annotations

import json
import os
import stat
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import triage_guardrails as guardrails
from tests.helpers import (
    DUPLICATE_PAYLOAD,
    synthetic_drives,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = REPO_ROOT / "config" / "triage.config.json"


class ProtectedPathTests(unittest.TestCase):
    def test_hard_deny_list_blocks_os_and_metadata_paths(self) -> None:
        cases = {
            r"C:\Windows\System32\cmd.exe": "Windows",
            r"C:\Program Files\App\app.exe": "Program Files",
            r"C:\Program Files (x86)\App\app.exe": "Program Files (x86)",
            r"C:\ProgramData\App\config.ini": "ProgramData",
            r"C:\$Recycle.Bin\S-1-5-21": "Recycle Bin",
            r"D:\System Volume Information\tracking.log": "System Volume Information",
            r"D:\Repo\.git\config": "Git metadata",
            r"C:\Users\Me\.ssh\id_rsa": "SSH credentials",
            r"C:\Users\Me\AppData\Local\Temp\session.tmp": "AppData",
            r"E:\OneDrive\Documents\notes.txt": "cloud sync",
            r"D:\Profiles\Google\Chrome\User Data\Default\Login Data": "Chrome",
        }
        for path, expected_reason in cases.items():
            with self.subTest(path=path):
                blocked, reason = guardrails.is_protected_path(path)
                self.assertTrue(blocked)
                self.assertIn(expected_reason, reason)

    def test_ordinary_user_data_is_not_protected(self) -> None:
        cases = (
            r"C:\Users\Me\Documents\notes.txt",
            r"C:\Users\Me\Documents\Windows migration notes.txt",
            r"D:\Projects\git-tools\README.md",
            r"D:\Projects\AppData-export\data.csv",
            r"D:\Archive\programdata-notes.txt",
            r"D:\Windows.old\setup.log",
            r"E:\Old_Backup\duplicate.bin",
        )
        for path in cases:
            with self.subTest(path=path):
                blocked, reason = guardrails.is_protected_path(path)
                self.assertFalse(blocked, reason)

    def test_case_and_separator_normalization(self) -> None:
        blocked, _ = guardrails.is_protected_path("c:/windows/system32/CMD.EXE")
        self.assertTrue(blocked)
        blocked, _ = guardrails.is_protected_path(r"D:\REPO\.GIT\config")
        self.assertTrue(blocked)

    def test_extra_deny_adds_protection_only(self) -> None:
        path = r"C:\Scratch\keep-me\file.bin"
        self.assertFalse(guardrails.is_protected_path(path)[0])
        blocked, reason = guardrails.is_protected_path(
            path, extra_deny=[r"C:\Scratch\keep-me"]
        )
        self.assertTrue(blocked)
        self.assertIn("extra deny-list", reason)

    def test_secret_files_are_protected_without_being_opened(self) -> None:
        for path in (
            r"C:\Users\Me\Documents\active-project\.env",
            r"C:\Users\Me\Documents\active-project\.env.production",
            r"D:\Backups\id_rsa",
            r"D:\Backups\server.pem",
            r"E:\Exports\credentials.json",
        ):
            with self.subTest(path=path):
                self.assertTrue(guardrails.is_secret_path(path))
                with mock.patch("builtins.open", side_effect=AssertionError("must not open")):
                    blocked, reason = guardrails.is_protected_path(path)
                self.assertTrue(blocked)
                self.assertIn("secret-bearing", reason)

    def test_expanded_secret_paths_and_nested_tails_are_protected(self) -> None:
        paths = (
            r"C:\Users\Me\Documents\active-project\.envrc",
            r"C:\Users\Me\.netrc",
            r"C:\Users\Me\.npmrc",
            r"C:\Users\Me\.git-credentials",
            r"C:\Users\Me\.pgpass",
            r"C:\Users\Me\.aws\credentials",
            r"C:\Users\Me\.aws\config",
            r"C:\Users\Me\.kube\config",
            r"C:\Users\Me\.docker\config.json",
            r"D:\Backups\id_dsa",
            r"D:\Backups\id_ecdsa",
            r"E:\Exports\secrets.yaml",
            r"E:\Keys\backup.ppk",
        )
        for path in paths:
            with self.subTest(path=path):
                self.assertTrue(guardrails.is_secret_path(path))
                with mock.patch(
                    "builtins.open", side_effect=AssertionError("must not open")
                ):
                    blocked, reason = guardrails.is_protected_path(path)
                self.assertTrue(blocked)
                self.assertIn("secret-bearing", reason)
        self.assertFalse(guardrails.is_secret_path(r"C:\Users\Me\Documents\notes.txt"))


class ReparseAndCloudTests(unittest.TestCase):
    def test_reparse_attribute_detected_without_following(self) -> None:
        fake = SimpleNamespace(
            st_file_attributes=guardrails.FILE_ATTRIBUTE_REPARSE_POINT,
            st_mode=stat.S_IFDIR,
        )
        with mock.patch.object(guardrails.os, "lstat", return_value=fake):
            self.assertTrue(guardrails.is_reparse_point(r"E:\link"))
            safe, reason = guardrails.is_safe_to_traverse(r"E:\link")
            self.assertFalse(safe)
            self.assertIn("reparse", reason)

    def test_missing_path_is_not_a_reparse_point(self) -> None:
        self.assertFalse(guardrails.is_reparse_point(r"Z:\does-not-exist"))

    def test_cloud_placeholder_attributes_are_blocked(self) -> None:
        fake = SimpleNamespace(
            st_file_attributes=guardrails.FILE_ATTRIBUTE_OFFLINE,
            st_mode=stat.S_IFREG,
        )
        with mock.patch.object(guardrails.os, "lstat", return_value=fake):
            self.assertTrue(guardrails.is_cloud_placeholder(r"E:\Archive\cloud.bin"))
            safe, reason = guardrails.is_safe_to_traverse(r"E:\Archive\cloud.bin")
            self.assertFalse(safe)
            self.assertIn("cloud placeholder", reason)

    @unittest.skipUnless(os.name == "nt", "junctions require Windows")
    def test_real_junction_is_never_traversed(self) -> None:
        with synthetic_drives() as fixtures:
            if fixtures.junction is None:
                self.skipTest("host could not create a junction")

            self.assertTrue(guardrails.is_reparse_point(fixtures.junction))
            self.assertFalse(guardrails.is_protected_path(fixtures.junction)[0])
            safe, reason = guardrails.is_safe_to_traverse(fixtures.junction)
            self.assertFalse(safe)
            self.assertIn("reparse", reason)

            direct_names = [entry.name for entry in guardrails.iter_safe_entries(fixtures.c_mock)]
            self.assertNotIn(fixtures.junction.name, direct_names)

            walked = list(guardrails.walk_safe(fixtures.c_mock))
            self.assertNotIn(fixtures.junction.name, [entry.name for entry in walked])
            readme_hits = [entry.path for entry in walked if entry.name == "README.md"]
            self.assertEqual(len(readme_hits), 1, "junction target was traversed twice")


class RedactionTests(unittest.TestCase):
    def test_credential_patterns_are_redacted(self) -> None:
        raw = (
            "OPENAI_API_KEY=sk-live-abcdef123456\n"
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.signature\n"
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEAexample\n"
            "-----END RSA PRIVATE KEY-----\n"
            "url=https://user:p@ssw0rd@example.invalid/path\n"
            "config_path=.env.production\n"
        )
        redacted = guardrails.redact_text(raw)

        for forbidden in (
            "sk-live-abcdef123456",
            "eyJhbGciOiJIUzI1NiJ9.payload.signature",
            "MIIEowIBAAKCAQEAexample",
            "p@ssw0rd",
            ".env.production",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, redacted)
        self.assertIn(guardrails.REDACTED, redacted)
        self.assertIn(guardrails.REDACTED_ENV_FILE, redacted)

    def test_json_yaml_and_toml_secret_values_are_redacted_idempotently(self) -> None:
        cases = {
            "json": (
                '{"api_key": "synthetic-json-secret-value", "name": "web"}',
                "synthetic-json-secret-value",
            ),
            "json_escaped": (
                '"token": "escaped \\"quote\\" value"',
                "escaped",
            ),
            "json_single_quoted": (
                "'token': 'synthetic-single-quoted-secret'",
                "synthetic-single-quoted-secret",
            ),
            "yaml": (
                "api_key: synthetic-yaml-secret-value\nname: web\n",
                "synthetic-yaml-secret-value",
            ),
            "yaml_quoted_value": (
                "api_key: 'synthetic-quoted-yaml-secret'\n",
                "synthetic-quoted-yaml-secret",
            ),
            "toml": (
                'password = "synthetic-toml-secret-value"\n',
                "synthetic-toml-secret-value",
            ),
            "toml_single_quoted": (
                "client_secret = 'synthetic-toml-single-secret'\n",
                "synthetic-toml-single-secret",
            ),
        }
        for name, (raw, secret) in cases.items():
            with self.subTest(case=name):
                redacted = guardrails.redact_text(raw)
                self.assertNotIn(secret, redacted)
                self.assertIn(guardrails.REDACTED, redacted)
                self.assertEqual(guardrails.redact_text(redacted), redacted)

    def test_high_confidence_token_shapes_are_redacted(self) -> None:
        tokens = (
            "sk-proj-synthetic1234567890",
            "ghp_synthetic1234567890abcdef",
            "gho_synthetic1234567890abcdef",
            "ghs_synthetic1234567890abcdef",
            "github_pat_synthetic1234567890_abcdef",
            "AKIASYNTH0123456789ABCDEF",
            "ASIASYNTH0123456789ABCDEF",
            "xoxb-000000000000-000000000000-placeholder",
            "xoxp-000000000000-000000000000-placeholder",
            "AIzaSySyntheticPlaceholder01234567890",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.synthetic-sig",
        )
        for token in tokens:
            with self.subTest(token=token):
                raw = f"prefix {token} suffix"
                redacted = guardrails.redact_text(raw)
                self.assertNotIn(token, redacted)
                self.assertIn(guardrails.REDACTED, redacted)
                self.assertEqual(guardrails.redact_text(redacted), redacted)
        self.assertEqual(guardrails.redact_text("risk-free disk-space"), "risk-free disk-space")

    def test_registered_secret_values_never_leak_through_repr(self) -> None:
        secret = "synthetic-value-12345"
        redactor = guardrails.SecretRedactor([secret, "abc"])
        self.assertEqual(len(redactor), 1)  # short values are not registered
        output = redactor.redact(f"token is {secret}")
        self.assertNotIn(secret, output)
        self.assertNotIn(secret, repr(redactor))

    def test_non_string_redaction_is_empty(self) -> None:
        self.assertEqual(guardrails.redact_text(None), "")  # type: ignore[arg-type]


class ConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self.config = guardrails.load_config(CONFIG_PATH)

    def test_config_uses_infisical_and_references_only(self) -> None:
        self.assertEqual(self.config["secrets"]["provider"], "infisical")
        self.assertTrue(self.config["secrets"]["forbid_dotenv"])
        self.assertIn("api_key_secret_ref", self.config["llm"])
        self.assertNotIn("api_key", self.config["llm"])
        self.assertEqual(self.config["scan"]["roots"], [])
        self.assertFalse(self.config["scan"]["follow_reparse_points"])
        self.assertTrue(self.config["quarantine"]["dry_run_default"])
        self.assertTrue(self.config["deny_list"]["immutable"])
        guardrails.assert_no_plaintext_secrets(self.config)

    def test_config_rejects_plaintext_secrets_without_echoing_values(self) -> None:
        mutated = json.loads(json.dumps(self.config))
        mutated["llm"]["api_key"] = "sk-should-never-appear"
        with self.assertRaises(guardrails.ConfigError) as raised:
            guardrails.validate_config(mutated)
        self.assertNotIn("sk-should-never-appear", str(raised.exception))

    def test_config_rejects_unsafe_toggles(self) -> None:
        mutations = (
            ("secrets", "provider", "dotenv"),
            ("secrets", "forbid_dotenv", False),
            ("scan", "follow_reparse_points", True),
            ("quarantine", "dry_run_default", False),
            ("deny_list", "immutable", False),
        )
        for section, key, value in mutations:
            with self.subTest(section=section, key=key):
                mutated = json.loads(json.dumps(self.config))
                mutated[section][key] = value
                with self.assertRaises(guardrails.ConfigError):
                    guardrails.validate_config(mutated)

    def test_config_secret_files_retain_hardcoded_floor_and_allow_additions(self) -> None:
        configured = {
            entry.casefold() for entry in self.config["deny_list"]["secret_files"]
        }
        for pattern in guardrails.SECRET_FILE_FLOOR:
            with self.subTest(pattern=pattern):
                self.assertIn(pattern.casefold(), configured)

        mutated = json.loads(json.dumps(self.config))
        mutated["deny_list"]["secret_files"] = [
            entry
            for entry in mutated["deny_list"]["secret_files"]
            if entry.casefold() != ".env"
        ]
        with self.assertRaises(guardrails.ConfigError) as raised:
            guardrails.validate_config(mutated)
        self.assertIn(".env", str(raised.exception))

        extended = json.loads(json.dumps(self.config))
        extended["deny_list"]["secret_files"].append("*.custom-secret")
        guardrails.validate_config(extended)

        invalid = json.loads(json.dumps(self.config))
        invalid["deny_list"]["secret_files"] = "not-a-list"
        with self.assertRaises(guardrails.ConfigError):
            guardrails.validate_config(invalid)

    def test_secret_reference_syntax_is_allowed(self) -> None:
        mutated = json.loads(json.dumps(self.config))
        mutated["llm"]["api_key"] = "${TRIAGE_LLM_API_KEY}"
        guardrails.validate_config(mutated)


class FixtureTests(unittest.TestCase):
    def test_synthetic_multi_drive_tree(self) -> None:
        with synthetic_drives() as fixtures:
            self.assertEqual(set(fixtures.drives), {"C", "D", "E"})
            for drive in fixtures.drives.values():
                self.assertTrue(drive.is_dir())
                self.assertIn(fixtures.root, drive.parents)

            for duplicate in fixtures.duplicate_files:
                self.assertTrue(duplicate.is_file())
                self.assertEqual(duplicate.read_bytes(), DUPLICATE_PAYLOAD)
            self.assertEqual(len(fixtures.duplicate_files), 3)

            self.assertEqual(fixtures.zero_byte_file.stat().st_size, 0)
            self.assertTrue((fixtures.c_mock / "venv" / "Scripts" / "python.exe").is_file())
            self.assertTrue(
                (fixtures.c_mock / "Projects" / "web" / "node_modules").is_dir()
            )
            self.assertTrue(
                (fixtures.c_mock / "Users" / "Me" / "Documents" / "active-project" / "README.md").is_file()
            )

            # The fixture contains a .env file but the guardrail must classify it
            # without reading it.
            self.assertTrue(fixtures.env_file.is_file())
            with mock.patch("builtins.open", side_effect=AssertionError("must not open")):
                blocked, _ = guardrails.is_protected_path(fixtures.env_file)
            self.assertTrue(blocked)

            stale_age_days = (time.time() - fixtures.stale_file.stat().st_mtime) / 86400
            self.assertGreater(stale_age_days, 800)

    def test_safe_walk_skips_protected_entries(self) -> None:
        with synthetic_drives() as fixtures:
            names = {entry.name for entry in guardrails.walk_safe(fixtures.c_mock)}
            self.assertIn("README.md", names)
            self.assertIn("duplicate.bin", names)
            self.assertNotIn(".env", names)
            self.assertNotIn(".git", names)
            self.assertNotIn(".ssh", names)
            self.assertNotIn("AppData", names)
            self.assertNotIn("Windows", names)

    def test_fixture_cleanup_removes_temp_root(self) -> None:
        root: Path | None = None
        with synthetic_drives() as fixtures:
            root = fixtures.root
            self.assertTrue(root.exists())
        self.assertIsNotNone(root)
        self.assertFalse(root.exists())


if __name__ == "__main__":
    unittest.main()

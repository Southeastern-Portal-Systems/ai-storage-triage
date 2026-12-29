"""Guardrail tests for Phase 0.

All fixtures live under ``tempfile.TemporaryDirectory``.  These tests must never scan
a live drive, read ``.env`` content, or mutate real files.
"""

from __future__ import annotations

import dataclasses
import json
import os
import stat
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import triage_guardrails as guardrails
from tests.helpers import (
    DUPLICATE_PAYLOAD,
    create_junction,
    remove_junction,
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
        tmp = tempfile.TemporaryDirectory(prefix="triage-config-")
        self.addCleanup(tmp.cleanup)
        self._tmp_dir = Path(tmp.name)
        # Copy the tracked config into a temp directory so tests load the
        # portable baseline without picking up any untracked local overlay.
        self.config_path = self._tmp_dir / "triage.config.json"
        self.config_path.write_text(
            CONFIG_PATH.read_text(encoding="utf-8"), encoding="utf-8"
        )
        self.config = guardrails.load_config(self.config_path)

    def write_overlay(self, payload: object) -> Path:
        overlay_path = guardrails.local_overlay_path(self.config_path)
        overlay_path.write_text(json.dumps(payload), encoding="utf-8")
        return overlay_path

    def test_config_uses_infisical_and_references_only(self) -> None:
        self.assertEqual(self.config["secrets"]["provider"], "infisical")
        self.assertTrue(self.config["secrets"]["forbid_dotenv"])
        self.assertIn("api_key_secret_ref", self.config["llm"])
        self.assertNotIn("api_key", self.config["llm"])
        self.assertEqual(self.config["scan"]["roots"], [])
        self.assertEqual(self.config["llm"]["model"], "qwen3.5:4b")
        self.assertFalse(self.config["llm"]["allow_remote_egress"])
        self.assertFalse(self.config["scan"]["follow_reparse_points"])
        self.assertTrue(self.config["quarantine"]["dry_run_default"])
        self.assertTrue(self.config["deny_list"]["immutable"])
        guardrails.assert_no_plaintext_secrets(self.config)

    def test_local_overlay_overrides_only_portable_scan_settings(self) -> None:
        self.assertEqual(
            guardrails.local_overlay_path(
                Path("config") / "triage.config.json"
            ).name,
            "triage.config.local.json",
        )
        self.write_overlay(
            {
                "scan": {
                    "roots": [r"E:\Archive"],
                    "exclude_drive_letters": ["C", "Z:"],
                },
                "drive_priority": [
                    {"pattern": r"E:\Archive", "rank": 10},
                    {"pattern": r"H:\Archive", "rank": 90},
                ],
            }
        )

        merged = guardrails.load_config(self.config_path)

        self.assertEqual(merged["scan"]["roots"], [r"E:\Archive"])
        self.assertEqual(
            merged["scan"]["exclude_drive_letters"], ["C", "Z:"]
        )
        self.assertEqual(
            merged["drive_priority"],
            [
                {"pattern": r"E:\Archive", "rank": 10},
                {"pattern": r"H:\Archive", "rank": 90},
            ],
        )
        self.assertEqual(merged["deny_list"], self.config["deny_list"])
        self.assertEqual(merged["secrets"], self.config["secrets"])
        self.assertEqual(merged["llm"], self.config["llm"])
        self.assertEqual(merged["quarantine"], self.config["quarantine"])
        guardrails.assert_no_plaintext_secrets(merged)

        portable = guardrails.load_config(
            self.config_path, local_overlay=False
        )
        self.assertEqual(portable["scan"]["roots"], [])

    def test_local_overlay_cannot_override_security_settings(self) -> None:
        payloads = (
            {"deny_list": {"immutable": False}},
            {"secrets": {"provider": "dotenv"}},
            {"llm": {"allow_remote_egress": True}},
            {"quarantine": {"dry_run_default": False}},
            {"scan": {"extra_deny": [r"C:\Windows"]}},
            {"scan": {"roots": [], "extra_deny": []}},
        )
        for payload in payloads:
            with self.subTest(payload=payload):
                self.write_overlay(payload)
                with self.assertRaises(guardrails.ConfigError):
                    guardrails.load_config(self.config_path)

    def test_local_overlay_rejects_invalid_shape_and_json(self) -> None:
        payloads = (
            [],
            {"scan": []},
            {"scan": {"roots": r"E:\Archive"}},
            {"scan": {"roots": [""]}},
            {"scan": {"roots": [1]}},
            {"scan": {"exclude_drive_letters": ["CD"]}},
            {"scan": {"exclude_drive_letters": [1]}},
            {"drive_priority": "not-a-list"},
            {"drive_priority": [{"pattern": r"E:\Archive", "rank": True}]},
            {
                "drive_priority": [
                    {"pattern": r"E:\Archive", "rank": 10, "extra": 1}
                ]
            },
            {"unexpected": True},
        )
        for payload in payloads:
            with self.subTest(payload=payload):
                self.write_overlay(payload)
                with self.assertRaises(guardrails.ConfigError):
                    guardrails.load_config(self.config_path)

        overlay_path = guardrails.local_overlay_path(self.config_path)
        overlay_path.write_text("{not-json", encoding="utf-8")
        with self.assertRaises(guardrails.ConfigError):
            guardrails.load_config(self.config_path)

    def test_load_config_refuses_secret_paths_before_opening(self) -> None:
        for path in (
            ".env",
            ".env.local",
            "work/.env.production",
            "work/.aws/credentials",
        ):
            with self.subTest(path=path):
                with mock.patch.object(
                    Path, "open", side_effect=AssertionError("must not open secret path")
                ):
                    with self.assertRaises(guardrails.ConfigError):
                        guardrails.load_config(path)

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
            ("llm", "allow_remote_egress", "true"),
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

    def test_config_rejects_removing_other_hardcoded_floors(self) -> None:
        cases = (
            ("components", ".git"),
            ("root_directories", "Windows"),
            ("cloud_sync_roots", "OneDrive"),
        )
        for key, entry in cases:
            with self.subTest(key=key):
                mutated = json.loads(json.dumps(self.config))
                mutated["deny_list"][key] = [
                    item
                    for item in mutated["deny_list"][key]
                    if item.casefold() != entry.casefold()
                ]
                with self.assertRaises(guardrails.ConfigError) as raised:
                    guardrails.validate_config(mutated)
                self.assertIn(entry.casefold(), str(raised.exception).casefold())

    def test_config_extra_deny_requires_valid_absolute_paths(self) -> None:
        for value in (
            ["relative/path"],
            "not-a-list",
            ["bad\0path"],
            ["C:\\Scratch\\..\\escape"],
        ):
            with self.subTest(value=value):
                mutated = json.loads(json.dumps(self.config))
                mutated["scan"]["extra_deny"] = value
                with self.assertRaises(guardrails.ConfigError):
                    guardrails.validate_config(mutated)

    def test_config_rejects_invalid_checkpoint_batch_size(self) -> None:
        for value in (0, -1, True, "10", 1.5):
            with self.subTest(value=value):
                mutated = json.loads(json.dumps(self.config))
                mutated["scan"]["checkpoint_batch_size"] = value
                with self.assertRaises(guardrails.ConfigError):
                    guardrails.validate_config(mutated)

    def test_config_quarantine_confidence_floor_cannot_be_lowered_or_disabled(
        self,
    ) -> None:
        for value in (
            0.0,
            0.5,
            0.899,
            None,
            False,
            True,
            "0.9",
            float("nan"),
            float("inf"),
            1.5,
        ):
            with self.subTest(value=value):
                mutated = json.loads(json.dumps(self.config))
                mutated["llm"]["quarantine_min_confidence"] = value
                with self.assertRaises(guardrails.ConfigError):
                    guardrails.validate_config(mutated)

        missing = json.loads(json.dumps(self.config))
        del missing["llm"]["quarantine_min_confidence"]
        with self.assertRaises(guardrails.ConfigError):
            guardrails.validate_config(missing)

        missing_llm = json.loads(json.dumps(self.config))
        del missing_llm["llm"]
        with self.assertRaises(guardrails.ConfigError):
            guardrails.validate_config(missing_llm)

        for value in (0.90, 0.95, 1.0):
            with self.subTest(allowed=value):
                allowed = json.loads(json.dumps(self.config))
                allowed["llm"]["quarantine_min_confidence"] = value
                guardrails.validate_config(allowed)
                guardrails.policy_from_config(allowed)

    def test_policy_from_config_keeps_floor_separate_and_immutable(self) -> None:
        policy = guardrails.policy_from_config(self.config)
        self.assertEqual(policy.extra_deny, ())
        self.assertEqual(policy.extra_components, ())
        self.assertEqual(policy.extra_root_directories, ())
        self.assertEqual(policy.extra_cloud_sync_roots, ())
        self.assertEqual(policy.extra_secret_patterns, ())
        self.assertIs(policy.floor, guardrails.HARDCODED_FLOOR)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            policy.extra_deny = (r"C:\custom",)  # type: ignore[misc]
        with self.assertRaises(dataclasses.FrozenInstanceError):
            guardrails.HARDCODED_FLOOR.components = ()  # type: ignore[misc]


class SharedGuardrailContractTests(unittest.TestCase):
    def test_component_gate_rejects_source_ancestor_junction_before_open(self) -> None:
        with synthetic_drives() as fixtures:
            if fixtures.junction is None:
                self.skipTest("host could not create a junction")
            target = fixtures.junction / "README.md"
            result = guardrails.check_guarded_path(
                target, anchor=fixtures.c_mock, allow_missing=False
            )
            self.assertFalse(result.safe)
            self.assertIn("reparse", result.reason)
            with mock.patch.object(
                guardrails.os, "open", side_effect=AssertionError("must not open")
            ):
                with self.assertRaises(guardrails.GuardrailBlocked) as raised:
                    with guardrails.open_guarded_file(
                        target, anchor=fixtures.c_mock
                    ):
                        self.fail("junction target must not be opened")
            self.assertIn("reparse", str(raised.exception))

    def test_precreated_quarantine_or_batch_junction_blocks_creation(self) -> None:
        with synthetic_drives() as fixtures:
            if fixtures.junction is None:
                self.skipTest("host could not create a junction")

            q_root_case = fixtures.root / "ContractQRootJunction"
            q_anchor = q_root_case / "drive"
            q_anchor.mkdir(parents=True)
            q_outside = q_root_case / "outside"
            q_outside.mkdir()
            q_junction = create_junction(q_anchor / "_QUARANTINE", q_outside)
            self.assertIsNotNone(q_junction)
            q_target = q_anchor / "_QUARANTINE" / "batch" / "Archive"
            result = guardrails.create_guarded_directory(
                q_target, anchor=q_anchor
            )
            self.assertFalse(result.safe)
            self.assertIn("reparse", result.reason)
            self.assertEqual(list(q_outside.iterdir()), [])
            self.assertFalse((q_outside / "batch").exists())

            batch_case = fixtures.root / "ContractBatchJunction"
            batch_anchor = batch_case / "drive"
            batch_anchor.mkdir(parents=True)
            batch_parent = batch_anchor / "_QUARANTINE"
            batch_parent.mkdir()
            batch_outside = batch_case / "outside"
            batch_outside.mkdir()
            batch_junction = create_junction(batch_parent / "batch", batch_outside)
            self.assertIsNotNone(batch_junction)
            batch_target = batch_parent / "batch" / "Archive"
            result = guardrails.create_guarded_directory(
                batch_target, anchor=batch_anchor
            )
            self.assertFalse(result.safe)
            self.assertIn("reparse", result.reason)
            self.assertEqual(list(batch_outside.iterdir()), [])
            self.assertFalse((batch_outside / "Archive").exists())

    def test_destination_parent_becomes_link_during_creation_is_rejected(self) -> None:
        with synthetic_drives() as fixtures:
            if fixtures.junction is None:
                self.skipTest("host could not create a junction")
            case = fixtures.root / "ContractDestinationLink"
            anchor = case / "drive"
            anchor.mkdir(parents=True)
            outside = case / "outside"
            outside.mkdir()
            qroot = anchor / "_QUARANTINE"
            target = qroot / "batch" / "Archive"
            real_mkdir = os.mkdir

            def hostile_mkdir(path: str | os.PathLike[str], *args, **kwargs) -> None:
                if Path(path) == qroot:
                    created = create_junction(qroot, outside)
                    if created is None:
                        raise OSError("junction unavailable")
                    return
                real_mkdir(path, *args, **kwargs)

            with mock.patch.object(
                guardrails.os, "mkdir", side_effect=hostile_mkdir
            ):
                result = guardrails.create_guarded_directory(target, anchor=anchor)
            self.assertFalse(result.safe)
            self.assertIn("reparse", result.reason)
            self.assertTrue(guardrails.is_reparse_point(qroot))
            self.assertEqual(list(outside.iterdir()), [])
            self.assertFalse((outside / "batch").exists())

    def test_guarded_directory_creation_reexamines_safe_components(self) -> None:
        with synthetic_drives() as fixtures:
            case = fixtures.root / "ContractSafeCreate"
            anchor = case / "drive"
            anchor.mkdir(parents=True)
            target = anchor / "_QUARANTINE" / "batch" / "Archive"
            result = guardrails.create_guarded_directory(target, anchor=anchor)
            self.assertTrue(result.safe, result.reason)
            self.assertTrue(result.exists)
            self.assertTrue(target.is_dir())
            self.assertFalse(guardrails.is_reparse_point(target))

    def test_open_guarded_file_checks_handle_identity_and_rejects_swap(self) -> None:
        with synthetic_drives() as fixtures:
            case = fixtures.root / "ContractOpenIdentity"
            anchor = case / "drive"
            anchor.mkdir(parents=True)
            target = anchor / "safe.txt"
            target.write_text("safe", encoding="utf-8")
            other = anchor / "other.txt"
            other.write_text("other content", encoding="utf-8")

            with guardrails.open_guarded_file(target, anchor=anchor) as (
                handle,
                info,
            ):
                self.assertEqual(handle.read(), b"safe")
                self.assertEqual(info.st_size, 4)

            real_open = os.open
            target_key = guardrails.normalize_path(target)

            def swap_open(path, flags, *args, **kwargs):
                if guardrails.normalize_path(path) == target_key:
                    return real_open(str(other), flags, *args, **kwargs)
                return real_open(path, flags, *args, **kwargs)

            with mock.patch.object(
                guardrails.os, "open", side_effect=swap_open
            ):
                with self.assertRaises(guardrails.GuardrailBlocked) as raised:
                    with guardrails.open_guarded_file(target, anchor=anchor):
                        self.fail("swapped handle must not be yielded")
            self.assertIn("identity", str(raised.exception))

    def test_policy_extras_block_and_hardcoded_floor_remains_immutable(self) -> None:
        with synthetic_drives() as fixtures:
            case = fixtures.root / "ContractPolicy"
            anchor = case
            custom_prefix = case / "custom-keep"
            custom_prefix.mkdir(parents=True)
            protected_file = custom_prefix / "payload.bin"
            protected_file.write_bytes(b"payload")

            config = json.loads(json.dumps(guardrails.load_config(CONFIG_PATH)))
            config["scan"]["extra_deny"] = [str(custom_prefix)]
            config["deny_list"]["components"].append("CustomProtected")
            config["deny_list"]["secret_files"].append("*.custom-secret")
            guardrails.validate_config(config)
            policy = guardrails.policy_from_config(config)
            self.assertEqual(
                policy.extra_deny,
                (guardrails.normalize_path(custom_prefix),),
            )
            self.assertIn("CustomProtected", policy.extra_components)
            self.assertIn("*.custom-secret", policy.extra_secret_patterns)
            self.assertIs(policy.floor, guardrails.HARDCODED_FLOOR)

            result = guardrails.check_guarded_path(
                protected_file, anchor=anchor, policy=policy
            )
            self.assertFalse(result.safe)
            self.assertIn("extra deny-list", result.reason)
            with mock.patch.object(
                guardrails.os, "open", side_effect=AssertionError("must not open")
            ):
                with self.assertRaises(guardrails.GuardrailBlocked):
                    with guardrails.open_guarded_file(
                        protected_file, anchor=anchor, policy=policy
                    ):
                        self.fail("custom policy prefix must block before open")

            component_result = guardrails.check_guarded_path(
                anchor / "CustomProtected" / "item.bin",
                anchor=anchor,
                policy=policy,
                allow_missing=True,
            )
            self.assertFalse(component_result.safe)
            self.assertIn("configured deny-list component", component_result.reason)

            secret_result = guardrails.check_guarded_path(
                anchor / "report.custom-secret",
                anchor=anchor,
                policy=policy,
                allow_missing=True,
            )
            self.assertFalse(secret_result.safe)
            self.assertIn("secret-bearing", secret_result.reason)

            floor_git = guardrails.check_guarded_path(
                anchor / ".git" / "config",
                anchor=anchor,
                policy=policy,
                allow_missing=True,
            )
            self.assertFalse(floor_git.safe)
            self.assertIn("Git metadata", floor_git.reason)
            floor_env = guardrails.check_guarded_path(
                anchor / ".env", anchor=anchor, policy=policy, allow_missing=True
            )
            self.assertFalse(floor_env.safe)
            self.assertIn("secret-bearing", floor_env.reason)

    def test_component_gate_rejects_invalid_forms_and_unanchored_paths(self) -> None:
        with synthetic_drives() as fixtures:
            case = fixtures.root / "ContractForms"
            anchor = case / "drive"
            nested = anchor / "nested"
            nested.mkdir(parents=True)
            missing = nested / "new.bin"
            denied = guardrails.check_guarded_path(missing, anchor=anchor)
            self.assertFalse(denied.safe)
            self.assertIn("does not exist", denied.reason)
            allowed = guardrails.check_guarded_path(
                missing, anchor=anchor, allow_missing=True
            )
            self.assertTrue(allowed.safe, allowed.reason)
            self.assertFalse(allowed.exists)
            self.assertIsNotNone(allowed.nearest_existing)
            self.assertEqual(
                guardrails.normalize_path(allowed.nearest_existing or ""),
                guardrails.normalize_path(nested),
            )

            outside = case / "outside"
            outside.mkdir()
            outside_result = guardrails.check_guarded_path(
                nested / "new.bin", anchor=outside, allow_missing=True
            )
            self.assertFalse(outside_result.safe)
            self.assertIn("outside", outside_result.reason)

            missing_anchor = case / "missing-anchor"
            anchor_result = guardrails.check_guarded_path(
                missing_anchor / "x.bin",
                anchor=missing_anchor,
                allow_missing=True,
            )
            self.assertFalse(anchor_result.safe)
            self.assertIn("anchor", anchor_result.reason)

            bad_paths = (
                "relative.txt",
                os.path.join(str(nested), "..", "escape.txt"),
                os.path.join(str(nested), "file.txt:ads"),
                "\\\\?\\C:\\device.txt",
                os.path.join(str(nested), "CON", "x.txt"),
            )
            for bad in bad_paths:
                with self.subTest(bad=bad):
                    result = guardrails.check_guarded_path(
                        bad, anchor=anchor, allow_missing=True
                    )
                    self.assertFalse(result.safe)
                    self.assertIn("invalid", result.reason)


class WindowsCanonicalizationTests(unittest.TestCase):
    @staticmethod
    def _prefix_mapping(
        mapping: dict[str, str],
    ) -> mock.Mock:
        def resolve(path: str) -> str:
            normalized = guardrails.normalize_path(path)
            for short, long_path in mapping.items():
                short_norm = guardrails.normalize_path(short)
                if normalized == short_norm:
                    return long_path
                prefix = short_norm.rstrip("\\/") + os.sep
                if normalized.startswith(prefix):
                    remainder = normalized[len(prefix) :]
                    return os.path.join(long_path, remainder)
            return path

        return mock.Mock(side_effect=resolve)

    def test_short_name_expansion_cannot_bypass_hard_floor(self) -> None:
        adapter = self._prefix_mapping(
            {
                r"C:\PROGRA~1": r"C:\Program Files",
                r"\\server\share\PROGRA~1": r"\\server\share\Program Files",
            }
        )
        with (
            mock.patch.object(
                guardrails, "_windows_get_long_path_name", adapter
            ),
            mock.patch.object(
                guardrails.os, "lstat", side_effect=FileNotFoundError
            ),
        ):
            blocked, reason = guardrails.is_protected_path(
                r"C:\PROGRA~1\App\app.exe"
            )
            self.assertTrue(blocked)
            self.assertIn("Program Files", reason)

            unc_blocked, unc_reason = guardrails.is_protected_path(
                r"\\server\share\PROGRA~1\App\app.exe"
            )
            self.assertTrue(unc_blocked)
            self.assertIn("Program Files", unc_reason)
        self.assertTrue(adapter.called)

    def test_canonicalizer_normalizes_and_applies_to_secret_matching(self) -> None:
        adapter = self._prefix_mapping(
            {
                r"C:\PROGRA~1": r"C:\Program Files",
                r"\\server\share\PROGRA~1": r"\\server\share\Program Files",
                r"C:\USERS\ME\AWS~1": r"C:\Users\Me\.aws",
            }
        )
        with (
            mock.patch.object(
                guardrails, "_windows_get_long_path_name", adapter
            ),
            mock.patch.object(
                guardrails.os, "lstat", side_effect=FileNotFoundError
            ),
        ):
            self.assertEqual(
                guardrails.canonicalize_policy_path(
                    r"c:/PROGRA~1/App/File.TXT"
                ),
                guardrails.normalize_path(r"C:\Program Files\App\File.TXT"),
            )
            self.assertEqual(
                guardrails.canonicalize_policy_path(
                    r"//SERVER/Share/PROGRA~1/File.TXT"
                ),
                guardrails.normalize_path(
                    r"\\server\share\Program Files\File.TXT"
                ),
            )
            secret_path = r"C:\USERS\ME\AWS~1\credentials"
            self.assertTrue(guardrails.is_secret_path(secret_path))
            blocked, reason = guardrails.is_protected_path(secret_path)
            self.assertTrue(blocked)
            self.assertIn("secret-bearing", reason)
        self.assertTrue(adapter.called)

    def test_path_form_validator_rejects_ads_reserved_and_trailing_variants(
        self,
    ) -> None:
        bad_paths = (
            r"C:\Windows\System32\cmd.exe:stream",
            r"C:\Windows\System32\cmd.exe::$DATA",
            r"C:\Windows.\System32\cmd.exe",
            r"C:\Windows \System32\cmd.exe",
            r"C:\Windows\System32\CON",
            r"C:\Windows\System32\nul.txt",
            r"C:\Windows\System32\sub\LPT1.log",
            "\\\\?\\C:\\Windows\\System32\\cmd.exe",
            "\\\\.\\C:\\Windows\\System32\\cmd.exe",
            "//?/C:/Windows/System32/cmd.exe",
            "C:\\bad\x00name",
            r"C:Windows\System32\cmd.exe",
            r"\\server\share\Windows\CON",
        )
        for bad in bad_paths:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    guardrails.validate_path_form(bad)
                result = guardrails.check_guarded_path(bad, allow_missing=True)
                self.assertFalse(result.safe)
                self.assertIn("invalid", result.reason)
                blocked, reason = guardrails.is_protected_path(bad)
                self.assertTrue(blocked)
                self.assertIn("invalid", reason)

    def test_canonicalizer_never_calls_adapter_on_reparse_chain(self) -> None:
        with synthetic_drives() as fixtures:
            if fixtures.junction is None:
                self.skipTest("host could not create a junction")
            target = fixtures.root / "CanonicalTarget"
            target.mkdir(parents=True, exist_ok=True)
            (target / "file.txt").write_text("safe", encoding="utf-8")
            junction = create_junction(fixtures.root / "JUNC~1", target)
            if junction is None:
                self.skipTest("host could not create a junction")
            try:
                adapter = mock.Mock(
                    side_effect=lambda value: value.replace(
                        "junc~1", "resolved"
                    )
                )
                with mock.patch.object(
                    guardrails, "_windows_get_long_path_name", adapter
                ):
                    result = guardrails.check_guarded_path(
                        junction / "file.txt",
                        anchor=fixtures.root,
                        allow_missing=False,
                    )
                    self.assertFalse(result.safe)
                    self.assertIn("reparse", result.reason)
                    self.assertFalse(
                        guardrails.is_protected_path(
                            junction / "file.txt"
                        )[0]
                    )
                adapter.assert_not_called()
                resolved = guardrails.canonicalize_policy_path(
                    junction / "file.txt", resolver=adapter
                )
                self.assertEqual(
                    resolved, guardrails.normalize_path(junction / "file.txt")
                )
                adapter.assert_not_called()
            finally:
                remove_junction(junction)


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

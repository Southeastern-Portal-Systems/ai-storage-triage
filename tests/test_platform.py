"""Platform contract tests: golden Windows replay, sidecar baseline, module gates.

``tests/fixtures/platform_windows_golden.json`` was captured from unmodified
``5cb0b62`` *before* any code moved.  This module replays it against the live
tree, so every later slice that relocates a host-filesystem semantic into
``triage_platform`` has to prove it did not change Windows-observable behaviour.

The replay drives the same hermetic case tables as the capture harness (which
replaces ``GetVolumeInformationW``, ``os.path.exists`` and ``os.stat`` with
synthetic stand-ins), so no real drive or user file is ever touched.  Independent
anchor assertions below keep the fixture honest: if the harness were degenerate,
these still fail.

``tests/fixtures/platform_windows_sidecar_golden.json`` freezes the full
``triage-sidecar/1`` payloads used by the D3 additive contract.  The POSIX
behaviour of ``triage_platform`` lives in ``tests/test_platform_linux.py``.
"""

from __future__ import annotations

import ast
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import triage_guardrails as guardrails
import triage_platform as platform
from scripts import capture_platform_golden as golden
from tests import helpers

FIXTURE_PATH = (
    Path(__file__).resolve().parent / "fixtures" / "platform_windows_golden.json"
)
SIDECAR_FIXTURE_PATH = (
    Path(__file__).resolve().parent
    / "fixtures"
    / "platform_windows_sidecar_golden.json"
)

PLATFORM_SOURCE = Path(__file__).resolve().parents[1] / "triage_platform.py"
LINUX_TEST_SOURCE = Path(__file__).resolve().parent / "test_platform_linux.py"

#: The `triage-sidecar/1` artifact key set as of `8c35496`.  D3 may only add.
PRE_CHANGE_ARTIFACT_KEYS = frozenset(
    "category confidence content_generation decision decision_authoritative "
    "decision_source decision_status decision_suppressed_reason derivation "
    "input_snapshot_ids is_derived quarantined_path raw_path sha256 "
    "size_bytes triage_binding_digest volume_serial".split()
)


class WindowsGoldenReplayTest(unittest.TestCase):
    """Replay the frozen Windows baseline and assert exact equality."""

    maxDiff = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.text = FIXTURE_PATH.read_text(encoding="utf-8")
        cls.fixture = json.loads(cls.text)
        cls.surfaces = cls.fixture["surfaces"]

    # -- fixture shape ---------------------------------------------------- #

    def test_fixture_uses_the_documented_schema(self) -> None:
        self.assertEqual(self.fixture["schema"], golden.GOLDEN_SCHEMA)
        self.assertEqual(self.fixture["baseline"]["commit"], "5cb0b62")
        self.assertEqual(self.fixture["baseline"]["platform_kind"], "windows")

    def test_fixture_text_is_canonical(self) -> None:
        """The file must be byte-stable canonical JSON with a trailing newline."""

        self.assertTrue(self.text.endswith("\n"))
        self.assertEqual(
            self.text, json.dumps(self.fixture, indent=2, sort_keys=True) + "\n"
        )

    def test_surface_counts_are_frozen(self) -> None:
        self.assertEqual(len(self.surfaces["volume_root"]), 12)
        self.assertEqual(len(self.surfaces["drive_letter"]), 4)
        self.assertEqual(len(self.surfaces["volume_identity"]), 4)
        self.assertEqual(len(self.surfaces["mount_available"]), 3)
        self.assertEqual(len(self.surfaces["same_mount"]), 3)
        self.assertEqual(len(self.surfaces["root_deny"]), 8)
        self.assertEqual(len(self.surfaces["component_deny"]), 11)
        self.assertEqual(len(self.surfaces["protected_path_name"]), 40)
        self.assertEqual(len(self.surfaces["sidecar"]["no_root_filter"]["entries"]), 3)
        self.assertEqual(len(self.surfaces["sidecar"]["root_relative"]["entries"]), 2)

    # -- surface 1: volume root ------------------------------------------- #

    def test_volume_root_matches_golden(self) -> None:
        self.assertEqual(golden.capture_volume_root(), self.surfaces["volume_root"])

    def test_volume_root_anchors(self) -> None:
        by_label = {
            case["label"]: case["result"] for case in self.surfaces["volume_root"]
        }
        self.assertEqual(by_label["drive-root-e"], "E:\\")
        self.assertEqual(by_label["nested-mixed-separators"], "E:\\")
        self.assertEqual(by_label["unc-share"], "\\\\server\\share\\")
        self.assertEqual(by_label["extended-length"], "\\\\?\\C:\\")
        self.assertEqual(by_label["relative-parent"], "<cwd-drive>\\")

    def test_drive_letter_matches_golden(self) -> None:
        self.assertEqual(golden.capture_drive_letter(), self.surfaces["drive_letter"])

    def test_drive_letter_anchors(self) -> None:
        by_path = {
            case["path"]: case["result"] for case in self.surfaces["drive_letter"]
        }
        self.assertEqual(by_path["C:\\"], "C")
        self.assertEqual(by_path["e:\\archive\\x.txt"], "E")
        self.assertEqual(by_path["\\\\server\\share\\x"], "\\\\SERVER\\SHARE")

    # -- surface 2: volume identity --------------------------------------- #

    def test_volume_identity_matches_golden(self) -> None:
        self.assertEqual(
            golden.capture_volume_identity(), self.surfaces["volume_identity"]
        )

    def test_volume_identity_anchors(self) -> None:
        by_label = {
            case["label"]: case for case in self.surfaces["volume_identity"]
        }
        success = by_label["success-serial-and-label"]["result"]
        self.assertEqual(success, {"root": "E:\\", "serial": "1A2B3C4D", "label": "ARCHIVE-E"})
        zero = by_label["zero-serial-empty-label"]["result"]
        self.assertEqual(zero, {"root": "C:\\", "serial": "00000000", "label": None})
        failure = by_label["api-failure"]["result"]
        self.assertEqual(failure, {"root": "D:\\", "serial": None, "label": None})
        self.assertEqual(
            by_label["unc-root"]["queried_roots"], ["\\\\server\\share\\"]
        )

    # -- surface 3: mount availability and same-device -------------------- #

    def test_mount_available_matches_golden(self) -> None:
        self.assertEqual(
            golden.capture_mount_available(), self.surfaces["mount_available"]
        )

    def test_mount_available_anchors(self) -> None:
        by_label = {
            case["label"]: case for case in self.surfaces["mount_available"]
        }
        self.assertTrue(by_label["anchor-present"]["result"])
        self.assertFalse(by_label["anchor-missing"]["result"])
        self.assertFalse(by_label["probe-oserror"]["result"])
        # Only the volume anchor is probed, never the full path.
        self.assertEqual(by_label["anchor-present"]["queried"], ["E:\\"])
        self.assertEqual(by_label["anchor-missing"]["queried"], ["E:\\"])
        self.assertEqual(by_label["probe-oserror"]["queried"], ["Z:\\"])

    def test_same_mount_matches_golden(self) -> None:
        self.assertEqual(golden.capture_same_mount(), self.surfaces["same_mount"])

    def test_same_mount_anchors(self) -> None:
        by_label = {case["label"]: case for case in self.surfaces["same_mount"]}
        self.assertTrue(by_label["same-device"]["result"])
        self.assertFalse(by_label["different-device"]["result"])
        self.assertFalse(by_label["second-stat-oserror"]["result"])
        for case in self.surfaces["same_mount"]:
            for observed in case["observed"]:
                # Reparse points are never followed, even when comparing devices.
                self.assertIs(observed["follow_symlinks"], False)

    # -- surface 4: hard deny tuples -------------------------------------- #

    def test_root_deny_matches_golden(self) -> None:
        deny = golden.capture_deny_tuples()
        self.assertEqual(deny["root_deny"], self.surfaces["root_deny"])

    def test_root_deny_anchors(self) -> None:
        self.assertEqual(self.surfaces["root_deny"][0], ["windows", "Windows system directory"])
        self.assertEqual(
            self.surfaces["root_deny"][-1],
            ["system volume information", "System Volume Information"],
        )

    def test_component_deny_matches_golden(self) -> None:
        deny = golden.capture_deny_tuples()
        self.assertEqual(deny["component_deny"], self.surfaces["component_deny"])

    def test_component_deny_anchors(self) -> None:
        self.assertEqual(self.surfaces["component_deny"][0], ["$recycle.bin", "Recycle Bin"])
        self.assertEqual(
            self.surfaces["component_deny"][-1], ["swapfile.sys", "Windows swap file"]
        )

    # -- surface 5: string-only deny verdicts ----------------------------- #

    def test_protected_path_name_matches_golden(self) -> None:
        self.assertEqual(
            golden.capture_protected_path_name(),
            self.surfaces["protected_path_name"],
        )

    def test_protected_path_name_anchors(self) -> None:
        verdicts = {
            case["path"]: (case["blocked"], case["reason"])
            for case in self.surfaces["protected_path_name"]
        }
        self.assertEqual(
            verdicts["C:\\Windows\\System32\\cmd.exe"],
            (True, "protected location: Windows system directory"),
        )
        self.assertEqual(
            verdicts["E:\\Users\\ryand\\AppData\\Local\\Temp\\file.tmp"],
            (True, "protected location: AppData profile data"),
        )
        self.assertEqual(
            verdicts["E:\\Backup\\Google\\Chrome\\User Data\\Default\\History"],
            (True, "protected location: Chrome browser profile"),
        )
        self.assertEqual(
            verdicts["E:\\Archive\\project\\.env"],
            (True, "protected location: secret-bearing file"),
        )
        self.assertEqual(verdicts["E:\\Archive\\docs\\report.pdf"], (False, ""))
        blocked = sum(1 for flag, _reason in verdicts.values() if flag)
        self.assertEqual(blocked, 35)

    # -- surface 6: sidecar entry projection ------------------------------ #

    def test_sidecar_entry_surface_matches_golden(self) -> None:
        self.assertEqual(golden.capture_sidecar(), self.surfaces["sidecar"])

    def test_sidecar_entry_anchors(self) -> None:
        sidecar_surface = self.surfaces["sidecar"]
        self.assertEqual(
            sidecar_surface["no_root_filter"]["schema_version"], "triage-sidecar/1"
        )
        self.assertEqual(
            [
                (entry["raw_path"], entry["volume_serial"])
                for entry in sidecar_surface["no_root_filter"]["entries"]
            ],
            [
                ("Archive\\misc\\unknown.dat", None),
                ("Archive\\docs\\report.pdf", "VOL-E-0001"),
                ("Clutter\\cache\\temp.bin", "VOL-E-0001"),
            ],
        )
        self.assertEqual(
            [
                (entry["raw_path"], entry["volume_serial"])
                for entry in sidecar_surface["root_relative"]["entries"]
            ],
            [
                ("Archive\\docs\\report.pdf", "VOL-E-0001"),
                ("Clutter\\cache\\temp.bin", "VOL-E-0001"),
            ],
        )


class SidecarGoldenReplayTest(unittest.TestCase):
    """Replay the frozen ``triage-sidecar/1`` payloads (D3 additive baseline)."""

    maxDiff = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.text = SIDECAR_FIXTURE_PATH.read_text(encoding="utf-8")
        cls.fixture = json.loads(cls.text)
        cls.cases = cls.fixture["cases"]

    def test_fixture_uses_the_documented_schema(self) -> None:
        self.assertEqual(self.fixture["schema"], golden.SIDECAR_GOLDEN_SCHEMA)
        self.assertEqual(self.fixture["baseline"]["commit"], "5cb0b62")
        self.assertEqual(self.fixture["baseline"]["platform_kind"], "windows")
        self.assertEqual(
            self.fixture["baseline"]["sidecar_schema_version"], "triage-sidecar/1"
        )

    def test_fixture_text_is_canonical(self) -> None:
        self.assertTrue(self.text.endswith("\n"))
        self.assertEqual(self.text, golden.render(self.fixture))

    def test_payloads_replay_from_the_unmodified_tree(self) -> None:
        live = golden.capture_sidecar_golden()
        for payload in live.values():
            for entry in payload["artifacts"]:
                entry.pop("volume_serial_kind", None)
        self.assertEqual(
            helpers.mask_v5_derived(live), helpers.mask_v5_derived(self.cases)
        )

    def test_serial_and_null_rows_are_covered(self) -> None:
        serials = {
            entry["raw_path"]: entry["volume_serial"]
            for entry in self.cases["no_root_filter"]["artifacts"]
        }
        self.assertEqual(serials["Archive\\docs\\report.pdf"], "A1B2C3D4")
        self.assertEqual(serials["Clutter\\cache\\temp.bin"], "A1B2C3D4")
        self.assertIsNone(serials["Archive\\misc\\unknown.dat"])

    def test_every_entry_has_the_pre_change_key_set(self) -> None:
        for label, payload in self.cases.items():
            with self.subTest(case=label):
                self.assertTrue(payload["artifacts"])
                for entry in payload["artifacts"]:
                    self.assertEqual(set(entry), PRE_CHANGE_ARTIFACT_KEYS)

    def test_key_order_is_pinned_per_case(self) -> None:
        # ``render()`` sorts keys, so the fixture text cannot prove insertion
        # order; these lists are the pre-change record of the live order.
        live = golden.capture_sidecar_golden()
        for label, payload in live.items():
            order = self.fixture["key_order"][label]
            with self.subTest(case=label):
                self.assertEqual(list(payload), order["top_level_keys"])
                for entry in payload["artifacts"]:
                    names = list(entry)
                    self.assertEqual(
                        names.index("volume_serial_kind"),
                        names.index("volume_serial") + 1,
                    )
                    self.assertEqual(
                        [name for name in names if name != "volume_serial_kind"],
                        order["entry_keys"],
                    )

    def test_path_filter_narrows_to_the_exact_path(self) -> None:
        unfiltered = self.cases["no_root_filter"]["artifacts"]
        filtered = self.cases["path_prefix_exact"]["artifacts"]
        self.assertEqual(len(unfiltered), 3)
        self.assertEqual(
            [entry["raw_path"] for entry in filtered], ["Archive\\docs\\report.pdf"]
        )

    def test_filters_are_echoed_in_the_snapshot(self) -> None:
        self.assertEqual(
            self.cases["no_root_filter"]["snapshot"]["filters"],
            {"batch": None, "path_prefix": None, "root": None},
        )
        self.assertEqual(
            self.cases["path_prefix_exact"]["snapshot"]["filters"]["path_prefix"],
            "E:\\Archive\\docs\\report.pdf",
        )


# --------------------------------------------------------------------------- #
# Path identity
# --------------------------------------------------------------------------- #


class AsciiFoldEquivalenceTest(unittest.TestCase):
    CORPUS = (
        "A.txt", "a.txt", "Z", "z", "report.PDF", "REPORT.pdf", "a,b.txt",
        "A,B.TXT", "straße.txt", "STRASSE.txt", "Ä.txt", "ä.txt", "ÄÖÜ",
        "äöü", "日本語.txt", "Ａ.txt", "ａ.txt", "ﬁle.txt", "FILE.txt",
        "  spaced.TXT", "  SPACED.txt", "mixed.CaSe", "MIXED.case", "x",
        "X", "0", "9", "_", "-", "..", ".env", ".ENV", "CONFIG.JSON",
        "config.json", "ı.txt", "İ.txt", "Σ.txt", "σ.txt", "ς.txt", "ǅ.txt",
    )

    def test_corpus_is_forty_names(self) -> None:
        self.assertEqual(len(self.CORPUS), 40)
        self.assertEqual(len(set(self.CORPUS)), 40)

    def test_ascii_fold_equals_sqlite_nocase(self) -> None:
        connection = sqlite3.connect(":memory:")
        try:
            for left in self.CORPUS:
                for right in self.CORPUS:
                    with self.subTest(left=left, right=right):
                        sqlite_says = bool(
                            connection.execute(
                                "SELECT ? = ? COLLATE NOCASE", (left, right)
                            ).fetchone()[0]
                        )
                        self.assertEqual(
                            sqlite_says,
                            platform.ascii_fold(left) == platform.ascii_fold(right),
                        )
        finally:
            connection.close()

    def test_non_ascii_is_never_folded(self) -> None:
        for name in ("Ä.txt", "ä.txt", "straße.txt", "日本語.txt", "Σ.txt", "ǅ.txt"):
            with self.subTest(name=name):
                self.assertEqual(platform.ascii_fold(name), name)

    def test_windows_path_key_folds_and_posix_does_not(self) -> None:
        self.assertEqual(
            platform.path_key("C:\\Reports\\A.TXT", kind=platform.PLATFORM_WINDOWS),
            "c:\\reports\\a.txt",
        )
        self.assertEqual(
            platform.path_key("/Reports/A.TXT", kind=platform.PLATFORM_POSIX),
            "/Reports/A.TXT",
        )

    def test_collations_are_pinned(self) -> None:
        self.assertEqual(platform.path_collation(platform.PLATFORM_WINDOWS), "NOCASE")
        self.assertEqual(platform.path_collation(platform.PLATFORM_POSIX), "BINARY")
        with self.assertRaises(platform.PlatformError):
            platform.path_collation("darwin")

    def test_unknown_kind_is_refused(self) -> None:
        with self.assertRaises(platform.PlatformError):
            platform.path_key("x", kind="darwin")


# --------------------------------------------------------------------------- #
# Platform pinning, hermeticity, budget, parity
# --------------------------------------------------------------------------- #


class PlatformPinTest(unittest.TestCase):
    def test_platform_kind_matches_the_host(self) -> None:
        if os.name == "nt":
            self.assertEqual(platform.platform_kind(), platform.PLATFORM_WINDOWS)
        elif sys.platform.startswith("linux"):
            self.assertEqual(platform.platform_kind(), platform.PLATFORM_POSIX)

    def test_default_profile_is_the_host_profile(self) -> None:
        profile = platform.get_profile()
        self.assertIsInstance(profile, platform.PlatformProfile)
        self.assertIn(profile.kind, (platform.PLATFORM_WINDOWS, platform.PLATFORM_POSIX))

    def test_profiles_are_selected_explicitly(self) -> None:
        self.assertIsInstance(
            platform.get_profile(platform.PLATFORM_WINDOWS), platform.WindowsProfile
        )
        # Constructing a Linux profile does not read the host until a method is
        # called, so the default adapters are safe here.
        self.assertIsInstance(
            platform.get_profile(platform.PLATFORM_POSIX), platform.LinuxProfile
        )

    def test_unknown_platform_is_unsupported(self) -> None:
        for kind in ("darwin", "freebsd", "", "Windows"):
            with self.subTest(kind=kind):
                with self.assertRaises(platform.UnsupportedPlatform):
                    platform.get_profile(kind)

    def test_exception_hierarchy(self) -> None:
        self.assertTrue(issubclass(platform.PlatformError, ValueError))
        self.assertTrue(issubclass(platform.UnsupportedPlatform, platform.PlatformError))
        self.assertTrue(
            issubclass(platform.MountIdentityUnknown, platform.PlatformError)
        )
        self.assertIsInstance(platform.MountIdentityUnknown("x"), ValueError)

    def test_protocol_is_satisfied_by_both_profiles(self) -> None:
        for profile in (platform.WindowsProfile(), platform.LinuxProfile()):
            with self.subTest(kind=profile.kind):
                self.assertIsInstance(profile, platform.PlatformProfile)
                self.assertEqual(profile.path_collation(),
                                 "NOCASE" if profile.kind == "windows" else "BINARY")


class StdlibOnlyTest(unittest.TestCase):
    ALLOWED_TOP_LEVEL = {
        "__future__", "os", "posixpath", "stat", "sys", "dataclasses",
        "functools", "pathlib", "typing",
    }

    @classmethod
    def setUpClass(cls) -> None:
        cls.source = PLATFORM_SOURCE.read_text(encoding="utf-8")
        cls.tree = ast.parse(cls.source)

    def test_module_level_imports_are_stdlib_only(self) -> None:
        for node in self.tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    with self.subTest(module=alias.name):
                        self.assertIn(alias.name.split(".")[0], self.ALLOWED_TOP_LEVEL)
            elif isinstance(node, ast.ImportFrom):
                with self.subTest(module=node.module):
                    self.assertIn(
                        (node.module or "").split(".")[0], self.ALLOWED_TOP_LEVEL
                    )

    def test_no_subprocess_anywhere(self) -> None:
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                names = (
                    [alias.name for alias in node.names]
                    if isinstance(node, ast.Import)
                    else [node.module or ""]
                )
                for name in names:
                    with self.subTest(name=name):
                        self.assertNotIn("subprocess", name)

    def test_no_module_scope_ctypes(self) -> None:
        for node in self.tree.body:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                names = (
                    [alias.name for alias in node.names]
                    if isinstance(node, ast.Import)
                    else [node.module or ""]
                )
                for name in names:
                    with self.subTest(name=name):
                        self.assertNotIn("ctypes", name)

    def test_lazy_first_party_imports_are_expected(self) -> None:
        allowed = {
            "triage_guardrails",
            "triage_scanner",
            "triage_executor_paths",
            "triage_executor_fs",
        }
        seen: set[str] = set()
        for node in ast.walk(self.tree):
            if isinstance(node, ast.ImportFrom) and node.col_offset:
                seen.add((node.module or "").split(".")[0])
            elif isinstance(node, ast.Import) and node.col_offset:
                for alias in node.names:
                    seen.add(alias.name.split(".")[0])
        self.assertTrue(seen <= allowed, seen - allowed)


class BudgetTest(unittest.TestCase):
    def test_module_stays_under_eight_hundred_lines(self) -> None:
        lines = len(PLATFORM_SOURCE.read_text(encoding="utf-8").splitlines())
        self.assertLess(lines, 800)

    def test_module_is_not_a_stub(self) -> None:
        lines = len(PLATFORM_SOURCE.read_text(encoding="utf-8").splitlines())
        self.assertGreater(lines, 500)

    def test_test_modules_stay_under_eight_hundred_lines(self) -> None:
        for path in (Path(__file__).resolve(), LINUX_TEST_SOURCE):
            with self.subTest(path=path.name):
                lines = len(path.read_text(encoding="utf-8").splitlines())
                self.assertLess(lines, 800)


class ProfileParityTest(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))["surfaces"]

    def test_volume_root_matches_the_windows_baseline(self) -> None:
        profile = platform.WindowsProfile()
        for case in self.fixture["volume_root"]:
            with self.subTest(label=case["label"]):
                raw = profile.volume_root(case["path"])
                expected = case["result"]
                actual = golden._portable_cwd(raw) if case["cwd_derived"] else raw
                self.assertEqual(actual, expected)

    def test_windows_volume_root_delegates_to_the_scanner(self) -> None:
        fake_scanner = SimpleNamespace(
            _drive_root=lambda path: f"sentinel:{path}",
            resolve_volume=lambda _path: SimpleNamespace(
                root="E:\\", serial="1A2B3C4D", label="ARCHIVE"
            ),
        )
        with mock.patch.object(
            platform, "_windows_modules", return_value=(fake_scanner, None, None)
        ):
            self.assertEqual(
                platform.WindowsProfile().volume_root("E:\\a"), "sentinel:E:\\a"
            )

    def test_windows_volume_identity_delegates_and_labels_kind(self) -> None:
        fake_scanner = SimpleNamespace(
            _drive_root=lambda path: path,
            resolve_volume=lambda path: SimpleNamespace(
                root="E:\\", serial="1A2B3C4D", label="ARCHIVE"
            ),
        )
        with mock.patch.object(
            platform, "_windows_modules", return_value=(fake_scanner, None, None)
        ):
            identity = platform.WindowsProfile().volume_identity("E:\\a")
        self.assertEqual(identity.root, "E:\\")
        self.assertEqual(identity.serial, "1A2B3C4D")
        self.assertEqual(identity.serial_kind, "volume-serial")

    def test_zero_serial_windows_identity_has_no_serial_kind(self) -> None:
        fake_scanner = SimpleNamespace(
            _drive_root=lambda path: path,
            resolve_volume=lambda path: SimpleNamespace(
                root="D:\\", serial=None, label=None
            ),
        )
        with mock.patch.object(
            platform, "_windows_modules", return_value=(fake_scanner, None, None)
        ):
            identity = platform.WindowsProfile().volume_identity("D:\\a")
        self.assertIsNone(identity.serial)
        self.assertIsNone(identity.serial_kind)

    def test_mount_available_and_same_mount_delegate(self) -> None:
        fake_paths = SimpleNamespace(_drive_available=lambda path: True)
        fake_fs = SimpleNamespace(_same_device=lambda first, second: True)
        fake_scanner = SimpleNamespace(_drive_root=lambda path: path)
        with mock.patch.object(
            platform,
            "_windows_modules",
            return_value=(fake_scanner, fake_paths, fake_fs),
        ):
            profile = platform.WindowsProfile()
            self.assertTrue(profile.mount_available("E:\\a"))
            self.assertTrue(profile.same_mount("a", "b"))

    def test_windows_deny_lists_are_the_baseline(self) -> None:
        profile = platform.WindowsProfile()
        self.assertEqual(
            [list(entry) for entry in profile.root_deny()],
            self.fixture["root_deny"],
        )
        self.assertEqual(
            [list(entry) for entry in profile.component_deny()],
            self.fixture["component_deny"],
        )

    def test_windows_keys_match_the_nocase_contract(self) -> None:
        profile = platform.WindowsProfile()
        self.assertEqual(profile.path_key("E:\\Archive\\A.TXT"), "e:\\archive\\a.txt")
        self.assertEqual(profile.root_key("E:\\Archive\\A.TXT"), "e:\\archive\\a.txt")
        self.assertEqual(profile.path_collation(), "NOCASE")

    def test_windows_profile_refuses_a_posix_scope(self) -> None:
        scope = platform.RootScope(
            "/mnt/data", "/mnt/data", 24, None, (), None, platform.PLATFORM_POSIX
        )
        profile = platform.WindowsProfile()
        for check in (
            profile.check_entry(scope, "/mnt/data/a"),
            profile.check_operation(scope, "/mnt/data/a"),
        ):
            self.assertEqual(
                (check.allowed, check.reason), (False, "scope platform mismatch")
            )

    def test_windows_begin_root_and_checks_never_gate(self) -> None:
        fake_scanner = SimpleNamespace(
            _drive_root=lambda path: "E:\\",
            resolve_volume=lambda path: SimpleNamespace(
                root="E:\\", serial="1A2B3C4D", label=None
            ),
        )
        with mock.patch.object(
            platform, "_windows_modules", return_value=(fake_scanner, None, None)
        ):
            profile = platform.WindowsProfile()
            scope = profile.begin_root("E:\\Archive\\a.bin")
            self.assertEqual(scope.mount_point, "E:\\")
            self.assertEqual(scope.serial, "1A2B3C4D")
            self.assertEqual(scope.kind, platform.PLATFORM_WINDOWS)
            self.assertTrue(profile.check_entry(scope, "E:\\a").allowed)
            self.assertTrue(profile.check_operation(scope, "E:\\a").allowed)
        self.assertEqual(profile.refresh_mounts(), ())


class GuardrailPlatformPinTest(unittest.TestCase):
    """Slice 3: ``platform_kind`` selects the rules without consulting the host."""

    @staticmethod
    def _verdict(path: str, kind: str | None, **kwargs: object) -> tuple[bool, str]:
        return guardrails.is_protected_path_name(path, platform_kind=kind, **kwargs)

    @staticmethod
    def _other_host():
        """Make the guardrails believe they run on the opposite OS."""

        other = "posix" if platform.platform_kind() == "windows" else "windows"
        return mock.patch.object(platform, "platform_kind", return_value=other)

    def test_posix_roots_are_denied_at_the_root_only(self) -> None:
        for name, label in platform._POSIX_ROOT_ONLY:
            with self.subTest(name=name):
                expected = (True, f"protected location: {label}")
                self.assertEqual(self._verdict(f"/{name}/x", "posix"), expected)
                if name != "lost+found":
                    self.assertEqual(self._verdict(f"/home/{name}/x", "posix"), (False, ""))

    def test_posix_components_are_denied_anywhere(self) -> None:
        for name, label in platform._POSIX_COMPONENTS:
            with self.subTest(name=name):
                self.assertEqual(
                    self._verdict(f"/mnt/data/{name}/x", "posix"),
                    (True, f"protected location: {label}"),
                )
                self.assertEqual(self._verdict(f"E:\\data\\{name}\\x", "windows"), (False, ""))

    def test_ordinary_posix_paths_stay_allowed(self) -> None:
        for path in ("/home/me/dev/src/a.py", "/mnt/data/archive/x"):
            with self.subTest(path=path):
                self.assertEqual(self._verdict(path, "posix"), (False, ""))

    def test_the_pin_decides_and_the_argument_beats_the_policy(self) -> None:
        etc = (True, "protected location: system configuration")
        policy = guardrails.GuardrailPolicy(platform_kind="posix")
        # The argument beats the policy: windows rules judge /etc/hosts, allowed on Windows.
        windows = (False, "") if os.name == "nt" else (
            True, "invalid path form: path must be absolute")
        self.assertEqual(self._verdict("/etc/hosts", "windows"), windows)
        self.assertEqual(self._verdict("/etc/hosts", "posix"), etc)
        self.assertEqual(self._verdict("/etc/hosts", None, policy=policy), etc)
        self.assertEqual(self._verdict("/etc/hosts", "windows", policy=policy), windows)
        with mock.patch.object(platform, "platform_kind", return_value="posix"):
            self.assertEqual(guardrails.is_protected_path("/etc/hosts", policy=policy), etc)

    def test_windows_pin_replays_the_golden_verdicts_on_either_host(self) -> None:
        cases = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))["surfaces"][
            "protected_path_name"
        ]
        for case in cases:
            expected = (case["blocked"], case["reason"])
            with self.subTest(path=case["path"]):
                if os.name == "nt":
                    self.assertEqual(self._verdict(case["path"], "windows"), expected)
                with mock.patch.object(platform, "platform_kind", return_value="posix"):
                    blocked, reason = self._verdict(case["path"], "windows")
                self.assertEqual(blocked, expected[0])
                if not expected[1].startswith("invalid path form"):
                    self.assertEqual(reason, expected[1])

    def test_native_and_foreign_rules_agree(self) -> None:
        paths = {
            "windows": ("C:\\", "C:/Windows/x", "E:\\a\\.git\\x", "\\\\srv\\share\\Windows\\x",
                        "\\\\srv\\share", "E:\\a:b", "\\\\?\\C:\\x", "C:x", "E:\\a\\..\\b",
                        "E:\\a\\.\\b", "1:\\Vault\\x", ""),
            "posix": ("/", "//etc//x", "/srv/.ssh/k", "/a/../etc", "/a/./b", "/a:b", "",
                      "/home/x/.env"),
        }[platform.platform_kind()]
        for path in paths:
            with self.subTest(path=path):
                native = self._verdict(path, platform.platform_kind())
                kind = platform.platform_kind()
                with self._other_host():
                    foreign = self._verdict(path, kind)
                self.assertEqual(foreign, native)

    def test_foreign_invalid_forms_fail_closed(self) -> None:
        forms = (("windows", "docs\\a"), ("posix", "docs/a"), ("posix", "C:/a"),
                 ("windows", "E:\\a\\.\\b"), ("windows", "1:\\Vault\\x"), ("posix", "/a/./b"))
        for kind, path in forms:
            other = "posix" if kind == "windows" else "windows"
            with self.subTest(path=path), mock.patch.object(
                platform, "platform_kind", return_value=other
            ):
                self.assertTrue(self._verdict(path, kind)[0])

    def test_unknown_kinds_raise(self) -> None:
        for kind in ("darwin", "", "Windows"):
            with self.subTest(kind=kind):
                for check in (guardrails.is_protected_path, guardrails.is_protected_path_name,
                              guardrails.is_safe_to_traverse):
                    with self.assertRaises(platform.PlatformError):
                        check("/mnt/data/x", platform_kind=kind)
                with self.assertRaises(platform.PlatformError):
                    guardrails.GuardrailPolicy(platform_kind=kind)

    def test_mount_points_are_refused_on_posix_only(self) -> None:
        profile = mock.Mock(kind="posix")
        profile.is_mount_point.side_effect = lambda path: path == "/mnt/data"
        check = guardrails.is_safe_to_traverse
        with mock.patch.object(
            platform, "platform_kind", return_value="posix"
        ), mock.patch.object(platform, "get_profile", return_value=profile):
            refused = (False, "mount point; other filesystem not traversed")
            self.assertEqual(check("/mnt/data", platform_kind="posix"), refused)
            self.assertEqual(check("/mnt/data", platform_kind="posix", is_root=True), (True, ""))
            self.assertEqual(check("/mnt/data/a", platform_kind="posix"), (True, ""))
            profile.is_mount_point.side_effect = platform.MountIdentityUnknown("torn")
            self.assertEqual(
                check("/mnt/data/a", platform_kind="posix"), (False, "mount identity unknown")
            )
        with mock.patch.object(
            platform, "platform_kind", return_value="windows"
        ), mock.patch.object(platform.WindowsProfile, "is_mount_point") as hook:
            self.assertEqual(check("/mnt/data", platform_kind="windows"), (True, ""))
            hook.assert_not_called()

    def test_walk_safe_enters_a_mounted_root_but_not_nested_mounts(self) -> None:
        profile = mock.Mock(kind="posix")
        profile.is_mount_point.side_effect = lambda path: path.endswith(("drive", "nested"))
        with tempfile.TemporaryDirectory(dir=helpers._fixture_parent()) as temp:
            root = Path(temp) / "drive"
            for folder in ("keep", "nested"):
                (root / folder).mkdir(parents=True)
                (root / folder / "a.txt").write_text("x", encoding="utf-8")
            with mock.patch.object(
                platform, "platform_kind", return_value="posix"
            ), mock.patch.object(platform, "get_profile", return_value=profile):
                names = [entry.name for entry in guardrails.walk_safe(root)]
        self.assertEqual(names, ["keep", "a.txt"])


if __name__ == "__main__":
    unittest.main()

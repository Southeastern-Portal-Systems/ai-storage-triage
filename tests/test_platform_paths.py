"""Regression tests for the path-normalisation seam (M2 Slice 3 remediation).

A stored policy entry is normalised when the policy is validated *and* again when
it is used, so normalisation has to be idempotent and the native and the foreign
replayer have to agree.  These cases pin the review findings: a drive root that
stays absolute through repeated normalisation, POSIX slash runs folded into one
root, and Unicode folding that reproduces the Windows invariant case table
``ntpath.normcase`` actually calls instead of ``str.casefold`` or ``str.lower``.

Most findings live in the foreign replayer, so those classes pin the *other* host
and bite on Windows and on Linux alike.  The POSIX slash run is a native-host
defect: it can only execute on a POSIX host, and the Linux run is its proof.

Since M2.9 the deny-list tables and these normalisation helpers live in
``triage_guardrails_paths`` and are re-exported by ``triage_guardrails``, so the
cases below keep reaching them through the same module.  ``GuardrailPathSplitTest``
pins that split: nothing was lost, every moved definition is the same object, and
the new module stays pure.
"""

from __future__ import annotations

import ast
import ntpath
import os
import unittest
from pathlib import Path
from unittest import mock

import triage_guardrails as guardrails
import triage_guardrails_paths as guardrails_paths
import triage_platform as platform

DENIED = (True, "protected location: extra deny-list prefix")
DRIVE_RELATIVE = "invalid path form: drive-relative path forms are not allowed"


def _as_foreign(kind: str):
    """Make ``kind`` the foreign platform, whatever this host actually is."""

    other = "posix" if kind == "windows" else "windows"
    return mock.patch.object(platform, "platform_kind", return_value=other)


class DriveRootPolicyTest(unittest.TestCase):
    """``D:\\`` survives validation and reuse instead of degrading to ``d:``."""

    def test_a_drive_root_still_denies_everything_below_it(self) -> None:
        with _as_foreign("windows"):
            policy = guardrails.GuardrailPolicy(platform_kind="windows", extra_deny=("D:\\",))
            for path in ("D:\\", "D:\\Vault\\doc.txt", "d:\\vault"):
                with self.subTest(path=path):
                    self.assertEqual(
                        guardrails.is_protected_path_name(path, policy=policy), DENIED
                    )

    def test_a_drive_root_never_claims_another_drive(self) -> None:
        with _as_foreign("windows"):
            policy = guardrails.GuardrailPolicy(platform_kind="windows", extra_deny=("D:\\",))
            self.assertEqual(
                guardrails.is_protected_path_name("C:\\Vault\\doc.txt", policy=policy),
                (False, ""),
            )
            self.assertEqual(
                guardrails.is_protected_path_name("D:relative\\doc.txt", policy=policy),
                (True, DRIVE_RELATIVE),
            )


class PosixSlashRunTest(unittest.TestCase):
    """``//srv`` is ``/srv``: a slash run must not slip past the deny prefix."""

    def test_a_slash_run_matches_the_single_slash_prefix(self) -> None:
        for path in ("/srv/vault/doc.txt", "//srv/vault/doc.txt", "///srv/vault/doc.txt"):
            with self.subTest(path=path):
                self.assertEqual(
                    guardrails.is_protected_path_name(
                        path, extra_deny=("/srv/vault",), platform_kind="posix"
                    ),
                    DENIED,
                )

    def test_a_stored_slash_run_root_still_matches(self) -> None:
        for path in ("/srv/vault/doc.txt", "//srv/vault/doc.txt"):
            with self.subTest(path=path):
                self.assertEqual(
                    guardrails.is_protected_path_name(
                        path, extra_deny=("//srv/vault",), platform_kind="posix"
                    ),
                    DENIED,
                )

    def test_native_and_foreign_agree_on_a_slash_run(self) -> None:
        def verdict() -> tuple[bool, str]:
            return guardrails.is_protected_path_name(
                "//srv/vault/doc.txt", extra_deny=("/srv/vault",), platform_kind="posix"
            )

        native = verdict()
        with _as_foreign("posix"):
            self.assertEqual(verdict(), native)


class UnicodeFoldingTest(unittest.TestCase):
    """Foreign replay folds like ``ntpath.normcase`` (lower), never ``casefold``."""

    @staticmethod
    def _verdict(path: str) -> tuple[bool, str]:
        return guardrails.is_protected_path_name(
            path, extra_deny=("C:\\Straße",), platform_kind="windows"
        )

    def test_ascii_case_still_merges_within_a_component(self) -> None:
        with _as_foreign("windows"):
            self.assertEqual(self._verdict("c:\\sTRaße\\x"), DENIED)

    def test_casefold_only_forms_stay_distinct(self) -> None:
        with _as_foreign("windows"):
            self.assertEqual(self._verdict("c:\\straße\\x"), DENIED)
            self.assertEqual(self._verdict("c:\\strasse\\x"), (False, ""))


class WindowsCaseTableTest(unittest.TestCase):
    """Foreign replay folds exactly like the native Windows case table.

    ``ntpath.normcase`` calls ``LCMapStringEx``: one code point at a time, no
    context, and a table that predates several scripts.  ``str.lower`` broke
    both rules, so a deny prefix stored by a Windows host stopped matching when
    it was replayed on another platform.
    """

    def test_a_final_sigma_matches_the_prefix_stored_on_windows(self) -> None:
        # ntpath.normcase("C:\\A\u03a3") is "c:\\a\u03c3"; str.lower gives
        # "a\u03c2" because sigma is final in that string.
        policy = guardrails.GuardrailPolicy(
            platform_kind="windows", extra_deny=("C:\\A\u03a3",)
        )
        with _as_foreign("windows"):
            for path in ("C:\\a\u03c3\\x", "c:\\a\u03c3", "C:\\A\u03a3\\x"):
                with self.subTest(path=path):
                    self.assertEqual(
                        guardrails.is_protected_path_name(path, policy=policy), DENIED
                    )

    def test_a_prefix_already_in_its_native_form_still_matches(self) -> None:
        policy = guardrails.GuardrailPolicy(
            platform_kind="windows", extra_deny=("c:\\a\u03c3",)
        )
        with _as_foreign("windows"):
            self.assertEqual(
                guardrails.is_protected_path_name("C:\\A\u03a3\\x", policy=policy),
                DENIED,
            )

    def test_a_dotted_capital_i_neither_folds_nor_expands(self) -> None:
        # The Windows table leaves U+0130 alone; str.lower expands it to
        # "i" + U+0307, which is a different file name on Windows.
        policy = guardrails.GuardrailPolicy(
            platform_kind="windows", extra_deny=("C:\\\u0130x",)
        )
        with _as_foreign("windows"):
            for path in ("C:\\\u0130x\\doc.txt", "c:\\\u0130x\\doc.txt"):
                with self.subTest(path=path):
                    self.assertEqual(
                        guardrails.is_protected_path_name(path, policy=policy), DENIED
                    )
            self.assertEqual(
                guardrails.is_protected_path_name(
                    "c:\\i\u0307x\\doc.txt", policy=policy
                ),
                (False, ""),
            )


class WindowsCaseTableParityTest(unittest.TestCase):
    """The pinned exception table is the native Windows table, exactly."""

    @unittest.skipUnless(os.name == "nt", "needs the native Windows case table")
    def test_the_table_matches_native_normcase_for_every_code_point(self) -> None:
        mismatched: list[str] = []
        for code_point in range(0x110000):
            if 0xD800 <= code_point <= 0xDFFF:
                continue
            char = chr(code_point)
            if char in "/\\":
                continue  # normcase rewrites the separators as well
            if guardrails._windows_lower(char) != ntpath.normcase(char):
                mismatched.append(f"U+{code_point:04X}")
        self.assertEqual(mismatched, [])

        # One code point at a time is only equivalent to the whole string when
        # the native table is context-free, which is the point of the fix.
        for sample in ("A\u03a3", "\u03a3A", "CAF\u00c9", "\u0130A", "\\Srv\\Vault"):
            with self.subTest(sample=sample):
                self.assertEqual(
                    guardrails._windows_lower(sample), ntpath.normcase(sample)
                )

    def test_the_table_pins_the_forms_str_lower_gets_wrong(self) -> None:
        unfolded = guardrails._WINDOWS_UNFOLDED
        self.assertIn(ord("\u0130"), unfolded)  # str.lower expands it
        self.assertIn(ord("\u13a0"), unfolded)  # Cherokee, not in the table
        self.assertNotIn(ord("\u03a3"), unfolded)  # sigma is the contextual bug
        self.assertEqual(guardrails._windows_lower("CAF\u00c9"), "caf\u00e9")
        self.assertEqual(guardrails._windows_lower("A\u03a3"), "a\u03c3")
        self.assertEqual(guardrails._windows_lower("\u0130A"), "\u0130a")


# --------------------------------------------------------------------------- #
# M2.9: the guardrails path split
# --------------------------------------------------------------------------- #

PATHS_MODULE = Path(__file__).resolve().parent.parent / "triage_guardrails_paths.py"
GUARDRAILS_MODULE = Path(__file__).resolve().parent.parent / "triage_guardrails.py"

# The size caps from finding M2.9.  There is no exception.
PATHS_LINE_LIMIT = 800
GUARDRAILS_LINE_LIMIT = 1650

# Every module-level name ``triage_guardrails`` defined before the split, in
# definition order.  The list is fixed on purpose: it is the module surface the
# move had to preserve.
DEFINED_BEFORE_MOVE = (
    "FILE_ATTRIBUTE_REPARSE_POINT", "FILE_ATTRIBUTE_OFFLINE",
    "FILE_ATTRIBUTE_RECALL_ON_OPEN", "FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS",
    "CLOUD_PLACEHOLDER_ATTRIBUTES", "REDACTED", "REDACTED_ENV_FILE",
    "QUARANTINE_MIN_CONFIDENCE_FLOOR", "AI_APPROVAL_REQUIRED_TARGET_TYPES",
    "HIGH_RISK_AI_QUARANTINE_CATEGORIES", "HIGH_RISK_AI_QUARANTINE_EXTENSIONS",
    "ai_quarantine_requires_operator_approval", "_ROOT_DENY_DIRECTORIES",
    "_COMPONENT_DENY", "_CLOUD_SYNC_ROOTS", "_BROWSER_SUBPATHS", "_SECRET_FILE_NAMES",
    "_SECRET_FILE_SUFFIXES", "_SECRET_PATH_TAILS", "SECRET_FILE_FLOOR",
    "ROOT_DIRECTORY_FLOOR", "COMPONENT_FLOOR", "CLOUD_SYNC_ROOT_FLOOR",
    "_WINDOWS_RESERVED_NAMES", "_INVALID_PATH_CHARS", "_INVALID_SECRET_PATTERN_CHARS",
    "_PLAINTEXT_SECRET_KEYS", "_SECRET_REFERENCE_PREFIXES", "ConfigError",
    "normalize_path", "validate_path_component", "validate_path_form",
    "_windows_get_long_path_name", "_has_short_name_component",
    "_call_long_path_resolver", "_existing_prefixes_without_reparse",
    "canonicalize_policy_path", "normalize_secret_pattern",
    "_validate_extra_deny_paths", "_validate_named_components",
    "_validate_secret_patterns", "GuardrailFloor", "HARDCODED_FLOOR",
    "GuardrailPolicy", "_resolve_platform_kind", "_WINDOWS_UNFOLDED_RANGES",
    "_code_points", "_WINDOWS_UNFOLDED", "_windows_lower", "_normalize_foreign",
    "_normalize_foreign_posix", "_normalize_foreign_windows",
    "_normalize_for_platform", "_require_host_kind", "_split_parts", "_root_component",
    "_is_at_or_below", "_contains_sequence", "_is_secret_path_normalized",
    "is_secret_path", "_normalize_extra_deny", "_combined_extra_deny",
    "_is_protected_normalized", "_is_protected_path", "is_protected_path",
    "is_protected_path_name", "is_safe_to_traverse", "GuardrailBlocked",
    "GuardrailPathResult", "_stat_is_reparse", "_stat_is_cloud", "_blocked_result",
    "_path_prefixes", "check_guarded_path", "create_guarded_directory",
    "_stat_identity_mismatch", "open_guarded_file", "_lstat", "is_reparse_point",
    "is_cloud_placeholder", "iter_safe_entries", "walk_safe", "_SECRET_KEY_PATTERN",
    "_QUOTED_VALUE", "_QUOTED_KEY_VALUE", "_QUOTED_VALUE_ASSIGNMENT",
    "_UNQUOTED_VALUE_ASSIGNMENT", "_TOKEN_PATTERNS", "_REDACTION_PATTERNS",
    "redact_text", "SecretRedactor", "_looks_like_secret_reference",
    "_reject_plaintext_secrets", "_require_deny_list_array",
    "_validate_config_path_array", "_retain_floor",
    "validate_quarantine_min_confidence", "validate_config", "policy_from_config",
    "LOCAL_OVERLAY_SUFFIX", "LOCAL_OVERLAY_TOP_LEVEL_KEYS", "LOCAL_OVERLAY_SCAN_KEYS",
    "local_overlay_path", "_validate_overlay_roots", "_validate_overlay_drive_letters",
    "_validate_overlay_drive_priority", "_validate_local_overlay",
    "_apply_local_overlay", "_read_local_overlay", "load_config",
    "assert_no_plaintext_secrets",)

# The 45 definitions that moved to ``triage_guardrails_paths``.  Each must be the
# same object in both modules, so callers and ``mock.patch`` targets keep working.
MOVED_TO_PATHS = (
    "_ROOT_DENY_DIRECTORIES", "_COMPONENT_DENY", "_CLOUD_SYNC_ROOTS",
    "_BROWSER_SUBPATHS", "_SECRET_FILE_NAMES", "_SECRET_FILE_SUFFIXES",
    "_SECRET_PATH_TAILS", "SECRET_FILE_FLOOR", "ROOT_DIRECTORY_FLOOR",
    "COMPONENT_FLOOR", "CLOUD_SYNC_ROOT_FLOOR", "_WINDOWS_RESERVED_NAMES",
    "_INVALID_PATH_CHARS", "_INVALID_SECRET_PATTERN_CHARS", "normalize_path",
    "validate_path_component", "validate_path_form", "_has_short_name_component",
    "normalize_secret_pattern", "_validate_extra_deny_paths",
    "_validate_named_components", "_validate_secret_patterns", "GuardrailFloor",
    "HARDCODED_FLOOR", "GuardrailPolicy", "_resolve_platform_kind",
    "_WINDOWS_UNFOLDED_RANGES", "_code_points", "_WINDOWS_UNFOLDED", "_windows_lower",
    "_normalize_foreign", "_normalize_foreign_posix", "_normalize_foreign_windows",
    "_normalize_for_platform", "_require_host_kind", "_split_parts", "_root_component",
    "_is_at_or_below", "_contains_sequence", "_is_secret_path_normalized",
    "_normalize_extra_deny", "_combined_extra_deny", "_is_protected_normalized",
    "is_protected_path_name", "_path_prefixes",)

# Filesystem entry points the new module must never reach.
BANNED_CALLS = frozenset({"open", "scandir", "stat", "lstat"})


def _source(path: Path) -> str:
    return path.read_text(encoding="utf-8")


class GuardrailPathSplitTest(unittest.TestCase):
    """Every pre-split name still resolves through ``triage_guardrails``."""

    def test_every_pre_move_name_still_exists(self) -> None:
        missing = [
            name
            for name in DEFINED_BEFORE_MOVE
            if not hasattr(guardrails, name)
        ]
        self.assertEqual(missing, [], f"names lost from triage_guardrails: {missing}")

    def test_moved_names_are_defined_in_the_new_module(self) -> None:
        missing = [
            name for name in MOVED_TO_PATHS if not hasattr(guardrails_paths, name)
        ]
        self.assertEqual(missing, [], f"names missing from the new module: {missing}")

    def test_moved_names_are_the_same_object_in_both_modules(self) -> None:
        for name in MOVED_TO_PATHS:
            with self.subTest(name=name):
                self.assertIs(
                    getattr(guardrails, name), getattr(guardrails_paths, name)
                )

    def test_the_reexport_still_answers_a_protected_path_question(self) -> None:
        # A behaviour check, not just an attribute check: the moved code path is
        # what the rest of the engine calls.  The pin is explicit on purpose:
        # ``_as_foreign`` only moves the *host*, so without it this Windows path
        # resolves under the patched host's rules and a POSIX host rejects it as
        # an invalid component instead of denying it as a system directory.
        with _as_foreign("windows"):
            self.assertEqual(
                guardrails.is_protected_path_name(
                    "C:\\Windows\\System32\\x.dll", platform_kind="windows"
                ),
                (True, "protected location: Windows system directory"),
            )

    def test_moved_internals_are_patched_through_the_new_module_only(self) -> None:
        # Re-exporting a name preserves *identity*, not name resolution: a call
        # made inside ``triage_guardrails_paths`` looks the name up in that
        # module's globals, so a patch on ``triage_guardrails`` is invisible to
        # it.  This is the behavioural half the identity test cannot show.
        def sentinel(*_args, **_kwargs):
            raise AssertionError("intercepted")

        windows_path = "C:\\Windows\\System32\\x.dll"
        deny = (True, "protected location: Windows system directory")

        # Moved-to-moved calls answer only to a patch on the new module.
        patch_foreign = mock.patch.object(
            guardrails_paths, "_normalize_for_platform", sentinel
        )
        with patch_foreign, self.assertRaises(AssertionError):
            guardrails.is_protected_path_name(windows_path, platform_kind="windows")

        with mock.patch.object(guardrails, "_normalize_for_platform", sentinel):
            self.assertEqual(
                guardrails.is_protected_path_name(
                    windows_path, platform_kind="windows"
                ),
                deny,
            )

        # Code that stayed behind still resolves the re-export in its own
        # globals, so a patch on triage_guardrails does reach it.
        patch_stayed = mock.patch.object(guardrails, "validate_path_form", sentinel)
        with patch_stayed, self.assertRaises(AssertionError):
            guardrails.canonicalize_policy_path("C:/Temp/x.dll")


class GuardrailModuleSizeTest(unittest.TestCase):
    """M2.9 caps both modules, with no exception."""

    def test_paths_module_is_under_800_lines(self) -> None:
        lines = len(_source(PATHS_MODULE).splitlines())
        self.assertLess(
            lines, PATHS_LINE_LIMIT, f"triage_guardrails_paths.py is {lines} lines"
        )

    def test_guardrails_module_is_at_most_1650_lines(self) -> None:
        lines = len(_source(GUARDRAILS_MODULE).splitlines())
        self.assertLessEqual(
            lines, GUARDRAILS_LINE_LIMIT, f"triage_guardrails.py is {lines} lines"
        )


class GuardrailPathModulePurityTest(unittest.TestCase):
    """The new module imports nothing back and touches no filesystem."""

    def setUp(self) -> None:
        self.tree = ast.parse(_source(PATHS_MODULE))

    def test_it_never_imports_triage_guardrails(self) -> None:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotEqual(alias.name, "triage_guardrails")
            elif isinstance(node, ast.ImportFrom):
                self.assertNotEqual(node.module, "triage_guardrails")
                self.assertEqual(node.level, 0)

    def test_it_never_opens_or_inspects_the_filesystem(self) -> None:
        offenders: list[str] = []
        for node in ast.walk(self.tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Name) and func.id in BANNED_CALLS:
                offenders.append(func.id)
            elif isinstance(func, ast.Attribute) and func.attr in BANNED_CALLS:
                offenders.append(ast.unparse(func))
        self.assertEqual(
            offenders, [], f"filesystem calls in the new module: {offenders}"
        )

    def test_it_imports_no_filesystem_helper_modules(self) -> None:
        banned = {"shutil", "stat"}
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], banned)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], banned)


if __name__ == "__main__":
    unittest.main()

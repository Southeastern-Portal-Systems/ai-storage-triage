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
"""

from __future__ import annotations

import ntpath
import os
import unittest
from unittest import mock

import triage_guardrails as guardrails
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


if __name__ == "__main__":
    unittest.main()

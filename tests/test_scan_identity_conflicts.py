"""Roadmap 3.4: one stored root path may record only one identity.

Two entries for the same root path that disagree on ``volume_root``,
``drive_serial``, ``fs_root`` or ``nested_mounts`` leave a row's key unknowable,
so ``covering_entry`` and ``historical_rel_key`` refuse instead of letting entry
order pick one (review of ``23e8f05``/``c7ca1a7``).  Kept out of
``test_scan_identity.py`` so the duplicate-root contract owns its own module
rather than growing a file already past ~800 lines.
"""

from __future__ import annotations

import json
import unittest

import triage_scan_identity as identity

_UUID = "0f8e7c1a-2b3d-4c5e-8f90-1234567890ab"
_OTHER_UUID = "11111111-1111-1111-1111-111111111111"


def _root_entry(
    *,
    fs_root: str = "/a",
    volume_root: str = "/mnt/a",
    serial: str = _UUID,
) -> dict[str, object]:
    return {
        "path": "/mnt/a",
        "volume_root": volume_root,
        "drive_serial": serial,
        "fs_root": fs_root,
        "nested_mounts": [],
    }


class ConflictingDuplicateRootTest(unittest.TestCase):
    """One root path, two recorded identities: refused in either order."""

    def _assert_refused(self, entries: list[dict[str, object]], target: str) -> None:
        payload = json.dumps(entries)
        self.assertRaises(
            identity.AmbiguousMountRoots, identity.covering_entry, payload, target
        )
        self.assertRaises(
            identity.AmbiguousMountRoots,
            identity.historical_rel_key,
            payload,
            target,
            "x",
        )

    def test_conflicting_volume_roots_are_refused_in_either_order(self) -> None:
        # Before the fix the first entry won, so the same payload yielded
        # ``a/sub/x`` or ``a/x`` depending only on entry order.
        entries = [
            _root_entry(volume_root="/mnt/a"),
            _root_entry(volume_root="/mnt/a/sub"),
        ]
        for ordered in (entries, entries[::-1]):
            with self.subTest(first=ordered[0]["volume_root"]):
                self._assert_refused(ordered, "/mnt/a/sub/x")

    def test_conflicting_drive_serials_are_refused_in_either_order(self) -> None:
        entries = [_root_entry(serial=_UUID), _root_entry(serial=_OTHER_UUID)]
        for ordered in (entries, entries[::-1]):
            with self.subTest(first=ordered[0]["drive_serial"]):
                self._assert_refused(ordered, "/mnt/a/x")

"""POSIX behaviour of ``triage_platform`` (split out of ``test_platform``).

Every test injects a :class:`FakeLinuxHost`, so no test reads the real
``/proc`` or ``/dev/disk``; :class:`InjectionTest` proves that rather than
assuming it.  The Windows golden replay, the sidecar additive baseline, and the
module budget/stdlib gates live in ``tests/test_platform.py``.
"""

from __future__ import annotations

import contextlib
import inspect
import json
import os
import stat
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import triage_guardrails as guardrails
import triage_platform as platform

FIXTURE_PATH = (
    Path(__file__).resolve().parent / "fixtures" / "platform_windows_golden.json"
)


def _st(kind: str = "dir", device: int = 0, rdev: int = 0) -> SimpleNamespace:
    mode = {
        "dir": stat.S_IFDIR,
        "lnk": stat.S_IFLNK,
        "blk": stat.S_IFBLK,
        "reg": stat.S_IFREG,
    }[kind]
    return SimpleNamespace(st_mode=mode | 0o755, st_dev=device, st_rdev=rdev)


def _device(major: int, minor: int) -> int:
    """glibc ``makedev`` encoding, so the round-trip test is meaningful."""
    return (
        ((major & 0xFFF) << 8)
        | (minor & 0xFF)
        | ((minor & ~0xFF) << 12)
        | ((major & ~0xFFF) << 32)
    )


_UUID = "0f8e7c1a-2b3d-4c5e-8f90-1234567890ab"
_OTHER_UUID = "11111111-1111-1111-1111-111111111111"
_SERIAL_REASON = "mount serial changed or unknown"
_SCOPE_REASON = "scope platform mismatch"
_OVERMOUNT_REASON = "mount is hidden beneath an overmounted ancestor"
_FOREIGN_REASON = "foreign platform_kind not permitted for live filesystem operations"

_BASE_MOUNTINFO = """\
22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw
23 22 8:2 / /home rw,relatime - ext4 /dev/sda2 rw
24 22 0:52 / /mnt/data rw,relatime - ext4 /dev/sdb1 rw
25 24 0:60 / /mnt/data/nested rw,relatime - xfs /dev/sdc1 rw
26 22 0:70 / /mnt/tmp rw,relatime - tmpfs tmpfs rw
27 22 0:80 / /mnt/net rw,relatime - nfs4 srv:/export rw
"""

#: ``/mnt/data/sub`` mounted under a single ``/mnt/data`` ancestor.
_CHILD_MOUNTINFO = """\
10 1 0:50 / /mnt/data rw,relatime - ext4 /dev/sda1 rw
20 10 0:51 / /mnt/data/sub rw,relatime - ext4 /dev/sdb1 rw
"""

#: The same table after ``/mnt/data`` is overmounted, hiding mount 20.
_OVERMOUNT_MOUNTINFO = _CHILD_MOUNTINFO + (
    "30 1 0:52 / /mnt/data rw,relatime - ext4 /dev/sdc1 rw\n"
)


class FakeLinuxHost:
    """A recorded, entirely synthetic POSIX host."""

    def __init__(
        self,
        mountinfo: str = _BASE_MOUNTINFO,
        *,
        stats: dict[str, SimpleNamespace] | None = None,
        writable: tuple[str, ...] = ("/mnt/data",),
        links: dict[str, list[str]] | None = None,
        link_stats: dict[str, SimpleNamespace] | None = None,
    ) -> None:
        self.mountinfo = mountinfo
        self.stats = dict(stats or _base_stats())
        self.writable = set(writable)
        self.links = {key: list(value) for key, value in (links or {}).items()}
        self.link_stats = dict(link_stats or {})
        self.read_paths: list[str] = []
        self.stat_paths: list[str] = []
        self.dir_paths: list[str] = []
        self.access_paths: list[str] = []

    def read_text(self, path: str, **_kwargs: object) -> str:
        self.read_paths.append(path)
        if path != platform.MOUNTINFO_PATH:
            raise AssertionError(f"unexpected read: {path}")
        return self.mountinfo

    def lstat(self, path: str) -> SimpleNamespace:
        self.stat_paths.append(path)
        try:
            return self.stats[path]
        except KeyError:
            raise FileNotFoundError(path) from None

    def stat(self, path: str) -> SimpleNamespace:
        self.stat_paths.append(path)
        try:
            return self.link_stats[path]
        except KeyError:
            raise FileNotFoundError(path) from None

    def scandir(self, directory: str) -> list[SimpleNamespace]:
        self.dir_paths.append(directory)
        if directory not in self.links:
            raise FileNotFoundError(directory)
        return [SimpleNamespace(name=name) for name in self.links[directory]]

    def access(self, path: str, mode: int) -> bool:
        self.access_paths.append(path)
        return path in self.writable

    def adapters(self) -> platform.LinuxAdapters:
        return platform.LinuxAdapters(
            stat=self.stat, lstat=self.lstat, access=self.access, scandir=self.scandir,
            read_text=self.read_text, by_uuid_dir=platform.BY_UUID_DIR,
            by_label_dir=platform.BY_LABEL_DIR,
        )

    def profile(self) -> platform.LinuxProfile:
        return platform.LinuxProfile(self.adapters())


def _base_stats() -> dict[str, SimpleNamespace]:
    return {
        "/": _st("dir", _device(8, 1)),
        "/home": _st("dir", _device(8, 2)),
        "/mnt": _st("dir", _device(8, 1)),
        "/mnt/data": _st("dir", _device(0, 52)),
        "/mnt/data/nested": _st("dir", _device(0, 60)),
        "/mnt/tmp": _st("dir", _device(0, 70)),
        "/mnt/net": _st("dir", _device(0, 80)),
    }


def _uuid_host(uuid: str = _UUID, device: int = _device(0, 52)) -> FakeLinuxHost:
    return FakeLinuxHost(
        links={
            platform.BY_UUID_DIR: [uuid, "not-a-block"],
            platform.BY_LABEL_DIR: ["DATA"],
        },
        link_stats={
            f"{platform.BY_UUID_DIR}/{uuid}": _st("blk", rdev=device),
            f"{platform.BY_UUID_DIR}/not-a-block": _st("reg"),
            f"{platform.BY_LABEL_DIR}/DATA": _st("blk", rdev=device),
        },
    )


class MountinfoParseTest(unittest.TestCase):
    def test_parses_every_field(self) -> None:
        self.assertEqual(
            platform.parse_mountinfo(_BASE_MOUNTINFO)[2],
            platform.MountRecord(
                24, 22, 0, 52, "/", "/mnt/data", "rw,relatime", "ext4", "/dev/sdb1"
            ),
        )

    def test_optional_fields_order_and_trailing_slash(self) -> None:
        text = (
            "40 1 8:1 / /srv/ rw shared:7 master:3 - xfs /dev/sdz rw\n"
            "\n  \n"
            "1 0 8:1 / /a rw - ext4 /dev/x rw\n"
        )
        records = platform.parse_mountinfo(text)
        self.assertEqual((records[0].fs_type, records[0].mount_point), ("xfs", "/srv"))
        self.assertEqual(len(records), 2)  # blank lines are ignored
        order = platform.parse_mountinfo(_BASE_MOUNTINFO)
        self.assertEqual([row.mount_id for row in order], [22, 23, 24, 25, 26, 27])

    def test_decodes_octal_escapes(self) -> None:
        backslash = chr(92)
        text = (
            f"1 0 8:1 /space{backslash}040here /tab{backslash}011here "
            f"rw - ext4 /dev/root{backslash}134x rw\n"
            f"2 0 8:1 / /a{backslash}012b rw - ext4 /dev/y rw\n"
        )
        first, second = platform.parse_mountinfo(text)
        self.assertEqual(first.fs_root, "/space here")
        self.assertEqual(first.mount_point, "/tab\there")
        self.assertEqual(first.source, "/dev/root" + backslash + "x")
        self.assertEqual(second.mount_point, "/a\nb")

    def test_empty_tables_are_refused(self) -> None:
        for text in ("", "   \n\n  "):
            with self.subTest(text=text), self.assertRaises(
                platform.MountIdentityUnknown
            ) as caught:
                platform.parse_mountinfo(text)
            self.assertEqual(str(caught.exception), "mountinfo table is empty")

    def test_malformed_tables_fail_closed(self) -> None:
        bad = chr(92)
        rows = [
            "1 0 8:1 / /a rw,relatime\n",                # no field separator
            "1 0 8:1 / /a rw - ext4\n",                  # truncated row
            "1 0 8:1 / mnt/data rw - ext4 /dev/x rw\n",  # relative mount point
            "x 0 8:1 / /a rw - ext4 /dev/x rw\n",        # non-numeric mount ids
            *(f"1 0 {pair} / /a rw - ext4 /dev/x rw\n" for pair in (
                "8", "8:", ":1", "x:1", "8:y")),         # malformed major:minor
            *(f"1 0 8:1 / /a{esc} rw - ext4 /dev/x rw\n" for esc in (
                f"{bad}999", f"{bad}04", f"{bad}x41")),  # malformed octal escape
        ]
        for row in rows:
            with self.subTest(row=row), self.assertRaises(platform.MountIdentityUnknown):
                platform.parse_mountinfo(row)


class MountSelectTest(unittest.TestCase):
    def test_longest_component_prefix_wins(self) -> None:
        mounts = platform.parse_mountinfo(_BASE_MOUNTINFO)
        self.assertEqual(platform.select_mount(mounts, "/mnt/data/a.bin").mount_id, 24)
        self.assertEqual(platform.select_mount(mounts, "/home/me/a").mount_id, 23)
        self.assertEqual(platform.select_mount(mounts, "/srv/a").mount_id, 22)
        self.assertEqual(platform.select_mount(mounts, "/").mount_id, 22)
        # "/mnt/database" must not match the "/mnt/data" mount.
        self.assertEqual(platform.select_mount(mounts, "/mnt/database/a").mount_id, 22)

    def test_stacked_and_child_mounts_resolve(self) -> None:
        stack = platform.parse_mountinfo(
            "40 1 0:90 / /stack rw - ext4 /dev/a rw\n"
            "41 40 0:91 / /stack rw - ext4 /dev/b rw\n"
            "42 41 0:92 / /stack rw - ext4 /dev/c rw\n"
        )
        self.assertEqual(platform.select_mount(stack, "/stack/x").mount_id, 42)
        child = platform.parse_mountinfo(_CHILD_MOUNTINFO)
        self.assertEqual(platform.select_mount(child, "/mnt/data/sub/a").mount_id, 20)

    def test_ambiguous_or_uncovered_tables_are_refused(self) -> None:
        cases = {
            "sibling stack": (("50 1 0:90 / /stack rw - ext4 /dev/a rw",
                               "51 1 0:91 / /stack rw - ext4 /dev/b rw"), "/stack/x"),
            "cyclic stack": (("60 61 0:90 / /cyc rw - ext4 /dev/a rw",
                              "61 60 0:91 / /cyc rw - ext4 /dev/b rw"), "/cyc/x"),
            "duplicate mount id": (("70 1 0:90 / /dup rw - ext4 /dev/a rw",
                                    "70 1 0:91 / /dup rw - ext4 /dev/b rw"), "/dup/x"),
            "no covering mount": ((), "/data/x"),
            "traversal": (_BASE_MOUNTINFO.splitlines(), "/mnt/data/../../etc/passwd"),
        }
        for label, (rows, path) in cases.items():
            mounts = platform.parse_mountinfo("\n".join(rows) + "\n") if rows else ()
            with self.subTest(case=label), self.assertRaises(
                platform.MountIdentityUnknown
            ):
                platform.select_mount(mounts, path)
        base = platform.parse_mountinfo(_BASE_MOUNTINFO)
        for bad in ("data/x", "", "./x"):
            with self.subTest(path=bad), self.assertRaises(platform.MountIdentityUnknown):
                platform.select_mount(base, bad)

    def test_duplicate_slashes_and_trailing_slash_normalize(self) -> None:
        mounts = platform.parse_mountinfo(_BASE_MOUNTINFO)
        for path in ("//mnt//data/./a.bin", "/mnt/data/"):
            with self.subTest(path=path):
                self.assertEqual(platform.select_mount(mounts, path).mount_id, 24)

    def test_overmounted_ancestor_hides_the_child_and_is_refused(self) -> None:
        mounts = platform.parse_mountinfo(_OVERMOUNT_MOUNTINFO)
        with self.assertRaises(platform.MountIdentityUnknown) as caught:
            platform.select_mount(mounts, "/mnt/data/sub/file.txt")
        self.assertEqual(str(caught.exception), _OVERMOUNT_REASON)


class LinuxIdentityTest(unittest.TestCase):
    def test_volume_root_and_identity(self) -> None:
        profile = _uuid_host().profile()
        self.assertEqual(profile.volume_root("/mnt/data/a.bin"), "/mnt/data")
        self.assertEqual(
            profile.volume_identity("/mnt/data/a.bin"),
            platform.VolumeIdentity("/mnt/data", _UUID, "DATA", "fs-uuid"),
        )
        bare = FakeLinuxHost().profile().volume_identity("/mnt/data/a.bin")
        self.assertIsNone(bare.serial)
        self.assertIsNone(bare.serial_kind)

    def test_broken_mounts_and_unreadable_tables_are_refused(self) -> None:
        cases = {
            "st_dev mismatch": {"/mnt/data": _st("dir", _device(0, 53))},
            "symlinked mount point": {"/mnt/data": _st("lnk", _device(0, 52))},
            "symlinked ancestor": {"/mnt": _st("lnk", _device(8, 1))},
        }
        for label, overrides in cases.items():
            stats = _base_stats()
            stats.update(overrides)
            with self.subTest(case=label), self.assertRaises(platform.MountIdentityUnknown):
                FakeLinuxHost(stats=stats).profile().volume_identity("/mnt/data/a.bin")
        host = FakeLinuxHost()
        with mock.patch.object(
            host, "read_text", side_effect=OSError("denied")
        ), self.assertRaises(platform.MountIdentityUnknown):
            platform.LinuxProfile(host.adapters()).volume_identity("/mnt/data/a.bin")

    def test_an_empty_table_fails_closed(self) -> None:
        host = _uuid_host()
        profile = host.profile()
        scope = profile.begin_root("/mnt/data")
        host.mountinfo = ""
        verdict = profile.check_operation(scope, "/mnt/data/a.bin")
        unknown = "mount identity unknown"
        self.assertEqual((verdict.allowed, verdict.reason), (False, unknown))
        self.assertEqual(profile.quarantine_placement("/mnt/data").reason, unknown)
        for call in (
            lambda: profile.begin_root("/mnt/data"),
            lambda: profile.volume_identity("/mnt/data/a.bin"),
            lambda: profile.is_mount_point("/mnt/data"),
        ):
            with self.assertRaises(platform.MountIdentityUnknown):
                call()
        # No scope can be minted from an empty table; a POSIX scope without a
        # pinned mount device is refused rather than treated as a root.
        unpinned = platform.RootScope("/mnt/data", "/mnt/data", 24, None, (), None, "posix")
        self.assertEqual(profile.check_entry(unpinned, "/mnt/data/a").allowed, False)

    def test_device_encoding_round_trips(self) -> None:
        for major, minor in ((0, 0), (8, 1), (259, 5), (4095, 255), (1, 4096)):
            with self.subTest(major=major, minor=minor):
                encoded = _device(major, minor)
                self.assertEqual(platform.dev_major(encoded), major)
                self.assertEqual(platform.dev_minor(encoded), minor)
        # No skip: Windows has no ``os.major``; the assertions above cover it.
        if hasattr(os, "major") and hasattr(os, "minor"):
            for device in (0, _device(8, 1), _device(259, 5), _device(0, 52)):
                with self.subTest(device=device):
                    self.assertEqual(platform.dev_major(device), os.major(device))
                    self.assertEqual(platform.dev_minor(device), os.minor(device))

    def test_mount_table_helpers(self) -> None:
        host = FakeLinuxHost()
        profile = host.profile()
        self.assertTrue(profile.mount_available("/mnt/data/a.bin"))
        host.stats.pop("/mnt/data")
        self.assertFalse(host.profile().mount_available("/mnt/data/a.bin"))
        self.assertTrue(profile.is_mount_point("/mnt/data"))
        self.assertTrue(profile.is_mount_point("/"))
        self.assertFalse(profile.is_mount_point("/mnt/data/a.bin"))
        before = profile.refresh_mounts()
        host.mountinfo = _BASE_MOUNTINFO + "28 22 0:99 / /mnt/new rw - ext4 /dev/sdd rw\n"
        self.assertEqual(len(profile.refresh_mounts()), len(before) + 1)

    def test_same_mount_compares_devices(self) -> None:
        host = FakeLinuxHost()
        host.stats["/mnt/data/a.bin"] = _st("reg", _device(0, 52))
        host.stats["/mnt/data/_QUARANTINE/b.bin"] = _st("reg", _device(0, 52))
        host.stats["/home/b.bin"] = _st("reg", _device(8, 2))
        profile = host.profile()
        self.assertTrue(profile.same_mount("/mnt/data/a.bin", "/mnt/data/_QUARANTINE/b.bin"))
        self.assertFalse(profile.same_mount("/mnt/data/a.bin", "/home/b.bin"))
        self.assertFalse(profile.same_mount("/mnt/data/a.bin", "/gone"))

    def test_is_mount_point(self) -> None:
        profile = FakeLinuxHost().profile()
        self.assertTrue(profile.is_mount_point("/mnt/data"))
        self.assertTrue(profile.is_mount_point("/"))
        self.assertFalse(profile.is_mount_point("/mnt/data/a.bin"))

    def test_refresh_mounts_observes_a_new_table(self) -> None:
        host = FakeLinuxHost()
        profile = host.profile()
        before = profile.refresh_mounts()
        host.mountinfo = _BASE_MOUNTINFO + "28 22 0:99 / /mnt/new rw - ext4 /dev/sdd rw\n"
        after = profile.refresh_mounts()
        self.assertEqual(len(after), len(before) + 1)


class UuidResolutionTest(unittest.TestCase):
    def test_uuid_is_lowercased(self) -> None:
        identity = _uuid_host(uuid=_UUID.upper()).profile().volume_identity(
            "/mnt/data/a.bin"
        )
        self.assertEqual(identity.serial, _UUID)

    def test_unusable_uuid_links_yield_a_null_serial(self) -> None:
        blocked = FakeLinuxHost(
            links={platform.BY_UUID_DIR: ["regular-file"]},
            link_stats={f"{platform.BY_UUID_DIR}/regular-file": _st("reg", rdev=52)},
        )
        cases = (
            ("non-block link", blocked),
            ("mismatched device", _uuid_host(device=_device(0, 99))),
            ("missing directories", FakeLinuxHost(writable=("/mnt/data",))),
        )
        for label, host in cases:
            with self.subTest(case=label):
                self.assertIsNone(host.profile().volume_identity("/mnt/data/a.bin").serial)

    def test_unreadable_link_is_skipped(self) -> None:
        host = FakeLinuxHost(
            links={platform.BY_UUID_DIR: ["broken", _UUID]},
            link_stats={f"{platform.BY_UUID_DIR}/{_UUID}": _st("blk", rdev=52)},
        )
        self.assertEqual(host.profile().volume_identity("/mnt/data/a.bin").serial, _UUID)

    def test_duplicate_uuid_links_fail_closed(self) -> None:
        names = (
            "11111111-1111-1111-1111-111111111111",
            "22222222-2222-2222-2222-222222222222",
        )
        host = FakeLinuxHost(
            links={platform.BY_UUID_DIR: list(names)},
            link_stats={
                f"{platform.BY_UUID_DIR}/{name}": _st("blk", rdev=_device(0, 52))
                for name in names
            },
        )
        identity = host.profile().volume_identity("/mnt/data/a.bin")
        self.assertIsNone(identity.serial)
        self.assertIsNone(identity.serial_kind)

    def test_major_minor_are_never_persisted_as_the_serial(self) -> None:
        host = _uuid_host()
        host.stats["/mnt/data/a.bin"] = _st("reg", _device(0, 52))
        profile = host.profile()
        identity = profile.volume_identity("/mnt/data/a.bin")
        placement = profile.quarantine_placement("/mnt/data/a.bin")
        for value in (identity.serial, placement.serial):
            self.assertNotEqual(value, "0:52")
            self.assertNotIn(":", value or "")


class QuarantinePlacementTest(unittest.TestCase):
    def _placement(self, root: str, **kwargs: object) -> platform.QuarantinePlacement:
        return FakeLinuxHost(**kwargs).profile().quarantine_placement(root)

    def test_usable_mount_yields_quarantine_below_the_mount_point(self) -> None:
        placement = _uuid_host().profile().quarantine_placement("/mnt/data/a.bin")
        self.assertTrue(placement.usable())
        self.assertEqual(placement.reason, "")
        self.assertEqual(placement.mount_root, "/mnt/data")
        self.assertEqual(placement.quarantine_root, "/mnt/data/_QUARANTINE")
        self.assertEqual(placement.serial, _UUID)

    def test_identity_failures_are_refused(self) -> None:
        missing = _base_stats()
        missing.pop("/mnt/data")
        mismatched = _base_stats()
        mismatched["/mnt/data"] = _st("dir", _device(0, 53))
        for label, stats in (("missing", missing), ("mismatched", mismatched)):
            with self.subTest(case=label):
                placement = self._placement("/mnt/data/a.bin", stats=stats)
                self.assertEqual(placement.reason, "mount identity unknown")

    def test_refused_placements_report_the_exact_reason(self) -> None:
        cases = (
            ("pseudo filesystem", "/proc/1/x", {
                "mountinfo": "30 22 0:95 / /proc rw - proc proc rw\n",
                "stats": {"/proc": _st("dir", _device(0, 95))},
            }),
            ("network filesystem", "/mnt/net/export/x", {"writable": ("/mnt/net",)}),
            (platform.ROOT_MOUNT_REFUSAL, "/srv/data", {"writable": ("/",)}),
            ("ephemeral filesystem", "/mnt/tmp/x", {"writable": ("/mnt/tmp",)}),
            ("mount identity unknown", "/mnt/data/a.bin", {"mountinfo": "garbage\n"}),
        )
        for reason, root, kwargs in cases:
            with self.subTest(reason=reason):
                self.assertEqual(self._placement(root, **kwargs).reason, reason)

    def test_unwritable_and_symlinked_mount_points_are_refused(self) -> None:
        stats = _base_stats()
        stats["/mnt/data"] = _st("lnk", _device(0, 52))
        for kwargs in ({"writable": ()}, {"stats": stats}):
            with self.subTest(kwargs=kwargs.keys()):
                placement = self._placement("/mnt/data/a.bin", **kwargs)
                self.assertEqual(placement.reason, "mount point not writable")

    def test_reason_precedence_follows_the_table(self) -> None:
        # Root "/" is ext4 and unwritable: mount-point row (4) beats row (5).
        placement = self._placement("/", writable=())
        self.assertEqual(placement.reason, platform.ROOT_MOUNT_REFUSAL)
        # tmpfs, unwritable: row (5) beats row (6).
        placement = self._placement("/mnt/tmp/x", writable=())
        self.assertEqual(placement.reason, "mount point not writable")


class PlacementBypassTest(unittest.TestCase):
    def test_no_override_parameter_exists(self) -> None:
        for method in (
            platform.LinuxProfile.quarantine_placement,
            platform.WindowsProfile.quarantine_placement,
        ):
            with self.subTest(method=method.__qualname__):
                self.assertEqual(
                    list(inspect.signature(method).parameters), ["self", "root"]
                )

    def test_root_cannot_be_placed(self) -> None:
        placement = FakeLinuxHost(writable=("/",)).profile().quarantine_placement("/")
        self.assertFalse(placement.usable())

    def test_tmpfs_and_network_roots_cannot_be_placed(self) -> None:
        cases = (
            ("/mnt/tmp", "/mnt/tmp", "ephemeral filesystem"),
            ("/mnt/net", "/mnt/net/export", "network filesystem"),
        )
        for writable, root, reason in cases:
            with self.subTest(root=root):
                host = FakeLinuxHost(writable=(writable,))
                self.assertEqual(host.profile().quarantine_placement(root).reason, reason)

    def test_windows_drive_root_placement_is_unchanged(self) -> None:
        fake_scanner = SimpleNamespace(
            resolve_volume=lambda _path: SimpleNamespace(
                root="D:\\", serial="1A2B3C4D", label="DATA"
            ),
            _drive_root=lambda _path: "D:\\",
        )
        with mock.patch.object(
            platform, "_windows_modules", return_value=(fake_scanner, None, None)
        ):
            placement = platform.WindowsProfile().quarantine_placement("D:\\")
        self.assertTrue(placement.usable())
        self.assertEqual(placement.quarantine_root, os.path.join("D:\\", "_QUARANTINE"))


class MountBoundaryGateTest(unittest.TestCase):
    def _scope(self) -> tuple[FakeLinuxHost, platform.RootScope]:
        host = FakeLinuxHost()
        return host, host.profile().begin_root("/mnt/data")

    def test_begin_root_captures_identity_and_nested_mounts(self) -> None:
        _host, scope = self._scope()
        self.assertEqual(scope.mount_point, "/mnt/data")
        self.assertEqual(scope.mount_id, 24)
        self.assertEqual(scope.device, _device(0, 52))
        self.assertEqual([row.mount_point for row in scope.nested_mounts], ["/mnt/data/nested"])
        self.assertEqual(scope.kind, platform.PLATFORM_POSIX)

    def test_nested_mount_point_is_blocked(self) -> None:
        _host, scope = self._scope()
        check = platform.LinuxProfile().check_entry(scope, "/mnt/data/nested/x")
        self.assertEqual((check.allowed, check.reason), (False, "nested mount point"))
        self.assertEqual(check.mount_point, "/mnt/data/nested")

    def test_entry_gate_verdicts(self) -> None:
        _host, scope = self._scope()
        profile = platform.LinuxProfile()
        ok = _st("reg", _device(0, 52))
        cases = (
            ("/mnt/data/a", ok, (True, "")),                                   # normal entry
            ("/mnt/data/nestedx/a", None, (True, "")),      # component prefix, not a mount
            ("/mnt/data/a", _st("reg", _device(0, 61)), (False, "device mismatch")),
            ("relative/x", None, (False, "invalid path form")),
        )
        for path, stat_result, expected in cases:
            with self.subTest(path=path, expected=expected):
                check = profile.check_entry(scope, path, stat_result)
                self.assertEqual((check.allowed, check.reason), expected)

    def test_foreign_scope_is_refused_by_the_posix_gate(self) -> None:
        scope = platform.RootScope(
            "C:\\a", "C:\\", None, None, (), "00000000", platform.PLATFORM_WINDOWS
        )
        check = platform.LinuxProfile().check_entry(scope, "C:\\a\\b", _st("reg", 99))
        self.assertEqual((check.allowed, check.reason), (False, _SCOPE_REASON))


class OperationTimeMountTest(unittest.TestCase):
    def _scope(self, host: FakeLinuxHost) -> platform.RootScope:
        return host.profile().begin_root("/mnt/data")

    def _verdict(self, host: FakeLinuxHost, scope=None) -> platform.MountCheck:
        scope = scope or self._scope(host)
        return host.profile().check_operation(scope, "/mnt/data/a.bin")

    def _refused(self, verdict: platform.MountCheck, reason: str) -> None:
        self.assertFalse(verdict.allowed)
        self.assertEqual(verdict.reason, reason)

    def test_unchanged_mount_is_allowed(self) -> None:
        self.assertTrue(self._verdict(_uuid_host()).allowed)

    def test_mount_changes_are_refused(self) -> None:
        def drop_mount(host: FakeLinuxHost) -> None:
            host.stats.pop("/mnt/data")

        def change_device(host: FakeLinuxHost) -> None:
            host.stats["/mnt/data"] = _st("dir", _device(0, 53))

        def tear_table(host: FakeLinuxHost) -> None:
            host.mountinfo = "24 22 0:52 / /mnt/data rw,relatime\n"  # no separator

        cases = (
            ("mount id changed", lambda h: setattr(
                h, "mountinfo", _BASE_MOUNTINFO.replace("24 22 0:52", "28 22 0:52")
            ), "mount changed"),
            ("device changed", change_device, "mount identity unknown"),
            ("torn table", tear_table, "mount identity unknown"),
            ("vanished mount", drop_mount, "mount identity unknown"),
        )
        for label, mutate, reason in cases:
            host = _uuid_host()
            scope = self._scope(host)
            mutate(host)
            with self.subTest(case=label):
                self._refused(self._verdict(host, scope), reason)

    def test_serial_changes_are_refused(self) -> None:
        cases = (
            ("changed uuid", _uuid_host(uuid=_OTHER_UUID), _UUID, True),
            ("vanished uuid", _uuid_host(), _UUID, True),
            ("no recorded serial", _uuid_host(), None, True),
            ("ascii case differs", _uuid_host(), _UUID.upper(), False),
        )
        for label, host, serial, refused in cases:
            scope = replace(self._scope(host), serial=serial)
            if label == "vanished uuid":
                host.links[platform.BY_UUID_DIR] = []
            with self.subTest(case=label):
                verdict = self._verdict(host, scope)
                if refused:
                    self._refused(verdict, _SERIAL_REASON)
                else:
                    self.assertTrue(verdict.allowed)

    def test_foreign_scope_is_refused_by_the_posix_gate(self) -> None:
        scope = platform.RootScope(
            "D:\\a", "D:\\", None, None, (), None, platform.PLATFORM_WINDOWS
        )
        check = FakeLinuxHost().profile().check_operation(scope, "/mnt/data/a.bin")
        self._refused(check, _SCOPE_REASON)


class PosixDenyListTest(unittest.TestCase):
    def test_windows_tables_are_a_prefix_of_posix(self) -> None:
        for table in (platform.deny_roots, platform.deny_components):
            windows = table(platform.PLATFORM_WINDOWS)
            with self.subTest(table=table.__name__):
                self.assertEqual(table(platform.PLATFORM_POSIX)[: len(windows)], windows)

    def test_windows_tables_match_the_frozen_baseline(self) -> None:
        surfaces = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))["surfaces"]
        for table, key in (
            (platform.deny_roots, "root_deny"),
            (platform.deny_components, "component_deny"),
        ):
            with self.subTest(table=table.__name__):
                self.assertEqual(
                    [list(entry) for entry in table(platform.PLATFORM_WINDOWS)],
                    surfaces[key],
                )

    def test_posix_adds_root_only_system_directories(self) -> None:
        roots = dict(platform.deny_roots(platform.PLATFORM_POSIX))
        components = {name for name, _label in platform.deny_components(platform.PLATFORM_POSIX)}
        for name in (
            "proc", "sys", "dev", "boot", "etc", "usr", "var", "run", "bin",
            "sbin", "lib", "lib32", "lib64", "libx32", "snap", "lost+found",
        ):
            with self.subTest(name=name):
                self.assertIn(name, roots)
        # dev/proc/sys are denied at the root only, never as a component.
        for name in ("dev", "proc", "sys"):
            with self.subTest(component=name):
                self.assertNotIn(name, components)

    def test_posix_adds_only_three_components(self) -> None:
        windows = set(platform.deny_components(platform.PLATFORM_WINDOWS))
        posix = set(platform.deny_components(platform.PLATFORM_POSIX))
        self.assertEqual(
            posix - windows,
            {
                ("lost+found", "filesystem lost+found"),
                (".trash-1000", "Trash directory"),
                (".gnupg", "GnuPG credentials"),
            },
        )

    def test_dev_proc_sys_are_root_only(self) -> None:
        components = {name for name, _label in platform.deny_components(platform.PLATFORM_POSIX)}
        for name in ("dev", "proc", "sys"):
            with self.subTest(name=name):
                self.assertNotIn(name, components)

    def test_unknown_kind_is_refused(self) -> None:
        for helper in (platform.deny_roots, platform.deny_components):
            with self.subTest(helper=helper.__name__):
                with self.assertRaises(platform.PlatformError):
                    helper("darwin")


class InjectionTest(unittest.TestCase):
    def test_linux_profile_never_touches_the_real_host(self) -> None:
        host = _uuid_host()
        profile = host.profile()
        scope = profile.begin_root("/mnt/data")
        guards = ("triage_platform.read_mountinfo", "builtins.open", "os.scandir",
                  "os.listdir", "os.stat", "os.lstat")
        with contextlib.ExitStack() as stack:
            for target in guards:
                stack.enter_context(
                    mock.patch(target, side_effect=AssertionError(target))
                )
            profile.volume_root("/mnt/data/a.bin")
            profile.volume_identity("/mnt/data/a.bin")
            profile.mount_available("/mnt/data/a.bin")
            profile.same_mount("/mnt/data/a.bin", "/mnt/data/b.bin")
            profile.check_entry(scope, "/mnt/data/a.bin", _st("reg", _device(0, 52)))
            profile.check_operation(scope, "/mnt/data/a.bin")
            profile.quarantine_placement("/mnt/data/a.bin")
            profile.is_mount_point("/mnt/data")
            profile.refresh_mounts()

    def test_every_read_is_the_injected_mountinfo(self) -> None:
        host = _uuid_host()
        profile = host.profile()
        profile.volume_identity("/mnt/data/a.bin")
        profile.quarantine_placement("/mnt/data/a.bin")
        self.assertTrue(host.read_paths)
        self.assertEqual(set(host.read_paths), {platform.MOUNTINFO_PATH})

    def test_device_links_come_from_the_injected_directories(self) -> None:
        host = _uuid_host()
        host.profile().volume_identity("/mnt/data/a.bin")
        self.assertEqual(
            set(host.dir_paths), {platform.BY_UUID_DIR, platform.BY_LABEL_DIR}
        )
        for path in host.stat_paths:
            self.assertTrue(
                path.startswith(platform.BY_UUID_DIR)
                or path.startswith(platform.BY_LABEL_DIR)
                or path.startswith("/mnt")
                or path == "/",
                path,
            )


class ForeignLivePinTest(unittest.TestCase):
    """A foreign pin may replay strings but never inspect the live filesystem."""

    foreign = "posix" if platform.platform_kind() == "windows" else "windows"

    def test_live_checks_refuse_a_foreign_pin(self) -> None:
        for check in (guardrails.is_protected_path, guardrails.is_safe_to_traverse):
            with self.subTest(check=check.__name__), self.assertRaises(
                platform.UnsupportedPlatform
            ) as caught:
                check("/mnt/data/x", platform_kind=self.foreign)
            self.assertEqual(str(caught.exception), _FOREIGN_REASON)

    def test_string_only_names_still_replay_a_foreign_pin(self) -> None:
        name = guardrails.is_protected_path_name
        etc = (True, "protected location: system configuration")
        self.assertEqual(name("/etc/hosts", platform_kind="posix"), etc)
        self.assertEqual(name("/mnt/data/x", platform_kind="posix"), (False, ""))


class ForeignExtraDenyTest(unittest.TestCase):
    """Drive and share identity survives foreign normalization and prefix matching."""

    denied = (True, "protected location: extra deny-list prefix")

    def _verdict(self, path: str, kind: str, **kwargs: object) -> tuple[bool, str]:
        return guardrails.is_protected_path_name(path, platform_kind=kind, **kwargs)

    def test_roots_never_merge_across_a_foreign_pin(self) -> None:
        vault = guardrails.GuardrailPolicy(platform_kind="windows", extra_deny=("D:\\Vault",))
        cases = (
            ("windows", {"extra_deny": ("D:\\Vault",)}, "D:\\Vault\\doc.txt", True),
            ("windows", {"extra_deny": ("D:\\Vault",)}, "C:\\Vault\\doc.txt", False),
            ("windows", {"extra_deny": ("D:\\Vault",)}, "d:\\vault\\x", True),
            ("windows", {"extra_deny": ("\\\\fileserver\\restricted",)}, "\\\\fileserver\\restricted\\a.txt", True),
            ("windows", {"extra_deny": ("\\\\fileserver\\restricted",)}, "\\\\other\\restricted\\a.txt", False),
            # A UNC server/share is case-insensitive, like every other component.
            ("windows", {"extra_deny": ("\\\\Server\\Vault",)}, "\\\\server\\vault\\x", True),
            ("windows", {"extra_deny": ("\\\\server\\vault",)}, "\\\\Server\\Vault\\x", True),
            ("windows", {"extra_deny": ("\\\\Server\\Vault",)}, "\\\\server\\Other\\x", False),
            ("windows", {"policy": vault}, "D:\\Vault\\doc.txt", True),  # policy pin
            ("posix", {"extra_deny": ("/srv/vault",)}, "/srv/vault/doc.txt", True),
            ("posix", {"extra_deny": ("/srv/vault",)}, "/tmp/srv/vault/doc.txt", False),
        )
        for kind, kwargs, path, denied in cases:
            other = "posix" if kind == "windows" else "windows"
            with self.subTest(path=path, kind=kind), mock.patch.object(
                platform, "platform_kind", return_value=other
            ):
                expected = self.denied if denied else (False, "")
                self.assertEqual(self._verdict(path, kind, **kwargs), expected)


if __name__ == "__main__":
    unittest.main()

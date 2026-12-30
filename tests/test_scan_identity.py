"""POSIX root bindings and filesystem-relative keys (Slice R1b).

Every test injects a synthetic mount table through ``LinuxAdapters``, so no
test reads the real ``/proc/self/mountinfo`` or touches a live path.  The
module is not wired into the scanner yet; these tests lock the contract R1c
and R3b consume.
"""

from __future__ import annotations

import ast
import json
import stat
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import triage_platform as platform
import triage_scan_identity as identity

_MODULE_SOURCE = Path(__file__).resolve().parent.parent / "triage_scan_identity.py"
_PLATFORM_SOURCE = Path(__file__).resolve().parent.parent / "triage_platform.py"

_UUID = "0f8e7c1a-2b3d-4c5e-8f90-1234567890ab"
_OTHER_UUID = "11111111-1111-1111-1111-111111111111"

#: ``/mnt/a`` and ``/mnt/a2`` are two bind mounts of the same ``/a`` root;
#: ``/mnt/d`` is the whole filesystem; ``/mnt/a3`` exposes ``/ab`` so component
#: prefixes can be told apart from nesting.
_MOUNTINFO = """\
22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw
30 22 0:52 / /mnt/d rw,relatime - ext4 /dev/sdb1 rw
31 22 0:52 /a /mnt/a rw,relatime - ext4 /dev/sdb1 rw
32 22 0:52 /b /mnt/b rw,relatime - ext4 /dev/sdb1 rw
33 22 0:53 / /mnt/x rw,relatime - ext4 /dev/sdc1 rw
34 33 0:54 / /mnt/x/inner rw,relatime - ext4 /dev/sdd1 rw
35 31 0:57 / /mnt/a/inner rw,relatime - ext4 /dev/sde1 rw
36 35 0:58 / /mnt/a/inner/deep rw,relatime - ext4 /dev/sdf1 rw
37 22 0:52 /a /mnt/a2 rw,relatime - ext4 /dev/sdb1 rw
38 22 0:52 /ab /mnt/a3 rw,relatime - ext4 /dev/sdb1 rw
39 22 0:59 /a /mnt/z rw,relatime - ext4 /dev/sdg1 rw
40 22 0:55 /srv/with\\040space /mnt/with\\040space rw,relatime - ext4 /dev/sdh1 rw
41 22 0:56 /srv/we\\134ird /mnt/we\\134ird rw,relatime - ext4 /dev/sdi1 rw
"""

#: A mount appears below the scanned root after the first read.
_NESTED_MOUNTINFO = _MOUNTINFO + (
    "42 30 0:60 / /mnt/d/nested rw,relatime - ext4 /dev/sdj1 rw\n"
)

#: A mount appears outside the scanned root after the first read.
_OUTSIDE_MOUNTINFO = _MOUNTINFO + (
    "43 33 0:61 / /mnt/x/other rw,relatime - ext4 /dev/sdk1 rw\n"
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
    """glibc ``makedev`` encoding, matching what ``st_dev`` carries."""

    return (
        ((major & 0xFFF) << 8)
        | (minor & 0xFF)
        | ((minor & ~0xFF) << 12)
        | ((major & ~0xFFF) << 32)
    )


_DEV = _device(0, 52)
_STATS = {
    "/": _st("dir", _device(8, 1)),
    "/mnt": _st("dir", _device(8, 1)),
    "/mnt/d": _st("dir", _DEV),
    "/mnt/a": _st("dir", _DEV),
    "/mnt/b": _st("dir", _DEV),
    "/mnt/x": _st("dir", _device(0, 53)),
    "/mnt/x/inner": _st("dir", _device(0, 54)),
    "/mnt/a/inner": _st("dir", _device(0, 57)),
    "/mnt/a/inner/deep": _st("dir", _device(0, 58)),
    "/mnt/a2": _st("dir", _DEV),
    "/mnt/a3": _st("dir", _DEV),
    "/mnt/z": _st("dir", _device(0, 59)),
    "/mnt/with space": _st("dir", _device(0, 55)),
    "/mnt/we\\ird": _st("dir", _device(0, 56)),
}


class FakeHost:
    """A recorded POSIX host: mount table, ``st_dev`` and one UUID link."""

    def __init__(self, mountinfo: str = _MOUNTINFO) -> None:
        self.mountinfo = mountinfo
        self.read_paths: list[str] = []

    def read_text(self, path: str, **_kwargs: object) -> str:
        self.read_paths.append(path)
        if path != platform.MOUNTINFO_PATH:
            raise AssertionError(f"unexpected read: {path}")
        return self.mountinfo

    def lstat(self, path: str) -> SimpleNamespace:
        try:
            return _STATS[path]
        except KeyError:
            raise FileNotFoundError(path) from None

    def stat(self, path: str) -> SimpleNamespace:
        if path == f"{platform.BY_UUID_DIR}/{_UUID}":
            return _st("blk", rdev=_DEV)
        raise FileNotFoundError(path)

    def scandir(self, directory: str) -> list[SimpleNamespace]:
        if directory != platform.BY_UUID_DIR:
            raise FileNotFoundError(directory)
        return [SimpleNamespace(name=_UUID)]

    def access(self, _path: str, _mode: int) -> bool:
        return False

    def adapters(self) -> platform.LinuxAdapters:
        return platform.LinuxAdapters(
            stat=self.stat,
            lstat=self.lstat,
            access=self.access,
            scandir=self.scandir,
            read_text=self.read_text,
            by_uuid_dir=platform.BY_UUID_DIR,
            by_label_dir=platform.BY_LABEL_DIR,
        )

    def profile(self) -> platform.LinuxProfile:
        return platform.LinuxProfile(self.adapters())


class FilesystemTableTest(unittest.TestCase):
    """Roadmap 3.1: each bind mount keeps its own filesystem-relative key."""

    def setUp(self) -> None:
        self.profile = FakeHost().profile()

    def test_each_bind_root_maps_the_documented_keys(self) -> None:
        cases = (
            ("/mnt/d", "/mnt/d/a/report.txt", "a/report.txt"),
            ("/mnt/a", "/mnt/a/report.txt", "a/report.txt"),
            ("/mnt/b", "/mnt/b/report.txt", "b/report.txt"),
        )
        for root, path, key in cases:
            with self.subTest(root=root):
                binding = identity.bind_root(self.profile, root)
                self.assertEqual(identity.filesystem_rel_key(binding, path), key)

    def test_filesystem_path_stays_absolute_inside_the_filesystem(self) -> None:
        binding = identity.bind_root(self.profile, "/mnt/a")
        self.assertEqual(
            identity.filesystem_path(binding, "/mnt/a/report.txt"), "/a/report.txt"
        )
        self.assertEqual(identity.filesystem_path(binding, "/mnt/a"), "/a")
        self.assertFalse(identity.filesystem_rel_key(binding, "/mnt/a").startswith("/"))

    def test_begin_root_carries_the_mounts_fs_root(self) -> None:
        scope = self.profile.begin_root("/mnt/a")
        self.assertEqual(scope.fs_root, "/a")
        self.assertEqual(identity.bind_root(self.profile, "/mnt/a").fs_root, "/a")

    def test_two_bind_mounts_of_one_file_share_one_key(self) -> None:
        first = identity.bind_root(self.profile, "/mnt/a")
        other = identity.bind_root(self.profile, "/mnt/d")
        self.assertEqual(first.scope.serial, other.scope.serial)
        self.assertEqual(
            identity.filesystem_rel_key(first, "/mnt/a/report.txt"),
            identity.filesystem_rel_key(other, "/mnt/d/a/report.txt"),
        )
        self.assertNotEqual(
            identity.filesystem_rel_key(first, "/mnt/a/report.txt"),
            identity.filesystem_rel_key(
                identity.bind_root(self.profile, "/mnt/b"), "/mnt/b/report.txt"
            ),
        )

    def test_a_mount_at_slash_keeps_the_whole_path(self) -> None:
        binding = identity.bind_root(self.profile, "/")
        self.assertEqual(binding.scope.mount_point, "/")
        self.assertEqual(binding.fs_root, "/")
        self.assertEqual(identity.filesystem_path(binding, "/home/x"), "/home/x")
        self.assertEqual(identity.filesystem_rel_key(binding, "/home/x"), "home/x")
        self.assertEqual(identity.filesystem_rel_key(binding, "/"), "")

    def test_a_mount_at_slash_drops_no_component(self) -> None:
        binding = identity.bind_root(self.profile, "/")
        self.assertNotEqual(
            identity.filesystem_rel_key(binding, "/a/x"),
            identity.filesystem_rel_key(binding, "/b/x"),
        )


class FsRootValidationTest(unittest.TestCase):
    """Roadmap 3.2: an unusable ``fs_root`` skips the root, never guesses."""

    def test_acceptable_roots_normalize(self) -> None:
        cases = (
            ("/", "/"),
            ("/a/b/", "/a/b"),
            ("//a//b", "/a/b"),
            ("/a/./b", "/a/b"),
        )
        for value, expected in cases:
            with self.subTest(value=value):
                self.assertEqual(identity.validate_fs_root(value), expected)

    def test_unusable_roots_are_refused(self) -> None:
        cases = (None, "", "a", "relative", "/a/../b", "/a//deleted", "/x\x00y", 5)
        for value in cases:
            with self.subTest(value=value), self.assertRaises(
                platform.MountIdentityUnknown
            ):
                identity.validate_fs_root(value)

    def test_bind_root_refuses_a_scope_without_fs_root(self) -> None:
        class Probe:
            def begin_root(self, root: str) -> platform.RootScope:
                return platform.RootScope(root, root, 1, 1, (), None, "posix")

        with self.assertRaises(platform.MountIdentityUnknown):
            identity.bind_root(Probe(), "/mnt/a")


class OutsidePathsTest(unittest.TestCase):
    """Roadmap 3.2: only whole-component nesting is inside a mount."""

    def setUp(self) -> None:
        self.profile = FakeHost().profile()

    def test_a_path_outside_the_mount_is_refused(self) -> None:
        binding = identity.bind_root(self.profile, "/mnt/d")
        for path in ("/mnt/dx/a", "/mnt", "/", "relative"):
            with self.subTest(path=path), self.assertRaises(
                platform.MountIdentityUnknown
            ):
                identity.filesystem_path(binding, path)

    def test_a_component_prefix_is_not_nesting(self) -> None:
        binding = identity.bind_root(self.profile, "/mnt/a")
        with self.assertRaises(platform.MountIdentityUnknown):
            identity.filesystem_path(binding, "/mnt/a2/report.txt")

    def test_a_nested_path_is_inside(self) -> None:
        binding = identity.bind_root(self.profile, "/mnt/a")
        self.assertEqual(
            identity.filesystem_path(binding, "/mnt/a/inner/x"), "/a/inner/x"
        )


class EscapedCharactersTest(unittest.TestCase):
    """Mountinfo octal escapes decode once and survive the key unchanged."""

    def test_escaped_names_keep_their_exact_key(self) -> None:
        profile = FakeHost().profile()
        space = identity.bind_root(profile, "/mnt/with space")
        self.assertEqual(space.fs_root, "/srv/with space")
        self.assertEqual(
            identity.filesystem_rel_key(space, "/mnt/with space/a b.txt"),
            "srv/with space/a b.txt",
        )
        odd = identity.bind_root(profile, "/mnt/we\\ird")
        self.assertEqual(odd.fs_root, "/srv/we\\ird")
        self.assertEqual(
            identity.filesystem_rel_key(odd, "/mnt/we\\ird/x"), "srv/we\\ird/x"
        )


class SelectRootsTest(unittest.TestCase):
    """Roadmap 3.2: only same-mount nesting is dropped, order is kept."""

    def setUp(self) -> None:
        self.profile = FakeHost().profile()

    def test_a_nested_root_on_one_mount_is_dropped(self) -> None:
        outer = identity.bind_root(self.profile, "/mnt/a")
        inner = identity.bind_root(self.profile, "/mnt/a/sub")
        self.assertEqual(inner.scope.mount_id, outer.scope.mount_id)
        self.assertEqual(
            identity.select_roots(
                {"/mnt/a/sub": inner, "/mnt/a": outer, "/mnt/b": None}
            ),
            ("/mnt/a", "/mnt/b"),
        )

    def test_nested_roots_on_different_mounts_are_both_kept(self) -> None:
        outer = identity.bind_root(self.profile, "/mnt/a")
        inner = identity.bind_root(self.profile, "/mnt/a/inner")
        self.assertNotEqual(inner.scope.mount_id, outer.scope.mount_id)
        self.assertEqual(
            identity.select_roots({"/mnt/a": outer, "/mnt/a/inner": inner}),
            ("/mnt/a", "/mnt/a/inner"),
        )

    def test_sibling_roots_are_kept(self) -> None:
        roots = {
            "/mnt/a": identity.bind_root(self.profile, "/mnt/a"),
            "/mnt/a3": identity.bind_root(self.profile, "/mnt/a3"),
        }
        self.assertEqual(identity.select_roots(roots), ("/mnt/a", "/mnt/a3"))

    def test_a_nested_root_under_an_unknown_root_is_kept(self) -> None:
        inner = identity.bind_root(self.profile, "/mnt/a/sub")
        self.assertEqual(
            identity.select_roots({"/mnt/a/sub": inner, "/mnt/a": None}),
            ("/mnt/a/sub", "/mnt/a"),
        )


class AliasRefusalTest(unittest.TestCase):
    """Roadmap 3.2: two roots never expose one filesystem path twice."""

    def setUp(self) -> None:
        self.profile = FakeHost().profile()

    def _bind(self, root: str) -> identity.RootBinding:
        return identity.bind_root(self.profile, root)

    def test_equal_filesystem_paths_on_one_device_are_refused(self) -> None:
        first = self._bind("/mnt/a")
        second = self._bind("/mnt/a2")
        self.assertEqual(
            identity.filesystem_path(first, "/mnt/a"),
            identity.filesystem_path(second, "/mnt/a2"),
        )
        with self.assertRaises(identity.AmbiguousMountRoots) as caught:
            identity.refuse_aliased_roots([first, second])
        message = str(caught.exception)
        self.assertIn("/mnt/a", message)
        self.assertIn("/mnt/a2", message)

    def test_nested_filesystem_paths_on_one_device_are_refused(self) -> None:
        with self.assertRaises(identity.AmbiguousMountRoots):
            identity.refuse_aliased_roots(
                [self._bind("/mnt/a"), self._bind("/mnt/a2/sub")]
            )

    def test_component_siblings_do_not_alias(self) -> None:
        identity.refuse_aliased_roots([self._bind("/mnt/a"), self._bind("/mnt/a3")])

    def test_different_devices_do_not_alias(self) -> None:
        identity.refuse_aliased_roots([self._bind("/mnt/a"), self._bind("/mnt/z")])

    def test_a_clean_set_passes(self) -> None:
        identity.refuse_aliased_roots([self._bind("/mnt/a"), self._bind("/mnt/b")])

    def test_the_refusal_message_is_redacted(self) -> None:
        def binding(root: str) -> identity.RootBinding:
            scope = platform.RootScope(root, root, 1, 1, (), "serial", "posix")
            return identity.RootBinding(scope, "/a", ())

        with self.assertRaises(identity.AmbiguousMountRoots) as caught:
            identity.refuse_aliased_roots(
                [binding("/mnt/api_key=secret-value"), binding("/mnt/api_key=secret")]
            )
        message = str(caught.exception)
        self.assertNotIn("secret-value", message)
        self.assertIn("api_key=", message)


class BindingEqualityTest(unittest.TestCase):
    """Roadmap 3.2/3.4: a remount that keeps identity is the same binding."""

    def setUp(self) -> None:
        self.profile = FakeHost().profile()

    def test_a_remount_with_a_new_mount_id_matches(self) -> None:
        first = identity.bind_root(self.profile, "/mnt/a")
        remounted = identity.RootBinding(
            replace(first.scope, mount_id=99), first.fs_root, first.nested_points
        )
        self.assertTrue(identity.same_binding(first, remounted))

    def test_the_serial_is_compared_case_insensitively(self) -> None:
        first = identity.bind_root(self.profile, "/mnt/a")
        upper = identity.RootBinding(
            replace(first.scope, serial=first.scope.serial.upper()),
            first.fs_root,
            first.nested_points,
        )
        self.assertTrue(identity.same_binding(first, upper))

    def test_each_binding_field_is_compared(self) -> None:
        first = identity.bind_root(self.profile, "/mnt/a")
        scopes = (
            replace(first.scope, mount_point="/mnt/a2"),
            replace(first.scope, device=3),
            replace(first.scope, serial=None),
        )
        for scope in scopes:
            with self.subTest(scope=scope):
                second = identity.RootBinding(
                    scope, first.fs_root, first.nested_points
                )
                self.assertFalse(identity.same_binding(first, second))
        self.assertFalse(
            identity.same_binding(
                first, identity.RootBinding(first.scope, "/other", first.nested_points)
            )
        )
        self.assertFalse(
            identity.same_binding(
                first, identity.RootBinding(first.scope, first.fs_root, ())
            )
        )

    def test_root_entry_fields_are_the_two_annotations(self) -> None:
        fields = identity.root_entry_fields(
            identity.bind_root(self.profile, "/mnt/a")
        )
        self.assertEqual(
            fields,
            {
                "fs_root": "/a",
                "nested_mounts": ["/mnt/a/inner", "/mnt/a/inner/deep"],
            },
        )
        self.assertIn("nested_mounts", json.dumps(fields))


class LiveNestedPointsTest(unittest.TestCase):
    """Roadmap 3.4: a fresh table read decides the mounts below one root."""

    def test_nested_mounts_below_the_root_are_returned(self) -> None:
        host = FakeHost()
        profile = host.profile()
        scope = profile.begin_root("/mnt/a")
        reads = len(host.read_paths)
        self.assertEqual(
            identity.live_nested_points(profile, scope, "/mnt/a"),
            frozenset({"/mnt/a/inner", "/mnt/a/inner/deep"}),
        )
        self.assertEqual(len(host.read_paths), reads + 1)

    def test_a_mount_outside_the_scan_root_changes_nothing(self) -> None:
        host = FakeHost(_OUTSIDE_MOUNTINFO)
        profile = host.profile()
        binding = identity.bind_root(profile, "/mnt/d")
        self.assertEqual(binding.nested_points, ())
        scope = profile.begin_root("/mnt/d")
        self.assertEqual(
            identity.live_nested_points(profile, scope, "/mnt/d"), frozenset()
        )

    def test_a_mount_appearing_below_the_root_is_observed(self) -> None:
        host = FakeHost()
        profile = host.profile()
        scope = profile.begin_root("/mnt/d")
        self.assertEqual(
            identity.live_nested_points(profile, scope, "/mnt/d"), frozenset()
        )
        host.mountinfo = _NESTED_MOUNTINFO
        self.assertEqual(
            identity.live_nested_points(profile, scope, "/mnt/d"),
            frozenset({"/mnt/d/nested"}),
        )

    def test_a_directory_on_another_mount_is_refused(self) -> None:
        host = FakeHost()
        profile = host.profile()
        scope = profile.begin_root("/mnt/d")
        with self.assertRaises(platform.MountIdentityUnknown):
            identity.live_nested_points(profile, scope, "/mnt/x")


class CoveringEntryTest(unittest.TestCase):
    """Roadmap 3.4: the deepest stored entry wins; untrusted input stays safe."""

    _ROOTS = json.dumps(
        [
            {"path": "/mnt/a", "fs_root": "/a", "nested_mounts": []},
            {"path": "/mnt/a/sub", "fs_root": "/a", "nested_mounts": []},
        ]
    )

    def test_the_deepest_covering_entry_wins(self) -> None:
        entry = identity.covering_entry(self._ROOTS, "/mnt/a/sub/x")
        self.assertIsNotNone(entry)
        self.assertEqual(entry["path"], "/mnt/a/sub")
        entry = identity.covering_entry(self._ROOTS, "/mnt/a/x")
        self.assertIsNotNone(entry)
        self.assertEqual(entry["path"], "/mnt/a")

    def test_no_cover_and_malformed_payloads_return_none(self) -> None:
        payloads = ("", "not json", "[1, 2]", "null", 5, None, '[{"path": 7}]')
        for payload in payloads:
            with self.subTest(payload=payload):
                self.assertIsNone(identity.covering_entry(payload, "/mnt/a/x"))
        self.assertIsNone(identity.covering_entry(self._ROOTS, "relative/x"))
        self.assertIsNone(identity.covering_entry(self._ROOTS, "/mnt/ab/x"))

    def test_deep_json_is_contained(self) -> None:
        self.assertIsNone(identity.covering_entry("[" * 20000, "/mnt/a/x"))

    def test_a_parsed_list_is_accepted(self) -> None:
        entry = identity.covering_entry(json.loads(self._ROOTS), "/mnt/a/x")
        self.assertIsNotNone(entry)
        self.assertEqual(entry["path"], "/mnt/a")

    def _root_entry(self, *, fs_root: str) -> dict[str, object]:
        return {
            "path": "/mnt/a",
            "volume_root": "/mnt/a",
            "drive_serial": _UUID,
            "fs_root": fs_root,
            "nested_mounts": [],
        }

    def test_conflicting_duplicate_roots_are_refused_in_either_order(self) -> None:
        entries = [self._root_entry(fs_root="/a"), self._root_entry(fs_root="/b")]
        for ordered in (entries, entries[::-1]):
            with self.subTest(first=ordered[0]["fs_root"]), self.assertRaises(
                identity.AmbiguousMountRoots
            ):
                identity.covering_entry(json.dumps(ordered), "/mnt/a/x")
            with self.assertRaises(identity.AmbiguousMountRoots):
                identity.historical_rel_key(json.dumps(ordered), "/mnt/a/x", "x")

    def test_identical_duplicate_roots_are_accepted_in_either_order(self) -> None:
        entries = [self._root_entry(fs_root="/a"), self._root_entry(fs_root="/a")]
        for ordered in (entries, entries[::-1]):
            with self.subTest(first=ordered[0]["fs_root"]):
                self.assertEqual(
                    identity.covering_entry(json.dumps(ordered), "/mnt/a/x"),
                    self._root_entry(fs_root="/a"),
                )

    def test_a_mixed_legacy_and_annotated_duplicate_is_refused(self) -> None:
        entries = [
            {"path": "/mnt/a", "volume_root": "/mnt/a"},
            self._root_entry(fs_root="/a"),
        ]
        for ordered in (entries, entries[::-1]):
            with self.subTest(first=sorted(ordered[0])), self.assertRaises(
                identity.AmbiguousMountRoots
            ):
                identity.covering_entry(json.dumps(ordered), "/mnt/a/x")


class HistoricalBindingMatchTest(unittest.TestCase):
    """Roadmap 3.4 rule 3: all four fields, compared below the deeper root."""

    def setUp(self) -> None:
        self.profile = FakeHost().profile()
        self.unit = identity.bind_root(self.profile, "/mnt/a")

    def _entry(self, **overrides: object) -> dict[str, object]:
        entry: dict[str, object] = {
            "path": "/mnt/a",
            "volume_root": "/mnt/a",
            "drive_serial": _UUID,
            "fs_root": "/a",
            "nested_mounts": ["/mnt/a/inner", "/mnt/a/inner/deep"],
        }
        entry.update(overrides)
        return entry

    def test_a_fully_annotated_entry_matches(self) -> None:
        self.assertTrue(identity.historical_binding_matches(self._entry(), self.unit))

    def test_the_serial_comparison_is_case_insensitive(self) -> None:
        self.assertTrue(
            identity.historical_binding_matches(
                self._entry(drive_serial=_UUID.upper()), self.unit
            )
        )

    def test_absent_malformed_or_different_fields_are_false(self) -> None:
        overrides = (
            {"volume_root": None},
            {"volume_root": "relative"},
            {"volume_root": "/mnt/b"},
            {"drive_serial": None},
            {"drive_serial": 7},
            {"drive_serial": _OTHER_UUID},
            {"fs_root": None},
            {"fs_root": "/b"},
            {"fs_root": "/a/../b"},
            {"fs_root": "/a//deleted"},
            {"nested_mounts": None},
            {"nested_mounts": "not-a-list"},
            {"nested_mounts": ["/mnt/a/inner/deep"]},
            {"nested_mounts": ["relative"]},
            {"nested_mounts": ["/outside/x"]},
            {"path": None},
        )
        for override in overrides:
            with self.subTest(override=override):
                self.assertFalse(
                    identity.historical_binding_matches(
                        self._entry(**override), self.unit
                    )
                )

    def test_each_absent_key_and_non_mapping_is_false(self) -> None:
        entry = self._entry()
        for key in ("volume_root", "drive_serial", "fs_root", "nested_mounts", "path"):
            with self.subTest(key=key):
                broken = dict(entry)
                del broken[key]
                self.assertFalse(identity.historical_binding_matches(broken, self.unit))
        self.assertFalse(identity.historical_binding_matches(None, self.unit))
        self.assertFalse(
            identity.historical_binding_matches(["not", "a", "map"], self.unit)
        )

    def test_a_root_without_a_serial_proves_nothing(self) -> None:
        binding = identity.bind_root(self.profile, "/mnt/x")
        self.assertIsNone(binding.scope.serial)
        entry = self._entry(
            path="/mnt/x", volume_root="/mnt/x", fs_root="/", nested_mounts=[]
        )
        self.assertFalse(identity.historical_binding_matches(entry, binding))

    def test_a_shallower_historical_root_matches(self) -> None:
        binding = identity.bind_root(self.profile, "/mnt/a/sub")
        self.assertEqual(binding.nested_points, ())
        entry = self._entry(path="/mnt/a", nested_mounts=["/mnt/a/inner"])
        self.assertTrue(identity.historical_binding_matches(entry, binding))

    def test_a_deeper_historical_root_matches(self) -> None:
        entry = self._entry(
            path="/mnt/a/inner", nested_mounts=["/mnt/a/inner/deep"]
        )
        self.assertTrue(identity.historical_binding_matches(entry, self.unit))

    def test_a_different_root_at_the_same_depth_is_false(self) -> None:
        binding = identity.bind_root(self.profile, "/mnt/a/sub")
        entry = self._entry(path="/mnt/a/x", nested_mounts=[])
        self.assertFalse(identity.historical_binding_matches(entry, binding))

    def test_an_unrelated_root_at_another_depth_is_false(self) -> None:
        cases = (
            ("/mnt/a/sub", "/mnt/a/inner/deep"),
            ("/mnt/a/y/z", "/mnt/a/x"),
        )
        for root, historical in cases:
            with self.subTest(root=root):
                binding = identity.bind_root(self.profile, root)
                entry = self._entry(path=historical, nested_mounts=[])
                self.assertFalse(
                    identity.historical_binding_matches(entry, binding)
                )


class HistoricalRelKeyTest(unittest.TestCase):
    """Roadmap 3.4: the only acceptable stored key for one row."""

    def _roots(self, entry: dict[str, object]) -> str:
        return json.dumps([entry])

    def test_a_run_without_a_binding_uses_the_plain_rel_path(self) -> None:
        self.assertEqual(identity.historical_rel_key("[]", "/mnt/a/x", "x"), "x")
        self.assertEqual(
            identity.historical_rel_key("not json", "/mnt/a/x", "x"), "x"
        )
        self.assertEqual(identity.historical_rel_key(None, "/mnt/a/x", "x"), "x")
        legacy = self._roots(
            {"path": "/mnt/a", "volume_root": "/mnt/a", "drive_serial": _UUID}
        )
        self.assertEqual(identity.historical_rel_key(legacy, "/mnt/a/x", "x"), "x")

    def test_an_annotated_run_yields_the_filesystem_key(self) -> None:
        cases = (
            ("/mnt/a", "/mnt/a", "/a", "/mnt/a/report.txt", "report.txt", "a/report.txt"),
            ("/mnt/d", "/mnt/d", "/", "/mnt/d/a/report.txt", "a/report.txt", "a/report.txt"),
            ("/mnt/d/sub", "/mnt/d", "/", "/mnt/d/sub/x.txt", "sub/x.txt", "sub/x.txt"),
            ("/mnt/a", "/mnt/a", "/", "/mnt/a/report.txt", "report.txt", "report.txt"),
        )
        for path, volume, fs_root, abs_path, rel, expected in cases:
            with self.subTest(path=path, fs_root=fs_root):
                roots = self._roots(
                    {
                        "path": path,
                        "volume_root": volume,
                        "drive_serial": _UUID,
                        "fs_root": fs_root,
                        "nested_mounts": [],
                    }
                )
                self.assertEqual(
                    identity.historical_rel_key(roots, abs_path, rel), expected
                )

    def test_a_root_volume_keeps_the_whole_path(self) -> None:
        entry = {
            "path": "/",
            "volume_root": "/",
            "drive_serial": _UUID,
            "fs_root": "/",
            "nested_mounts": [],
        }
        self.assertEqual(
            identity.historical_rel_key(self._roots(entry), "/home/x", "home/x"),
            "home/x",
        )

    def test_the_deepest_of_two_entries_wins(self) -> None:
        entries = [
            {"path": "/mnt/d", "volume_root": "/mnt/d", "fs_root": "/", "nested_mounts": []},
            {"path": "/mnt/d/sub", "volume_root": "/mnt/d", "fs_root": "/srv", "nested_mounts": []},
        ]
        for ordered in (entries, list(reversed(entries))):
            with self.subTest(first=ordered[0]["path"]):
                roots = json.dumps(ordered)
                self.assertEqual(
                    identity.historical_rel_key(roots, "/mnt/d/sub/x", "sub/x"),
                    "srv/sub/x",
                )

    def test_incomplete_or_contradictory_annotations_are_refused(self) -> None:
        base = {
            "path": "/mnt/a",
            "volume_root": "/mnt/a",
            "fs_root": "/a",
            "nested_mounts": [],
        }
        overrides = (
            {"fs_root": None},
            {"fs_root": "relative"},
            {"fs_root": "/a//deleted"},
            {"volume_root": None},
            {"volume_root": "relative"},
            {"nested_mounts": None},
            {"nested_mounts": ["relative"]},
            {"nested_mounts": ["/outside"]},
        )
        for override in overrides:
            with self.subTest(override=override):
                entry = dict(base)
                entry.update(override)
                with self.assertRaises(platform.MountIdentityUnknown):
                    identity.historical_rel_key(
                        self._roots(entry), "/mnt/a/x", "x"
                    )

    def test_either_key_alone_is_an_incomplete_annotation(self) -> None:
        cases = (
            {"path": "/mnt/a", "volume_root": "/mnt/a", "fs_root": "/a"},
            {"path": "/mnt/a", "volume_root": "/mnt/a", "nested_mounts": []},
        )
        for entry in cases:
            with self.subTest(entry=entry), self.assertRaises(
                platform.MountIdentityUnknown
            ):
                identity.historical_rel_key(
                    self._roots(entry), "/mnt/a/x", "x"
                )

    def test_a_path_outside_the_recorded_volume_root_is_refused(self) -> None:
        entry = {
            "path": "/mnt",
            "volume_root": "/mnt/a",
            "fs_root": "/a",
            "nested_mounts": [],
        }
        with self.assertRaises(platform.MountIdentityUnknown):
            identity.historical_rel_key(
                self._roots(entry), "/mnt/other/x", "other/x"
            )


class ModuleInvariantTest(unittest.TestCase):
    """Budget, stdlib-only and read-only invariants for the new module."""

    def _source(self) -> str:
        return _MODULE_SOURCE.read_text(encoding="utf-8")

    def test_the_new_module_stays_under_four_hundred_lines(self) -> None:
        self.assertLess(len(self._source().splitlines()), 400)

    def test_the_platform_module_stays_under_eight_hundred_lines(self) -> None:
        lines = len(_PLATFORM_SOURCE.read_text(encoding="utf-8").splitlines())
        self.assertLess(lines, 800)

    def test_root_scope_keeps_a_null_fs_root_by_default(self) -> None:
        scope = platform.RootScope(
            "C:\\a", "C:\\", None, None, (), "0000", "windows"
        )
        self.assertIsNone(scope.fs_root)
        self.assertEqual(
            platform.RootScope(
                "C:\\a", "C:\\", None, None, (), "0000", "windows", "/x"
            ).fs_root,
            "/x",
        )

    def test_the_new_module_imports_only_the_stdlib_and_platform_layer(self) -> None:
        allowed = {
            "__future__",
            "json",
            "collections",
            "dataclasses",
            "typing",
            "triage_platform",
            "triage_guardrails",
        }
        tree = ast.parse(self._source())
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertIn(alias.name.split(".")[0], allowed)
            elif isinstance(node, ast.ImportFrom):
                self.assertIn((node.module or "").split(".")[0], allowed)

    def test_the_new_module_performs_no_filesystem_or_database_call(self) -> None:
        banned = {"open", "scandir", "stat", "lstat", "listdir", "walk", "read_text"}
        tree = ast.parse(self._source())
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.assertNotIn(node.func.id, banned)

    def test_the_refusal_type_is_a_value_error(self) -> None:
        self.assertTrue(issubclass(identity.AmbiguousMountRoots, ValueError))


if __name__ == "__main__":
    unittest.main()

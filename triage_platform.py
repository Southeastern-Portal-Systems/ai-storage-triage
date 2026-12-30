"""Host filesystem semantics for the storage triage tool (roadmap §2.8).

Every host question - a volume root, a volume's identity, whether a mount is
still the one we validated, where quarantine may live - goes through this
module, so Windows stays bit-identical while POSIX gets a fail-closed profile.

* The platform is recorded, never guessed; ``platform_kind()`` only picks a
  default profile.
* POSIX fails closed with :class:`MountIdentityUnknown`: an unparseable
  mountinfo table, a ``st_dev``/``major:minor`` disagreement, a symlinked
  mount point, an ambiguous stack, a mount hidden under an overmounted
  ancestor, or a missing volume.
* Every mutation revalidates the scope: platform kind, mount id, ``st_dev``
  and the live filesystem UUID must all still agree.
* POSIX host calls go through :class:`LinuxAdapters` (no hidden ``/proc`` or
  ``/dev`` reads); the glibc device encoding ships here because
  ``os.major``/``os.minor`` are absent on Windows.
* Windows logic is delegated, never re-derived: the golden fixture from the
  pre-port tree must keep replaying byte-identically.

Stdlib only, no subprocess, no import-time ``ctypes``.
"""

from __future__ import annotations

import os
import posixpath
import stat
import sys
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Final, Iterable, Literal, Protocol, runtime_checkable

PlatformKind = Literal["windows", "posix"]

PLATFORM_WINDOWS: Final[str] = "windows"
PLATFORM_POSIX: Final[str] = "posix"

MOUNTINFO_PATH: Final[str] = "/proc/self/mountinfo"
BY_UUID_DIR: Final[str] = "/dev/disk/by-uuid"
BY_LABEL_DIR: Final[str] = "/dev/disk/by-label"
QUARANTINE_DIRECTORY: Final[str] = "_QUARANTINE"

#: The D1 refusal reason.  Exact string; callers surface it verbatim.
ROOT_MOUNT_REFUSAL: Final[str] = "filesystem root mount is not a quarantine target"

_IDENTITY_UNKNOWN: Final[str] = "mount identity unknown"
_OVERMOUNTED: Final[str] = "mount is hidden beneath an overmounted ancestor"
_SCOPE_MISMATCH: Final[str] = "scope platform mismatch"
_SERIAL_CHANGED: Final[str] = "mount serial changed or unknown"


# --- Errors -----------------------------------------------------------------


class PlatformError(ValueError):
    """A platform decision could not be made safely."""


class UnsupportedPlatform(PlatformError):
    """The host is neither Windows nor Linux."""


class MountIdentityUnknown(PlatformError):
    """A fail-closed probe failed; the caller must not touch the filesystem."""


# --- Frozen value types -----------------------------------------------------


@dataclass(frozen=True)
class VolumeIdentity:
    root: str
    serial: str | None
    label: str | None
    serial_kind: str | None = None


@dataclass(frozen=True)
class MountRecord:
    mount_id: int
    parent_id: int
    major: int
    minor: int
    fs_root: str
    mount_point: str
    options: str
    fs_type: str
    source: str


@dataclass(frozen=True)
class RootScope:
    root: str
    mount_point: str
    mount_id: int | None
    device: int | None
    nested_mounts: tuple[MountRecord, ...]
    serial: str | None
    kind: str
    fs_root: str | None = None


@dataclass(frozen=True)
class MountCheck:
    allowed: bool
    reason: str
    mount_point: str | None = None


@dataclass(frozen=True)
class QuarantinePlacement:
    mount_root: str
    quarantine_root: str
    serial: str | None
    reason: str

    def usable(self) -> bool:
        return not self.reason


@dataclass(frozen=True)
class LinuxAdapters:
    """Every POSIX host call the Linux profile is allowed to make."""

    stat: Callable[..., Any]
    lstat: Callable[..., Any]
    access: Callable[..., Any]
    scandir: Callable[..., Any]
    read_text: Callable[..., str]
    by_uuid_dir: str
    by_label_dir: str


# --- Device encoding and path identity --------------------------------------


def dev_major(device: int) -> int:
    """glibc ``major(3)`` encoding; ``os.major`` is absent on Windows."""

    return ((device >> 8) & 0xFFF) | ((device >> 32) & ~0xFFF)


def dev_minor(device: int) -> int:
    """glibc ``minor(3)`` encoding; ``os.minor`` is absent on Windows."""

    return (device & 0xFF) | ((device >> 12) & ~0xFF)


_ASCII_FOLD_TABLE = str.maketrans({code: code + 32 for code in range(65, 91)})


def ascii_fold(value: str) -> str:
    """Fold ASCII ``A-Z`` only - exactly what ``COLLATE NOCASE`` folds.

    ``os.path.normcase`` also folds Unicode and would widen Windows dedupe.
    """

    return value.translate(_ASCII_FOLD_TABLE)


def path_key(value: str | os.PathLike[str], *, kind: str = PLATFORM_WINDOWS) -> str:
    """Stored identity key for a path on ``kind``."""

    text = os.fspath(value)
    if kind == PLATFORM_POSIX:
        return text
    if kind != PLATFORM_WINDOWS:
        raise PlatformError(f"unsupported platform kind: {kind!r}")
    return ascii_fold(text)


def path_collation(kind: str) -> str:
    """SQLite collation that reproduces each platform's path identity."""

    if kind == PLATFORM_WINDOWS:
        return "NOCASE"
    if kind == PLATFORM_POSIX:
        return "BINARY"
    raise PlatformError(f"unsupported platform kind: {kind!r}")


# --- mountinfo --------------------------------------------------------------


def _decode_mount_field(value: str) -> str:
    """Decode the kernel's octal escapes (``\\040`` space, ``\\134`` backslash)."""

    if "\\" not in value:
        return value
    decoded: list[str] = []
    index = 0
    while index < len(value):
        if value[index] != "\\":
            decoded.append(value[index])
            index += 1
            continue
        chunk = value[index + 1 : index + 4]
        if len(chunk) != 3 or any(digit not in "01234567" for digit in chunk):
            raise MountIdentityUnknown(f"malformed octal escape in {value!r}")
        decoded.append(chr(int(chunk, 8)))
        index += 4
    return "".join(decoded)


def _parse_device_pair(value: str, number: int) -> tuple[int, int]:
    major_text, separator, minor_text = value.partition(":")
    if not separator or not major_text.isdigit() or not minor_text.isdigit():
        raise MountIdentityUnknown(f"malformed major:minor {value!r} on line {number}")
    return int(major_text), int(minor_text)


def parse_mountinfo(text: str) -> tuple[MountRecord, ...]:
    """Parse mountinfo completely; an empty table is refused, never trusted."""

    records: list[MountRecord] = []
    for number, line in enumerate(text.splitlines(), start=1):
        fields = line.split()
        if not fields:
            continue
        if len(fields) < 7 or not (fields[0].isdigit() and fields[1].isdigit()):
            raise MountIdentityUnknown(f"malformed mountinfo line {number}")
        if "-" not in fields[6:]:
            raise MountIdentityUnknown(f"missing '-' separator on line {number}")
        separator = fields.index("-", 6)
        if len(fields) < separator + 4:
            raise MountIdentityUnknown(f"incomplete mountinfo line {number}")
        major, minor = _parse_device_pair(fields[2], number)
        mount_point = _decode_mount_field(fields[4])
        if not mount_point.startswith("/"):
            raise MountIdentityUnknown(f"relative mount point on line {number}")
        records.append(
            MountRecord(
                int(fields[0]), int(fields[1]), major, minor,
                _decode_mount_field(fields[3]), mount_point.rstrip("/") or "/",
                fields[5], fields[separator + 1],
                _decode_mount_field(fields[separator + 2]),
            )
        )
    if not records:
        raise MountIdentityUnknown("mountinfo table is empty")
    return tuple(records)


def _normalize_posix(value: str | os.PathLike[str]) -> str:
    """Absolute, duplicate-slash-free, traversal-free POSIX path."""

    text = os.fspath(value)
    if not text.startswith("/"):
        raise MountIdentityUnknown(f"not an absolute POSIX path: {text!r}")
    parts = [part for part in text.split("/") if part and part != "."]
    if ".." in parts:
        raise MountIdentityUnknown(f"path must not contain '..': {text!r}")
    return "/" + "/".join(parts) if parts else "/"


def _depth(mount_point: str) -> int:
    return 0 if mount_point == "/" else len([p for p in mount_point.split("/") if p])


def _covers(mount_point: str, target: str) -> bool:
    if mount_point == "/":
        return True
    return target == mount_point or target.startswith(mount_point + "/")


def _is_below(candidate: str, mount_point: str) -> bool:
    return candidate != mount_point and _covers(mount_point, candidate)


def select_mount(
    mounts: Iterable[MountRecord], absolute_path: str
) -> MountRecord:
    """Return the mount that owns ``absolute_path`` (longest component prefix).

    Stacks resolve by ``mount_id``/``parent_id`` topology, never "highest id
    wins", and a leaf hidden under an overmounted ancestor is refused.
    """

    target = _normalize_posix(absolute_path)
    covering = [mount for mount in mounts if _covers(mount.mount_point, target)]
    if not covering:
        raise MountIdentityUnknown(f"no mount covers {target!r}")
    deepest = max(_depth(mount.mount_point) for mount in covering)
    candidates = [m for m in covering if _depth(m.mount_point) == deepest]
    point = candidates[0].mount_point
    identifiers = [mount.mount_id for mount in candidates]
    if len(set(identifiers)) != len(identifiers):
        raise MountIdentityUnknown(f"duplicate mount id at {point!r}")
    parents = {mount.parent_id for mount in candidates}
    leaves = [mount for mount in candidates if mount.mount_id not in parents]
    if len(leaves) != 1:
        raise MountIdentityUnknown(f"ambiguous stacked mounts at {point!r}")
    leaf = leaves[0]
    table = {mount.mount_id: mount for mount in covering}
    ancestors: set[int] = set()
    current = table.get(leaf.parent_id)
    while current is not None and current.mount_id not in ancestors:
        ancestors.add(current.mount_id)
        current = table.get(current.parent_id)
    for mount in covering:
        if _is_below(leaf.mount_point, mount.mount_point) and (
            mount.mount_id not in ancestors
        ):
            raise MountIdentityUnknown(_OVERMOUNTED)
    return leaf


def read_mountinfo(path: str = MOUNTINFO_PATH) -> tuple[MountRecord, ...]:
    """Read and parse a mountinfo file; tests use ``LinuxAdapters`` instead."""

    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError as error:
        raise MountIdentityUnknown(f"cannot read {path!r}: {error}") from error
    return parse_mountinfo(text)


# --- Deny lists -------------------------------------------------------------


@lru_cache(maxsize=1)
def _windows_deny_tables() -> tuple[tuple[tuple[str, str], ...], ...]:
    """Import the frozen Windows tables lazily (avoids an import cycle)."""

    import triage_guardrails as guardrails

    return guardrails._ROOT_DENY_DIRECTORIES, guardrails._COMPONENT_DENY


#: POSIX-only root directories.  ``dev`` / ``proc`` / ``sys`` are denied at the
#: root only: a user directory literally named ``dev`` is not a device tree.
_POSIX_ROOT_ONLY: tuple[tuple[str, str], ...] = (
    ("proc", "proc pseudo filesystem"),
    ("sys", "sysfs pseudo filesystem"),
    ("dev", "device files"),
    ("boot", "boot directory"),
    ("etc", "system configuration"),
    ("usr", "system programs"),
    ("var", "variable system data"),
    ("run", "runtime state"),
    ("bin", "system binaries"),
    ("sbin", "system binaries"),
    ("lib", "system libraries"),
    ("lib32", "system libraries"),
    ("lib64", "system libraries"),
    ("libx32", "system libraries"),
    ("snap", "snap packages"),
    ("lost+found", "filesystem lost+found"),
)

#: POSIX-only components, denied anywhere in the path.
_POSIX_COMPONENTS: tuple[tuple[str, str], ...] = (
    ("lost+found", "filesystem lost+found"),
    (".trash-1000", "Trash directory"),
    (".gnupg", "GnuPG credentials"),
)


def deny_roots(kind: str) -> tuple[tuple[str, str], ...]:
    """Root-level deny tuples for ``kind`` (Windows tables are authoritative)."""

    if kind == PLATFORM_WINDOWS:
        return _windows_deny_tables()[0]
    if kind == PLATFORM_POSIX:
        return _windows_deny_tables()[0] + _POSIX_ROOT_ONLY
    raise PlatformError(f"unsupported platform kind: {kind!r}")


def deny_components(kind: str) -> tuple[tuple[str, str], ...]:
    """Component deny tuples for ``kind`` (Windows tables are authoritative)."""

    if kind == PLATFORM_WINDOWS:
        return _windows_deny_tables()[1]
    if kind == PLATFORM_POSIX:
        return _windows_deny_tables()[1] + _POSIX_COMPONENTS
    raise PlatformError(f"unsupported platform kind: {kind!r}")


# --- Profile protocol -------------------------------------------------------


@runtime_checkable
class PlatformProfile(Protocol):
    """The whole host-filesystem surface a caller may use."""

    kind: str

    def volume_root(self, path: str | os.PathLike[str]) -> str: ...

    def volume_identity(self, path: str | os.PathLike[str]) -> VolumeIdentity: ...

    def mount_available(self, path: str | os.PathLike[str]) -> bool: ...

    def same_mount(self, first: str, second: str) -> bool: ...

    def begin_root(self, root: str) -> RootScope: ...

    def check_entry(
        self, scope: RootScope, path: str, stat_result: Any | None = None
    ) -> MountCheck: ...

    def check_operation(self, scope: RootScope, path: str) -> MountCheck: ...

    def quarantine_placement(
        self, root: str | os.PathLike[str]
    ) -> QuarantinePlacement: ...

    def root_key(self, path: str | os.PathLike[str]) -> str: ...

    def is_mount_point(self, path: str | os.PathLike[str]) -> bool: ...

    def refresh_mounts(self) -> tuple[MountRecord, ...]: ...

    def root_deny(self) -> tuple[tuple[str, str], ...]: ...

    def component_deny(self) -> tuple[tuple[str, str], ...]: ...

    def path_key(self, value: str | os.PathLike[str]) -> str: ...

    def path_collation(self) -> str: ...


# --- Windows profile: delegation only, so behaviour cannot drift ------------


@lru_cache(maxsize=1)
def _windows_modules() -> tuple[Any, Any, Any]:
    """Import the Windows seams lazily (they import this module in Slice 3)."""

    import triage_executor_fs as executor_fs
    import triage_executor_paths as executor_paths
    import triage_scanner as scanner

    return scanner, executor_paths, executor_fs


class WindowsProfile:
    """Windows behaviour, delegated to the pre-port implementations."""

    kind: Final[str] = PLATFORM_WINDOWS

    def volume_root(self, path: str | os.PathLike[str]) -> str:
        scanner, _paths, _fs = _windows_modules()
        return scanner._drive_root(os.path.abspath(os.fspath(path)))

    def volume_identity(self, path: str | os.PathLike[str]) -> VolumeIdentity:
        scanner, _paths, _fs = _windows_modules()
        identity = scanner.resolve_volume(path)
        return VolumeIdentity(
            root=identity.root, serial=identity.serial,
            label=identity.label,
            serial_kind="volume-serial" if identity.serial else None,
        )

    def mount_available(self, path: str | os.PathLike[str]) -> bool:
        _scanner, paths, _fs = _windows_modules()
        return bool(paths._drive_available(path))

    def same_mount(self, first: str, second: str) -> bool:
        _scanner, _paths, executor_fs = _windows_modules()
        return bool(executor_fs._same_device(first, second))

    def begin_root(self, root: str) -> RootScope:
        absolute = os.path.abspath(os.fspath(root))
        identity = self.volume_identity(absolute)
        return RootScope(
            absolute, identity.root, None, None, (), identity.serial,
            PLATFORM_WINDOWS,
        )

    def check_entry(
        self, scope: RootScope, path: str, stat_result: Any | None = None
    ) -> MountCheck:
        return self._scope_gate(scope)

    def check_operation(self, scope: RootScope, path: str) -> MountCheck:
        return self._scope_gate(scope)

    @staticmethod
    def _scope_gate(scope: RootScope) -> MountCheck:
        if scope.kind != PLATFORM_WINDOWS:
            return MountCheck(False, _SCOPE_MISMATCH)
        return MountCheck(True, "")

    def quarantine_placement(
        self, root: str | os.PathLike[str]
    ) -> QuarantinePlacement:
        identity = self.volume_identity(root)
        if identity.serial is None:
            return QuarantinePlacement(identity.root, "", None, _IDENTITY_UNKNOWN)
        quarantine_root = os.path.join(identity.root, QUARANTINE_DIRECTORY)
        return QuarantinePlacement(identity.root, quarantine_root, identity.serial, "")

    def root_key(self, path: str | os.PathLike[str]) -> str:
        return self.path_key(path)

    def is_mount_point(self, path: str | os.PathLike[str]) -> bool:
        absolute = os.path.abspath(os.fspath(path))
        return self.volume_root(absolute) == absolute

    def refresh_mounts(self) -> tuple[MountRecord, ...]:
        return ()

    def root_deny(self) -> tuple[tuple[str, str], ...]:
        return deny_roots(PLATFORM_WINDOWS)

    def component_deny(self) -> tuple[tuple[str, str], ...]:
        return deny_components(PLATFORM_WINDOWS)

    def path_key(self, value: str | os.PathLike[str]) -> str:
        return path_key(value, kind=PLATFORM_WINDOWS)

    def path_collation(self) -> str:
        return path_collation(PLATFORM_WINDOWS)


# --- Linux profile ----------------------------------------------------------

#: Filesystems that never hold user data.
_PSEUDO_FILESYSTEMS: Final[frozenset[str]] = frozenset(
    "proc sysfs devtmpfs devpts cgroup cgroup2 debugfs tracefs securityfs "
    "pstore bpf configfs fusectl mqueue hugetlbfs autofs nsfs rpc_pipefs".split()
)

#: Filesystems whose data lives on another host; ephemeral ones vanish on reboot.
_NETWORK_FILESYSTEMS: Final[frozenset[str]] = frozenset(
    {"nfs", "nfs4", "cifs", "smbfs", "fuse.sshfs", "9p", "virtiofs"}
)

_EPHEMERAL_FILESYSTEMS: Final[frozenset[str]] = frozenset(
    {"tmpfs", "overlay", "aufs", "ramfs"}
)


def default_linux_adapters() -> LinuxAdapters:
    """Real adapters.  Tests always inject a synthetic host instead."""

    return LinuxAdapters(
        stat=os.stat, lstat=os.lstat, access=os.access, scandir=os.scandir,
        read_text=lambda path, **_kwargs: Path(path).read_text(
            encoding="utf-8", errors="replace"
        ),
        by_uuid_dir=BY_UUID_DIR, by_label_dir=BY_LABEL_DIR,
    )


class LinuxProfile:
    """Fail-closed POSIX profile built from mountinfo plus ``st_dev``."""

    kind: Final[str] = PLATFORM_POSIX

    def __init__(self, adapters: LinuxAdapters | None = None) -> None:
        self._adapters = adapters if adapters is not None else default_linux_adapters()

    @property
    def adapters(self) -> LinuxAdapters:
        return self._adapters

    def _mounts(self) -> tuple[MountRecord, ...]:
        try:
            text = self._adapters.read_text(MOUNTINFO_PATH)
        except OSError as error:
            raise MountIdentityUnknown(f"cannot read {MOUNTINFO_PATH!r}") from error
        return parse_mountinfo(text)

    def _reject_symlink_chain(self, mount_point: str) -> None:
        """Refuse when any ancestor of the mount point is a symlink."""

        if mount_point == "/":
            return
        prefix = ""
        for part in [item for item in mount_point.split("/") if item]:
            prefix = f"{prefix}/{part}"
            try:
                info = self._adapters.lstat(prefix)
            except OSError as error:
                raise MountIdentityUnknown(f"cannot stat {prefix!r}") from error
            if stat.S_ISLNK(info.st_mode):
                raise MountIdentityUnknown(f"symlink in mount path: {prefix!r}")

    def _device_of(self, path: str) -> int:
        try:
            info = self._adapters.lstat(path)
        except OSError as error:
            raise MountIdentityUnknown(f"cannot stat {path!r}: {error}") from error
        if stat.S_ISLNK(info.st_mode):
            raise MountIdentityUnknown(f"symlink mount point: {path!r}")
        return int(info.st_dev)

    def _verify_mount(self, mount: MountRecord) -> int:
        device = self._device_of(mount.mount_point)
        if dev_major(device) != mount.major or dev_minor(device) != mount.minor:
            raise MountIdentityUnknown(f"st_dev mismatch on mount {mount.mount_id}")
        return device

    def _block_links(self, directory: str) -> list[tuple[str, Any]]:
        """Sorted ``(name, stat)`` for the block-device links in ``directory``."""

        try:
            scanned = self._adapters.scandir(directory)
            entries = sorted(scanned, key=lambda entry: getattr(entry, "name", ""))
        except OSError:
            return []
        links: list[tuple[str, Any]] = []
        for entry in entries:
            name = getattr(entry, "name", None)
            if not isinstance(name, str) or not name:
                continue
            try:
                info = self._adapters.stat(posixpath.join(directory, name))
            except OSError:
                continue
            if stat.S_ISBLK(info.st_mode):
                links.append((name, info))
        return links

    def _lookup_serial(self, device: int) -> tuple[str | None, str | None]:
        """Return ``(fs_uuid, label)``; ambiguous UUIDs fail closed to ``None``."""

        major, minor = dev_major(device), dev_minor(device)
        serial: str | None = None
        label: str | None = None
        for directory, is_uuid in (
            (self._adapters.by_uuid_dir, True),
            (self._adapters.by_label_dir, False),
        ):
            matches = [
                name
                for name, info in self._block_links(directory)
                if (dev_major(int(info.st_rdev)), dev_minor(int(info.st_rdev)))
                == (major, minor)
            ]
            if is_uuid:
                serial = matches[0].lower() if len(matches) == 1 else None
            elif matches and label is None:
                label = matches[0]
        return serial, label

    def volume_root(self, path: str | os.PathLike[str]) -> str:
        return select_mount(self._mounts(), os.fspath(path)).mount_point

    def volume_identity(self, path: str | os.PathLike[str]) -> VolumeIdentity:
        mount = select_mount(self._mounts(), os.fspath(path))
        self._reject_symlink_chain(mount.mount_point)
        device = self._verify_mount(mount)
        serial, label = self._lookup_serial(device)
        kind = "fs-uuid" if serial else None
        return VolumeIdentity(mount.mount_point, serial, label, kind)

    def mount_available(self, path: str | os.PathLike[str]) -> bool:
        try:
            mount = select_mount(self._mounts(), os.fspath(path))
            self._device_of(mount.mount_point)
        except (PlatformError, OSError, ValueError):
            return False
        return True

    def same_mount(self, first: str, second: str) -> bool:
        try:
            first_device = int(self._adapters.lstat(os.fspath(first)).st_dev)
            second_device = int(self._adapters.lstat(os.fspath(second)).st_dev)
        except OSError:
            return False
        return first_device == second_device

    def begin_root(self, root: str) -> RootScope:
        target = _normalize_posix(root)
        mounts = self._mounts()
        mount = select_mount(mounts, target)
        self._reject_symlink_chain(mount.mount_point)
        device = self._verify_mount(mount)
        nested = tuple(r for r in mounts if _is_below(r.mount_point, mount.mount_point))
        serial, _label = self._lookup_serial(device)
        return RootScope(
            target, mount.mount_point, mount.mount_id, device, nested, serial,
            PLATFORM_POSIX, mount.fs_root,
        )

    def check_entry(
        self, scope: RootScope, path: str, stat_result: Any | None = None
    ) -> MountCheck:
        if scope.kind != PLATFORM_POSIX:
            return MountCheck(False, _SCOPE_MISMATCH)
        if scope.device is None:  # a POSIX scope always pins a mount device
            return MountCheck(False, _IDENTITY_UNKNOWN, scope.mount_point)
        try:
            target = _normalize_posix(path)
        except MountIdentityUnknown:
            return MountCheck(False, "invalid path form", scope.mount_point)
        for nested in scope.nested_mounts:
            if target == nested.mount_point or target.startswith(
                nested.mount_point + "/"
            ):
                return MountCheck(False, "nested mount point", nested.mount_point)
        device = getattr(stat_result, "st_dev", None)
        if device is not None and int(device) != int(scope.device):
            return MountCheck(False, "device mismatch", scope.mount_point)
        return MountCheck(True, "")

    def check_operation(self, scope: RootScope, path: str) -> MountCheck:
        if scope.kind != PLATFORM_POSIX:
            return MountCheck(False, _SCOPE_MISMATCH)
        try:
            target = _normalize_posix(path)
            mount = select_mount(self._mounts(), target)
            device = self._device_of(mount.mount_point)
        except (PlatformError, OSError, ValueError):
            return MountCheck(False, _IDENTITY_UNKNOWN, scope.mount_point)
        if dev_major(device) != mount.major or dev_minor(device) != mount.minor:
            return MountCheck(False, _IDENTITY_UNKNOWN, mount.mount_point)
        if mount.mount_id != scope.mount_id or int(device) != int(scope.device or 0):
            return MountCheck(False, "mount changed", mount.mount_point)
        live, _label = self._lookup_serial(device)
        if not live or live.casefold() != (scope.serial or "").casefold():
            return MountCheck(False, _SERIAL_CHANGED, mount.mount_point)
        return MountCheck(True, "", mount.mount_point)

    def quarantine_placement(
        self, root: str | os.PathLike[str]
    ) -> QuarantinePlacement:
        try:
            mount = select_mount(self._mounts(), os.fspath(root))
            info = self._adapters.lstat(mount.mount_point)
            device = int(info.st_dev)
        except (PlatformError, OSError, ValueError):
            return QuarantinePlacement("", "", None, _IDENTITY_UNKNOWN)
        if dev_major(device) != mount.major or dev_minor(device) != mount.minor:
            return QuarantinePlacement(mount.mount_point, "", None, _IDENTITY_UNKNOWN)
        if mount.fs_type in _PSEUDO_FILESYSTEMS:
            return QuarantinePlacement(mount.mount_point, "", None, "pseudo filesystem")
        if mount.fs_type in _NETWORK_FILESYSTEMS:
            return QuarantinePlacement(mount.mount_point, "", None, "network filesystem")
        if mount.mount_point == "/":
            return QuarantinePlacement(mount.mount_point, "", None, ROOT_MOUNT_REFUSAL)
        try:
            writable = bool(self._adapters.access(mount.mount_point, os.W_OK))
        except OSError:
            writable = False
        if stat.S_ISLNK(info.st_mode) or not writable:
            return QuarantinePlacement(
                mount.mount_point, "", None, "mount point not writable"
            )
        if mount.fs_type in _EPHEMERAL_FILESYSTEMS:
            return QuarantinePlacement(
                mount.mount_point, "", None, "ephemeral filesystem"
            )
        serial, _label = self._lookup_serial(device)
        quarantine_root = posixpath.join(mount.mount_point, QUARANTINE_DIRECTORY)
        return QuarantinePlacement(mount.mount_point, quarantine_root, serial, "")

    def root_key(self, path: str | os.PathLike[str]) -> str:
        return self.path_key(path)

    def is_mount_point(self, path: str | os.PathLike[str]) -> bool:
        target = _normalize_posix(os.fspath(path))
        return any(mount.mount_point == target for mount in self._mounts())

    def refresh_mounts(self) -> tuple[MountRecord, ...]:
        return self._mounts()

    def root_deny(self) -> tuple[tuple[str, str], ...]:
        return deny_roots(PLATFORM_POSIX)

    def component_deny(self) -> tuple[tuple[str, str], ...]:
        return deny_components(PLATFORM_POSIX)

    def path_key(self, value: str | os.PathLike[str]) -> str:
        return path_key(value, kind=PLATFORM_POSIX)

    def path_collation(self) -> str:
        return path_collation(PLATFORM_POSIX)


# --- Factories --------------------------------------------------------------


def platform_kind() -> PlatformKind:
    """The host's platform kind, or :class:`UnsupportedPlatform`."""

    if sys.platform.startswith("linux"):
        return PLATFORM_POSIX
    if os.name == "nt":
        return PLATFORM_WINDOWS
    raise UnsupportedPlatform(f"unsupported host platform: {sys.platform!r}")


def get_profile(
    kind: str | None = None, *, adapters: LinuxAdapters | None = None
) -> PlatformProfile:
    """Return the profile for ``kind`` (default: the host's)."""

    resolved = platform_kind() if kind is None else kind
    if resolved == PLATFORM_WINDOWS:
        return WindowsProfile()
    if resolved == PLATFORM_POSIX:
        return LinuxProfile(adapters)
    raise UnsupportedPlatform(f"unsupported platform kind: {resolved!r}")

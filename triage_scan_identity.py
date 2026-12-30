"""POSIX root bindings and filesystem-relative identity keys (roadmap 2.3.2).

A binding pins one scan root to the mount that owns it, validates that mount's
``fs_root`` and records the nested mount points strictly below the root.  From
it the identity key of any path below the mount is ``fs_root`` joined with the
mount-relative path, without a leading ``/``: two bind mounts of one filesystem
give one file one key, while ``/a`` and ``/ab`` never share one.

Every helper is pure string or mount-table work: nothing opens, stats or walks a
user path, stored ``roots_json`` stays untrusted, and R1c/R1d do the wiring.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

import triage_platform as platform

__all__ = [
    "AmbiguousMountRoots",
    "RootBinding",
    "bind_root",
    "covering_entry",
    "filesystem_path",
    "filesystem_rel_key",
    "historical_binding_matches",
    "historical_rel_key",
    "live_nested_points",
    "refuse_aliased_roots",
    "root_entry_fields",
    "same_binding",
    "select_roots",
    "validate_fs_root",
]

#: A mount root ending this way belongs to a filesystem the kernel has lost.
_DELETED_SUFFIX = "//deleted"


class AmbiguousMountRoots(ValueError):
    """Two requested roots expose filesystem paths that overlap."""


@dataclass(frozen=True)
class RootBinding:
    """One scan root pinned to one mount and one validated ``fs_root``."""

    scope: platform.RootScope
    fs_root: str
    nested_points: tuple[str, ...]


# --- Pure path helpers ------------------------------------------------------


def _absolute(value: object, *, what: str = "path") -> str:
    """An absolute, duplicate-slash-free, traversal-free POSIX path."""

    if not isinstance(value, str) or not value.startswith("/"):
        raise platform.MountIdentityUnknown(f"{what} is not absolute")
    if "\x00" in value:
        raise platform.MountIdentityUnknown(f"{what} contains a NUL byte")
    parts = [part for part in value.split("/") if part and part != "."]
    if ".." in parts:
        raise platform.MountIdentityUnknown(f"{what} must not contain '..'")
    return "/" + "/".join(parts) if parts else "/"


def validate_fs_root(value: str | None) -> str:
    """Return the validated ``fs_root`` a binding may use, else refuse.

    A missing, relative, traversal or ``//deleted`` root means the mount is
    unknown, so the caller skips it without reconciling (roadmap 3.2).
    """

    if isinstance(value, str) and value.endswith(_DELETED_SUFFIX):
        raise platform.MountIdentityUnknown("fs_root ends with //deleted")
    return _absolute(value, what="fs_root")


def _depth(value: str) -> int:
    return 0 if value == "/" else len([part for part in value.split("/") if part])


def _covers(parent: str, child: str) -> bool:
    """True when ``child`` is ``parent`` or strictly below it, by component."""

    return parent == "/" or child == parent or child.startswith(parent + "/")


def _is_below(child: str, parent: str) -> bool:
    return child != parent and _covers(parent, child)


def _join_fs(fs_root: str, relative: str) -> str:
    """``fs_root`` joined with a mount-relative path, as an absolute path."""

    prefix = fs_root.rstrip("/")
    if not relative:
        return prefix or "/"
    return f"{prefix}/{relative}" if prefix else "/" + relative


def _relative_below(path: str, root: str) -> str:
    """The part of ``path`` below ``root``, by component; ``""`` when equal."""

    if path == root:
        return ""
    return path[1:] if root == "/" else path[len(root) + 1 :]


def _mount_relative(binding: RootBinding, path: str) -> str:
    """The path below ``scope.mount_point``; outside the mount is refused."""

    target = _absolute(path)
    mount_point = binding.scope.mount_point
    if not _covers(mount_point, target):
        raise platform.MountIdentityUnknown("path is outside the mount point")
    return _relative_below(target, mount_point)


def filesystem_path(binding: RootBinding, path: str) -> str:
    """Absolute path of ``path`` inside the filesystem the mount exposes."""

    return _join_fs(binding.fs_root, _mount_relative(binding, path))


def filesystem_rel_key(binding: RootBinding, path: str) -> str:
    """The stored ``rel_path_key`` of ``path``: its filesystem path, no ``/``."""

    return filesystem_path(binding, path)[1:]


# --- Binding one root -------------------------------------------------------


def bind_root(profile: platform.PlatformProfile, root: str) -> RootBinding:
    """Pin ``root`` to the mount ``profile`` reports and validate the binding."""

    scope = profile.begin_root(root)
    fs_root = validate_fs_root(scope.fs_root)
    points = {
        mount.mount_point
        for mount in scope.nested_mounts
        if _is_below(mount.mount_point, scope.root)
    }
    return RootBinding(scope, fs_root, tuple(sorted(points)))


def select_roots(
    bindings: Mapping[str, RootBinding | None],
) -> tuple[str, ...]:
    """The roots to scan: input order, minus roots nested in a sibling mount.

    Unknown (``None``) bindings stay for the skip count, and a root nested in
    another *mount* is kept because only shared mounts alias one path.
    """

    items = list(bindings.items())
    selected: list[str] = []
    for root, binding in items:
        if binding is not None and any(
            other is not None
            and other.scope.mount_id == binding.scope.mount_id
            and _is_below(binding.scope.root, other.scope.root)
            for other_root, other in items
            if other_root != root
        ):
            continue
        selected.append(root)
    return tuple(selected)


def refuse_aliased_roots(bindings: Iterable[RootBinding]) -> None:
    """Refuse two roots on one device whose filesystem paths overlap."""

    items = list(bindings)
    for index, first in enumerate(items):
        first_path = filesystem_path(first, first.scope.root)
        for second in items[index + 1 :]:
            if first.scope.device is None or first.scope.device != second.scope.device:
                continue
            second_path = filesystem_path(second, second.scope.root)
            if _covers(first_path, second_path) or _covers(second_path, first_path):
                raise AmbiguousMountRoots(
                    "roots alias one filesystem path: "
                    f"{_redact(first.scope.root)} and {_redact(second.scope.root)}"
                )


def _redact(value: str) -> str:
    # Local import: ``triage_guardrails`` imports ``triage_platform`` at load
    # time, so a module-level import here would close a cycle.
    from triage_guardrails import redact_text

    return redact_text(value)


def root_entry_fields(binding: RootBinding) -> dict[str, Any]:
    """The ``roots_json`` annotation this binding records (roadmap 3.4)."""

    return {"fs_root": binding.fs_root, "nested_mounts": list(binding.nested_points)}


def _same_serial(first: str | None, second: str | None) -> bool:
    if first is None or second is None:
        return first is None and second is None
    return first.casefold() == second.casefold()


def same_binding(first: RootBinding, second: RootBinding) -> bool:
    """Whether a remount left the identity unchanged; ``mount_id`` is ignored."""

    return (
        first.scope.mount_point == second.scope.mount_point
        and first.scope.device == second.scope.device
        and _same_serial(first.scope.serial, second.scope.serial)
        and first.fs_root == second.fs_root
        and first.nested_points == second.nested_points
    )


def live_nested_points(
    profile: platform.PlatformProfile,
    scope: platform.RootScope,
    directory: str,
) -> frozenset[str]:
    """Mount points strictly below ``directory`` from one fresh mount-table read.

    Refuses when ``directory`` no longer resolves to the scope's mount, so a
    mount that appeared above it cannot be mistaken for a nested one.
    """

    target = _absolute(directory)
    mounts = profile.refresh_mounts()
    live = platform.select_mount(mounts, target)
    if live.mount_id != scope.mount_id:
        raise platform.MountIdentityUnknown("mount changed beneath the scan root")
    return frozenset(
        mount.mount_point for mount in mounts if _is_below(mount.mount_point, target)
    )


# --- Reading a stored binding (untrusted input) -----------------------------


def _entries(roots_json: object) -> tuple[Mapping[str, Any], ...] | None:
    """The stored entry mappings, or ``None`` when the payload is unusable."""

    payload = roots_json
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except (TypeError, ValueError, RecursionError):
            return None
    payload = [payload] if isinstance(payload, Mapping) else payload
    if not isinstance(payload, (list, tuple)):
        return None
    return tuple(entry for entry in payload if isinstance(entry, Mapping))


def _annotation(entry: Mapping[str, Any]) -> dict[str, Any]:
    """Every identity field an entry records; a legacy entry omits the rest."""

    keys = ("volume_root", "drive_serial", "fs_root", "nested_mounts")
    return {key: entry[key] for key in keys if key in entry}


def covering_entry(roots_json: object, abs_path: str) -> Mapping[str, Any] | None:
    """The deepest stored entry covering ``abs_path``; malformed is ``None``.

    Two entries for one root path must record one binding; a disagreement
    raises :class:`AmbiguousMountRoots` rather than letting order pick a key.
    """

    try:
        target = _absolute(abs_path)
    except platform.MountIdentityUnknown:
        return None
    entries = _entries(roots_json)
    if entries is None:
        return None
    best: Mapping[str, Any] | None = None
    best_depth = -1
    seen: dict[str, Mapping[str, Any]] = {}
    for entry in entries:
        try:
            root = _absolute(entry.get("path"))
        except platform.MountIdentityUnknown:
            continue
        if not _covers(root, target):
            continue
        prior = seen.setdefault(root, entry)
        if _annotation(prior) != _annotation(entry):
            raise AmbiguousMountRoots(
                f"stored roots disagree on the binding for {_redact(root)}"
            )
        depth = _depth(root)
        if depth > best_depth:
            best, best_depth = prior, depth
    return best


def _stored_nested_points(
    entry: Mapping[str, Any], volume_root: str
) -> tuple[str, ...] | None:
    """The stored ``nested_mounts``, normalized, or ``None`` when malformed."""

    stored = entry.get("nested_mounts")
    if not isinstance(stored, (list, tuple)):
        return None
    points: list[str] = []
    for item in stored:
        try:
            point = _absolute(item)
        except platform.MountIdentityUnknown:
            return None
        if not _is_below(point, volume_root):
            return None
        points.append(point)
    return tuple(sorted(set(points)))


def historical_binding_matches(
    entry: Mapping[str, Any] | None, binding: RootBinding
) -> bool:
    """Whether a stored entry proves the current binding (roadmap 3.4 rule 3).

    A root unrelated to the current one never proves it, and ``nested_mounts``
    is compared only below the deeper of the two nested root paths.
    """

    if not isinstance(entry, Mapping):
        return False
    volume_root = entry.get("volume_root")
    serial = entry.get("drive_serial")
    fs_root = entry.get("fs_root")
    if not isinstance(volume_root, str) or not volume_root:
        return False
    if not isinstance(serial, str) or not serial:
        return False
    if not isinstance(fs_root, str):
        return False
    try:
        stored_volume = _absolute(volume_root)
        stored_fs_root = validate_fs_root(fs_root)
        entry_root = _absolute(entry.get("path"))
    except platform.MountIdentityUnknown:
        return False
    stored_points = _stored_nested_points(entry, stored_volume)
    if stored_points is None:
        return False
    if stored_volume != binding.scope.mount_point:
        return False
    if not _same_serial(serial, binding.scope.serial):
        return False
    if stored_fs_root != binding.fs_root:
        return False
    current_root = binding.scope.root
    if not (_covers(entry_root, current_root) or _covers(current_root, entry_root)):
        return False
    deeper = entry_root if _depth(entry_root) > _depth(current_root) else current_root
    stored_below = tuple(point for point in stored_points if _is_below(point, deeper))
    current_below = tuple(
        point for point in binding.nested_points if _is_below(point, deeper)
    )
    return stored_below == current_below


def historical_rel_key(roots_json: object, abs_path: str, rel_path: str) -> str:
    """The only acceptable stored ``rel_path_key`` for one POSIX row.

    A run that recorded neither ``fs_root`` nor ``nested_mounts`` wrote the
    plain ``rel_path``; a run that recorded either one must yield to the
    prefixed key, and an incomplete or contradictory annotation is refused.
    """

    entry = covering_entry(roots_json, abs_path)
    if entry is None:
        return rel_path
    if "fs_root" not in entry and "nested_mounts" not in entry:
        return rel_path
    try:
        volume_root = _absolute(entry.get("volume_root"), what="volume_root")
        fs_root = validate_fs_root(entry.get("fs_root"))
        target = _absolute(abs_path)
    except platform.MountIdentityUnknown as error:
        raise platform.MountIdentityUnknown(
            "recorded root binding is malformed"
        ) from error
    if _stored_nested_points(entry, volume_root) is None:
        raise platform.MountIdentityUnknown("recorded nested mounts are malformed")
    if not _covers(volume_root, target):
        raise platform.MountIdentityUnknown("path is outside the recorded volume root")
    relative = _relative_below(target, volume_root)
    return _join_fs(fs_root, relative)[1:]

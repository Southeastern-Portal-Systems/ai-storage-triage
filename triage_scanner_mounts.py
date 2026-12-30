"""Root identity, mount-table gating and chunk bookkeeping for the scanner.

Every helper here answers one of three questions for :mod:`triage_scanner`: *is
this still the same filesystem?* (R1c rules 1-8), *did this chunk commit
atomically?*, and *does a stored binding still prove this row?* (R1d, roadmap
3.3/3.4).  The scanner owns the walk and the database; this module owns the rules
that decide whether a root may be walked at all and whether a recorded identity
may be trusted.

The helpers that need the walk's own state take the scanner as an explicit
collaborator - ``scanner.profile``, ``scanner.volume_resolver``,
``scanner.connection``, ``scanner._persist_state`` - so this module keeps no state
and never imports :mod:`triage_scanner`, which would be circular.  The public
names (``ScanResumeError``, ``VolumeIdentity``) are re-exported there, so
``triage_scanner.ScanResumeError`` still resolves to the same class object.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Iterable
from dataclasses import dataclass
from dataclasses import fields as dataclass_fields
from typing import TYPE_CHECKING, Any

import triage_guardrails as guardrails
import triage_identity as content_identity
import triage_platform
import triage_scan_identity as scan_identity
import triage_schema_v5
from triage_schema import utc_now_iso

if TYPE_CHECKING:
    from triage_scanner import ScanStats, _RunState

logger = logging.getLogger(__name__)


class ScanResumeError(ValueError):
    """Raised when a resumable scan checkpoint no longer matches mounted drives."""


@dataclass(frozen=True)
class VolumeIdentity:
    """Identity of the volume that contains a scan root."""

    root: str
    serial: str | None
    label: str | None


#: Stand-in for a root whose volume the resolver could not read.  Nothing is
#: scanned under such a root, so only its stored entry stays empty of identity.
_NO_VOLUME = VolumeIdentity(root="", serial=None, label=None)


def _normalized_serial(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text.casefold() if text else None


def _is_within(path_norm: str, root_norm: str) -> bool:
    root_norm = root_norm.rstrip("\\/")
    if path_norm == root_norm:
        return True
    return path_norm.startswith(root_norm + os.sep)


def _dedupe_roots(roots: Iterable[str]) -> tuple[str, ...]:
    """Drop duplicate roots and roots nested inside another requested root."""

    candidates = sorted(
        ((os.path.normcase(os.path.abspath(root)), os.path.abspath(root)) for root in roots),
        key=lambda item: (len(item[0]), item[0]),
    )
    kept: list[tuple[str, str]] = []
    for normalized, original in candidates:
        if any(_is_within(normalized, existing) for existing, _ in kept):
            continue
        kept.append((normalized, original))
    return tuple(original for _normalized, original in kept)


#: ``ScanStats`` fields that are not counters and so survive a dropped chunk.
_NON_COUNTER_FIELDS = frozenset({"run_id", "roots", "status", "platform"})


def _snapshot_counters(stats: ScanStats) -> dict[str, int]:
    """Every counter of ``stats``, so a dropped chunk can restore them.

    The field list is read from the instance rather than the class, so this
    module never imports :mod:`triage_scanner` at run time (that import would be
    circular).  The set and order are the dataclass's own declaration order.
    """

    return {
        item.name: int(getattr(stats, item.name))
        for item in dataclass_fields(stats)
        if item.name not in _NON_COUNTER_FIELDS
    }


def _restore_counters(stats: ScanStats, counters: dict[str, int]) -> None:
    for name, value in counters.items():
        setattr(stats, name, value)


def _binding_entry_fields(binding: scan_identity.RootBinding) -> dict[str, Any]:
    """The stored ``roots_json`` fields of one proven binding (R1c rule 3).

    The identity module owns ``fs_root`` and ``nested_mounts``; the device pair is
    added here because a replaced filesystem can keep both of those *and* the
    serial (two ext4 roots both report ``fs_root`` ``/`` and may have no UUID), so
    without the device a resume could mix two filesystems mounted at one path.
    ``st_dev`` is the mount's ``major:minor``.  The kernel allocates those numbers
    at boot, so they can be renumbered across a reboot and a released number can be
    reused by another device: the pair is a best-effort extra check that refuses a
    mismatch, never a durable filesystem identity.
    """

    device = binding.scope.device
    entry = scan_identity.root_entry_fields(binding)
    entry["device"] = (
        None
        if device is None
        else [
            triage_platform.dev_major(int(device)),
            triage_platform.dev_minor(int(device)),
        ]
    )
    return entry


def _stored_device_matches(entry: Any, binding: scan_identity.RootBinding) -> bool:
    """Whether a stored entry records the current binding's device.

    A missing, malformed, boolean or non-integer pair is refused, and so is a
    binding whose own device is unknown: an unproven device can never be matched.
    """

    device = binding.scope.device
    stored = entry.get("device") if isinstance(entry, dict) else None
    if device is None or not isinstance(stored, (list, tuple)) or len(stored) != 2:
        return False
    if any(isinstance(part, bool) or not isinstance(part, int) for part in stored):
        return False
    return tuple(stored) == (
        triage_platform.dev_major(int(device)),
        triage_platform.dev_minor(int(device)),
    )


def _root_entry(
    scanner,
    root: str,
    volume: VolumeIdentity,
    binding: scan_identity.RootBinding | None = None,
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "path": root,
        "volume_root": volume.root,
        "drive_serial": volume.serial,
        "drive_label": volume.label,
        "platform": scanner.platform_kind,
    }
    # POSIX entries record the binding's fs_root, nested mounts and device; an
    # unknown root records none of them (R1c rule 3).  Windows keeps today's
    # keys.
    if scanner._mount_gate_enabled() and binding is not None:
        entry.update(_binding_entry_fields(binding))
    return entry


def _start_binding(
    scanner, root: str, volume: VolumeIdentity
) -> scan_identity.RootBinding | None:
    """Bind one POSIX root, or ``None`` when its identity is unknown.

    The resolver supplies only the label: a mount point or serial that
    disagrees with the binding makes the root unknown (R1c rule 2).
    """

    try:
        binding = scan_identity.bind_root(scanner.profile, root)
    except triage_platform.MountIdentityUnknown:
        return None
    if _normalized_serial(volume.serial) != _normalized_serial(
        binding.scope.serial
    ):
        return None
    if os.path.normpath(str(volume.root)) != os.path.normpath(
        binding.scope.mount_point
    ):
        return None
    return binding


def _binding_volume(
    binding: scan_identity.RootBinding | None,
    volume: VolumeIdentity,
) -> VolumeIdentity:
    """The volume a POSIX record uses: the binding's identity, the label only."""

    if binding is None:
        return volume
    return VolumeIdentity(
        root=binding.scope.mount_point,
        serial=binding.scope.serial,
        label=volume.label,
    )


def _safe_volume(scanner, root: str) -> VolumeIdentity | None:
    """Resolve one root's volume; ``None`` when its identity is unknown.

    One unreadable mount must never abort a scan that has other roots: the
    caller records the root as unknown and counts it in ``skipped_mount``
    (R1c rule 1).  The shipped Linux resolver raises for a mount it cannot
    prove, and a Windows probe only fails with an ``OSError``.
    """

    try:
        return scanner.volume_resolver(root)
    except (triage_platform.PlatformError, OSError) as error:
        logger.warning(
            "scan root volume identity is unknown: %s: %s",
            guardrails.redact_text(str(root)),
            guardrails.redact_text(str(error)),
        )
        return None


def _prepare_roots(
    scanner, roots: Iterable[str | os.PathLike[str]]
) -> tuple[
    tuple[str, ...],
    tuple[scan_identity.RootBinding | None, ...],
    dict[str, VolumeIdentity] | None,
]:
    """Bind every requested root, then select and refuse aliased ones.

    On POSIX the binding happens before any resume lookup, an unknown root is
    kept so it is counted as skipped, and two selected roots whose filesystem
    paths overlap on one device refuse the whole scan before a run row is
    written (R1c rules 1 and 8).  Windows keeps ``_dedupe_roots`` and its
    output.
    """

    plain = tuple(os.fspath(root) for root in roots)
    if not scanner._mount_gate_enabled():
        return _dedupe_roots(plain), (), None
    requested = tuple(dict.fromkeys(plain))
    resolved: dict[str, VolumeIdentity] = {}
    bindings: dict[str, scan_identity.RootBinding | None] = {}
    for root in requested:
        volume = _safe_volume(scanner, root)
        if volume is None:
            resolved[root] = _NO_VOLUME
            bindings[root] = None
            continue
        resolved[root] = volume
        bindings[root] = _start_binding(scanner, root, volume)
    selected = scan_identity.select_roots(bindings)
    if scanner._real_mount_table():
        # Only the roots that survived selection can alias each other.  A
        # same-mount child that ``select_roots`` dropped is already covered by
        # its parent, so passing it here would refuse a scan that is not
        # ambiguous.
        scan_identity.refuse_aliased_roots(
            bindings[root] for root in selected if bindings[root] is not None
        )
    return (
        selected,
        tuple(bindings[root] for root in selected),
        {root: resolved[root] for root in selected},
    )


def _normalized_root_paths(roots: Iterable[str]) -> tuple[str, ...]:
    return tuple(
        os.path.normcase(os.path.abspath(os.fspath(root))) for root in roots
    )


def _entries_match_roots(
    root_entries: list[dict[str, Any]], root_list: tuple[str, ...]
) -> bool:
    try:
        persisted = _normalized_root_paths(
            str(entry["path"]) for entry in root_entries
        )
    except (KeyError, TypeError, ValueError):
        return False
    return persisted == _normalized_root_paths(root_list)


def _validated_resume_volumes(
    scanner,
    roots: tuple[str, ...],
    root_entries: tuple[dict[str, Any], ...],
) -> dict[str, VolumeIdentity]:
    """Re-resolve every mounted drive before trusting checkpoint metadata.

    A stored volume serial is only an identity claim from the interrupted
    run.  If an external drive was swapped under the same letter while the
    scan was stopped, resuming with the stored serial would mix two physical
    volumes in one inventory and corrupt missing-file reconciliation.
    """

    volumes: dict[str, VolumeIdentity] = {}
    for root, entry in zip(roots, root_entries):
        current = scanner.volume_resolver(root)
        stored_serial = _normalized_serial(entry.get("drive_serial"))
        current_serial = _normalized_serial(current.serial)
        if stored_serial is None or current_serial is None:
            raise ScanResumeError(
                "cannot resume scan run: mounted volume serial is unavailable "
                f"for root {guardrails.redact_text(root)!r}; start a fresh scan "
                "with resume=False after verifying the drive"
            )
        if stored_serial != current_serial:
            raise ScanResumeError(
                "cannot resume scan run: mounted volume identity changed for "
                f"root {guardrails.redact_text(root)!r}; start a fresh scan "
                "with resume=False after verifying the drive"
            )
        volumes[root] = current
    return volumes


def _resume_bindings(
    scanner,
    roots: tuple[str, ...],
    root_entries: tuple[dict[str, Any], ...],
    bindings: tuple[scan_identity.RootBinding | None, ...],
) -> tuple[scan_identity.RootBinding, ...]:
    """Require every stored entry to prove the current binding (R1c rule 8).

    Any absent, malformed or different binding field refuses the resume, so
    a mount that changed while the scan was stopped can never be mixed into
    one inventory.
    """

    proven: list[scan_identity.RootBinding] = []
    strict = scanner._real_mount_table()
    for index, (root, entry) in enumerate(zip(roots, root_entries)):
        binding = bindings[index] if index < len(bindings) else None
        if binding is None:
            raise ScanResumeError(
                "cannot resume scan run: mount identity is unknown for root "
                f"{guardrails.redact_text(root)!r}; start a fresh scan with "
                "resume=False after verifying the mount"
            )
        if strict:
            proven_ok = scan_identity.historical_binding_matches(
                entry, binding
            ) and _stored_device_matches(entry, binding)
        else:
            proven_ok = _recorded_binding_matches(entry, binding)
        if not proven_ok:
            raise ScanResumeError(
                "cannot resume scan run: mount identity changed for root "
                f"{guardrails.redact_text(root)!r}; start a fresh scan with "
                "resume=False after verifying the mount"
            )
        proven.append(binding)
    return tuple(proven)


def _recorded_binding_matches(
    entry: dict[str, Any], binding: scan_identity.RootBinding
) -> bool:
    """Compare the four stored fields directly for a synthetic mount profile.

    The shipped Linux profile validates a stored entry through
    :func:`historical_binding_matches`, which parses POSIX paths.  A synthetic
    profile used by the scanner tests models no mount table and stores
    host-form paths, so its own entry is compared field by field instead.
    """

    stored_points = entry.get("nested_mounts")
    return (
        entry.get("volume_root") == binding.scope.mount_point
        and _normalized_serial(entry.get("drive_serial")) is not None
        and _normalized_serial(entry.get("drive_serial"))
        == _normalized_serial(binding.scope.serial)
        and entry.get("fs_root") == binding.fs_root
        and tuple(stored_points or ()) == binding.nested_points
        and _stored_device_matches(entry, binding)
    )


def _root_scope(
    state: _RunState, root_index: int
) -> triage_platform.RootScope | None:
    """The scope bound before traversal; a missing one is refused (R1c rule 5).

    Scopes are never re-acquired implicitly: a root whose binding could not
    be proven at the start of the scan (or on resume) is not walked.
    """

    return state.root_scopes.get(root_index)


def _allows_mount_entry(
    scanner,
    state: _RunState,
    root_index: int,
    path: str,
    info: os.stat_result,
) -> bool:
    """Gate one entry against the root scope (Slice 4e).

    Returns ``True`` on Windows without touching the profile, so the Windows
    walk and its output are unchanged.  On POSIX a nested mount, a changed
    ``st_dev`` or an unresolvable identity returns ``False``: the caller counts
    it in ``skipped_mount`` and never enqueues, inserts or hashes it.
    """

    if not scanner._mount_gate_enabled():
        return True
    scope = _root_scope(state, root_index)
    if scope is None:
        return False
    check = scanner.profile.check_entry(scope, path, info)
    if not check.allowed:
        logger.debug(
            "skipping mount boundary entry %s: %s",
            guardrails.redact_text(str(path)),
            guardrails.redact_text(str(check.reason)),
        )
    return bool(check.allowed)


def _abandon_unstable_root(
    scanner, state: _RunState, root_index: int, directory: str
) -> None:
    """Drop the active directory and every queued one for this root (rule 7).

    The root leaves ``scanned_roots`` (which is persisted), so a resume never
    reconciles it; its queued directories are removed so no entry is recorded
    under an identity the mount table no longer proves.
    """

    root = state.roots[root_index]
    if root in state.scanned_roots:
        state.scanned_roots.remove(root)
    state.stats.skipped_mount += 1
    logger.warning(
        "scan root mount table changed mid-scan; not reconciling: %s",
        guardrails.redact_text(str(directory)),
    )
    with scanner.connection:
        dropped = scanner.connection.execute(
            "DELETE FROM scan_queue WHERE run_id = ? AND root_index = ?",
            (state.run_id, int(root_index)),
        ).rowcount
        state.pending_directories = max(
            0, state.pending_directories - (dropped or 0)
        )
        scanner._clear_active(state)
        scanner._persist_state(state)


def _at_or_below(path: str, points: frozenset[str]) -> bool:
    """Whether ``path`` is a live nested mount point or sits below one."""

    target = os.path.normpath(str(path)).replace(os.sep, "/")
    for point in points:
        root = os.path.normpath(str(point)).replace(os.sep, "/")
        if root == "/" or target == root or target.startswith(root + "/"):
            return True
    return False


def _roll_back_chunk(
    scanner, state: _RunState, counters: dict[str, int], pending: int
) -> None:
    """Discard every row and counter a chunk changed (rule 7).

    The chunk is written inside ``SAVEPOINT scan_chunk``, so rows, queued
    directories and seen paths all disappear together.  The Python state the
    chunk advanced is restored beside it: every ``ScanStats`` counter and
    ``pending_directories``, which ``_enqueue_directory`` increments for each
    queued subdirectory.
    """

    scanner.connection.execute("ROLLBACK TO SAVEPOINT scan_chunk")
    scanner.connection.execute("RELEASE SAVEPOINT scan_chunk")
    _restore_counters(state.stats, counters)
    state.pending_directories = pending


def _skipped_subtree(
    abs_norm: str, excluded_norms: list[str], scanned_norms: set[str]
) -> bool:
    """Whether the deepest requested root covering a row was never walked."""

    covering = [
        norm
        for norm in [*excluded_norms, *scanned_norms]
        if _is_within(abs_norm, norm)
    ]
    return bool(covering) and max(covering, key=len) in excluded_norms


# --- Stored-binding proofs and rebind resets (R1d) -------------------------- #


def _same_identity(existing: Any, record: Any) -> bool:
    """POSIX: whether both records name the same file in the filesystem (3.3)."""

    return _normalized_serial(existing["drive_serial"]) == _normalized_serial(
        record.drive_serial
    ) and existing["rel_path_key"] == record.rel_path_key


def _entry_rel_path_key(
    scanner: Any, state: _RunState, root_index: int, path: str, rel_path: str
) -> str:
    """The stored ``rel_path_key`` of one entry (3.1).

    POSIX identity is the path inside the filesystem, so one file seen through
    two bind mounts keeps one row.  A host-form path (a synthetic POSIX scan on
    Windows) has no filesystem form and keeps the plain key; Windows never takes
    a binding at all.
    """

    binding = (
        state.bindings.get(root_index) if scanner._mount_gate_enabled() else None
    )
    if binding is None:
        return triage_schema_v5.compute_rel_path_key(rel_path, scanner.platform_kind)
    try:
        return scan_identity.filesystem_rel_key(binding, path)
    except triage_platform.MountIdentityUnknown:
        # A host-form path has no filesystem form; the plain key stays authoritative.
        return triage_schema_v5.compute_rel_path_key(rel_path, scanner.platform_kind)


def _run_roots(scanner: Any, state: _RunState, run_id: int) -> object | None:
    """One historical run's ``roots_json``, loaded once per scan (3.4)."""

    if run_id not in state.run_roots:
        row = scanner.connection.execute(
            "SELECT roots_json FROM scan_runs WHERE run_id = ?", (run_id,)
        ).fetchone()
        state.run_roots[run_id] = None if row is None else row["roots_json"]
    return state.run_roots[run_id]


def _history_proves(
    scanner: Any, state: _RunState, existing: Any, binding: scan_identity.RootBinding
) -> bool:
    """Whether the row's recorded run proves this binding (3.4 rule 3)."""

    recorded = existing["scan_run_id"]
    if recorded is None:
        return False
    try:
        entry = scan_identity.covering_entry(
            _run_roots(scanner, state, int(recorded)), str(existing["abs_path"])
        )
    except ValueError:
        return False
    return scan_identity.historical_binding_matches(entry, binding)


def _relink(
    scanner: Any,
    state: _RunState,
    existing: Any,
    root_index: int,
    run_id: int,
) -> None:
    """Point an unchanged row at this run when its own history is unproven.

    Nothing else changes: the file still counts as unchanged and keeps its
    generation and decisions (3.4, re-linking).
    """

    binding = (
        state.bindings.get(root_index) if scanner._mount_gate_enabled() else None
    )
    if binding is None or _history_proves(scanner, state, existing, binding):
        return
    scanner.connection.execute(
        "UPDATE files SET scan_run_id = ? WHERE file_id = ?",
        (run_id, int(existing["file_id"])),
    )


def _swapped_owner(scanner: Any, existing: Any, record: Any) -> int | None:
    """POSIX: the other row this path already belongs to, if any (3.2)."""

    if not scanner._mount_gate_enabled() or existing["path_key"] == record.path_key:
        return None
    owner = scanner.connection.execute(
        "SELECT file_id FROM files WHERE path_key = ?", (record.path_key,)
    ).fetchone()
    if owner is None or int(owner["file_id"]) == int(existing["file_id"]):
        return None
    return int(owner["file_id"])


def _reset_swapped_paths(
    scanner: Any, state: _RunState, record_path: str, *file_ids: int
) -> None:
    """Reset both rows and leave their paths, keys and run unchanged (3.2).

    Linking either row to this run would pair an old key with a different
    binding, so the record becomes an error instead; an error also stops
    reconciliation for the whole run.
    """

    now = utc_now_iso()
    for file_id in sorted(set(file_ids)):
        scanner.connection.execute(
            "UPDATE files SET partial_hash = NULL, full_hash = NULL, "
            "content_generation = COALESCE(content_generation, 0) + 1 "
            "WHERE file_id = ?",
            (file_id,),
        )
        content_identity.reset_rebound_decision(
            scanner.connection, file_id, now_iso=now
        )
    state.stats.errors += 1
    logger.warning(
        "path now shows a file recorded at another path; both rows were reset "
        "and reconciliation is skipped: %s",
        guardrails.redact_text(str(record_path)),
    )


def _proven_roots(
    scanner: Any, state: _RunState
) -> dict[str, scan_identity.RootBinding]:
    """Scanned roots whose mount still equals the start-of-scan binding (3.4)."""

    scanned = {scanner._traversal_key(root) for root in state.scanned_roots}
    proven: dict[str, scan_identity.RootBinding] = {}
    for index, root in enumerate(state.roots):
        norm = scanner._traversal_key(root)
        binding = state.bindings.get(index)
        volume = state.volumes.get(root)
        if norm not in scanned or binding is None or volume is None:
            continue
        if not binding.scope.serial:
            continue
        fresh = _start_binding(scanner, root, volume)
        if fresh is not None and scan_identity.same_binding(binding, fresh):
            proven[norm] = binding
    return proven


def _missing_proof(
    scanner: Any,
    state: _RunState,
    row: Any,
    proven: dict[str, scan_identity.RootBinding],
    scanned_norms: set[str],
) -> bool:
    """Whether a recorded binding proves this row's file gone (3.4 rules 1-5)."""

    abs_path = str(row["abs_path"])
    abs_norm = scanner._traversal_key(abs_path)
    deepest = max(
        (norm for norm in scanned_norms if _is_within(abs_norm, norm)),
        key=len,
        default=None,
    )
    binding = proven.get(deepest) if deepest is not None else None
    if binding is None:
        return False
    if _normalized_serial(row["drive_serial"]) != _normalized_serial(
        binding.scope.serial
    ):
        return False
    if _at_or_below(abs_path, frozenset(binding.nested_points)):
        return False
    try:
        expected = scan_identity.filesystem_rel_key(binding, abs_path)
    except triage_platform.MountIdentityUnknown:
        return False
    if expected != row["rel_path_key"]:
        return False
    return _history_proves(scanner, state, row, binding)

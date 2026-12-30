"""Read-only multi-drive inventory scanner (Phase 1).

The scanner walks configured roots with :func:`os.scandir`, records metadata for
regular files, and prunes every entry rejected by :mod:`triage_guardrails`:

* OS/cloud/VCS/secret deny-list hits are skipped without being opened.
* Junctions and symlinks are reported as skipped and never traversed.
* ``_QUARANTINE``, ``.runtime``, and the active database/WAL artifacts are
  excluded from traversal so internal state is never re-inventoried as user data.
* NTFS hardlinks are tracked through ``(st_dev, st_ino)`` so their bytes are
  counted once per scan.
* Volumes are identified by their Windows serial number, so an external drive
  keeps its identity when its letter changes (``E:`` -> ``F:``).
* Incremental rescans leave unchanged rows untouched; only new, changed, or
  reappearing paths are written.

The module never creates, renames, or deletes filesystem entries.  Tests must pass
synthetic roots under ``.runtime/test-tmp``; never point a test at a live drive.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import stat
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from dataclasses import fields as dataclass_fields
from pathlib import Path
from typing import Any

import triage_guardrails as guardrails
import triage_identity as content_identity
import triage_path_kind
import triage_platform
import triage_scan_identity as scan_identity
import triage_schema_v5
from triage_schema import connect_database, to_utc_iso, utc_now_iso

logger = logging.getLogger(__name__)

REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = REPO_ROOT / "config" / "triage.config.json"

VolumeResolver = Callable[[str], "VolumeIdentity"]

_INTERNAL_DIRECTORY_NAMES = frozenset({"_quarantine", ".runtime"})
_DATABASE_ARTIFACT_SUFFIXES = ("", "-wal", "-shm", "-journal")
DEFAULT_CHECKPOINT_BATCH_SIZE = 500
_MISSING_BATCH_SIZE = 500


class ScanResumeError(ValueError):
    """Raised when a resumable scan checkpoint no longer matches mounted drives."""


def _is_memory_database(path: str) -> bool:
    return path == ":memory:" or path.startswith("file::memory:")


def _is_internal_root(path: str) -> bool:
    """True when a scan root targets the quarantine or runtime tree itself."""

    absolute = os.path.abspath(os.fspath(path))
    name = os.path.basename(os.path.normpath(absolute)).casefold()
    if name in _INTERNAL_DIRECTORY_NAMES:
        return True
    # A root nested below _QUARANTINE is still quarantine data.  Do not reject an
    # ancestor .runtime above the root: test fixtures intentionally live under the
    # repository's .runtime/test-tmp tree.
    return any(part.casefold() == "_quarantine" for part in Path(absolute).parts)


# --------------------------------------------------------------------------- #
# Configuration (Infisical-first; never reads .env or the process environment)
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class ScanSettings:
    """Scanner-relevant subset of ``triage.config.json``."""

    roots: tuple[str, ...] = ()
    extra_deny: tuple[str, ...] = ()
    exclude_drive_letters: frozenset[str] = frozenset()
    count_hardlinks_once: bool = True
    database_path: str | None = None
    policy: guardrails.GuardrailPolicy | None = None
    checkpoint_batch_size: int = DEFAULT_CHECKPOINT_BATCH_SIZE


def settings_from_config(config: dict[str, Any]) -> ScanSettings:
    """Build :class:`ScanSettings` from an already validated config mapping."""

    scan = config.get("scan", {})
    artifacts = config.get("artifacts", {})
    exclude = frozenset(
        str(letter).strip().rstrip(":").upper()
        for letter in scan.get("exclude_drive_letters", [])
        if str(letter).strip()
    )
    batch_size = scan.get("checkpoint_batch_size", DEFAULT_CHECKPOINT_BATCH_SIZE)
    if (
        isinstance(batch_size, bool)
        or not isinstance(batch_size, int)
        or batch_size < 1
    ):
        raise guardrails.ConfigError(
            "scan.checkpoint_batch_size must be a positive integer"
        )
    database = artifacts.get("database")
    return ScanSettings(
        roots=tuple(str(root) for root in scan.get("roots", [])),
        extra_deny=tuple(str(path) for path in scan.get("extra_deny", [])),
        exclude_drive_letters=exclude,
        count_hardlinks_once=scan.get("count_hardlinks_once", True) is not False,
        database_path=str(database) if database else None,
        policy=guardrails.policy_from_config(config),
        checkpoint_batch_size=batch_size,
    )


def load_scan_settings(config_path: str | os.PathLike[str] | None = None) -> ScanSettings:
    """Load scanner settings through the guardrail config validator.

    ``guardrails.load_config`` enforces ``secrets.provider == "infisical"``,
    ``forbid_dotenv``, and the absence of plaintext secret fields.  This module
    never reads ``.env`` files or environment variables for inventory work.
    """

    config = guardrails.load_config(config_path or DEFAULT_CONFIG_PATH)
    return settings_from_config(config)


# --------------------------------------------------------------------------- #
# Volume identity and small path helpers
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class VolumeIdentity:
    """Identity of the volume that contains a scan root."""

    root: str
    serial: str | None
    label: str | None


#: Stand-in for a root whose volume the resolver could not read.  Nothing is
#: scanned under such a root, so only its stored entry stays empty of identity.
_NO_VOLUME = VolumeIdentity(root="", serial=None, label=None)


def _drive_root(path: str) -> str:
    drive, _tail = os.path.splitdrive(path)
    if not drive:
        return path
    return drive + "\\"


def resolve_volume(path: str | os.PathLike[str]) -> VolumeIdentity:
    """Resolve a volume serial/label using ``GetVolumeInformationW``.

    Falls back to ``(serial=None, label=None)`` on non-Windows hosts, unmounted
    drives, or API errors.  ``serial=None`` is the documented "unknown" value.
    """

    absolute = os.path.abspath(os.fspath(path))
    root = _drive_root(absolute)
    if os.name != "nt" or not os.path.splitdrive(absolute)[0]:
        return VolumeIdentity(root=absolute, serial=None, label=None)

    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        serial_number = wintypes.DWORD()
        max_component = wintypes.DWORD()
        filesystem_flags = wintypes.DWORD()
        filesystem_name = ctypes.create_unicode_buffer(261)
        volume_label = ctypes.create_unicode_buffer(261)
        success = kernel32.GetVolumeInformationW(
            ctypes.c_wchar_p(root),
            volume_label,
            len(volume_label),
            ctypes.byref(serial_number),
            ctypes.byref(max_component),
            ctypes.byref(filesystem_flags),
            filesystem_name,
            len(filesystem_name),
        )
        if not success:
            return VolumeIdentity(root=root, serial=None, label=None)
        return VolumeIdentity(
            root=root,
            serial=f"{serial_number.value:08X}",
            label=volume_label.value or None,
        )
    except (AttributeError, OSError, ValueError):
        return VolumeIdentity(root=root, serial=None, label=None)


def drive_letter(path: str | os.PathLike[str]) -> str:
    """Return the upper-case drive letter (without colon) of an absolute path."""

    drive, _tail = os.path.splitdrive(os.path.abspath(os.fspath(path)))
    return drive.rstrip("\\/:").upper()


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


def _relative_to_volume(path: str, volume_root: str) -> str:
    absolute = os.path.abspath(path)
    try:
        relative = os.path.relpath(absolute, os.path.abspath(volume_root))
    except ValueError:
        return absolute
    if relative == os.pardir or relative.startswith(os.pardir + os.sep):
        return absolute
    return os.path.normpath(relative)


def _inode_id(stat_result: os.stat_result) -> str | None:
    inode = getattr(stat_result, "st_ino", None)
    device = getattr(stat_result, "st_dev", None)
    if inode is None or device is None:
        return None
    return f"{int(device)}:{int(inode)}"


def _normalized_serial(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text.casefold() if text else None


def _snapshot_counters(stats: ScanStats) -> dict[str, int]:
    """Every counter of ``stats``, so a dropped chunk can restore them."""

    return {name: int(getattr(stats, name)) for name in _COUNTER_FIELDS}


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


# --------------------------------------------------------------------------- #
# Scan statistics
# --------------------------------------------------------------------------- #


@dataclass
class ScanStats:
    """Counters returned by :meth:`InventoryScanner.scan`."""

    run_id: int = 0
    roots: tuple[str, ...] = ()
    status: str = "running"
    platform: str = triage_platform.PLATFORM_WINDOWS
    files_scanned: int = 0
    bytes_scanned: int = 0
    inserted: int = 0
    updated: int = 0
    unchanged: int = 0
    missing_marked: int = 0
    skipped_protected: int = 0
    skipped_reparse: int = 0
    skipped_mount: int = 0
    skipped_roots: int = 0
    hardlink_paths: int = 0
    hardlink_bytes: int = 0
    errors: int = 0

    def as_dict(self) -> dict[str, Any]:
        payload = {
            "run_id": self.run_id,
            "roots": list(self.roots),
            "status": self.status,
            "files_scanned": self.files_scanned,
            "bytes_scanned": self.bytes_scanned,
            "inserted": self.inserted,
            "updated": self.updated,
            "unchanged": self.unchanged,
            "missing_marked": self.missing_marked,
            "skipped_protected": self.skipped_protected,
            "skipped_reparse": self.skipped_reparse,
            "skipped_roots": self.skipped_roots,
            "hardlink_paths": self.hardlink_paths,
            "hardlink_bytes": self.hardlink_bytes,
            "errors": self.errors,
        }
        # The mount bucket is POSIX-only (roadmap Slice 4e): a Windows scan can never
        # produce one, so omitting the key keeps the Windows result byte-identical.
        if self.platform == triage_platform.PLATFORM_POSIX:
            payload["skipped_mount"] = self.skipped_mount
        return payload


#: Every counter a dropped chunk must restore, so a rollback leaves no trace.
_COUNTER_FIELDS: tuple[str, ...] = tuple(
    item.name
    for item in dataclass_fields(ScanStats)
    if item.name not in ("run_id", "roots", "status", "platform")
)


@dataclass(frozen=True)
class ScanProgress:
    """Throttle-friendly progress snapshot emitted after committed checkpoints."""

    run_id: int
    status: str
    phase: str
    resumed: bool
    files_scanned: int
    bytes_scanned: int
    inserted: int
    updated: int
    unchanged: int
    missing_marked: int
    skipped_protected: int
    skipped_reparse: int
    skipped_roots: int
    hardlink_paths: int
    hardlink_bytes: int
    errors: int
    roots_total: int
    roots_processed: int
    directories_processed: int
    pending_directories: int
    elapsed_seconds: float
    eta_seconds: float | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "status": self.status,
            "phase": self.phase,
            "resumed": self.resumed,
            "files_scanned": self.files_scanned,
            "bytes_scanned": self.bytes_scanned,
            "inserted": self.inserted,
            "updated": self.updated,
            "unchanged": self.unchanged,
            "missing_marked": self.missing_marked,
            "skipped_protected": self.skipped_protected,
            "skipped_reparse": self.skipped_reparse,
            "skipped_roots": self.skipped_roots,
            "hardlink_paths": self.hardlink_paths,
            "hardlink_bytes": self.hardlink_bytes,
            "errors": self.errors,
            "roots_total": self.roots_total,
            "roots_processed": self.roots_processed,
            "directories_processed": self.directories_processed,
            "pending_directories": self.pending_directories,
            "elapsed_seconds": self.elapsed_seconds,
            "eta_seconds": self.eta_seconds,
        }


ProgressCallback = Callable[[ScanProgress], None]


# --------------------------------------------------------------------------- #
# Scanner
# --------------------------------------------------------------------------- #


@dataclass
class _RunState:
    run_id: int
    roots: tuple[str, ...]
    root_entries: tuple[dict[str, Any], ...]
    volumes: dict[str, VolumeIdentity]
    stats: ScanStats
    next_root_index: int = 0
    scanned_roots: list[str] = field(default_factory=list)
    active_root_index: int | None = None
    active_dir: str | None = None
    active_cursor: str | None = None
    phase: str = "scanning"
    status: str = "running"
    pending_directories: int = 0
    directories_processed: int = 0
    reconcile_last_file_id: int = 0
    # One mount scope per root, resolved once and reused for every entry.  Scopes
    # are runtime-only: a resume re-acquires them and revalidates the serial.
    root_scopes: dict[int, triage_platform.RootScope] = field(default_factory=dict)
    # POSIX only: the start-of-scan binding of every selected root.  A root
    # without one is unknown and is never adopted mid-scan (R1c rules 1 and 4).
    bindings: dict[int, scan_identity.RootBinding] = field(default_factory=dict)


@dataclass
class _FileRecord:
    drive_serial: str | None
    drive_label: str | None
    rel_path: str
    abs_path: str
    parent_dir: str
    filename: str
    ext: str
    size_bytes: int
    mtime_utc: str
    ctime_utc: str
    inode_id: str | None
    nlink: int
    path_key: str
    rel_path_key: str


_COMPARED_COLUMNS = (
    "drive_serial",
    "drive_label",
    "rel_path",
    "abs_path",
    "parent_dir",
    "filename",
    "ext",
    "size_bytes",
    "mtime_utc",
    "ctime_utc",
    "inode_id",
    "nlink",
    "status",
)

_EXISTING_COLUMNS = (
    "file_id, drive_serial, drive_label, rel_path, abs_path, parent_dir, filename, "
    "ext, size_bytes, mtime_utc, ctime_utc, inode_id, nlink, status, "
    "content_generation"
)


class InventoryScanner:
    """Walk roots and persist metadata; never modifies the filesystem."""

    def __init__(
        self,
        connection: sqlite3.Connection,
        *,
        settings: ScanSettings | None = None,
        extra_deny: Iterable[str] | None = None,
        exclude_drive_letters: Iterable[str] | None = None,
        count_hardlinks_once: bool | None = None,
        volume_resolver: VolumeResolver | None = None,
        policy: guardrails.GuardrailPolicy | None = None,
        checkpoint_batch_size: int | None = None,
        platform_kind: str | None = None,
        profile: triage_platform.PlatformProfile | None = None,
    ) -> None:
        self.connection = connection
        # The scan's platform kind drives the path keys, the recorded platform and
        # the mount boundary.  It defaults to the host kind; a test pins ``posix``/
        # ``windows`` explicitly, or injects a synthetic profile (Slice 4e), rather
        # than consulting ``sys.platform`` at each call site.
        if profile is not None:
            if platform_kind is not None and platform_kind != profile.kind:
                raise triage_platform.PlatformError(
                    f"profile kind {profile.kind!r} does not match the requested "
                    f"platform_kind {platform_kind!r}"
                )
            self.profile = profile
        else:
            self.profile = triage_platform.get_profile(platform_kind)
        self.platform_kind = self.profile.kind
        self.settings = settings or ScanSettings()
        self.policy = policy if policy is not None else self.settings.policy
        self.extra_deny = tuple(
            extra_deny if extra_deny is not None else self.settings.extra_deny
        )
        if exclude_drive_letters is None:
            self.exclude_drive_letters = frozenset(self.settings.exclude_drive_letters)
        else:
            self.exclude_drive_letters = frozenset(
                str(letter).strip().rstrip(":").upper()
                for letter in exclude_drive_letters
                if str(letter).strip()
            )
        self.count_hardlinks_once = (
            self.settings.count_hardlinks_once
            if count_hardlinks_once is None
            else bool(count_hardlinks_once)
        )
        batch_size = (
            self.settings.checkpoint_batch_size
            if checkpoint_batch_size is None
            else checkpoint_batch_size
        )
        if isinstance(batch_size, bool) or not isinstance(batch_size, int) or batch_size < 1:
            raise ValueError("checkpoint_batch_size must be a positive integer")
        self.checkpoint_batch_size = int(batch_size)
        if volume_resolver is not None:
            self.volume_resolver: VolumeResolver = volume_resolver
        elif self.platform_kind == triage_platform.PLATFORM_POSIX:
            # A POSIX volume's durable identity is the filesystem UUID, which only
            # the profile resolves.  ``resolve_volume`` is the Windows serial probe
            # and returns ``serial=None`` off Windows, which would make the run
            # un-resumable and the stored identity claim meaningless.
            self.volume_resolver = self.profile.volume_identity
        else:
            self.volume_resolver = resolve_volume
        (
            self._database_artifacts,
            self._database_backup_prefixes,
        ) = self._resolve_database_artifacts()

    def _resolve_database_artifacts(self) -> tuple[frozenset[str], frozenset[str]]:
        """Return normalized paths of the active database and its sidecar files.

        The pre-v5 backups written by the migration (``<db stem>.pre-v5-*``) live
        beside the database, so they are matched by prefix as well: a backup inside
        a scanned root must never be inventoried or proposed for quarantine (§0.2).
        """

        candidates: set[str] = set()
        configured = self.settings.database_path
        if configured and not _is_memory_database(configured):
            candidates.add(os.path.abspath(os.path.expanduser(os.fspath(configured))))
        try:
            rows = self.connection.execute("PRAGMA database_list").fetchall()
        except sqlite3.Error:
            rows = []
        for row in rows:
            try:
                value: Any = row["file"]
            except (IndexError, KeyError, TypeError):
                try:
                    value = row[2]
                except (IndexError, TypeError):
                    value = None
            if isinstance(value, str) and value and not _is_memory_database(value):
                candidates.add(os.path.abspath(value))
        artifacts: set[str] = set()
        backup_prefixes: set[str] = set()
        for base in candidates:
            for suffix in _DATABASE_ARTIFACT_SUFFIXES:
                artifacts.add(os.path.normcase(base + suffix))
            stem = os.path.splitext(base)[0]
            backup_prefixes.add(os.path.normcase(stem + ".pre-v5-"))
        return frozenset(artifacts), frozenset(backup_prefixes)

    def _is_database_artifact(self, path: str) -> bool:
        normalized = os.path.normcase(os.path.abspath(path))
        if normalized in self._database_artifacts:
            return True
        return any(
            normalized.startswith(prefix)
            for prefix in self._database_backup_prefixes
        )

    # -- public API -------------------------------------------------------- #

    def _require_live_host(self) -> None:
        """Raise UnsupportedPlatform when this scan would walk the host under another OS's rules."""

        # A synthetic profile (the existing POSIX scanner tests) replays its own
        # adapters and stays legal; a shipped profile is refused whenever its
        # kind is not this host's, even when it arrived with injected adapters,
        # because ``os.scandir`` would still walk the live host.
        if isinstance(
            self.profile, (triage_platform.WindowsProfile, triage_platform.LinuxProfile)
        ):
            guardrails._require_host_kind(self.profile.kind)

    def scan(
        self,
        roots: Iterable[str | os.PathLike[str]],
        *,
        resume: bool = True,
        resume_run_id: int | None = None,
        progress_callback: ProgressCallback | None = None,
    ) -> ScanStats:
        """Inventory ``roots`` and return aggregate counters.

        Traversal is checkpointed to SQLite in bounded batches.  By default an
        interrupted or failed run with matching roots resumes from its last
        committed checkpoint; pass ``resume=False`` to abandon it and start a new
        run, or ``resume_run_id`` to select a specific checkpoint.  Missing-file
        reconciliation runs only after a complete traversal pass.

        A scanner pinned to a foreign shipped platform refuses before any database
        read, resume lookup or filesystem call.
        """

        self._require_live_host()
        root_list, bindings, volumes = self._prepare_roots(roots)
        if not root_list:
            raise ValueError("at least one scan root is required")
        if resume_run_id is not None and not resume:
            raise ValueError("cannot combine resume=False with resume_run_id")

        resumed = False
        state: _RunState | None = None
        if resume_run_id is not None:
            state = self._load_resume_state(resume_run_id, root_list, bindings)
            resumed = True
        elif resume:
            state = self._find_resumable_state(root_list, bindings)
            if state is not None:
                resumed = True
        if state is None:
            self._supersede_incomplete(root_list)
            state = self._start_run(root_list, bindings=bindings, volumes=volumes)

        started = time.monotonic()
        self._emit_progress(state, progress_callback, started, resumed)
        try:
            if state.phase == "scanning":
                self._traverse(state, progress_callback, started, resumed)
            if state.phase == "reconciling":
                self._reconcile_missing(state, progress_callback, started, resumed)
            self._finalize_run(state, progress_callback, started, resumed)
        except BaseException:
            self.connection.rollback()
            state.status = "failed"
            state.stats.status = "failed"
            self._mark_run_failed(state.run_id)
            logger.exception("scan run %s failed", state.run_id)
            raise

        stats = state.stats
        stats.status = "completed"
        logger.info(
            "scan run %s complete: files=%d bytes=%d inserted=%d updated=%d "
            "unchanged=%d missing=%d skipped=%d errors=%d",
            stats.run_id,
            stats.files_scanned,
            stats.bytes_scanned,
            stats.inserted,
            stats.updated,
            stats.unchanged,
            stats.missing_marked,
            stats.skipped_protected + stats.skipped_reparse,
            stats.errors,
        )
        return stats

    # -- scan-run checkpoint bookkeeping ---------------------------------- #

    def _root_entry(
        self,
        root: str,
        volume: VolumeIdentity,
        binding: scan_identity.RootBinding | None = None,
    ) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "path": root,
            "volume_root": volume.root,
            "drive_serial": volume.serial,
            "drive_label": volume.label,
            "platform": self.platform_kind,
        }
        # POSIX entries record the binding's fs_root, nested mounts and device; an
        # unknown root records none of them (R1c rule 3).  Windows keeps today's
        # keys.
        if self._mount_gate_enabled() and binding is not None:
            entry.update(_binding_entry_fields(binding))
        return entry

    def _real_mount_table(self) -> bool:
        """Whether this profile can read the host mount table (R1c rules 1, 6).

        Only the shipped Linux profile can.  A synthetic ``posix`` profile used
        by the scanner tests has no mount table, so it gets no aliasing refusal
        and no live nested-mount re-read; its own ``check_entry`` gate still
        rejects nested mounts.
        """

        return self._mount_gate_enabled() and isinstance(
            self.profile, triage_platform.LinuxProfile
        )

    def _start_binding(
        self, root: str, volume: VolumeIdentity
    ) -> scan_identity.RootBinding | None:
        """Bind one POSIX root, or ``None`` when its identity is unknown.

        The resolver supplies only the label: a mount point or serial that
        disagrees with the binding makes the root unknown (R1c rule 2).
        """

        try:
            binding = scan_identity.bind_root(self.profile, root)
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
        self,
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

    def _safe_volume(self, root: str) -> VolumeIdentity | None:
        """Resolve one root's volume; ``None`` when its identity is unknown.

        One unreadable mount must never abort a scan that has other roots: the
        caller records the root as unknown and counts it in ``skipped_mount``
        (R1c rule 1).  The shipped Linux resolver raises for a mount it cannot
        prove, and a Windows probe only fails with an ``OSError``.
        """

        try:
            return self.volume_resolver(root)
        except (triage_platform.PlatformError, OSError) as error:
            logger.warning(
                "scan root volume identity is unknown: %s: %s",
                guardrails.redact_text(str(root)),
                guardrails.redact_text(str(error)),
            )
            return None

    def _prepare_roots(
        self, roots: Iterable[str | os.PathLike[str]]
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
        if not self._mount_gate_enabled():
            return _dedupe_roots(plain), (), None
        requested = tuple(dict.fromkeys(plain))
        resolved: dict[str, VolumeIdentity] = {}
        bindings: dict[str, scan_identity.RootBinding | None] = {}
        for root in requested:
            volume = self._safe_volume(root)
            if volume is None:
                resolved[root] = _NO_VOLUME
                bindings[root] = None
                continue
            resolved[root] = volume
            bindings[root] = self._start_binding(root, volume)
        selected = scan_identity.select_roots(bindings)
        if self._real_mount_table():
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

    @staticmethod
    def _normalized_root_paths(roots: Iterable[str]) -> tuple[str, ...]:
        return tuple(
            os.path.normcase(os.path.abspath(os.fspath(root))) for root in roots
        )

    @classmethod
    def _entries_match_roots(
        cls, root_entries: list[dict[str, Any]], root_list: tuple[str, ...]
    ) -> bool:
        try:
            persisted = cls._normalized_root_paths(
                str(entry["path"]) for entry in root_entries
            )
        except (KeyError, TypeError, ValueError):
            return False
        return persisted == cls._normalized_root_paths(root_list)

    def _start_run(
        self,
        root_list: tuple[str, ...],
        *,
        bindings: tuple[scan_identity.RootBinding | None, ...] = (),
        volumes: dict[str, VolumeIdentity] | None = None,
    ) -> _RunState:
        resolved = (
            {root: self.volume_resolver(root) for root in root_list}
            if volumes is None
            else dict(volumes)
        )
        bound_list = tuple(bindings) if bindings else (None,) * len(root_list)
        bound = {
            root: self._binding_volume(binding, resolved[root])
            for root, binding in zip(root_list, bound_list)
        }
        root_entries = tuple(
            self._root_entry(root, bound[root], binding)
            for root, binding in zip(root_list, bound_list)
        )
        now = utc_now_iso()
        with self.connection:
            cursor = self.connection.execute(
                "INSERT INTO scan_runs (started_at, roots_json, status, platform) "
                "VALUES (?, ?, 'running', ?)",
                (
                    now,
                    json.dumps(list(root_entries), sort_keys=True),
                    self.platform_kind,
                ),
            )
            run_id = cursor.lastrowid
            if run_id is None:
                raise RuntimeError("SQLite did not return a scan run id")
            run_id = int(run_id)
            self.connection.execute(
                "INSERT INTO scan_checkpoints "
                "(run_id, status, phase, created_at, updated_at) "
                "VALUES (?, 'running', 'scanning', ?, ?)",
                (run_id, now, now),
            )
        stats = ScanStats(
            run_id=run_id, roots=root_list, status="running", platform=self.platform_kind
        )
        state = _RunState(
            run_id=run_id,
            roots=root_list,
            root_entries=root_entries,
            volumes=bound,
            stats=stats,
        )
        for index, binding in enumerate(bound_list):
            if binding is not None:
                state.bindings[index] = binding
                state.root_scopes[index] = binding.scope
        return state

    def _validated_resume_volumes(
        self,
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
            current = self.volume_resolver(root)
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
        self,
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
        strict = self._real_mount_table()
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
                proven_ok = self._recorded_binding_matches(entry, binding)
            if not proven_ok:
                raise ScanResumeError(
                    "cannot resume scan run: mount identity changed for root "
                    f"{guardrails.redact_text(root)!r}; start a fresh scan with "
                    "resume=False after verifying the mount"
                )
            proven.append(binding)
        return tuple(proven)

    @staticmethod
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

    def _state_from_rows(
        self,
        run_row: sqlite3.Row,
        checkpoint_row: sqlite3.Row,
        *,
        volumes: dict[str, VolumeIdentity],
    ) -> _RunState:
        root_entries_value = json.loads(run_row["roots_json"] or "[]")
        if not isinstance(root_entries_value, list):
            raise ValueError("scan run roots metadata is invalid")
        root_entries = tuple(
            entry for entry in root_entries_value if isinstance(entry, dict)
        )
        roots = tuple(str(entry["path"]) for entry in root_entries)
        try:
            scanned_roots_value = json.loads(
                checkpoint_row["scanned_roots_json"] or "[]"
            )
        except json.JSONDecodeError:
            scanned_roots_value = []
        scanned_roots = [
            str(root) for root in scanned_roots_value if isinstance(root, str)
        ] if isinstance(scanned_roots_value, list) else []
        active_root = checkpoint_row["active_root_index"]
        stats = ScanStats(
            run_id=int(run_row["run_id"]),
            roots=roots,
            status="running",
            platform=self.platform_kind,
            files_scanned=int(checkpoint_row["files_scanned"] or 0),
            bytes_scanned=int(checkpoint_row["bytes_scanned"] or 0),
            inserted=int(checkpoint_row["inserted"] or 0),
            updated=int(checkpoint_row["updated"] or 0),
            unchanged=int(checkpoint_row["unchanged"] or 0),
            missing_marked=int(checkpoint_row["missing_marked"] or 0),
            skipped_protected=int(checkpoint_row["skipped_protected"] or 0),
            skipped_reparse=int(checkpoint_row["skipped_reparse"] or 0),
            skipped_mount=int(checkpoint_row["skipped_mount"] or 0),
            skipped_roots=int(checkpoint_row["skipped_roots"] or 0),
            hardlink_paths=int(checkpoint_row["hardlink_paths"] or 0),
            hardlink_bytes=int(checkpoint_row["hardlink_bytes"] or 0),
            errors=int(checkpoint_row["errors"] or 0),
        )
        return _RunState(
            run_id=int(run_row["run_id"]),
            roots=roots,
            root_entries=root_entries,
            volumes=volumes,
            stats=stats,
            next_root_index=int(checkpoint_row["next_root_index"] or 0),
            scanned_roots=scanned_roots,
            active_root_index=int(active_root) if active_root is not None else None,
            active_dir=checkpoint_row["active_dir"],
            active_cursor=checkpoint_row["active_cursor"],
            phase=str(checkpoint_row["phase"] or "scanning"),
            status="running",
            pending_directories=int(checkpoint_row["pending_directories"] or 0),
            directories_processed=int(checkpoint_row["directories_processed"] or 0),
            reconcile_last_file_id=int(checkpoint_row["reconcile_last_file_id"] or 0),
        )

    def _stored_run_platform(self, run_row: sqlite3.Row) -> str:
        """Resolve a run's recorded platform through the shared resolver (§3.5).

        The column wins, then ``roots_json``, then path evidence, then the
        ``windows`` default; an unknown or contradictory record is refused.
        """

        return triage_path_kind.resolve_run_platform(
            self.connection, int(run_row["run_id"])
        ).kind

    def _load_resume_state(
        self,
        run_id: int,
        root_list: tuple[str, ...],
        bindings: tuple[scan_identity.RootBinding | None, ...] = (),
    ) -> _RunState:
        run_row = self.connection.execute(
            "SELECT * FROM scan_runs WHERE run_id = ?", (int(run_id),)
        ).fetchone()
        checkpoint = self.connection.execute(
            "SELECT * FROM scan_checkpoints WHERE run_id = ?", (int(run_id),)
        ).fetchone()
        if run_row is None or checkpoint is None:
            raise ValueError(f"scan run {run_id} has no resumable checkpoint")
        if (
            checkpoint["status"] in ("completed", "aborted")
            or checkpoint["phase"] == "completed"
        ):
            raise ValueError(f"scan run {run_id} is not resumable")
        try:
            entries = json.loads(run_row["roots_json"] or "[]")
        except json.JSONDecodeError as error:
            raise ValueError(f"scan run {run_id} has invalid roots metadata") from error
        if not isinstance(entries, list) or not self._entries_match_roots(
            [entry for entry in entries if isinstance(entry, dict)], root_list
        ):
            raise ValueError(
                f"scan run {run_id} roots do not match the requested roots"
            )
        root_entries = tuple(
            entry for entry in entries if isinstance(entry, dict)
        )
        roots = tuple(str(entry["path"]) for entry in root_entries)
        stored_kind = self._stored_run_platform(run_row)
        if stored_kind != self.platform_kind:
            raise triage_platform.PlatformError(
                f"scan run {run_id} recorded platform {stored_kind!r}, which does not "
                f"match this scan's {self.platform_kind!r}"
            )
        if self._mount_gate_enabled():
            proven = self._resume_bindings(roots, root_entries, bindings)
            volumes = {
                root: self._binding_volume(
                    binding, self._safe_volume(root) or _NO_VOLUME
                )
                for root, binding in zip(roots, proven)
            }
        else:
            proven = ()
            volumes = self._validated_resume_volumes(roots, root_entries)
        state = self._state_from_rows(run_row, checkpoint, volumes=volumes)
        for index, binding in enumerate(proven):
            state.bindings[index] = binding
            state.root_scopes[index] = binding.scope
        now = utc_now_iso()
        with self.connection:
            self.connection.execute(
                "UPDATE scan_checkpoints SET status = 'running', updated_at = ?, "
                "finished_at = NULL WHERE run_id = ?",
                (now, int(run_id)),
            )
            self.connection.execute(
                "UPDATE scan_runs SET status = 'running', finished_at = NULL "
                "WHERE run_id = ?",
                (int(run_id),),
            )
        return state

    def _find_resumable_state(
        self,
        root_list: tuple[str, ...],
        bindings: tuple[scan_identity.RootBinding | None, ...] = (),
    ) -> _RunState | None:
        rows = self.connection.execute(
            "SELECT r.run_id, r.roots_json FROM scan_runs r "
            "JOIN scan_checkpoints c ON c.run_id = r.run_id "
            "WHERE c.status IN ('running', 'failed') AND c.phase <> 'completed' "
            "ORDER BY r.run_id DESC"
        ).fetchall()
        for row in rows:
            try:
                entries = json.loads(row["roots_json"] or "[]")
            except json.JSONDecodeError:
                continue
            if not isinstance(entries, list):
                continue
            if self._entries_match_roots(
                [entry for entry in entries if isinstance(entry, dict)], root_list
            ):
                return self._load_resume_state(
                    int(row["run_id"]), root_list, bindings
                )
        return None

    def _supersede_incomplete(self, root_list: tuple[str, ...]) -> None:
        rows = self.connection.execute(
            "SELECT r.run_id, r.roots_json FROM scan_runs r "
            "JOIN scan_checkpoints c ON c.run_id = r.run_id "
            "WHERE c.status IN ('running', 'failed') AND c.phase <> 'completed'"
        ).fetchall()
        matched: list[int] = []
        for row in rows:
            try:
                entries = json.loads(row["roots_json"] or "[]")
            except json.JSONDecodeError:
                continue
            if not isinstance(entries, list):
                continue
            if self._entries_match_roots(
                [entry for entry in entries if isinstance(entry, dict)], root_list
            ):
                matched.append(int(row["run_id"]))
        if not matched:
            return
        now = utc_now_iso()
        with self.connection:
            for run_id in matched:
                self.connection.execute(
                    "DELETE FROM scan_queue WHERE run_id = ?", (run_id,)
                )
                self.connection.execute(
                    "DELETE FROM scan_seen_paths WHERE run_id = ?", (run_id,)
                )
                self.connection.execute(
                    "DELETE FROM scan_seen_inodes WHERE run_id = ?", (run_id,)
                )
                self.connection.execute(
                    "UPDATE scan_checkpoints SET status = 'aborted', "
                    "active_root_index = NULL, active_dir = NULL, active_cursor = NULL, "
                    "pending_directories = 0, updated_at = ?, finished_at = ? "
                    "WHERE run_id = ?",
                    (now, now, run_id),
                )
                self.connection.execute(
                    "UPDATE scan_runs SET status = 'aborted', finished_at = ? "
                    "WHERE run_id = ? AND status <> 'completed'",
                    (now, run_id),
                )

    def _persist_state(
        self, state: _RunState, *, finished_at: str | None = None
    ) -> None:
        stats = state.stats
        assignments = (
            "next_root_index = ?, scanned_roots_json = ?, active_root_index = ?, "
            "active_dir = ?, active_cursor = ?, phase = ?, status = ?, "
            "pending_directories = ?, directories_processed = ?, "
            "reconcile_last_file_id = ?, files_scanned = ?, bytes_scanned = ?, "
            "inserted = ?, updated = ?, unchanged = ?, missing_marked = ?, "
            "skipped_protected = ?, skipped_reparse = ?, skipped_mount = ?, "
            "skipped_roots = ?, "
            "hardlink_paths = ?, hardlink_bytes = ?, errors = ?, updated_at = ?"
        )
        params: list[Any] = [
            state.next_root_index,
            json.dumps(state.scanned_roots),
            state.active_root_index,
            state.active_dir,
            state.active_cursor,
            state.phase,
            state.status,
            state.pending_directories,
            state.directories_processed,
            state.reconcile_last_file_id,
            stats.files_scanned,
            stats.bytes_scanned,
            stats.inserted,
            stats.updated,
            stats.unchanged,
            stats.missing_marked,
            stats.skipped_protected,
            stats.skipped_reparse,
            stats.skipped_mount,
            stats.skipped_roots,
            stats.hardlink_paths,
            stats.hardlink_bytes,
            stats.errors,
            utc_now_iso(),
        ]
        if finished_at is not None:
            assignments += ", finished_at = ?"
            params.append(finished_at)
        params.append(state.run_id)
        self.connection.execute(
            f"UPDATE scan_checkpoints SET {assignments} WHERE run_id = ?",
            tuple(params),
        )
        self.connection.execute(
            "UPDATE scan_runs SET files_scanned = ?, bytes_scanned = ? "
            "WHERE run_id = ?",
            (stats.files_scanned, stats.bytes_scanned, state.run_id),
        )

    def _mark_run_failed(self, run_id: int) -> None:
        now = utc_now_iso()
        with self.connection:
            self.connection.execute(
                "UPDATE scan_checkpoints SET status = 'failed', updated_at = ?, "
                "finished_at = ? WHERE run_id = ? AND status <> 'completed'",
                (now, now, int(run_id)),
            )
            self.connection.execute(
                "UPDATE scan_runs SET status = 'failed', finished_at = ?, "
                "files_scanned = COALESCE((SELECT files_scanned FROM scan_checkpoints "
                "WHERE run_id = ?), files_scanned), "
                "bytes_scanned = COALESCE((SELECT bytes_scanned FROM scan_checkpoints "
                "WHERE run_id = ?), bytes_scanned) "
                "WHERE run_id = ? AND status <> 'completed'",
                (now, int(run_id), int(run_id), int(run_id)),
            )

    def _emit_progress(
        self,
        state: _RunState,
        callback: ProgressCallback | None,
        started: float,
        resumed: bool,
    ) -> None:
        if callback is None:
            return
        elapsed = max(0.0, time.monotonic() - started)
        roots_remaining = max(0, len(state.roots) - state.next_root_index)
        active_pending = 1 if state.active_dir is not None else 0
        pending_total = state.pending_directories + active_pending + roots_remaining
        if state.phase == "completed":
            pending_total = 0
        eta: float | None
        if pending_total == 0:
            eta = 0.0
        elif state.directories_processed > 0 and elapsed > 0:
            rate = state.directories_processed / elapsed
            eta = pending_total / rate if rate > 0 else None
        else:
            eta = None
        stats = state.stats
        callback(
            ScanProgress(
                run_id=state.run_id,
                status=state.status,
                phase=state.phase,
                resumed=resumed,
                files_scanned=stats.files_scanned,
                bytes_scanned=stats.bytes_scanned,
                inserted=stats.inserted,
                updated=stats.updated,
                unchanged=stats.unchanged,
                missing_marked=stats.missing_marked,
                skipped_protected=stats.skipped_protected,
                skipped_reparse=stats.skipped_reparse,
                skipped_roots=stats.skipped_roots,
                hardlink_paths=stats.hardlink_paths,
                hardlink_bytes=stats.hardlink_bytes,
                errors=stats.errors,
                roots_total=len(state.roots),
                roots_processed=min(state.next_root_index, len(state.roots)),
                directories_processed=state.directories_processed,
                pending_directories=pending_total,
                elapsed_seconds=elapsed,
                eta_seconds=eta,
            )
        )

    def _finalize_run(
        self,
        state: _RunState,
        progress_callback: ProgressCallback | None,
        started: float,
        resumed: bool,
    ) -> None:
        now = utc_now_iso()
        stats = state.stats
        with self.connection:
            self.connection.execute(
                "DELETE FROM scan_queue WHERE run_id = ?", (state.run_id,)
            )
            self.connection.execute(
                "DELETE FROM scan_seen_paths WHERE run_id = ?", (state.run_id,)
            )
            self.connection.execute(
                "DELETE FROM scan_seen_inodes WHERE run_id = ?", (state.run_id,)
            )
            state.active_root_index = None
            state.active_dir = None
            state.active_cursor = None
            state.pending_directories = 0
            state.phase = "completed"
            state.status = "completed"
            stats.status = "completed"
            self.connection.execute(
                "UPDATE scan_runs SET finished_at = ?, files_scanned = ?, "
                "bytes_scanned = ?, status = 'completed' WHERE run_id = ?",
                (now, stats.files_scanned, stats.bytes_scanned, state.run_id),
            )
            self._persist_state(state, finished_at=now)
        self._emit_progress(state, progress_callback, started, resumed)

    # -- traversal --------------------------------------------------------- #

    def _check_guarded(
        self,
        path: str,
        anchor: str,
        *,
        allow_missing: bool = False,
    ) -> guardrails.GuardrailPathResult:
        return guardrails.check_guarded_path(
            path,
            anchor=anchor,
            extra_deny=self.extra_deny,
            policy=self.policy,
            allow_missing=allow_missing,
        )

    @staticmethod
    def _skip_bucket(reason: str) -> str:
        lowered = reason.casefold()
        if "reparse" in lowered or "junction" in lowered or "symlink" in lowered:
            return "reparse"
        return "protected"

    def _mount_gate_enabled(self) -> bool:
        """True when entries must stay inside the root's mount (POSIX only)."""

        return self.platform_kind == triage_platform.PLATFORM_POSIX

    def _root_scope(
        self, state: _RunState, root_index: int
    ) -> triage_platform.RootScope | None:
        """The scope bound before traversal; a missing one is refused (R1c rule 5).

        Scopes are never re-acquired implicitly: a root whose binding could not
        be proven at the start of the scan (or on resume) is not walked.
        """

        return state.root_scopes.get(root_index)

    def _allows_mount_entry(
        self,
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

        if not self._mount_gate_enabled():
            return True
        scope = self._root_scope(state, root_index)
        if scope is None:
            return False
        check = self.profile.check_entry(scope, path, info)
        if not check.allowed:
            logger.debug(
                "skipping mount boundary entry %s: %s",
                guardrails.redact_text(str(path)),
                guardrails.redact_text(str(check.reason)),
            )
        return bool(check.allowed)

    def _root_is_scan_eligible(
        self, root: str, volume: VolumeIdentity, stats: ScanStats
    ) -> bool:
        """Validate one root before its directory is queued for traversal."""

        letter = drive_letter(root)
        if letter and letter in self.exclude_drive_letters:
            stats.skipped_roots += 1
            logger.info("skipping excluded drive %s", letter)
            return False

        if _is_internal_root(root):
            stats.skipped_roots += 1
            logger.info(
                "skipping internal scan root %s",
                guardrails.redact_text(str(root)),
            )
            return False

        anchor = volume.root or _drive_root(root)
        root_result = self._check_guarded(root, anchor)
        if not root_result.safe:
            reason = root_result.reason
            if "does not exist" in reason.casefold():
                stats.errors += 1
                logger.warning(
                    "scan root does not exist: %s",
                    guardrails.redact_text(str(root)),
                )
            else:
                stats.skipped_roots += 1
                logger.warning(
                    "skipping protected scan root %s: %s",
                    guardrails.redact_text(str(root)),
                    guardrails.redact_text(str(reason)),
                )
            return False
        if root_result.info is None or not stat.S_ISDIR(root_result.info.st_mode):
            stats.errors += 1
            logger.warning(
                "scan root is not a readable directory: %s",
                guardrails.redact_text(str(root)),
            )
            return False
        return True

    def _traversal_key(self, path: str) -> str:
        """Key for ``scan_queue``/``scan_seen_paths`` on this platform.

        Windows keeps the pre-v5 ``os.path.normcase(os.path.abspath(...))`` form,
        so an interrupted v4 checkpoint stays resumable and non-ASCII uppercase
        names match their own seen row.  POSIX keeps the exact absolute path, so
        case variants never hide each other (M2 remediation R1a).
        """

        absolute = os.path.abspath(path)
        if self.platform_kind == triage_platform.PLATFORM_WINDOWS:
            return os.path.normcase(absolute)
        return absolute

    def _enqueue_directory(
        self, state: _RunState, root_index: int, path: str
    ) -> None:
        absolute = os.path.abspath(path)
        cursor = self.connection.execute(
            "INSERT OR IGNORE INTO scan_queue "
            "(run_id, root_index, path_key, path, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                state.run_id,
                int(root_index),
                self._traversal_key(absolute),
                absolute,
                utc_now_iso(),
            ),
        )
        if (cursor.rowcount or 0) > 0:
            state.pending_directories += 1

    def _advance_root(
        self,
        state: _RunState,
        progress_callback: ProgressCallback | None,
        started: float,
        resumed: bool,
    ) -> None:
        index = state.next_root_index
        root = state.roots[index]
        volume = state.volumes[root]
        with self.connection:
            state.next_root_index = index + 1
            eligible = self._root_is_scan_eligible(root, volume, state.stats)
            if eligible and self._mount_gate_enabled():
                # Bind again and require the start-of-scan identity: a root that
                # was unknown, or whose mount changed while it waited, is skipped
                # and never adopted later (R1c rule 4).
                start = state.bindings.get(index)
                fresh = self._start_binding(root, volume) if start is not None else None
                if (
                    start is None
                    or fresh is None
                    or not scan_identity.same_binding(start, fresh)
                ):
                    state.stats.skipped_mount += 1
                    logger.warning(
                        "skipping scan root whose mount identity is unknown or "
                        "changed: %s",
                        guardrails.redact_text(str(root)),
                    )
                    eligible = False
                else:
                    state.bindings[index] = fresh
                    state.root_scopes[index] = fresh.scope
            if eligible:
                state.scanned_roots.append(root)
                self._enqueue_directory(state, index, os.path.abspath(root))
            self._persist_state(state)
        self._emit_progress(state, progress_callback, started, resumed)

    def _activate_next_directory(self, state: _RunState) -> bool:
        row = self.connection.execute(
            "SELECT queue_id, root_index, path FROM scan_queue "
            "WHERE run_id = ? ORDER BY path_key, queue_id LIMIT 1",
            (state.run_id,),
        ).fetchone()
        if row is None:
            return False
        with self.connection:
            self.connection.execute(
                "DELETE FROM scan_queue WHERE queue_id = ?",
                (int(row["queue_id"]),),
            )
            state.active_root_index = int(row["root_index"])
            state.active_dir = str(row["path"])
            state.active_cursor = None
            state.pending_directories = max(0, state.pending_directories - 1)
            self._persist_state(state)
        return True

    @staticmethod
    def _clear_active(state: _RunState) -> None:
        state.active_root_index = None
        state.active_dir = None
        state.active_cursor = None
        state.directories_processed += 1

    def _traverse(
        self,
        state: _RunState,
        progress_callback: ProgressCallback | None,
        started: float,
        resumed: bool,
    ) -> None:
        while True:
            if state.active_dir is not None:
                self._process_active_directory(
                    state, progress_callback, started, resumed
                )
                continue
            if self._activate_next_directory(state):
                continue
            if state.next_root_index < len(state.roots):
                self._advance_root(state, progress_callback, started, resumed)
                continue
            break
        with self.connection:
            state.phase = "reconciling"
            self._persist_state(state)
        self._emit_progress(state, progress_callback, started, resumed)

    def _process_active_directory(
        self,
        state: _RunState,
        progress_callback: ProgressCallback | None,
        started: float,
        resumed: bool,
    ) -> None:
        directory = state.active_dir
        if directory is None:
            return
        if (
            state.active_root_index is None
            or state.active_root_index >= len(state.roots)
        ):
            with self.connection:
                self._clear_active(state)
                self._persist_state(state)
            self._emit_progress(state, progress_callback, started, resumed)
            return

        root_index = state.active_root_index
        root = state.roots[root_index]
        volume = state.volumes[root]
        anchor = volume.root or _drive_root(root)
        stats = state.stats
        current_result = self._check_guarded(directory, anchor)
        if (
            not current_result.safe
            or current_result.info is None
            or not stat.S_ISDIR(current_result.info.st_mode)
        ):
            if self._skip_bucket(current_result.reason) == "reparse":
                stats.skipped_reparse += 1
            else:
                stats.skipped_protected += 1
            logger.debug(
                "skipping unsafe directory during scan: %s",
                guardrails.redact_text(str(current_result.reason)),
            )
            with self.connection:
                self._clear_active(state)
                self._persist_state(state)
            self._emit_progress(state, progress_callback, started, resumed)
            return

        if not self._allows_mount_entry(
            state, root_index, directory, current_result.info
        ):
            stats.skipped_mount += 1
            with self.connection:
                self._clear_active(state)
                self._persist_state(state)
            self._emit_progress(state, progress_callback, started, resumed)
            return

        # #5b: re-read the mount table before listing.  A mount that appeared
        # after the start-of-scan binding leaves the root unproven, so the whole
        # root is dropped instead of walking under a stale identity.
        points = self._live_points(state, root_index, directory)
        if self._points_unstable(state, root_index, points):
            self._abandon_unstable_root(state, root_index, directory)
            self._emit_progress(state, progress_callback, started, resumed)
            return

        # Stream directory entries in checkpoint-sized chunks.  Sorting all of
        # os.scandir would materialize an arbitrarily large directory in memory;
        # scan_seen_paths is the durable resume frontier, so reloading a directory
        # simply skips entries whose committed chunk was already processed.
        try:
            with os.scandir(directory) as iterator:
                chunk: list[os.DirEntry[str]] = []
                for entry in iterator:
                    if self._at_or_below(entry.path, points):
                        stats.skipped_mount += 1
                        continue
                    path_key = self._traversal_key(entry.path)
                    already_seen = self.connection.execute(
                        "SELECT 1 FROM scan_seen_paths "
                        "WHERE run_id = ? AND path_key = ? LIMIT 1",
                        (state.run_id, path_key),
                    ).fetchone()
                    if already_seen is not None:
                        continue
                    chunk.append(entry)
                    if len(chunk) >= self.checkpoint_batch_size:
                        if not self._process_directory_chunk(
                            state,
                            chunk,
                            anchor,
                            root_index,
                            volume,
                            progress_callback,
                            started,
                            resumed,
                        ):
                            return
                        chunk = []
                if chunk and not self._process_directory_chunk(
                    state,
                    chunk,
                    anchor,
                    root_index,
                    volume,
                    progress_callback,
                    started,
                    resumed,
                ):
                    return
        except OSError:
            stats.errors += 1
            logger.warning(
                "cannot read directory: %s",
                guardrails.redact_text(str(directory)),
            )
            with self.connection:
                self._clear_active(state)
                self._persist_state(state)
            self._emit_progress(state, progress_callback, started, resumed)
            return

        with self.connection:
            self._clear_active(state)
            self._persist_state(state)
        self._emit_progress(state, progress_callback, started, resumed)

    def _live_points(
        self, state: _RunState, root_index: int, directory: str
    ) -> frozenset[str] | None:
        """Mount points below ``directory`` from a fresh mount-table read (rule 6).

        ``None`` means the mount table could not be proven, which rule 7 treats
        as an unstable root.  Only the shipped Linux profile can read the host
        mount table; a synthetic profile has none, so it contributes no live
        points and its own ``check_entry`` gate still rejects nested mounts.
        """

        if not self._real_mount_table():
            return frozenset()
        binding = state.bindings.get(root_index)
        if binding is None:
            return None
        try:
            return scan_identity.live_nested_points(
                self.profile, binding.scope, directory
            )
        except triage_platform.MountIdentityUnknown:
            return None

    def _points_unstable(
        self, state: _RunState, root_index: int, points: frozenset[str] | None
    ) -> bool:
        """Whether the live mount table shows a point the binding did not record.

        An empty set is stable; a non-empty one, or a table that could not be
        read, means the mount table moved under the root and rule 7 applies.
        Windows never reaches this check.
        """

        if not self._mount_gate_enabled():
            return False
        binding = state.bindings.get(root_index)
        if binding is None or points is None:
            return True
        return bool(points - frozenset(binding.nested_points))

    def _abandon_unstable_root(
        self, state: _RunState, root_index: int, directory: str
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
        with self.connection:
            dropped = self.connection.execute(
                "DELETE FROM scan_queue WHERE run_id = ? AND root_index = ?",
                (state.run_id, int(root_index)),
            ).rowcount
            state.pending_directories = max(
                0, state.pending_directories - (dropped or 0)
            )
            self._clear_active(state)
            self._persist_state(state)

    @staticmethod
    def _at_or_below(path: str, points: frozenset[str]) -> bool:
        """Whether ``path`` is a live nested mount point or sits below one."""

        target = os.path.normpath(str(path)).replace(os.sep, "/")
        for point in points:
            root = os.path.normpath(str(point)).replace(os.sep, "/")
            if root == "/" or target == root or target.startswith(root + "/"):
                return True
        return False

    def _process_directory_chunk(
        self,
        state: _RunState,
        chunk: list[os.DirEntry[str]],
        anchor: str,
        root_index: int,
        volume: VolumeIdentity,
        progress_callback: ProgressCallback | None,
        started: float,
        resumed: bool,
    ) -> bool:
        """Commit one directory chunk; ``False`` means the root was abandoned."""

        directory = state.active_dir or ""
        # #5b: the mount table is read again before the chunk is written.  A mount
        # that appeared while the chunk was listed drops the chunk and stops the
        # directory, so nothing is recorded under an unproven identity (rule 7).
        points = self._live_points(state, root_index, directory)
        if self._points_unstable(state, root_index, points):
            self._abandon_unstable_root(state, root_index, directory)
            self._emit_progress(state, progress_callback, started, resumed)
            return False
        counters = _snapshot_counters(state.stats)
        pending = state.pending_directories
        self.connection.execute("SAVEPOINT scan_chunk")
        unstable = False
        try:
            for entry in chunk:
                if self._at_or_below(entry.path, points):
                    state.stats.skipped_mount += 1
                    continue
                path = os.path.abspath(entry.path)
                path_key = self._traversal_key(path)
                cursor = self.connection.execute(
                    "INSERT OR IGNORE INTO scan_seen_paths "
                    "(run_id, path_key, abs_path) VALUES (?, ?, ?)",
                    (state.run_id, path_key, path),
                )
                if (cursor.rowcount or 0) == 0:
                    continue
                self._process_entry(state, entry, anchor, root_index, volume)
            # #5b: and again once every entry is processed, immediately before the
            # commit.  A mount that appeared while the entries were stat'ed or
            # hashed would otherwise slip into this inventory (rule 7).
            commit_points = self._live_points(state, root_index, directory)
            unstable = self._points_unstable(state, root_index, commit_points)
            if not unstable:
                # Releasing the outermost savepoint is the commit, so the checkpoint
                # row is written inside the same savepoint as the chunk's rows: a
                # failed or interrupted checkpoint write can never leave committed
                # inventory behind a stale counter (R1c review remediation 2).
                state.active_cursor = chunk[-1].name
                self._persist_state(state)
        except BaseException:
            self._roll_back_chunk(state, counters, pending)
            raise
        if unstable:
            self._roll_back_chunk(state, counters, pending)
            self._abandon_unstable_root(state, root_index, directory)
            self._emit_progress(state, progress_callback, started, resumed)
            return False
        self.connection.execute("RELEASE SAVEPOINT scan_chunk")
        self.connection.commit()
        self._emit_progress(state, progress_callback, started, resumed)
        return True

    def _roll_back_chunk(
        self, state: _RunState, counters: dict[str, int], pending: int
    ) -> None:
        """Discard every row and counter a chunk changed (rule 7).

        The chunk is written inside ``SAVEPOINT scan_chunk``, so rows, queued
        directories and seen paths all disappear together.  The Python state the
        chunk advanced is restored beside it: every ``ScanStats`` counter and
        ``pending_directories``, which ``_enqueue_directory`` increments for each
        queued subdirectory.
        """

        self.connection.execute("ROLLBACK TO SAVEPOINT scan_chunk")
        self.connection.execute("RELEASE SAVEPOINT scan_chunk")
        _restore_counters(state.stats, counters)
        state.pending_directories = pending

    def _process_entry(
        self,
        state: _RunState,
        entry: os.DirEntry[str],
        anchor: str,
        root_index: int,
        volume: VolumeIdentity,
    ) -> None:
        stats = state.stats
        path = entry.path
        if (
            entry.name.casefold() in _INTERNAL_DIRECTORY_NAMES
            or self._is_database_artifact(path)
        ):
            logger.debug(
                "skipping internal scanner path %s",
                guardrails.redact_text(str(path)),
            )
            return
        result = self._check_guarded(path, anchor)
        if not result.safe:
            if self._skip_bucket(result.reason) == "reparse":
                stats.skipped_reparse += 1
            else:
                stats.skipped_protected += 1
            logger.debug(
                "skipping guarded entry %s: %s",
                guardrails.redact_text(str(path)),
                guardrails.redact_text(str(result.reason)),
            )
            return
        if result.info is None:
            return
        if not self._allows_mount_entry(state, root_index, path, result.info):
            stats.skipped_mount += 1
            return
        if stat.S_ISDIR(result.info.st_mode):
            self._enqueue_directory(state, root_index, path)
            return
        if not stat.S_ISREG(result.info.st_mode):
            return

        try:
            # ``DirEntry.stat`` on Windows reports ``st_nlink`` as 0, so use
            # ``os.stat`` for accurate hardlink counts and file ids.
            stat_result = os.stat(path, follow_symlinks=False)
        except OSError:
            stats.errors += 1
            logger.warning(
                "cannot stat entry: %s",
                guardrails.redact_text(str(path)),
            )
            return

        self._record_file(path, stat_result, volume, state)

    def _record_file(
        self,
        path: str,
        stat_result: os.stat_result,
        volume: VolumeIdentity,
        state: _RunState,
    ) -> None:
        stats = state.stats
        run_id = state.run_id
        size_bytes = int(stat_result.st_size)
        inode_id = _inode_id(stat_result)
        filename = os.path.basename(path)

        stats.files_scanned += 1
        hardlink_seen = False
        if inode_id is not None:
            cursor = self.connection.execute(
                "INSERT OR IGNORE INTO scan_seen_inodes "
                "(run_id, inode_id, first_path) VALUES (?, ?, ?)",
                (run_id, inode_id, os.path.abspath(path)),
            )
            hardlink_seen = (cursor.rowcount or 0) == 0
        if hardlink_seen:
            stats.hardlink_paths += 1
            if self.count_hardlinks_once:
                stats.hardlink_bytes += size_bytes
            else:
                stats.bytes_scanned += size_bytes
        else:
            stats.bytes_scanned += size_bytes

        abs_path = os.path.abspath(path)
        rel_path = _relative_to_volume(path, volume.root)
        record = _FileRecord(
            drive_serial=volume.serial,
            drive_label=volume.label,
            rel_path=rel_path,
            abs_path=abs_path,
            parent_dir=os.path.dirname(abs_path),
            filename=filename,
            ext=os.path.splitext(filename)[1].lower(),
            size_bytes=size_bytes,
            mtime_utc=to_utc_iso(stat_result.st_mtime) or "",
            ctime_utc=to_utc_iso(stat_result.st_ctime) or "",
            inode_id=inode_id,
            nlink=max(1, int(getattr(stat_result, "st_nlink", 1) or 1)),
            path_key=triage_schema_v5.compute_path_key(abs_path, self.platform_kind),
            rel_path_key=triage_schema_v5.compute_rel_path_key(
                rel_path, self.platform_kind
            ),
        )
        self.connection.execute(
            "INSERT OR IGNORE INTO scan_seen_paths "
            "(run_id, path_key, abs_path) VALUES (?, ?, ?)",
            (run_id, self._traversal_key(record.abs_path), record.abs_path),
        )

        existing = self._find_existing(record)
        try:
            if existing is None:
                self._insert_file(record, run_id)
                stats.inserted += 1
            elif self._matches(existing, record):
                stats.unchanged += 1
            else:
                self._update_file(existing, record, run_id)
                stats.updated += 1
        except sqlite3.IntegrityError:
            stats.errors += 1
            logger.warning(
                "conflicting inventory row for volume %s path %s",
                guardrails.redact_text(str(record.drive_serial)),
                guardrails.redact_text(str(record.rel_path)),
            )

    # -- persistence ------------------------------------------------------- #

    def _find_existing(self, record: _FileRecord) -> sqlite3.Row | None:
        if record.drive_serial is not None:
            row = self.connection.execute(
                f"SELECT {_EXISTING_COLUMNS} FROM files "
                "WHERE drive_serial = ? AND rel_path_key = ?",
                (record.drive_serial, record.rel_path_key),
            ).fetchone()
            if row is not None:
                return row
        return self.connection.execute(
            f"SELECT {_EXISTING_COLUMNS} FROM files WHERE path_key = ?",
            (record.path_key,),
        ).fetchone()

    @staticmethod
    def _matches(existing: sqlite3.Row, record: _FileRecord) -> bool:
        expected: dict[str, Any] = {
            "drive_serial": record.drive_serial,
            "drive_label": record.drive_label,
            "rel_path": record.rel_path,
            "abs_path": record.abs_path,
            "parent_dir": record.parent_dir,
            "filename": record.filename,
            "ext": record.ext,
            "size_bytes": record.size_bytes,
            "mtime_utc": record.mtime_utc,
            "ctime_utc": record.ctime_utc,
            "inode_id": record.inode_id,
            "nlink": record.nlink,
            "status": "active",
        }
        return all(existing[column] == expected[column] for column in _COMPARED_COLUMNS)

    def _insert_file(self, record: _FileRecord, run_id: int) -> None:
        self.connection.execute(
            "INSERT INTO files ("
            "drive_serial, drive_label, rel_path, abs_path, parent_dir, filename, "
            "ext, size_bytes, mtime_utc, ctime_utc, inode_id, nlink, is_reparse, "
            "partial_hash, full_hash, scan_run_id, status, content_generation, "
            "path_key, rel_path_key"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, NULL, ?, 'active', 1, "
            "?, ?)",
            (
                record.drive_serial,
                record.drive_label,
                record.rel_path,
                record.abs_path,
                record.parent_dir,
                record.filename,
                record.ext,
                record.size_bytes,
                record.mtime_utc,
                record.ctime_utc,
                record.inode_id,
                record.nlink,
                run_id,
                record.path_key,
                record.rel_path_key,
            ),
        )

    def _update_file(
        self, existing: sqlite3.Row, record: _FileRecord, run_id: int
    ) -> None:
        # Hashes are invalidated only when size or mtime changed; Phase 2 re-hashes
        # those files.  Unchanged files are never written at all.  Any scan-detected
        # change bumps the durable content generation and returns pending decisions
        # for the prior content to review.
        old_generation = int(existing["content_generation"] or 0)
        new_generation = max(1, old_generation + 1)
        self.connection.execute(
            "UPDATE files SET "
            "drive_serial = ?, drive_label = ?, rel_path = ?, abs_path = ?, "
            "parent_dir = ?, filename = ?, ext = ?, size_bytes = ?, mtime_utc = ?, "
            "ctime_utc = ?, inode_id = ?, nlink = ?, is_reparse = 0, "
            "path_key = ?, rel_path_key = ?, "
            "partial_hash = CASE WHEN size_bytes != ? OR mtime_utc != ? "
            "THEN NULL ELSE partial_hash END, "
            "full_hash = CASE WHEN size_bytes != ? OR mtime_utc != ? "
            "THEN NULL ELSE full_hash END, "
            "scan_run_id = ?, status = 'active', "
            "content_generation = COALESCE(content_generation, 0) + 1 "
            "WHERE file_id = ?",
            (
                record.drive_serial,
                record.drive_label,
                record.rel_path,
                record.abs_path,
                record.parent_dir,
                record.filename,
                record.ext,
                record.size_bytes,
                record.mtime_utc,
                record.ctime_utc,
                record.inode_id,
                record.nlink,
                record.path_key,
                record.rel_path_key,
                record.size_bytes,
                record.mtime_utc,
                record.size_bytes,
                record.mtime_utc,
                run_id,
                existing["file_id"],
            ),
        )
        content_identity.invalidate_stale_decisions(
            self.connection,
            int(existing["file_id"]),
            new_generation,
            now_iso=utc_now_iso(),
        )

    @staticmethod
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

    def _reconcile_missing(
        self,
        state: _RunState,
        progress_callback: ProgressCallback | None,
        started: float,
        resumed: bool,
    ) -> None:
        stats = state.stats
        if stats.errors:
            logger.warning(
                "skipping missing-file reconciliation: %d filesystem error(s)",
                stats.errors,
            )
            return
        if not state.scanned_roots:
            return
        scanned_norms = {self._traversal_key(root) for root in state.scanned_roots}
        root_norms = sorted(scanned_norms)
        # POSIX only: a requested root that was never walked — its mount identity
        # was unknown, or #5b abandoned it — cannot prove any of its files gone, so
        # nothing below it is reconciled.  Both lists are persisted, so a resume
        # keeps the same exclusion.
        excluded_norms = (
            [
                norm
                for norm in (self._traversal_key(root) for root in state.roots)
                if norm not in scanned_norms
            ]
            if self._mount_gate_enabled()
            else []
        )
        last_id = max(0, int(state.reconcile_last_file_id or 0))
        while True:
            rows = self.connection.execute(
                "SELECT file_id, abs_path, content_generation FROM files "
                "WHERE status = 'active' AND file_id > ? "
                "ORDER BY file_id LIMIT ?",
                (last_id, _MISSING_BATCH_SIZE),
            ).fetchall()
            if not rows:
                break
            now_iso = utc_now_iso()
            missing: list[tuple[int, int]] = []
            for row in rows:
                file_id = int(row["file_id"])
                last_id = file_id
                abs_norm = self._traversal_key(str(row["abs_path"]))
                if not any(_is_within(abs_norm, norm) for norm in root_norms):
                    continue
                if excluded_norms and self._skipped_subtree(
                    abs_norm, excluded_norms, scanned_norms
                ):
                    continue
                # Scoped by the traversal key that scan_seen_paths is written with,
                # so non-ASCII uppercase names match on Windows and two POSIX case
                # variants never mark each other missing.
                seen = self.connection.execute(
                    "SELECT 1 FROM scan_seen_paths "
                    "WHERE run_id = ? AND path_key = ? LIMIT 1",
                    (state.run_id, abs_norm),
                ).fetchone()
                if seen is not None:
                    continue
                generation = max(1, int(row["content_generation"] or 0) + 1)
                missing.append((file_id, generation))
            with self.connection:
                if missing:
                    self.connection.executemany(
                        "UPDATE files SET status = 'missing', "
                        "content_generation = COALESCE(content_generation, 0) + 1 "
                        "WHERE file_id = ?",
                        [(file_id,) for file_id, _generation in missing],
                    )
                    for file_id, generation in missing:
                        content_identity.invalidate_stale_decisions(
                            self.connection,
                            file_id,
                            generation,
                            now_iso=now_iso,
                        )
                    stats.missing_marked += len(missing)
                state.reconcile_last_file_id = last_id
                self._persist_state(state)
            self._emit_progress(state, progress_callback, started, resumed)


# --------------------------------------------------------------------------- #
# Config-driven entry point
# --------------------------------------------------------------------------- #


def scan_configured(
    config_path: str | os.PathLike[str] | None = None,
    *,
    roots: Iterable[str | os.PathLike[str]] | None = None,
    database_path: str | os.PathLike[str] | None = None,
    volume_resolver: VolumeResolver | None = None,
    resume: bool = True,
    resume_run_id: int | None = None,
    progress_callback: ProgressCallback | None = None,
) -> ScanStats:
    """Run a scan using ``triage.config.json`` (or explicit arguments).

    ``scan.roots`` is empty by default, so this function refuses to guess a volume
    and raises :class:`ValueError` instead of touching a live drive.
    """

    settings = load_scan_settings(config_path)
    selected = (
        tuple(os.fspath(root) for root in roots)
        if roots is not None
        else settings.roots
    )
    if not selected:
        raise ValueError("no scan roots configured; refusing to guess a volume")

    db_path = database_path or settings.database_path
    if not db_path:
        raise ValueError("no database path configured (artifacts.database)")

    connection = connect_database(db_path)
    try:
        scanner = InventoryScanner(
            connection, settings=settings, volume_resolver=volume_resolver
        )
        return scanner.scan(
            selected,
            resume=resume,
            resume_run_id=resume_run_id,
            progress_callback=progress_callback,
        )
    finally:
        connection.close()

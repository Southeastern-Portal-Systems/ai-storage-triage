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
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import triage_guardrails as guardrails
import triage_identity as content_identity
from triage_schema import connect_database, to_utc_iso, utc_now_iso

logger = logging.getLogger(__name__)

REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = REPO_ROOT / "config" / "triage.config.json"

VolumeResolver = Callable[[str], "VolumeIdentity"]

_INTERNAL_DIRECTORY_NAMES = frozenset({"_quarantine", ".runtime"})
_DATABASE_ARTIFACT_SUFFIXES = ("", "-wal", "-shm", "-journal")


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


def settings_from_config(config: dict[str, Any]) -> ScanSettings:
    """Build :class:`ScanSettings` from an already validated config mapping."""

    scan = config.get("scan", {})
    artifacts = config.get("artifacts", {})
    exclude = frozenset(
        str(letter).strip().rstrip(":").upper()
        for letter in scan.get("exclude_drive_letters", [])
        if str(letter).strip()
    )
    database = artifacts.get("database")
    return ScanSettings(
        roots=tuple(str(root) for root in scan.get("roots", [])),
        extra_deny=tuple(str(path) for path in scan.get("extra_deny", [])),
        exclude_drive_letters=exclude,
        count_hardlinks_once=scan.get("count_hardlinks_once", True) is not False,
        database_path=str(database) if database else None,
        policy=guardrails.policy_from_config(config),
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


# --------------------------------------------------------------------------- #
# Scan statistics
# --------------------------------------------------------------------------- #


@dataclass
class ScanStats:
    """Counters returned by :meth:`InventoryScanner.scan`."""

    run_id: int = 0
    roots: tuple[str, ...] = ()
    status: str = "running"
    files_scanned: int = 0
    bytes_scanned: int = 0
    inserted: int = 0
    updated: int = 0
    unchanged: int = 0
    missing_marked: int = 0
    skipped_protected: int = 0
    skipped_reparse: int = 0
    skipped_roots: int = 0
    hardlink_paths: int = 0
    hardlink_bytes: int = 0
    errors: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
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


# --------------------------------------------------------------------------- #
# Scanner
# --------------------------------------------------------------------------- #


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
    ) -> None:
        self.connection = connection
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
        self.volume_resolver: VolumeResolver = volume_resolver or resolve_volume
        self._database_artifacts = self._resolve_database_artifacts()

    def _resolve_database_artifacts(self) -> frozenset[str]:
        """Return normalized paths of the active database and its sidecar files."""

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
        for base in candidates:
            for suffix in _DATABASE_ARTIFACT_SUFFIXES:
                artifacts.add(os.path.normcase(base + suffix))
        return frozenset(artifacts)

    def _is_database_artifact(self, path: str) -> bool:
        return os.path.normcase(os.path.abspath(path)) in self._database_artifacts

    # -- public API -------------------------------------------------------- #

    def scan(self, roots: Iterable[str | os.PathLike[str]]) -> ScanStats:
        """Inventory ``roots`` and return aggregate counters.

        All database writes for files happen in one transaction.  A failed scan is
        recorded with ``status = 'failed'`` before the exception is re-raised.
        """

        root_list = _dedupe_roots(os.fspath(root) for root in roots)
        if not root_list:
            raise ValueError("at least one scan root is required")

        stats = ScanStats(roots=root_list)
        volumes = {root: self.volume_resolver(root) for root in root_list}
        stats.run_id = self._start_run(root_list, volumes)
        seen_paths: set[str] = set()
        seen_inodes: dict[str, str] = {}

        try:
            with self.connection:
                scanned_roots: list[str] = []
                for root in root_list:
                    if self._scan_root(
                        root, volumes[root], stats, seen_paths, seen_inodes
                    ):
                        scanned_roots.append(root)
                if stats.errors == 0 and scanned_roots:
                    self._mark_missing(tuple(scanned_roots), seen_paths, stats)
                elif stats.errors:
                    logger.warning(
                        "skipping missing-file reconciliation: %d filesystem error(s)",
                        stats.errors,
                    )
        except BaseException:
            self.connection.rollback()
            stats.status = "failed"
            self._finish_run(stats)
            logger.exception("scan run %s failed", stats.run_id)
            raise

        stats.status = "completed"
        self._finish_run(stats)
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

    # -- scan-run bookkeeping --------------------------------------------- #

    def _start_run(
        self, roots: tuple[str, ...], volumes: dict[str, VolumeIdentity]
    ) -> int:
        roots_payload = [
            {
                "path": root,
                "volume_root": volumes[root].root,
                "drive_serial": volumes[root].serial,
                "drive_label": volumes[root].label,
            }
            for root in roots
        ]
        with self.connection:
            cursor = self.connection.execute(
                "INSERT INTO scan_runs (started_at, roots_json, status) "
                "VALUES (?, ?, 'running')",
                (utc_now_iso(), json.dumps(roots_payload, sort_keys=True)),
            )
        run_id = cursor.lastrowid
        if run_id is None:
            raise RuntimeError("SQLite did not return a scan run id")
        return int(run_id)

    def _finish_run(self, stats: ScanStats) -> None:
        with self.connection:
            self.connection.execute(
                "UPDATE scan_runs SET finished_at = ?, files_scanned = ?, "
                "bytes_scanned = ?, status = ? WHERE run_id = ?",
                (
                    utc_now_iso(),
                    stats.files_scanned,
                    stats.bytes_scanned,
                    stats.status,
                    stats.run_id,
                ),
            )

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

    def _scan_root(
        self,
        root: str,
        volume: VolumeIdentity,
        stats: ScanStats,
        seen_paths: set[str],
        seen_inodes: dict[str, str],
    ) -> bool:
        """Walk one root; return True only when traversal was actually started."""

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

        pending: list[str] = [os.path.abspath(root)]
        while pending:
            current = pending.pop()
            current_result = self._check_guarded(current, anchor)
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
                continue
            try:
                with os.scandir(current) as iterator:
                    entries = sorted(iterator, key=lambda item: os.path.normcase(item.name))
            except OSError:
                stats.errors += 1
                logger.warning(
                    "cannot read directory: %s",
                    guardrails.redact_text(str(current)),
                )
                continue

            child_directories: list[str] = []
            for entry in entries:
                path = entry.path
                if (
                    entry.name.casefold() in _INTERNAL_DIRECTORY_NAMES
                    or self._is_database_artifact(path)
                ):
                    logger.debug(
                        "skipping internal scanner path %s",
                        guardrails.redact_text(str(path)),
                    )
                    continue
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
                    continue
                if result.info is None:
                    continue
                if stat.S_ISDIR(result.info.st_mode):
                    child_directories.append(path)
                    continue
                if not stat.S_ISREG(result.info.st_mode):
                    continue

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
                    continue

                self._record_file(
                    path, stat_result, volume, stats, seen_paths, seen_inodes
                )

            pending.extend(reversed(child_directories))
        return True

    def _record_file(
        self,
        path: str,
        stat_result: os.stat_result,
        volume: VolumeIdentity,
        stats: ScanStats,
        seen_paths: set[str],
        seen_inodes: dict[str, str],
    ) -> None:
        size_bytes = int(stat_result.st_size)
        inode_id = _inode_id(stat_result)
        filename = os.path.basename(path)

        stats.files_scanned += 1
        if inode_id is not None and inode_id in seen_inodes:
            stats.hardlink_paths += 1
            if self.count_hardlinks_once:
                stats.hardlink_bytes += size_bytes
            else:
                stats.bytes_scanned += size_bytes
        else:
            stats.bytes_scanned += size_bytes
            if inode_id is not None:
                seen_inodes[inode_id] = path

        record = _FileRecord(
            drive_serial=volume.serial,
            drive_label=volume.label,
            rel_path=_relative_to_volume(path, volume.root),
            abs_path=os.path.abspath(path),
            parent_dir=os.path.dirname(os.path.abspath(path)),
            filename=filename,
            ext=os.path.splitext(filename)[1].lower(),
            size_bytes=size_bytes,
            mtime_utc=to_utc_iso(stat_result.st_mtime) or "",
            ctime_utc=to_utc_iso(stat_result.st_ctime) or "",
            inode_id=inode_id,
            nlink=max(1, int(getattr(stat_result, "st_nlink", 1) or 1)),
        )
        seen_paths.add(record.abs_path)

        existing = self._find_existing(record)
        try:
            if existing is None:
                self._insert_file(record, stats.run_id)
                stats.inserted += 1
            elif self._matches(existing, record):
                stats.unchanged += 1
            else:
                self._update_file(existing, record, stats.run_id)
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
                "WHERE drive_serial = ? AND rel_path = ?",
                (record.drive_serial, record.rel_path),
            ).fetchone()
            if row is not None:
                return row
        return self.connection.execute(
            f"SELECT {_EXISTING_COLUMNS} FROM files WHERE abs_path = ?",
            (record.abs_path,),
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
            "partial_hash, full_hash, scan_run_id, status, content_generation"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, NULL, ?, 'active', 1)",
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

    def _mark_missing(
        self, roots: tuple[str, ...], seen_paths: set[str], stats: ScanStats
    ) -> None:
        root_norms = [os.path.normcase(os.path.abspath(root)) for root in roots]
        seen_norms = {os.path.normcase(path) for path in seen_paths}
        rows = self.connection.execute(
            "SELECT file_id, abs_path, content_generation "
            "FROM files WHERE status = 'active'"
        ).fetchall()
        missing = [
            (
                int(row["file_id"]),
                max(1, int(row["content_generation"] or 0) + 1),
            )
            for row in rows
            if os.path.normcase(row["abs_path"]) not in seen_norms
            and any(
                _is_within(os.path.normcase(row["abs_path"]), root_norm)
                for root_norm in root_norms
            )
        ]
        if missing:
            self.connection.executemany(
                "UPDATE files SET status = 'missing', "
                "content_generation = COALESCE(content_generation, 0) + 1 "
                "WHERE file_id = ?",
                [(file_id,) for file_id, _generation in missing],
            )
            now_iso = utc_now_iso()
            for file_id, generation in missing:
                content_identity.invalidate_stale_decisions(
                    self.connection,
                    file_id,
                    generation,
                    now_iso=now_iso,
                )
        stats.missing_marked = len(missing)


# --------------------------------------------------------------------------- #
# Config-driven entry point
# --------------------------------------------------------------------------- #


def scan_configured(
    config_path: str | os.PathLike[str] | None = None,
    *,
    roots: Iterable[str | os.PathLike[str]] | None = None,
    database_path: str | os.PathLike[str] | None = None,
    volume_resolver: VolumeResolver | None = None,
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
        return scanner.scan(selected)
    finally:
        connection.close()

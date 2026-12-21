"""Phase 5 quarantine executor: confidence gate, guardrail re-check, rollback.

The executor is the only module that moves user files.  It is deliberately
conservative:

* ``dry_run=True`` is the default; a dry run performs zero filesystem writes and
  zero database writes.
* Only ``triage_decisions`` rows with ``verdict='quarantine'``,
  ``confidence >= min_confidence`` (default ``0.90``), and ``status='pending'`` are
  eligible.
* Every candidate is re-checked against the hard deny-list, reparse points, and
  cloud placeholders immediately before the move, even when the database row and
  LLM verdict disagree.
* Sources must still match the analyzed inventory size/mtime (and stored full
  hash when present); stale decisions are returned to ``review``.  Duplicate
  group moves require a verified surviving active copy, and offline drives are
  blocked rather than treated as empty.
* Same-volume moves use :func:`os.replace` (no copy).  Cross-volume moves copy to a
  temporary sibling, verify size and SHA-256, rename into place, and only then
  remove the source.
* Every successful move is recorded in ``quarantine_actions``; rollback restores
  the exact original path and never overwrites an existing file.
* Permanent deletion exists only in :func:`purge_quarantine`, which requires both
  ``confirm=True`` and ``dry_run=False`` and only touches files inside a
  ``_QUARANTINE`` folder that are older than the cooling-off period.

Untrusted values (paths, LLM reasons) are treated as data and redacted before
they are written to SQLite.  Nothing in this module reads ``.env`` files or
environment variables.
"""

from __future__ import annotations

import errno
import hashlib
import os
import re
import shutil
import sqlite3
import stat
import uuid
from collections.abc import Iterable, Sequence
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import triage_guardrails as guardrails
import triage_schema as schema

QUARANTINE_FOLDER_NAME = "_QUARANTINE"
DEFAULT_MIN_CONFIDENCE = 0.90
DEFAULT_PURGE_AFTER_DAYS = 30
COPY_CHUNK_BYTES = 1024 * 1024
_PARTIAL_PREFIX = ".triage-part-"
_BATCH_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{index}" for index in range(1, 10)),
        *(f"LPT{index}" for index in range(1, 10)),
    }
)

ITEM_STATUSES: tuple[str, ...] = (
    "planned",
    "moved",
    "blocked",
    "skipped",
    "failed",
    "missing",
    "restored",
    "purged",
)


@dataclass(frozen=True)
class QuarantineItem:
    """Outcome for one candidate path."""

    file_id: int | None
    original_path: str
    quarantine_path: str
    size_bytes: int
    status: str
    reason: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "file_id": self.file_id,
            "original_path": self.original_path,
            "quarantine_path": self.quarantine_path,
            "size_bytes": self.size_bytes,
            "status": self.status,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class QuarantineResult:
    """Aggregate result of an execute/rollback/purge call."""

    batch_id: str | None
    dry_run: bool
    items: tuple[QuarantineItem, ...] = ()
    approval_required: bool = False

    def _count(self, status: str) -> int:
        return sum(1 for item in self.items if item.status == status)

    @property
    def moved(self) -> int:
        return self._count("moved")

    @property
    def planned(self) -> int:
        return self._count("planned")

    @property
    def blocked(self) -> int:
        return self._count("blocked")

    @property
    def skipped(self) -> int:
        return self._count("skipped") + self._count("missing")

    @property
    def failed(self) -> int:
        return self._count("failed")

    @property
    def restored(self) -> int:
        return self._count("restored")

    @property
    def purged(self) -> int:
        return self._count("purged")

    @property
    def total_bytes(self) -> int:
        return sum(item.size_bytes for item in self.items)

    def as_dict(self) -> dict[str, Any]:
        return {
            "batch_id": self.batch_id,
            "dry_run": self.dry_run,
            "approval_required": self.approval_required,
            "counts": {
                "planned": self.planned,
                "moved": self.moved,
                "blocked": self.blocked,
                "skipped": self.skipped,
                "failed": self.failed,
                "restored": self.restored,
                "purged": self.purged,
            },
            "total_bytes": self.total_bytes,
            "items": [item.as_dict() for item in self.items],
        }


# --------------------------------------------------------------------------- #
# Path and filesystem primitives
# --------------------------------------------------------------------------- #


def _absolute(path: str | os.PathLike[str]) -> str:
    return os.path.abspath(os.fspath(path))


def _volume_root(path: str | os.PathLike[str]) -> Path:
    absolute = _absolute(path)
    drive, _tail = os.path.splitdrive(absolute)
    return Path(drive + os.sep) if drive else Path(os.sep)


def _drive_available(path: str | os.PathLike[str]) -> bool:
    """Return whether the volume anchor for ``path`` is present.

    A missing volume must never be treated as an empty drive or as a reason to
    continue moving copies of files that live there.
    """

    try:
        return os.path.exists(_volume_root(path))
    except OSError:
        return False


def validate_batch_id(batch_id: Any) -> str:
    """Return a validated batch id or raise :class:`ValueError`.

    Batch ids become path components, so they are restricted to a conservative
    ASCII alphabet and can never traverse, escape, or name a Windows device.
    """

    if not isinstance(batch_id, str):
        raise ValueError("batch_id must be a string")
    if not _BATCH_ID_RE.fullmatch(batch_id) or ".." in batch_id:
        raise ValueError("batch_id must be 1-64 ASCII letters, digits, '.', '_' or '-'")
    if batch_id.endswith((".", " ")):
        raise ValueError("batch_id must not end with a dot or space")
    stem = batch_id.split(".", 1)[0].rstrip(" .").upper()
    if stem in _WINDOWS_RESERVED_NAMES:
        raise ValueError("batch_id must not be a Windows reserved device name")
    return batch_id


def _validate_relative_path(relative: Path) -> Path:
    if relative.is_absolute() or relative.drive:
        raise ValueError("relative path must not be absolute or drive-qualified")
    for component in relative.parts:
        guardrails.validate_path_component(component)
    return relative


def validate_quarantine_root(
    drive_root: str | os.PathLike[str] | None,
    quarantine_root: str | os.PathLike[str] | None,
) -> Path | None:
    """Return the canonical quarantine root for an explicit drive root.

    ``quarantine_root`` is accepted only as an explicit confirmation of
    ``<drive_root>/_QUARANTINE``; it can never relocate quarantine outside that
    boundary.  With no ``drive_root`` the caller derives each source's volume root.
    """

    if drive_root is None:
        if quarantine_root is not None:
            raise ValueError("quarantine_root requires an explicit drive_root")
        return None
    guardrails.validate_path_form(drive_root)
    root = Path(_absolute(drive_root))
    expected = root / QUARANTINE_FOLDER_NAME
    if quarantine_root is not None:
        guardrails.validate_path_form(quarantine_root)
        candidate = Path(_absolute(quarantine_root))
        if guardrails.normalize_path(candidate) != guardrails.normalize_path(expected):
            raise ValueError("quarantine_root must equal <drive_root>/_QUARANTINE")
    return expected


def _quarantine_path_structure(
    path: str | os.PathLike[str], batch_id: Any
) -> tuple[Path, Path, Path]:
    """Validate a stored quarantine path and return ``(root, qroot, batch_root)``."""

    guardrails.validate_path_form(path)
    raw_path = os.fspath(path)
    if not os.path.isabs(raw_path):
        raise ValueError("quarantine path must be absolute")
    validated_batch = validate_batch_id(batch_id)
    absolute = Path(_absolute(raw_path))
    parts = absolute.parts
    matches = [
        index
        for index, component in enumerate(parts)
        if component.casefold() == QUARANTINE_FOLDER_NAME.casefold()
    ]
    if len(matches) != 1:
        raise ValueError("quarantine path must contain exactly one _QUARANTINE folder")
    index = matches[0]
    if index == 0 or index + 2 >= len(parts):
        raise ValueError("quarantine path is not inside a batch folder")
    actual_batch = parts[index + 1]
    guardrails.validate_path_component(actual_batch)
    if actual_batch.casefold() != validated_batch.casefold():
        raise ValueError("quarantine path is not inside its recorded batch folder")
    for component in parts[index + 2 :]:
        guardrails.validate_path_component(component)

    root = Path(*parts[:index])
    qroot = root / QUARANTINE_FOLDER_NAME
    batch_root = qroot / actual_batch
    canonical_path = guardrails.normalize_path(absolute)
    canonical_qroot = guardrails.normalize_path(qroot)
    canonical_batch_root = guardrails.normalize_path(batch_root)
    if canonical_path in (canonical_qroot, canonical_batch_root):
        raise ValueError("quarantine path must point to a file inside its batch folder")
    if not _is_within(canonical_path, canonical_qroot):
        raise ValueError("quarantine path is outside the canonical quarantine root")
    if not _is_within(canonical_path, canonical_batch_root):
        raise ValueError("quarantine path is outside its batch folder")
    return root, qroot, batch_root


def _is_within(path: str | os.PathLike[str], root: str | os.PathLike[str]) -> bool:
    candidate = guardrails.normalize_path(path).rstrip("\\/")
    anchor = guardrails.normalize_path(root).rstrip("\\/")
    return candidate == anchor or candidate.startswith(anchor + os.sep)


def _relative_to_root(path: str, root: str) -> Path | None:
    """Return a ``..``-free relative path, or ``None`` for a different root."""

    try:
        relative = os.path.relpath(_absolute(path), _absolute(root))
    except ValueError:
        return None
    if os.path.isabs(relative):
        return None
    if relative == os.pardir or relative.startswith(os.pardir + os.sep):
        return None
    return Path(relative)


def _same_device(first: str, second: str) -> bool:
    try:
        first_device = os.stat(first, follow_symlinks=False).st_dev
        second_device = os.stat(second, follow_symlinks=False).st_dev
    except OSError:
        return False
    return first_device == second_device


def _sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(COPY_CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _delete_file(path: str) -> None:
    """Delete one already-verified path (quarantine purge or temp cleanup only)."""

    try:
        os.remove(path)
    except FileNotFoundError:
        return


def _discard_partial(path: str) -> None:
    if _PARTIAL_PREFIX in os.path.basename(path):
        _delete_file(path)


def _copy_verify_then_remove(source: str, destination: str) -> None:
    """Cross-volume move: copy, verify size + SHA-256, rename, then remove source."""

    destination_dir = os.path.dirname(destination)
    partial = os.path.join(
        destination_dir,
        f"{_PARTIAL_PREFIX}{os.path.basename(destination)}-{uuid.uuid4().hex}",
    )
    try:
        shutil.copy2(source, partial)
        source_size = os.path.getsize(source)
        if os.path.getsize(partial) != source_size:
            raise OSError("quarantine copy size verification failed")
        if _sha256(source) != _sha256(partial):
            raise OSError("quarantine copy hash verification failed")
        os.replace(partial, destination)
    except BaseException:
        _discard_partial(partial)
        raise

    try:
        _delete_file(source)
    except BaseException:
        # The verified copy is in place but the source could not be removed; undo
        # the copy so the file is never duplicated or lost.
        _delete_file(destination)
        raise


def _atomic_move(source: str, destination: str) -> str:
    """Move ``source`` to ``destination``; return ``"rename"`` or ``"copy"``."""

    if os.path.lexists(destination):
        raise FileExistsError(f"destination already exists: {destination}")

    if _same_device(source, os.path.dirname(destination)):
        try:
            os.replace(source, destination)
        except OSError as error:
            if error.errno != errno.EXDEV:
                raise
            _copy_verify_then_remove(source, destination)
        else:
            if not os.path.exists(destination):
                raise OSError("quarantine move did not produce the destination file")
            return "rename"
        if not os.path.exists(destination):
            raise OSError("quarantine copy did not produce the destination file")
        return "copy"

    _copy_verify_then_remove(source, destination)
    if not os.path.exists(destination):
        raise OSError("quarantine copy did not produce the destination file")
    return "copy"


def _prune_empty_parents(start: str, stop: str | None) -> None:
    """Remove empty directories below ``stop`` using ``os.rmdir`` only."""

    if not stop:
        return
    current = _absolute(start)
    anchor = _absolute(stop)
    while _is_within(current, anchor) and guardrails.normalize_path(
        current
    ) != guardrails.normalize_path(anchor):
        try:
            os.rmdir(current)
        except OSError:
            break
        current = os.path.dirname(current)


def _clean_reason(value: Any) -> str:
    text = guardrails.redact_text(str(value or ""))
    return " ".join(text.replace("\r", " ").replace("\n", " ").split())[:500]


def new_batch_id(
    connection: sqlite3.Connection, *, now: datetime | None = None
) -> str:
    """Return a sortable batch id that is not already present in the audit table."""

    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    base = current.astimezone(timezone.utc).strftime("batch-%Y%m%dT%H%M%SZ")
    candidate = validate_batch_id(base)
    suffix = 1
    while connection.execute(
        "SELECT 1 FROM quarantine_actions WHERE batch_id = ? LIMIT 1",
        (candidate,),
    ).fetchone():
        suffix += 1
        candidate = validate_batch_id(f"{base}-{suffix:02d}")
    return candidate


def _block_decision(
    connection: sqlite3.Connection, decision_id: int, now_iso: str
) -> None:
    with connection:
        connection.execute(
            "UPDATE triage_decisions SET status = 'blocked_by_guardrail', "
            "updated_at = ? WHERE decision_id = ?",
            (now_iso, decision_id),
        )


def _return_decision_to_review(
    connection: sqlite3.Connection, decision_id: int, now_iso: str
) -> None:
    with connection:
        connection.execute(
            "UPDATE triage_decisions SET verdict = 'review', status = 'pending', "
            "updated_at = ? WHERE decision_id = ?",
            (now_iso, decision_id),
        )


def _check_source_freshness(
    path: str,
    *,
    expected_size: int,
    expected_mtime: Any,
    expected_hash: Any,
) -> tuple[str, str, os.stat_result | None]:
    """Verify the source still matches the analyzed inventory row."""

    try:
        info = os.lstat(path)
    except FileNotFoundError:
        if not _drive_available(path):
            return "offline", "source drive is offline or unavailable", None
        return "missing", "source file is missing", None
    except OSError:
        return "blocked", "source file became unavailable", None
    if not stat.S_ISREG(info.st_mode):
        return "skipped", "source is not a regular file", info
    if int(info.st_size) != int(expected_size):
        return (
            "stale",
            f"source changed since analysis: size {int(info.st_size)} "
            f"!= inventory {int(expected_size)}",
            info,
        )
    expected_mtime_text = str(expected_mtime or "")
    actual_mtime_text = schema.to_utc_iso(info.st_mtime) or ""
    if not expected_mtime_text or actual_mtime_text != expected_mtime_text:
        return (
            "stale",
            "source changed since analysis: mtime differs from inventory",
            info,
        )
    stored_hash = str(expected_hash) if expected_hash else ""
    if stored_hash:
        try:
            actual_hash = _sha256(path)
        except OSError:
            return "stale", "source changed since analysis: full hash unreadable", info
        if actual_hash != stored_hash:
            return (
                "stale",
                "source changed since analysis: full hash differs from inventory",
                info,
            )
    return "ok", "", info


def _survivor_unavailable_reason(
    path: str,
    *,
    expected_size: int,
    expected_hash: Any,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
) -> str:
    """Return an explicit reason when a keeper copy cannot be verified."""

    if not _drive_available(path):
        return "drive offline or unavailable"
    result = guardrails.check_guarded_path(
        path,
        extra_deny=extra_deny,
        policy=policy,
        allow_missing=False,
    )
    if not result.safe:
        if result.reason in ("path does not exist", "anchor path does not exist"):
            if not _drive_available(path):
                return "drive offline or unavailable"
            return "missing"
        return guardrails.redact_text(result.reason)
    info = result.info
    if info is None or not stat.S_ISREG(info.st_mode):
        return "not a regular file"
    if int(info.st_size) != int(expected_size):
        return "size mismatch"
    if expected_hash:
        try:
            actual_hash = _sha256(path)
        except OSError:
            return "unreadable"
        if actual_hash != str(expected_hash):
            return "hash mismatch"
    return ""


def _check_group_survivor(
    connection: sqlite3.Connection,
    *,
    group_id: Any,
    candidate_file_id: int,
    planned_paths: frozenset[str],
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
) -> tuple[str, str]:
    """Ensure a duplicate-group decision never removes the last live copy."""

    group = connection.execute(
        "SELECT full_hash FROM duplicate_groups WHERE group_id = ?",
        (int(group_id),),
    ).fetchone()
    if group is None:
        return "blocked", "duplicate group metadata is unavailable"
    members = connection.execute(
        "SELECT file_id, abs_path, size_bytes, full_hash, status "
        "FROM files WHERE full_hash = ? ORDER BY file_id",
        (str(group["full_hash"]),),
    ).fetchall()
    failures: list[str] = []
    for member in members:
        if int(member["file_id"]) == int(candidate_file_id):
            continue
        if str(member["status"]) != "active":
            continue
        member_path = _absolute(str(member["abs_path"] or ""))
        if guardrails.normalize_path(member_path) in planned_paths:
            continue
        if connection.execute(
            "SELECT 1 FROM quarantine_actions "
            "WHERE original_path = ? AND status = 'quarantined' LIMIT 1",
            (member_path,),
        ).fetchone():
            continue
        unavailable = _survivor_unavailable_reason(
            member_path,
            expected_size=int(member["size_bytes"] or 0),
            expected_hash=member["full_hash"],
            extra_deny=extra_deny,
            policy=policy,
        )
        if not unavailable:
            return "ok", ""
        failures.append(unavailable)
    if failures:
        return "blocked", (
            f"surviving duplicate copy unavailable: {failures[0]}"
        )
    return (
        "blocked",
        "no surviving active duplicate copy remains; refusing to move the last copy",
    )


# --------------------------------------------------------------------------- #
# Execute (quarantine)
# --------------------------------------------------------------------------- #


def _candidate_rows(
    connection: sqlite3.Connection,
    min_confidence: float,
    limit: int | None,
) -> Sequence[sqlite3.Row]:
    sql = (
        "SELECT d.decision_id, d.file_id, d.group_id, d.decision_source, "
        "       d.confidence, d.reason, f.abs_path, f.size_bytes AS db_size, "
        "       f.mtime_utc, f.full_hash, f.status AS file_status "
        "FROM triage_decisions d "
        "JOIN files f ON f.file_id = d.file_id "
        "WHERE d.verdict = 'quarantine' "
        "  AND d.confidence >= ? "
        "  AND d.status = 'pending' "
        "  AND f.status = 'active' "
        "ORDER BY d.confidence DESC, d.decision_id ASC"
    )
    params: list[Any] = [float(min_confidence)]
    if limit is not None:
        sql += " LIMIT ?"
        params.append(int(limit))
    return connection.execute(sql, params).fetchall()


def _evaluate_source(
    original: str,
    *,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
) -> tuple[str, str]:
    """Return ``(status, reason)`` for the pre-move shared guardrail check."""

    result = guardrails.check_guarded_path(
        original,
        extra_deny=extra_deny,
        policy=policy,
        allow_missing=False,
    )
    if not result.safe:
        if result.reason in ("path does not exist", "anchor path does not exist"):
            if not _drive_available(original):
                return "offline", "source drive is offline or unavailable"
            return "skipped", "source file is missing"
        if result.reason in (
            "path ancestor is not a directory",
            "anchor is not a directory",
        ):
            return "skipped", result.reason
        return "blocked", result.reason
    if result.info is None or not stat.S_ISREG(result.info.st_mode):
        return "skipped", "source is not a regular file"
    return "ok", ""


def execute_quarantine(
    connection: sqlite3.Connection,
    *,
    min_confidence: float = DEFAULT_MIN_CONFIDENCE,
    dry_run: bool = True,
    batch_id: str | None = None,
    drive_root: str | os.PathLike[str] | None = None,
    quarantine_root: str | os.PathLike[str] | None = None,
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
    policy: guardrails.GuardrailPolicy | None = None,
    limit: int | None = None,
    now: datetime | None = None,
) -> QuarantineResult:
    """Move high-confidence, pending quarantine decisions into ``_QUARANTINE``.

    ``drive_root`` changes the base used to preserve relative paths and defaults
    to each file's volume root.  Tests pass a synthetic drive root so nothing can
    ever touch a real volume.  ``quarantine_root`` is accepted only with an explicit
    ``drive_root`` and must equal ``<drive_root>/_QUARANTINE``.  Mutating calls
    acquire the database single-writer lock; dry runs stay read-only.
    """

    if not (0.0 <= float(min_confidence) <= 1.0):
        raise ValueError("min_confidence must be between 0.0 and 1.0")
    if limit is not None and int(limit) < 0:
        raise ValueError("limit must be non-negative")
    validate_quarantine_root(drive_root, quarantine_root)
    if batch_id is not None:
        validate_batch_id(batch_id)

    guard = schema.writer_lock(connection) if not dry_run else nullcontext()
    with guard:
        return _execute_quarantine_locked(
            connection,
            min_confidence=min_confidence,
            dry_run=dry_run,
            batch_id=batch_id,
            drive_root=drive_root,
            quarantine_root=quarantine_root,
            extra_deny=extra_deny,
            policy=policy,
            limit=limit,
            now=now,
        )


def _execute_quarantine_locked(
    connection: sqlite3.Connection,
    *,
    min_confidence: float,
    dry_run: bool,
    batch_id: str | None,
    drive_root: str | os.PathLike[str] | None,
    quarantine_root: str | os.PathLike[str] | None,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
    limit: int | None,
    now: datetime | None,
) -> QuarantineResult:
    if connection.row_factory is None:
        connection.row_factory = sqlite3.Row
    if not (0.0 <= float(min_confidence) <= 1.0):
        raise ValueError("min_confidence must be between 0.0 and 1.0")
    if limit is not None and int(limit) < 0:
        raise ValueError("limit must be non-negative")

    explicit_qroot = validate_quarantine_root(drive_root, quarantine_root)
    explicit_root = explicit_qroot.parent if explicit_qroot is not None else None
    current = now or datetime.now(timezone.utc)
    now_iso = schema.to_utc_iso(current.timestamp()) or schema.utc_now_iso()
    if batch_id is not None:
        batch = validate_batch_id(batch_id)
    else:
        batch = new_batch_id(connection, now=current)
    rows = _candidate_rows(connection, float(min_confidence), limit)
    planned_paths = frozenset(
        guardrails.normalize_path(_absolute(str(row["abs_path"] or "")))
        for row in rows
        if row["abs_path"]
    )

    items: list[QuarantineItem] = []
    for row in rows:
        file_id = int(row["file_id"])
        db_size = int(row["db_size"] or 0)
        size = db_size
        raw_original = row["abs_path"]
        try:
            guardrails.validate_path_form(raw_original)
        except ValueError as error:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=str(raw_original or ""),
                    quarantine_path="",
                    size_bytes=size,
                    status="blocked",
                    reason=guardrails.redact_text(f"invalid source path: {error}"),
                )
            )
            if not dry_run:
                _block_decision(connection, int(row["decision_id"]), now_iso)
            continue
        original = _absolute(raw_original)

        # Guardrails run before *any* filesystem metadata call so a forged
        # protected-path row is rejected without even stat-ing the path.
        state, reason = _evaluate_source(
            original, extra_deny=extra_deny, policy=policy
        )
        if state != "ok":
            if state == "blocked" and not dry_run:
                _block_decision(connection, int(row["decision_id"]), now_iso)
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path="",
                    size_bytes=size,
                    status="blocked" if state == "offline" else state,
                    reason=reason,
                )
            )
            continue

        freshness, freshness_reason, source_info = _check_source_freshness(
            original,
            expected_size=db_size,
            expected_mtime=row["mtime_utc"],
            expected_hash=row["full_hash"],
        )
        if freshness != "ok":
            if freshness == "stale" and not dry_run:
                _return_decision_to_review(
                    connection, int(row["decision_id"]), now_iso
                )
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path="",
                    size_bytes=size,
                    status=(
                        "blocked"
                        if freshness in ("stale", "offline", "blocked")
                        else "skipped"
                    ),
                    reason=freshness_reason,
                )
            )
            continue
        if source_info is not None:
            size = int(source_info.st_size)

        if row["group_id"] is not None:
            survivor_state, survivor_reason = _check_group_survivor(
                connection,
                group_id=row["group_id"],
                candidate_file_id=file_id,
                planned_paths=planned_paths,
                extra_deny=extra_deny,
                policy=policy,
            )
            if survivor_state != "ok":
                items.append(
                    QuarantineItem(
                        file_id=file_id,
                        original_path=original,
                        quarantine_path="",
                        size_bytes=size,
                        status="blocked",
                        reason=survivor_reason,
                    )
                )
                continue

        if explicit_root is not None and not _is_within(original, explicit_root):
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path="",
                    size_bytes=size,
                    status="skipped",
                    reason="outside configured drive root",
                )
            )
            continue

        root = explicit_root if explicit_root is not None else _volume_root(original)
        relative = _relative_to_root(original, str(root))
        if relative is None or not relative.parts:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path="",
                    size_bytes=size,
                    status="skipped",
                    reason="could not derive a safe relative path",
                )
            )
            continue
        try:
            relative = _validate_relative_path(relative)
        except ValueError as error:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path="",
                    size_bytes=size,
                    status="blocked",
                    reason=guardrails.redact_text(
                        f"unsafe relative source path: {error}"
                    ),
                )
            )
            if not dry_run:
                _block_decision(connection, int(row["decision_id"]), now_iso)
            continue

        expected_qroot = root / QUARANTINE_FOLDER_NAME
        qroot = explicit_qroot if explicit_qroot is not None else expected_qroot
        batch_root = qroot / batch
        destination_path = batch_root / relative
        destination = str(destination_path)
        canonical_expected_qroot = guardrails.normalize_path(expected_qroot)
        canonical_qroot = guardrails.normalize_path(qroot)
        canonical_batch_root = guardrails.normalize_path(batch_root)
        canonical_expected_batch_root = guardrails.normalize_path(
            expected_qroot / batch
        )
        canonical_destination = guardrails.normalize_path(destination_path)
        if (
            canonical_qroot != canonical_expected_qroot
            or canonical_batch_root != canonical_expected_batch_root
            or not _is_within(canonical_destination, canonical_batch_root)
            or canonical_destination == canonical_batch_root
            or canonical_destination == guardrails.normalize_path(original)
            or not _is_within(canonical_destination, canonical_qroot)
        ):
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=destination,
                    size_bytes=size,
                    status="blocked",
                    reason="destination escapes the quarantine batch folder",
                )
            )
            if not dry_run:
                _block_decision(connection, int(row["decision_id"]), now_iso)
            continue

        dest_result = guardrails.check_guarded_path(
            destination,
            anchor=root,
            extra_deny=extra_deny,
            policy=policy,
            allow_missing=True,
        )
        if not dest_result.safe:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=destination,
                    size_bytes=size,
                    status="blocked",
                    reason=(
                        "quarantine destination blocked: " + dest_result.reason
                    ),
                )
            )
            if not dry_run:
                _block_decision(connection, int(row["decision_id"]), now_iso)
            continue

        if connection.execute(
            "SELECT 1 FROM quarantine_actions "
            "WHERE original_path = ? AND status = 'quarantined' LIMIT 1",
            (original,),
        ).fetchone():
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=destination,
                    size_bytes=size,
                    status="skipped",
                    reason="a live quarantine action already exists for this path",
                )
            )
            continue

        if os.path.lexists(destination):
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=destination,
                    size_bytes=size,
                    status="blocked",
                    reason="quarantine destination already exists",
                )
            )
            if not dry_run:
                _block_decision(connection, int(row["decision_id"]), now_iso)
            continue

        if dry_run:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=destination,
                    size_bytes=size,
                    status="planned",
                    reason="dry run; no files were moved",
                )
            )
            continue

        created = guardrails.create_guarded_directory(
            os.path.dirname(destination),
            anchor=root,
            extra_deny=extra_deny,
            policy=policy,
        )
        if not created.safe:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=destination,
                    size_bytes=size,
                    status="blocked",
                    reason=f"quarantine destination blocked: {created.reason}",
                )
            )
            if not dry_run:
                _block_decision(connection, int(row["decision_id"]), now_iso)
            continue
        post_create = guardrails.check_guarded_path(
            destination,
            anchor=root,
            extra_deny=extra_deny,
            policy=policy,
            allow_missing=True,
        )
        if not post_create.safe or post_create.exists:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=destination,
                    size_bytes=size,
                    status="blocked",
                    reason=(
                        "quarantine destination already exists"
                        if post_create.safe
                        else "quarantine destination blocked: " + post_create.reason
                    ),
                )
            )
            if not dry_run:
                _block_decision(connection, int(row["decision_id"]), now_iso)
            continue

        try:
            with schema.durable_write(connection):
                _atomic_move(original, destination)
                with connection:
                    connection.execute(
                        "INSERT INTO quarantine_actions ("
                        "batch_id, file_id, original_path, quarantine_path, size_bytes, "
                        "decision_source, confidence, reason, status, moved_at"
                        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'quarantined', ?)",
                        (
                            batch,
                            file_id,
                            original,
                            destination,
                            size,
                            str(row["decision_source"]),
                            float(row["confidence"]),
                            _clean_reason(row["reason"]),
                            now_iso,
                        ),
                    )
                    connection.execute(
                        "UPDATE files SET status = 'quarantined' WHERE file_id = ?",
                        (file_id,),
                    )
                    connection.execute(
                        "UPDATE triage_decisions SET status = 'applied', updated_at = ? "
                        "WHERE decision_id = ?",
                        (now_iso, int(row["decision_id"])),
                    )
        except (OSError, sqlite3.Error) as error:
            # Best-effort undo so a failed audit write cannot strand the file.
            if os.path.exists(destination) and not os.path.exists(original):
                try:
                    os.makedirs(os.path.dirname(original), exist_ok=True)
                    _atomic_move(destination, original)
                except OSError:
                    pass
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=destination,
                    size_bytes=size,
                    status="failed",
                    reason=guardrails.redact_text(str(error)),
                )
            )
            continue

        items.append(
            QuarantineItem(
                file_id=file_id,
                original_path=original,
                quarantine_path=destination,
                size_bytes=size,
                status="moved",
                reason="",
            )
        )

    return QuarantineResult(batch_id=batch, dry_run=dry_run, items=tuple(items))


# --------------------------------------------------------------------------- #
# Rollback
# --------------------------------------------------------------------------- #


def _rollback_rows(
    connection: sqlite3.Connection,
    rows: Sequence[sqlite3.Row],
    *,
    dry_run: bool,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
    now_iso: str,
) -> QuarantineResult:
    items: list[QuarantineItem] = []
    batch_id = str(rows[0]["batch_id"]) if rows else None

    for row in rows:
        action_id = int(row["action_id"])
        file_id = int(row["file_id"]) if row["file_id"] is not None else None
        size = int(row["size_bytes"] or 0)
        raw_source = row["quarantine_path"]
        raw_destination = row["original_path"]
        try:
            guardrails.validate_path_form(raw_destination)
            guardrails.validate_path_form(raw_source)
            structure_root, qroot, _batch_root = _quarantine_path_structure(
                raw_source, row["batch_id"]
            )
        except (TypeError, ValueError) as error:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=str(raw_destination or ""),
                    quarantine_path=str(raw_source or ""),
                    size_bytes=size,
                    status="blocked",
                    reason=guardrails.redact_text(
                        f"quarantine path failed containment check: {error}"
                    ),
                )
            )
            continue
        source = _absolute(raw_source)
        destination = _absolute(raw_destination)

        source_result = guardrails.check_guarded_path(
            source,
            anchor=structure_root,
            extra_deny=extra_deny,
            policy=policy,
            allow_missing=False,
        )
        if not source_result.safe:
            if source_result.reason == "path does not exist":
                items.append(
                    QuarantineItem(
                        file_id=file_id,
                        original_path=destination,
                        quarantine_path=source,
                        size_bytes=int(row["size_bytes"] or 0),
                        status="missing",
                        reason="quarantined file is no longer present",
                    )
                )
                if not dry_run:
                    with schema.durable_write(connection):
                        with connection:
                            connection.execute(
                                "UPDATE quarantine_actions SET status = 'missing' "
                                "WHERE action_id = ?",
                                (action_id,),
                            )
                continue
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=destination,
                    quarantine_path=source,
                    size_bytes=int(row["size_bytes"] or 0),
                    status="blocked",
                    reason=f"quarantined path blocked: {source_result.reason}",
                )
            )
            continue

        dest_result = guardrails.check_guarded_path(
            destination,
            extra_deny=extra_deny,
            policy=policy,
            allow_missing=True,
        )
        if not dest_result.safe:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=destination,
                    quarantine_path=source,
                    size_bytes=int(row["size_bytes"] or 0),
                    status="blocked",
                    reason=f"original location now blocked: {dest_result.reason}",
                )
            )
            continue

        if not os.path.isfile(source):
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=destination,
                    quarantine_path=source,
                    size_bytes=int(row["size_bytes"] or 0),
                    status="missing",
                    reason="quarantined file is no longer present",
                )
            )
            if not dry_run:
                with schema.durable_write(connection):
                    with connection:
                        connection.execute(
                            "UPDATE quarantine_actions SET status = 'missing' "
                            "WHERE action_id = ?",
                            (action_id,),
                        )
            continue

        if os.path.lexists(destination):
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=destination,
                    quarantine_path=source,
                    size_bytes=int(row["size_bytes"] or 0),
                    status="blocked",
                    reason="original path already exists; refusing to overwrite",
                )
            )
            continue

        if dry_run:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=destination,
                    quarantine_path=source,
                    size_bytes=int(row["size_bytes"] or 0),
                    status="planned",
                    reason="dry run; no files were restored",
                )
            )
            continue

        created = guardrails.create_guarded_directory(
            os.path.dirname(destination),
            extra_deny=extra_deny,
            policy=policy,
        )
        if not created.safe:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=destination,
                    quarantine_path=source,
                    size_bytes=int(row["size_bytes"] or 0),
                    status="blocked",
                    reason=f"original location blocked: {created.reason}",
                )
            )
            continue
        post_create = guardrails.check_guarded_path(
            destination,
            extra_deny=extra_deny,
            policy=policy,
            allow_missing=True,
        )
        if not post_create.safe or post_create.exists:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=destination,
                    quarantine_path=source,
                    size_bytes=int(row["size_bytes"] or 0),
                    status="blocked",
                    reason=(
                        "original path already exists; refusing to overwrite"
                        if post_create.safe
                        else f"original location now blocked: {post_create.reason}"
                    ),
                )
            )
            continue

        try:
            with schema.durable_write(connection):
                _atomic_move(source, destination)
                try:
                    with connection:
                        connection.execute(
                            "UPDATE quarantine_actions SET status = 'restored', "
                            "restored_at = ? WHERE action_id = ?",
                            (now_iso, action_id),
                        )
                        if file_id is not None:
                            connection.execute(
                                "UPDATE files SET status = 'restored' WHERE file_id = ?",
                                (file_id,),
                            )
                except sqlite3.Error:
                    # Never leave a restored file recorded as still quarantined.
                    try:
                        _atomic_move(destination, source)
                    except OSError:
                        pass
                    raise
                _prune_empty_parents(os.path.dirname(source), str(qroot))
        except (OSError, sqlite3.Error) as error:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=destination,
                    quarantine_path=source,
                    size_bytes=size,
                    status="failed",
                    reason=guardrails.redact_text(str(error)),
                )
            )
            continue

        items.append(
            QuarantineItem(
                file_id=file_id,
                original_path=destination,
                quarantine_path=source,
                size_bytes=size,
                status="restored",
                reason="",
            )
        )

    return QuarantineResult(batch_id=batch_id, dry_run=dry_run, items=tuple(items))


def rollback_batch(
    connection: sqlite3.Connection,
    batch_id: str,
    *,
    dry_run: bool = True,
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
    policy: guardrails.GuardrailPolicy | None = None,
    now: datetime | None = None,
) -> QuarantineResult:
    """Restore every live quarantined action in ``batch_id`` to its original path."""

    validated_batch = validate_batch_id(batch_id)
    if connection.row_factory is None:
        connection.row_factory = sqlite3.Row
    current = now or datetime.now(timezone.utc)
    now_iso = schema.to_utc_iso(current.timestamp()) or schema.utc_now_iso()
    guard = schema.writer_lock(connection) if not dry_run else nullcontext()
    with guard:
        return _rollback_batch_locked(
            connection,
            validated_batch,
            dry_run=dry_run,
            extra_deny=extra_deny,
            policy=policy,
            now_iso=now_iso,
        )


def _rollback_batch_locked(
    connection: sqlite3.Connection,
    validated_batch: str,
    *,
    dry_run: bool,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
    now_iso: str,
) -> QuarantineResult:
    rows = connection.execute(
        "SELECT * FROM quarantine_actions "
        "WHERE batch_id = ? AND status = 'quarantined' ORDER BY action_id",
        (validated_batch,),
    ).fetchall()
    return _rollback_rows(
        connection,
        rows,
        dry_run=dry_run,
        extra_deny=extra_deny,
        policy=policy,
        now_iso=now_iso,
    )


def rollback_path(
    connection: sqlite3.Connection,
    original_path: str | os.PathLike[str],
    *,
    dry_run: bool = True,
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
    policy: guardrails.GuardrailPolicy | None = None,
    now: datetime | None = None,
) -> QuarantineResult:
    """Restore one file by its exact original path."""

    absolute = _absolute(original_path)
    if connection.row_factory is None:
        connection.row_factory = sqlite3.Row
    current = now or datetime.now(timezone.utc)
    now_iso = schema.to_utc_iso(current.timestamp()) or schema.utc_now_iso()
    guard = schema.writer_lock(connection) if not dry_run else nullcontext()
    with guard:
        return _rollback_path_locked(
            connection,
            absolute,
            dry_run=dry_run,
            extra_deny=extra_deny,
            policy=policy,
            now_iso=now_iso,
        )


def _rollback_path_locked(
    connection: sqlite3.Connection,
    absolute: str,
    *,
    dry_run: bool,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
    now_iso: str,
) -> QuarantineResult:
    rows = connection.execute(
        "SELECT * FROM quarantine_actions "
        "WHERE original_path = ? AND status = 'quarantined' ORDER BY action_id DESC",
        (absolute,),
    ).fetchall()
    return _rollback_rows(
        connection,
        rows,
        dry_run=dry_run,
        extra_deny=extra_deny,
        policy=policy,
        now_iso=now_iso,
    )


# --------------------------------------------------------------------------- #
# Purge (approval-gated, the only permanent-deletion path)
# --------------------------------------------------------------------------- #


def purge_quarantine(
    connection: sqlite3.Connection,
    *,
    batch_id: str | None = None,
    older_than_days: float = DEFAULT_PURGE_AFTER_DAYS,
    confirm: bool = False,
    dry_run: bool = True,
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
    policy: guardrails.GuardrailPolicy | None = None,
    now: datetime | None = None,
) -> QuarantineResult:
    """Permanently delete aged quarantine files after explicit operator approval.

    Nothing is deleted unless ``confirm is True`` **and** ``dry_run is False``.
    Every candidate must still be inside a ``_QUARANTINE`` folder and must pass the
    deny-list gate.  This is the only function in the repository allowed to call
    ``os.remove`` on user data.  Non-dry-run calls acquire the database
    single-writer lock for the whole operation.
    """

    if float(older_than_days) < 0:
        raise ValueError("older_than_days must be non-negative")
    if batch_id is not None:
        validate_batch_id(batch_id)
    guard = schema.writer_lock(connection) if not dry_run else nullcontext()
    with guard:
        return _purge_quarantine_locked(
            connection,
            batch_id=batch_id,
            older_than_days=older_than_days,
            confirm=confirm,
            dry_run=dry_run,
            extra_deny=extra_deny,
            policy=policy,
            now=now,
        )


def _purge_quarantine_locked(
    connection: sqlite3.Connection,
    *,
    batch_id: str | None,
    older_than_days: float,
    confirm: bool,
    dry_run: bool,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
    now: datetime | None,
) -> QuarantineResult:
    if float(older_than_days) < 0:
        raise ValueError("older_than_days must be non-negative")
    validated_filter = (
        validate_batch_id(batch_id) if batch_id is not None else None
    )
    if connection.row_factory is None:
        connection.row_factory = sqlite3.Row

    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    now_iso = schema.to_utc_iso(current.timestamp()) or schema.utc_now_iso()
    cutoff = schema.to_utc_iso(
        (current.astimezone(timezone.utc) - timedelta(days=float(older_than_days))).timestamp()
    )
    if cutoff is None:
        raise ValueError("could not compute purge cutoff")

    sql = (
        "SELECT * FROM quarantine_actions "
        "WHERE status = 'quarantined' AND moved_at <= ?"
    )
    params: list[Any] = [cutoff]
    if validated_filter is not None:
        sql += " AND batch_id = ?"
        params.append(validated_filter)
    sql += " ORDER BY moved_at, action_id"
    rows = connection.execute(sql, params).fetchall()

    approved = bool(confirm) and not dry_run
    items: list[QuarantineItem] = []

    for row in rows:
        action_id = int(row["action_id"])
        size = int(row["size_bytes"] or 0)
        file_id = int(row["file_id"]) if row["file_id"] is not None else None
        raw_source = row["quarantine_path"]
        raw_original = row["original_path"]
        try:
            guardrails.validate_path_form(raw_original)
            original = _absolute(raw_original)
            guardrails.validate_path_form(raw_source)
            structure_root, qroot, _batch_root = _quarantine_path_structure(
                raw_source, row["batch_id"]
            )
        except (TypeError, ValueError) as error:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=str(raw_original or ""),
                    quarantine_path=str(raw_source or ""),
                    size_bytes=size,
                    status="blocked",
                    reason=guardrails.redact_text(
                        f"quarantine path failed containment check: {error}"
                    ),
                )
            )
            continue
        source = _absolute(raw_source)

        source_result = guardrails.check_guarded_path(
            source,
            anchor=structure_root,
            extra_deny=extra_deny,
            policy=policy,
            allow_missing=False,
        )
        if not source_result.safe:
            if source_result.reason == "path does not exist":
                items.append(
                    QuarantineItem(
                        file_id=file_id,
                        original_path=original,
                        quarantine_path=source,
                        size_bytes=size,
                        status="missing",
                        reason="quarantined file is no longer present",
                    )
                )
                if approved:
                    with schema.durable_write(connection):
                        with connection:
                            connection.execute(
                                "UPDATE quarantine_actions SET status = 'missing' "
                                "WHERE action_id = ?",
                                (action_id,),
                            )
                continue
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=(
                        "quarantined path blocked: " + source_result.reason
                    ),
                )
            )
            continue

        if not os.path.isfile(source):
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="missing",
                    reason="quarantined file is no longer present",
                )
            )
            if approved:
                with schema.durable_write(connection):
                    with connection:
                        connection.execute(
                            "UPDATE quarantine_actions SET status = 'missing' "
                            "WHERE action_id = ?",
                            (action_id,),
                        )
            continue

        if not approved:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="planned",
                    reason=(
                        "dry run; purge not executed"
                        if dry_run
                        else "approval required; purge not executed"
                    ),
                )
            )
            continue

        try:
            with schema.durable_write(connection):
                _delete_file(source)
                with connection:
                    connection.execute(
                        "UPDATE quarantine_actions SET status = 'purged', purged_at = ? "
                        "WHERE action_id = ?",
                        (now_iso, action_id),
                    )
                    if file_id is not None:
                        connection.execute(
                            "UPDATE files SET status = 'missing' WHERE file_id = ?",
                            (file_id,),
                        )
        except (OSError, sqlite3.Error) as error:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="failed",
                    reason=guardrails.redact_text(str(error)),
                )
            )
            continue

        _prune_empty_parents(os.path.dirname(source), str(qroot))
        items.append(
            QuarantineItem(
                file_id=file_id,
                original_path=original,
                quarantine_path=source,
                size_bytes=size,
                status="purged",
                reason="",
            )
        )

    return QuarantineResult(
        batch_id=validated_filter,
        dry_run=dry_run,
        items=tuple(items),
        approval_required=not approved,
    )


# --------------------------------------------------------------------------- #
# Read-only inspection helpers (used by the CLI)
# --------------------------------------------------------------------------- #


def list_batches(connection: sqlite3.Connection) -> list[dict[str, Any]]:
    """Return quarantine batches with live counts and bytes (read-only)."""

    rows = connection.execute(
        "SELECT batch_id, "
        "       SUM(CASE WHEN status = 'quarantined' THEN 1 ELSE 0 END) AS live_count, "
        "       SUM(CASE WHEN status = 'quarantined' THEN size_bytes ELSE 0 END) "
        "           AS live_bytes, "
        "       MIN(moved_at) AS first_moved_at, MAX(moved_at) AS last_moved_at "
        "FROM quarantine_actions GROUP BY batch_id ORDER BY batch_id DESC"
    ).fetchall()
    return [
        {
            "batch_id": str(row["batch_id"]),
            "live_count": int(row["live_count"] or 0),
            "live_bytes": int(row["live_bytes"] or 0),
            "first_moved_at": row["first_moved_at"],
            "last_moved_at": row["last_moved_at"],
        }
        for row in rows
    ]

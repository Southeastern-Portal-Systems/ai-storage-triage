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
MIN_CONFIDENCE_FLOOR = guardrails.QUARANTINE_MIN_CONFIDENCE_FLOOR
DEFAULT_MIN_CONFIDENCE = MIN_CONFIDENCE_FLOOR
DEFAULT_PURGE_AFTER_DAYS = 30
COPY_CHUNK_BYTES = 1024 * 1024
_PARTIAL_PREFIX = ".triage-part-"
_BATCH_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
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
    "verified",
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
class JournalReconciliationItem:
    """Outcome for one interrupted journal intent."""

    journal_id: int
    operation: str
    previous_phase: str
    phase: str
    batch_id: str
    action_id: int | None
    file_id: int | None
    original_path: str
    quarantine_path: str
    temp_path: str | None
    size_bytes: int | None
    reason: str = ""
    conflict_state: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "journal_id": self.journal_id,
            "operation": self.operation,
            "previous_phase": self.previous_phase,
            "phase": self.phase,
            "batch_id": self.batch_id,
            "action_id": self.action_id,
            "file_id": self.file_id,
            "original_path": self.original_path,
            "quarantine_path": self.quarantine_path,
            "temp_path": self.temp_path,
            "size_bytes": self.size_bytes,
            "reason": self.reason,
            "conflict_state": self.conflict_state,
        }


@dataclass(frozen=True)
class JournalReconciliationResult:
    """Aggregate result of reconciling interrupted quarantine journal rows."""

    items: tuple[JournalReconciliationItem, ...] = ()

    def _count(self, phase: str) -> int:
        return sum(1 for item in self.items if item.phase == phase)

    @property
    def needs_operator(self) -> int:
        return self._count("needs_operator")

    def as_dict(self) -> dict[str, Any]:
        counts = {
            "processed": len(self.items),
            "needs_operator": self.needs_operator,
            "aborted": self._count("aborted"),
            "moved": self._count("moved"),
            "rollback_blocked": self._count("rollback_blocked"),
            "restored": self._count("restored"),
            "purge_blocked": self._count("purge_blocked"),
            "purged": self._count("purged"),
        }
        return {
            "counts": counts,
            "items": [item.as_dict() for item in self.items],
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
    def verified(self) -> int:
        return self._count("verified")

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
                "verified": self.verified,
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


def _validated_provenance(
    *,
    batch_id: Any,
    original_path: Any,
    quarantine_path: Any,
    drive_root: Any,
    quarantine_root: Any,
    batch_rel_path: Any,
    label: str,
) -> dict[str, Any]:
    """Validate paths against independently recorded quarantine provenance.

    The trusted drive/quarantine roots and batch-relative layout are taken from
    the stored provenance columns, never inferred from ``quarantine_path``.  A
    same-named ``_QUARANTINE/<batch>`` tree elsewhere on disk therefore cannot
    satisfy containment.
    """

    validated_batch = validate_batch_id(batch_id)
    for field_name, value in (
        ("drive_root", drive_root),
        ("quarantine_root", quarantine_root),
        ("batch_rel_path", batch_rel_path),
    ):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(
                f"{label} has missing trusted quarantine root provenance "
                f"({field_name}); run 'verify-quarantine-roots --apply' first"
            )

    original = _absolute(
        guardrails.validate_path_form(original_path, require_absolute=True)
    )
    quarantine = _absolute(
        guardrails.validate_path_form(quarantine_path, require_absolute=True)
    )
    drive = Path(
        _absolute(
            guardrails.validate_path_form(drive_root, require_absolute=True)
        )
    )
    expected_qroot = validate_quarantine_root(drive, quarantine_root)
    if expected_qroot is None:
        raise ValueError(f"{label} has no trusted quarantine root")
    batch_root = expected_qroot / validated_batch

    raw_relative = str(batch_rel_path)
    relative_path = Path(raw_relative)
    if relative_path.is_absolute() or relative_path.drive:
        raise ValueError(f"{label} batch_rel_path must be relative")
    relative = _validate_relative_path(relative_path)
    if not relative.parts:
        raise ValueError(f"{label} batch_rel_path is empty")
    expected_quarantine = batch_root / relative
    if guardrails.normalize_path(quarantine) != guardrails.normalize_path(
        expected_quarantine
    ):
        raise ValueError(
            f"{label} quarantine_path does not match recorded trusted root "
            "provenance"
        )
    if not _is_within(original, drive) or guardrails.normalize_path(
        original
    ) == guardrails.normalize_path(drive):
        raise ValueError(
            f"{label} original path is outside its recorded trusted drive root"
        )
    original_relative = _relative_to_root(original, str(drive))
    if original_relative is None or not original_relative.parts:
        raise ValueError(
            f"{label} original path has no batch-relative layout inside drive_root"
        )
    original_relative = _validate_relative_path(original_relative)
    if guardrails.normalize_path(str(original_relative)) != guardrails.normalize_path(
        str(relative)
    ):
        raise ValueError(
            f"{label} batch_rel_path does not match original path layout"
        )

    return {
        "batch_id": validated_batch,
        "original": original,
        "quarantine": quarantine,
        "drive_root": str(drive),
        "quarantine_root": str(expected_qroot),
        "batch_root": str(batch_root),
        "batch_rel_path": relative.as_posix(),
    }


def _normalized_drive_identity(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError("stored drive identity is invalid")
    return value.strip().casefold()


def _validated_action_provenance(
    connection: sqlite3.Connection,
    row: sqlite3.Row,
    *,
    label: str = "quarantine action",
) -> dict[str, Any]:
    """Validate one quarantine action against its independent root provenance."""

    validated = _validated_provenance(
        batch_id=row["batch_id"],
        original_path=row["original_path"],
        quarantine_path=row["quarantine_path"],
        drive_root=row["drive_root"],
        quarantine_root=row["quarantine_root"],
        batch_rel_path=row["batch_rel_path"],
        label=label,
    )
    raw_serial = row["drive_serial"]
    serial = _normalized_drive_identity(raw_serial)
    file_id = row["file_id"]
    if file_id is not None:
        file_row = connection.execute(
            "SELECT drive_serial FROM files WHERE file_id = ?", (int(file_id),)
        ).fetchone()
        if file_row is not None and file_row["drive_serial"] is not None:
            file_serial = _normalized_drive_identity(file_row["drive_serial"])
            if serial is None or serial != file_serial:
                raise ValueError(
                    f"{label} stored drive identity does not match inventory "
                    "drive_serial"
                )
    validated["drive_serial"] = raw_serial.strip() if isinstance(raw_serial, str) else None
    return validated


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


def _new_partial_path(destination: str) -> str:
    """Return a unique temporary sibling path for a cross-volume copy."""

    return os.path.join(
        os.path.dirname(destination),
        f"{_PARTIAL_PREFIX}{os.path.basename(destination)}-{uuid.uuid4().hex}",
    )


def _copy_verify_then_remove(
    source: str, destination: str, *, temp_path: str | None = None
) -> None:
    """Cross-volume move: copy, verify size + SHA-256, rename, then remove source."""

    destination_dir = _absolute(os.path.dirname(destination))
    partial = _absolute(temp_path) if temp_path is not None else _new_partial_path(destination)
    if (
        _absolute(os.path.dirname(partial)) != destination_dir
        or not os.path.basename(partial).startswith(_PARTIAL_PREFIX)
    ):
        raise OSError("invalid temporary copy path")
    if os.path.lexists(partial):
        raise FileExistsError(f"temporary copy path already exists: {partial}")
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


def _atomic_move(
    source: str, destination: str, *, temp_path: str | None = None
) -> str:
    """Move ``source`` to ``destination``; return ``"rename"`` or ``"copy"``."""

    if os.path.lexists(destination):
        raise FileExistsError(f"destination already exists: {destination}")

    if _same_device(source, os.path.dirname(destination)):
        try:
            os.replace(source, destination)
        except OSError as error:
            if error.errno != errno.EXDEV:
                raise
            _copy_verify_then_remove(source, destination, temp_path=temp_path)
        else:
            if not os.path.exists(destination):
                raise OSError("quarantine move did not produce the destination file")
            return "rename"
        if not os.path.exists(destination):
            raise OSError("quarantine copy did not produce the destination file")
        return "copy"

    _copy_verify_then_remove(source, destination, temp_path=temp_path)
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


# --------------------------------------------------------------------------- #
# Durable quarantine journal and crash reconciliation
# --------------------------------------------------------------------------- #

_JOURNAL_ACTIVE_PHASES: dict[str, str] = {
    "prepared": "move",
    "rollback_prepared": "rollback",
    "purge_prepared": "purge",
}


def _utc_iso_for(now: datetime | None = None) -> str:
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    return schema.to_utc_iso(current.timestamp()) or schema.utc_now_iso()


def _journal_sha(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip().lower()
    return text if _SHA256_RE.fullmatch(text) else None


def _journal_path_key(value: Any) -> str | None:
    if not value or not isinstance(value, str):
        return None
    try:
        return guardrails.normalize_path(value)
    except (TypeError, ValueError):
        return None


def _journal_conflict_index(
    connection: sqlite3.Connection, *, exclude_journal_id: int | None = None
) -> tuple[frozenset[int], frozenset[int], frozenset[int], frozenset[str]]:
    """Load unresolved journal conflicts for read-only path blocking."""

    decision_ids: set[int] = set()
    file_ids: set[int] = set()
    action_ids: set[int] = set()
    paths: set[str] = set()
    sql = (
        "SELECT journal_id, decision_id, file_id, action_id, original_path, "
        "quarantine_path FROM quarantine_journal WHERE phase = 'needs_operator'"
    )
    params: list[Any] = []
    if exclude_journal_id is not None:
        sql += " AND journal_id <> ?"
        params.append(int(exclude_journal_id))
    for row in connection.execute(sql, params).fetchall():
        if row["decision_id"] is not None:
            decision_ids.add(int(row["decision_id"]))
        if row["file_id"] is not None:
            file_ids.add(int(row["file_id"]))
        if row["action_id"] is not None:
            action_ids.add(int(row["action_id"]))
        for column in ("original_path", "quarantine_path"):
            key = _journal_path_key(row[column])
            if key is not None:
                paths.add(key)
    return (
        frozenset(decision_ids),
        frozenset(file_ids),
        frozenset(action_ids),
        frozenset(paths),
    )


def _has_journal_conflict(
    index: tuple[frozenset[int], frozenset[int], frozenset[int], frozenset[str]],
    *,
    decision_id: int | None = None,
    file_id: int | None = None,
    action_id: int | None = None,
    paths: Iterable[Any] = (),
) -> bool:
    decision_ids, file_ids, action_ids, blocked_paths = index
    if decision_id is not None and int(decision_id) in decision_ids:
        return True
    if file_id is not None and int(file_id) in file_ids:
        return True
    if action_id is not None and int(action_id) in action_ids:
        return True
    for value in paths:
        key = _journal_path_key(value)
        if key is not None and key in blocked_paths:
            return True
    return False


@dataclass(frozen=True)
class _JournalPathState:
    state: str
    reason: str = ""
    info: os.stat_result | None = None


def _observe_journal_path(
    path: str,
    *,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
) -> _JournalPathState:
    try:
        guardrails.validate_path_form(path, require_absolute=True)
    except (TypeError, ValueError) as error:
        return _JournalPathState("unsafe", f"invalid path form: {error}")
    if not _drive_available(path):
        return _JournalPathState("offline", "drive offline or unavailable")
    result = guardrails.check_guarded_path(
        path,
        extra_deny=extra_deny,
        policy=policy,
        allow_missing=True,
    )
    if not result.safe:
        if result.reason == "path does not exist":
            return _JournalPathState("absent")
        if result.reason in ("anchor path does not exist", "anchor is not a directory"):
            if not _drive_available(path):
                return _JournalPathState("offline", "drive offline or unavailable")
        return _JournalPathState("unsafe", result.reason)
    if not result.exists:
        return _JournalPathState("absent")
    if result.info is None or not stat.S_ISREG(result.info.st_mode):
        return _JournalPathState("unsafe", "path is not a regular file")
    return _JournalPathState("present", info=result.info)


def _verify_journal_file(
    path: str,
    info: os.stat_result,
    *,
    expected_size: Any,
    expected_sha256: Any,
) -> tuple[bool, str]:
    if expected_size is None:
        return False, "size_unavailable"
    try:
        if int(info.st_size) != int(expected_size):
            return False, "size_mismatch"
    except (TypeError, ValueError):
        return False, "size_unavailable"
    expected_sha = _journal_sha(expected_sha256)
    if expected_sha is None:
        return False, "hash_unavailable"
    try:
        actual = _sha256(path)
    except (OSError, ValueError):
        return False, "hash_unreadable"
    if actual.lower() != expected_sha:
        return False, "hash_mismatch"
    return True, ""


def _verify_stored_quarantine_source(
    path: str,
    *,
    expected_size: Any,
    stored_sha256: str,
) -> tuple[str, str]:
    """Verify a quarantined file against its stored size and SHA-256."""

    try:
        info = os.lstat(path)
    except OSError as error:
        return "blocked", guardrails.redact_text(
            f"quarantined file could not be inspected: {error}"
        )
    if not stat.S_ISREG(info.st_mode):
        return "blocked", "quarantined path is not a regular file"
    verified, why = _verify_journal_file(
        path,
        info,
        expected_size=expected_size,
        expected_sha256=stored_sha256,
    )
    if not verified:
        return "blocked", f"quarantined file failed verification: {why}"
    return "ok", ""


def _stored_action_hash(
    row: sqlite3.Row, *, action_label: str = "quarantine action"
) -> tuple[str | None, str]:
    raw_sha = row["sha256"]
    stored_sha = _journal_sha(raw_sha) if raw_sha is not None else None
    if stored_sha is not None:
        return stored_sha, ""
    if raw_sha is None:
        return (
            None,
            f"{action_label} has no stored SHA-256; run "
            "'verify-quarantine-hashes --apply' first",
        )
    return None, f"{action_label} has an invalid stored SHA-256"


def _reconcile_action_hash(
    action: sqlite3.Row, row: sqlite3.Row
) -> tuple[str | None, str, str]:
    journal_sha = _journal_sha(row["expected_sha256"])
    if journal_sha is None:
        return None, "hash_unavailable", "journal expected SHA-256 is unavailable"
    action_sha, reason = _stored_action_hash(
        action, action_label="linked quarantine action"
    )
    if action_sha is None:
        return None, "hash_unavailable", reason
    if action_sha != journal_sha:
        return None, "hash_mismatch", (
            "journal expected SHA-256 does not match the quarantine action"
        )
    try:
        if int(action["size_bytes"]) != int(row["size_bytes"]):
            return None, "size_mismatch", (
                "journal size does not match the quarantine action"
            )
    except (TypeError, ValueError):
        return None, "size_unavailable", "quarantine action size is unavailable"
    return action_sha, "", ""


def _validated_journal_paths(row: sqlite3.Row) -> dict[str, Any]:
    validated = _validated_provenance(
        batch_id=row["batch_id"],
        original_path=row["original_path"],
        quarantine_path=row["quarantine_path"],
        drive_root=row["drive_root"],
        quarantine_root=row["quarantine_root"],
        batch_rel_path=row["batch_rel_path"],
        label="journal entry",
    )
    raw_serial = row["drive_serial"]
    try:
        _normalized_drive_identity(raw_serial)
    except ValueError as error:
        raise ValueError("journal drive identity is invalid") from error
    validated["drive_serial"] = (
        raw_serial.strip() if isinstance(raw_serial, str) else None
    )
    return validated


def _journal_item_from_row(
    row: sqlite3.Row,
    *,
    phase: str,
    reason: str = "",
    conflict_state: str | None = None,
    action_id: int | None = None,
) -> JournalReconciliationItem:
    return JournalReconciliationItem(
        journal_id=int(row["journal_id"]),
        operation=str(row["operation"]),
        previous_phase=str(row["phase"]),
        phase=phase,
        batch_id=str(row["batch_id"]),
        action_id=action_id
        if action_id is not None
        else (int(row["action_id"]) if row["action_id"] is not None else None),
        file_id=int(row["file_id"]) if row["file_id"] is not None else None,
        original_path=str(row["original_path"] or ""),
        quarantine_path=str(row["quarantine_path"] or ""),
        temp_path=str(row["temp_path"]) if row["temp_path"] else None,
        size_bytes=int(row["size_bytes"]) if row["size_bytes"] is not None else None,
        reason=_clean_reason(reason),
        conflict_state=conflict_state,
    )


def _mark_journal_needs_operator(
    connection: sqlite3.Connection,
    row: sqlite3.Row,
    *,
    conflict_state: str,
    detail: str,
    now_iso: str,
) -> JournalReconciliationItem:
    safe_detail = _clean_reason(detail)
    with schema.durable_write(connection):
        with connection:
            connection.execute(
                "UPDATE quarantine_journal SET phase = 'needs_operator', "
                "conflict_state = ?, error = ?, updated_at = ?, completed_at = ? "
                "WHERE journal_id = ?",
                (
                    conflict_state,
                    safe_detail or None,
                    now_iso,
                    now_iso,
                    int(row["journal_id"]),
                ),
            )
    return _journal_item_from_row(
        row,
        phase="needs_operator",
        reason=safe_detail or conflict_state,
        conflict_state=conflict_state,
    )


def _mark_journal_terminal(
    connection: sqlite3.Connection,
    row: sqlite3.Row,
    *,
    phase: str,
    reason: str,
    now_iso: str,
    conflict_state: str | None = None,
    error: str | None = None,
) -> JournalReconciliationItem:
    safe_error = _clean_reason(error) if error else None
    with schema.durable_write(connection):
        with connection:
            connection.execute(
                "UPDATE quarantine_journal SET phase = ?, conflict_state = ?, "
                "error = ?, updated_at = ?, completed_at = ? WHERE journal_id = ?",
                (
                    phase,
                    conflict_state,
                    safe_error,
                    now_iso,
                    now_iso,
                    int(row["journal_id"]),
                ),
            )
    return _journal_item_from_row(
        row,
        phase=phase,
        reason=reason,
        conflict_state=conflict_state,
    )


def _action_matches_journal(
    action: sqlite3.Row, validated: dict[str, Any]
) -> bool:
    def serial_key(value: Any) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str) or not value.strip():
            return ""
        return value.strip().casefold()

    return (
        _journal_path_key(action["original_path"])
        == _journal_path_key(validated["original"])
        and _journal_path_key(action["quarantine_path"])
        == _journal_path_key(validated["quarantine"])
        and str(action["batch_id"]) == str(validated["batch_id"])
        and _journal_path_key(action["drive_root"])
        == _journal_path_key(validated["drive_root"])
        and _journal_path_key(action["quarantine_root"])
        == _journal_path_key(validated["quarantine_root"])
        and _journal_path_key(action["batch_rel_path"])
        == _journal_path_key(validated["batch_rel_path"])
        and serial_key(action["drive_serial"])
        == serial_key(validated.get("drive_serial"))
    )


def _reconcile_move_entry(
    connection: sqlite3.Connection,
    row: sqlite3.Row,
    validated: dict[str, Any],
    *,
    now_iso: str,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
) -> JournalReconciliationItem:
    original_state = _observe_journal_path(
        validated["original"], extra_deny=extra_deny, policy=policy
    )
    destination_state = _observe_journal_path(
        validated["quarantine"], extra_deny=extra_deny, policy=policy
    )
    for state in (original_state, destination_state):
        if state.state == "offline":
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state="drive_offline",
                detail=state.reason,
                now_iso=now_iso,
            )
        if state.state == "unsafe":
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state="path_unsafe",
                detail=state.reason,
                now_iso=now_iso,
            )

    if original_state.state == "present" and destination_state.state == "absent":
        existing = connection.execute(
            "SELECT action_id FROM quarantine_actions "
            "WHERE original_path = ? AND status = 'quarantined' LIMIT 1",
            (validated["original"],),
        ).fetchone()
        if existing is not None or row["action_id"] is not None:
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state="action_conflict",
                detail="a live quarantine action already exists for this source",
                now_iso=now_iso,
            )
        return _mark_journal_terminal(
            connection,
            row,
            phase="aborted",
            reason="move intent aborted; source is intact",
            now_iso=now_iso,
        )

    if original_state.state == "absent" and destination_state.state == "present":
        verified, why = _verify_journal_file(
            validated["quarantine"],
            destination_state.info,  # type: ignore[arg-type]
            expected_size=row["size_bytes"],
            expected_sha256=row["expected_sha256"],
        )
        if not verified:
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state=why,
                detail=f"quarantined destination failed verification: {why}",
                now_iso=now_iso,
            )
        expected_sha = _journal_sha(row["expected_sha256"])
        if expected_sha is None:
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state="hash_unavailable",
                detail="journal expected SHA-256 is unavailable",
                now_iso=now_iso,
            )
        decision = (
            connection.execute(
                "SELECT * FROM triage_decisions WHERE decision_id = ?",
                (int(row["decision_id"]),),
            ).fetchone()
            if row["decision_id"] is not None
            else None
        )
        if decision is None:
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state="missing_decision",
                detail="triage decision metadata is unavailable",
                now_iso=now_iso,
            )
        file_id = int(decision["file_id"])
        if row["file_id"] is not None and int(row["file_id"]) != file_id:
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state="metadata_mismatch",
                detail="journal file_id does not match the triage decision",
                now_iso=now_iso,
            )
        if str(decision["verdict"]) != "quarantine" or str(decision["status"]) != "pending":
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state="decision_changed",
                detail="triage decision changed while the move intent was open",
                now_iso=now_iso,
            )
        file_row = connection.execute(
            "SELECT * FROM files WHERE file_id = ?", (file_id,)
        ).fetchone()
        if file_row is None or str(file_row["status"]) != "active":
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state="file_state_conflict",
                detail="file inventory state changed while the move intent was open",
                now_iso=now_iso,
            )
        existing = connection.execute(
            "SELECT action_id FROM quarantine_actions "
            "WHERE original_path = ? AND status = 'quarantined' LIMIT 1",
            (validated["original"],),
        ).fetchone()
        if existing is not None or row["action_id"] is not None:
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state="action_conflict",
                detail="a live quarantine action already exists for this source",
                now_iso=now_iso,
            )
        relative_destination = _relative_to_root(
            validated["quarantine"], str(validated["batch_root"])
        )
        batch_rel_path = (
            relative_destination.as_posix() if relative_destination is not None else ""
        )
        with schema.durable_write(connection):
            with connection:
                cursor = connection.execute(
                    "INSERT INTO quarantine_actions ("
                    "batch_id, file_id, original_path, quarantine_path, size_bytes, "
                    "decision_source, confidence, reason, status, moved_at, sha256, "
                    "drive_root, drive_serial, quarantine_root, batch_rel_path"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'quarantined', ?, ?, ?, ?, ?, ?)",
                    (
                        validated["batch_id"],
                        file_id,
                        validated["original"],
                        validated["quarantine"],
                        int(row["size_bytes"]),
                        str(decision["decision_source"]),
                        float(decision["confidence"]),
                        _clean_reason(decision["reason"]),
                        now_iso,
                        expected_sha,
                        str(validated["drive_root"]),
                        row["drive_serial"],
                        str(validated["quarantine_root"]),
                        batch_rel_path,
                    ),
                )
                action_id = cursor.lastrowid
                if action_id is None:
                    raise sqlite3.IntegrityError("could not allocate action_id")
                connection.execute(
                    "UPDATE files SET status = 'quarantined' WHERE file_id = ?",
                    (file_id,),
                )
                connection.execute(
                    "UPDATE triage_decisions SET status = 'applied', updated_at = ? "
                    "WHERE decision_id = ?",
                    (now_iso, int(decision["decision_id"])),
                )
                connection.execute(
                    "UPDATE quarantine_journal SET action_id = ?, phase = 'moved', "
                    "conflict_state = NULL, error = NULL, updated_at = ?, "
                    "completed_at = ? WHERE journal_id = ?",
                    (
                        int(action_id),
                        now_iso,
                        now_iso,
                        int(row["journal_id"]),
                    ),
                )
        return _journal_item_from_row(
            row,
            phase="moved",
            reason="verified quarantine move finalized",
            action_id=int(action_id),
        )

    if original_state.state == "present" and destination_state.state == "present":
        conflict_state = "both_present"
        detail = "both the original file and quarantine destination are present"
    else:
        conflict_state = "both_absent"
        detail = "neither the original file nor quarantine destination is present"
    return _mark_journal_needs_operator(
        connection,
        row,
        conflict_state=conflict_state,
        detail=detail,
        now_iso=now_iso,
    )


def _reconcile_rollback_entry(
    connection: sqlite3.Connection,
    row: sqlite3.Row,
    validated: dict[str, Any],
    *,
    now_iso: str,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
) -> JournalReconciliationItem:
    action = connection.execute(
        "SELECT * FROM quarantine_actions WHERE action_id = ?",
        (int(row["action_id"]),)
        if row["action_id"] is not None
        else (-1,),
    ).fetchone()
    if action is None:
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="missing_action",
            detail="linked quarantine action is missing",
            now_iso=now_iso,
        )
    if not _action_matches_journal(action, validated):
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="metadata_mismatch",
            detail="linked quarantine action paths do not match the journal",
            now_iso=now_iso,
        )
    if str(action["status"]) != "quarantined":
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="action_state_conflict",
            detail="linked quarantine action is no longer quarantined",
            now_iso=now_iso,
        )
    _, hash_conflict, hash_detail = _reconcile_action_hash(action, row)
    if hash_conflict:
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state=hash_conflict,
            detail=hash_detail,
            now_iso=now_iso,
        )

    source_state = _observe_journal_path(
        validated["quarantine"], extra_deny=extra_deny, policy=policy
    )
    destination_state = _observe_journal_path(
        validated["original"], extra_deny=extra_deny, policy=policy
    )
    for state in (source_state, destination_state):
        if state.state == "offline":
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state="drive_offline",
                detail=state.reason,
                now_iso=now_iso,
            )
        if state.state == "unsafe":
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state="path_unsafe",
                detail=state.reason,
                now_iso=now_iso,
            )

    if source_state.state == "absent" and destination_state.state == "present":
        verified, why = _verify_journal_file(
            validated["original"],
            destination_state.info,  # type: ignore[arg-type]
            expected_size=row["size_bytes"],
            expected_sha256=row["expected_sha256"],
        )
        if not verified:
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state=why,
                detail=f"restored original failed verification: {why}",
                now_iso=now_iso,
            )
        file_id = (
            int(action["file_id"])
            if action["file_id"] is not None
            else (int(row["file_id"]) if row["file_id"] is not None else None)
        )
        with schema.durable_write(connection):
            with connection:
                connection.execute(
                    "UPDATE quarantine_actions SET status = 'restored', "
                    "restored_at = ? WHERE action_id = ?",
                    (now_iso, int(action["action_id"])),
                )
                if file_id is not None:
                    connection.execute(
                        "UPDATE files SET status = 'restored' WHERE file_id = ?",
                        (file_id,),
                    )
                connection.execute(
                    "UPDATE quarantine_journal SET action_id = ?, phase = 'restored', "
                    "conflict_state = NULL, error = NULL, updated_at = ?, "
                    "completed_at = ? WHERE journal_id = ?",
                    (
                        int(action["action_id"]),
                        now_iso,
                        now_iso,
                        int(row["journal_id"]),
                    ),
                )
        return _journal_item_from_row(
            row,
            phase="restored",
            reason="verified rollback finalized",
            action_id=int(action["action_id"]),
        )

    if source_state.state == "present" and destination_state.state == "absent":
        verified, why = _verify_journal_file(
            validated["quarantine"],
            source_state.info,  # type: ignore[arg-type]
            expected_size=row["size_bytes"],
            expected_sha256=row["expected_sha256"],
        )
        if not verified:
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state=why,
                detail=f"quarantined source failed verification: {why}",
                now_iso=now_iso,
            )
        return _mark_journal_terminal(
            connection,
            row,
            phase="rollback_blocked",
            reason="rollback did not complete; quarantined source is intact",
            now_iso=now_iso,
            error="rollback did not complete; quarantined source is intact",
        )

    if source_state.state == "present" and destination_state.state == "present":
        conflict_state = "both_present"
        detail = "both the original path and quarantined source are present"
    else:
        conflict_state = "both_absent"
        detail = "neither the original path nor quarantined source is present"
    return _mark_journal_needs_operator(
        connection,
        row,
        conflict_state=conflict_state,
        detail=detail,
        now_iso=now_iso,
    )


def _reconcile_purge_entry(
    connection: sqlite3.Connection,
    row: sqlite3.Row,
    validated: dict[str, Any],
    *,
    now_iso: str,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
) -> JournalReconciliationItem:
    action = connection.execute(
        "SELECT * FROM quarantine_actions WHERE action_id = ?",
        (int(row["action_id"]),)
        if row["action_id"] is not None
        else (-1,),
    ).fetchone()
    if action is None:
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="missing_action",
            detail="linked quarantine action is missing",
            now_iso=now_iso,
        )
    if not _action_matches_journal(action, validated):
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="metadata_mismatch",
            detail="linked quarantine action paths do not match the journal",
            now_iso=now_iso,
        )
    if str(action["status"]) != "quarantined":
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="action_state_conflict",
            detail="linked quarantine action is no longer quarantined",
            now_iso=now_iso,
        )
    _, hash_conflict, hash_detail = _reconcile_action_hash(action, row)
    if hash_conflict:
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state=hash_conflict,
            detail=hash_detail,
            now_iso=now_iso,
        )

    source_state = _observe_journal_path(
        validated["quarantine"], extra_deny=extra_deny, policy=policy
    )
    if source_state.state == "offline":
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="drive_offline",
            detail=source_state.reason,
            now_iso=now_iso,
        )
    if source_state.state == "unsafe":
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="path_unsafe",
            detail=source_state.reason,
            now_iso=now_iso,
        )
    if source_state.state == "present":
        verified, why = _verify_journal_file(
            validated["quarantine"],
            source_state.info,  # type: ignore[arg-type]
            expected_size=row["size_bytes"],
            expected_sha256=row["expected_sha256"],
        )
        if not verified:
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state=why,
                detail=f"quarantined source failed verification: {why}",
                now_iso=now_iso,
            )
        return _mark_journal_terminal(
            connection,
            row,
            phase="purge_blocked",
            reason="purge did not execute; quarantined source is intact",
            now_iso=now_iso,
            error="purge did not execute; quarantined source is intact",
        )

    file_id = (
        int(action["file_id"])
        if action["file_id"] is not None
        else (int(row["file_id"]) if row["file_id"] is not None else None)
    )
    with schema.durable_write(connection):
        with connection:
            connection.execute(
                "UPDATE quarantine_actions SET status = 'purged', purged_at = ? "
                "WHERE action_id = ?",
                (now_iso, int(action["action_id"])),
            )
            if file_id is not None:
                connection.execute(
                    "UPDATE files SET status = 'missing' WHERE file_id = ?",
                    (file_id,),
                )
            connection.execute(
                "UPDATE quarantine_journal SET action_id = ?, phase = 'purged', "
                "conflict_state = NULL, error = NULL, updated_at = ?, "
                "completed_at = ? WHERE journal_id = ?",
                (
                    int(action["action_id"]),
                    now_iso,
                    now_iso,
                    int(row["journal_id"]),
                ),
            )
    return _journal_item_from_row(
        row,
        phase="purged",
        reason="interrupted purge finalized",
        action_id=int(action["action_id"]),
    )


def _reconcile_journal_entry(
    connection: sqlite3.Connection,
    row: sqlite3.Row,
    *,
    now_iso: str,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
) -> JournalReconciliationItem | None:
    previous_phase = str(row["phase"])
    expected_operation = _JOURNAL_ACTIVE_PHASES.get(previous_phase)
    if expected_operation is None:
        return None
    operation = str(row["operation"])
    if operation != expected_operation:
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="invalid_journal",
            detail="journal operation does not match its active phase",
            now_iso=now_iso,
        )
    try:
        validated = _validated_journal_paths(row)
    except (TypeError, ValueError) as error:
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="invalid_journal",
            detail=f"journal path metadata failed validation: {error}",
            now_iso=now_iso,
        )

    other_conflicts = _journal_conflict_index(
        connection, exclude_journal_id=int(row["journal_id"])
    )
    if _has_journal_conflict(
        other_conflicts,
        decision_id=int(row["decision_id"]) if row["decision_id"] is not None else None,
        file_id=int(row["file_id"]) if row["file_id"] is not None else None,
        action_id=int(row["action_id"]) if row["action_id"] is not None else None,
        paths=(validated["original"], validated["quarantine"]),
    ):
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="existing_conflict",
            detail="another unresolved journal conflict blocks this path",
            now_iso=now_iso,
        )

    if operation == "move":
        return _reconcile_move_entry(
            connection,
            row,
            validated,
            now_iso=now_iso,
            extra_deny=extra_deny,
            policy=policy,
        )
    if operation == "rollback":
        return _reconcile_rollback_entry(
            connection,
            row,
            validated,
            now_iso=now_iso,
            extra_deny=extra_deny,
            policy=policy,
        )
    if operation == "purge":
        return _reconcile_purge_entry(
            connection,
            row,
            validated,
            now_iso=now_iso,
            extra_deny=extra_deny,
            policy=policy,
        )
    return _mark_journal_needs_operator(
        connection,
        row,
        conflict_state="invalid_journal",
        detail="unknown journal operation",
        now_iso=now_iso,
    )


def _finalize_move_audit(
    connection: sqlite3.Connection,
    *,
    journal_id: int,
    batch_id: str,
    file_id: int,
    decision_id: int,
    original_path: str,
    quarantine_path: str,
    size_bytes: int,
    decision_source: str,
    confidence: float,
    reason: str,
    sha256: str,
    drive_root: str,
    drive_serial: Any,
    quarantine_root: str,
    batch_rel_path: str,
    now_iso: str,
) -> int:
    with connection:
        cursor = connection.execute(
            "INSERT INTO quarantine_actions ("
            "batch_id, file_id, original_path, quarantine_path, size_bytes, "
            "decision_source, confidence, reason, status, moved_at, sha256, "
            "drive_root, drive_serial, quarantine_root, batch_rel_path"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'quarantined', ?, ?, ?, ?, ?, ?)",
            (
                batch_id,
                file_id,
                original_path,
                quarantine_path,
                size_bytes,
                decision_source,
                confidence,
                _clean_reason(reason),
                now_iso,
                sha256,
                drive_root,
                drive_serial,
                quarantine_root,
                batch_rel_path,
            ),
        )
        if cursor.lastrowid is None:
            raise sqlite3.IntegrityError("could not allocate quarantine action id")
        action_id = int(cursor.lastrowid)
        connection.execute(
            "UPDATE files SET status = 'quarantined' WHERE file_id = ?",
            (file_id,),
        )
        connection.execute(
            "UPDATE triage_decisions SET status = 'applied', updated_at = ? "
            "WHERE decision_id = ?",
            (now_iso, decision_id),
        )
        connection.execute(
            "UPDATE quarantine_journal SET action_id = ?, phase = 'moved', "
            "conflict_state = NULL, error = NULL, updated_at = ?, "
            "completed_at = ? WHERE journal_id = ?",
            (action_id, now_iso, now_iso, journal_id),
        )
    return action_id


def _finalize_rollback_audit(
    connection: sqlite3.Connection,
    *,
    journal_id: int,
    action_id: int,
    file_id: int | None,
    now_iso: str,
) -> None:
    with connection:
        connection.execute(
            "UPDATE quarantine_actions SET status = 'restored', restored_at = ? "
            "WHERE action_id = ?",
            (now_iso, action_id),
        )
        if file_id is not None:
            connection.execute(
                "UPDATE files SET status = 'restored' WHERE file_id = ?",
                (file_id,),
            )
        connection.execute(
            "UPDATE quarantine_journal SET action_id = ?, phase = 'restored', "
            "conflict_state = NULL, error = NULL, updated_at = ?, "
            "completed_at = ? WHERE journal_id = ?",
            (action_id, now_iso, now_iso, journal_id),
        )


def _finalize_purge_audit(
    connection: sqlite3.Connection,
    *,
    journal_id: int,
    action_id: int,
    file_id: int | None,
    now_iso: str,
) -> None:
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
        connection.execute(
            "UPDATE quarantine_journal SET action_id = ?, phase = 'purged', "
            "conflict_state = NULL, error = NULL, updated_at = ?, "
            "completed_at = ? WHERE journal_id = ?",
            (action_id, now_iso, now_iso, journal_id),
        )


def _reconcile_quarantine_journal_locked(
    connection: sqlite3.Connection,
    *,
    now_iso: str,
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
    policy: guardrails.GuardrailPolicy | None = None,
) -> JournalReconciliationResult:
    if connection.row_factory is None:
        connection.row_factory = sqlite3.Row
    rows = connection.execute(
        "SELECT * FROM quarantine_journal "
        "WHERE phase IN ('prepared', 'rollback_prepared', 'purge_prepared') "
        "ORDER BY journal_id"
    ).fetchall()
    items: list[JournalReconciliationItem] = []
    for row in rows:
        item = _reconcile_journal_entry(
            connection,
            row,
            now_iso=now_iso,
            extra_deny=extra_deny,
            policy=policy,
        )
        if item is not None:
            items.append(item)
    return JournalReconciliationResult(items=tuple(items))


def reconcile_quarantine_journal(
    connection: sqlite3.Connection,
    *,
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
    policy: guardrails.GuardrailPolicy | None = None,
    now: datetime | None = None,
) -> JournalReconciliationResult:
    """Classify and finalize interrupted move/rollback/purge journal intents.

    The entire reconciliation runs under the single-writer lock.  It only updates
    journal/audit rows based on read-only filesystem observations; it never moves,
    overwrites, or deletes user files or orphan temporary copy files.  Conflicts
    are recorded as ``needs_operator`` and block later operations on those paths.
    """

    if connection.row_factory is None:
        connection.row_factory = sqlite3.Row
    now_iso = _utc_iso_for(now)
    with schema.writer_lock(connection):
        return _reconcile_quarantine_journal_locked(
            connection,
            now_iso=now_iso,
            extra_deny=extra_deny,
            policy=policy,
        )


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


def verify_quarantine_hashes(
    connection: sqlite3.Connection,
    *,
    batch_id: str | None = None,
    dry_run: bool = True,
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
    policy: guardrails.GuardrailPolicy | None = None,
) -> QuarantineResult:
    """Verify quarantined files and baseline-hash legacy NULL rows.

    Existing ``quarantine_actions`` rows created before SHA-256 capture may have
    ``sha256 IS NULL``.  Rollback and purge refuse those rows.  This explicit
    operator step hashes each live quarantined file only when its path passes
    the guardrails and its size still matches the stored action size.  A
    present hash is verified, never overwritten; missing, unreadable, mismatched,
    or conflicting rows stay ``NULL`` and are reported as blocked/missing.
    Rows without trusted root provenance are blocked; run
    ``verify-quarantine-roots --apply`` first.  Non-dry-run calls acquire the
    single-writer lock for the whole upgrade.
    """

    if batch_id is not None:
        validate_batch_id(batch_id)
    guard = schema.writer_lock(connection) if not dry_run else nullcontext()
    with guard:
        return _verify_quarantine_hashes_locked(
            connection,
            batch_id=batch_id,
            dry_run=dry_run,
            extra_deny=extra_deny,
            policy=policy,
        )


def _verify_quarantine_hashes_locked(
    connection: sqlite3.Connection,
    *,
    batch_id: str | None,
    dry_run: bool,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
) -> QuarantineResult:
    if connection.row_factory is None:
        connection.row_factory = sqlite3.Row
    validated_filter = validate_batch_id(batch_id) if batch_id is not None else None
    conflict_index = _journal_conflict_index(connection)
    sql = "SELECT * FROM quarantine_actions WHERE status = 'quarantined'"
    params: list[Any] = []
    if validated_filter is not None:
        sql += " AND batch_id = ?"
        params.append(validated_filter)
    sql += " ORDER BY action_id"
    rows = connection.execute(sql, params).fetchall()
    items: list[QuarantineItem] = []

    for row in rows:
        action_id = int(row["action_id"])
        size = int(row["size_bytes"] or 0)
        file_id = int(row["file_id"]) if row["file_id"] is not None else None
        raw_source = row["quarantine_path"]
        raw_original = row["original_path"]
        try:
            validated = _validated_action_provenance(connection, row)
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
        structure_root = validated["drive_root"]
        source = validated["quarantine"]
        original = validated["original"]
        if _has_journal_conflict(
            conflict_index,
            action_id=action_id,
            file_id=file_id,
            paths=(original, source),
        ):
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=(
                        "unresolved quarantine journal conflict blocks hash "
                        "verification for this path"
                    ),
                )
            )
            continue
        stored_sha, hash_error = _stored_action_hash(row)
        if stored_sha is None and row["sha256"] is not None:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=hash_error,
                )
            )
            continue
        source_result = guardrails.check_guarded_path(
            source,
            anchor=structure_root,
            extra_deny=extra_deny,
            policy=policy,
            allow_missing=False,
        )
        if not source_result.safe:
            if source_result.reason in ("path does not exist", "anchor path does not exist"):
                if not _drive_available(source):
                    items.append(
                        QuarantineItem(
                            file_id=file_id,
                            original_path=original,
                            quarantine_path=source,
                            size_bytes=size,
                            status="blocked",
                            reason="drive offline or unavailable",
                        )
                    )
                else:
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
                continue
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=f"quarantined path blocked: {source_result.reason}",
                )
            )
            continue
        if source_result.info is None or not stat.S_ISREG(source_result.info.st_mode):
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason="quarantined path is not a regular file",
                )
            )
            continue
        if int(source_result.info.st_size) != size:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=(
                        "quarantined file failed verification: size "
                        f"{int(source_result.info.st_size)} != recorded {size}"
                    ),
                )
            )
            continue
        try:
            actual_sha = _sha256(source)
        except (OSError, ValueError) as error:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=guardrails.redact_text(
                        f"quarantined file could not be hashed: {error}"
                    ),
                )
            )
            continue
        if stored_sha is not None:
            if actual_sha.lower() != stored_sha:
                items.append(
                    QuarantineItem(
                        file_id=file_id,
                        original_path=original,
                        quarantine_path=source,
                        size_bytes=size,
                        status="blocked",
                        reason="quarantined file failed verification: hash_mismatch",
                    )
                )
                continue
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="verified",
                    reason="stored SHA-256 verified",
                )
            )
            continue
        if dry_run:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="planned",
                    reason="dry run; baseline SHA-256 not stored",
                )
            )
            continue
        with schema.durable_write(connection):
            with connection:
                cursor = connection.execute(
                    "UPDATE quarantine_actions SET sha256 = ? "
                    "WHERE action_id = ? AND status = 'quarantined' "
                    "AND sha256 IS NULL",
                    (actual_sha, action_id),
                )
        if cursor.rowcount != 1:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason="baseline SHA-256 update conflicted; retry verification",
                )
            )
            continue
        items.append(
            QuarantineItem(
                file_id=file_id,
                original_path=original,
                quarantine_path=source,
                size_bytes=size,
                status="verified",
                reason="baseline SHA-256 stored",
            )
        )

    return QuarantineResult(
        batch_id=validated_filter, dry_run=dry_run, items=tuple(items)
    )


def verify_quarantine_provenance(
    connection: sqlite3.Connection,
    *,
    batch_id: str | None = None,
    drive_root: str | os.PathLike[str] | None = None,
    dry_run: bool = True,
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
    policy: guardrails.GuardrailPolicy | None = None,
) -> QuarantineResult:
    """Verify trusted root provenance and upgrade legacy quarantine rows.

    Rows with missing root provenance are never trusted from their stored
    ``quarantine_path``.  This explicit operator step derives the expected
    ``<drive_root>/_QUARANTINE/<batch>/<relative>`` layout from an explicit
    ``drive_root`` (or, for legacy volume-root actions, the original path's
    volume root), requires the stored quarantine path and live file to match,
    and writes the provenance columns only when all root metadata is absent.
    Conflicting or partially populated provenance is blocked and never
    overwritten.  Non-dry-run calls acquire the single-writer lock.
    """

    if batch_id is not None:
        validate_batch_id(batch_id)
    explicit_qroot = validate_quarantine_root(drive_root, None)
    explicit_root = explicit_qroot.parent if explicit_qroot is not None else None
    guard = schema.writer_lock(connection) if not dry_run else nullcontext()
    with guard:
        return _verify_quarantine_provenance_locked(
            connection,
            batch_id=batch_id,
            explicit_root=explicit_root,
            dry_run=dry_run,
            extra_deny=extra_deny,
            policy=policy,
        )


def _verify_quarantine_provenance_locked(
    connection: sqlite3.Connection,
    *,
    batch_id: str | None,
    explicit_root: Path | None,
    dry_run: bool,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
) -> QuarantineResult:
    if connection.row_factory is None:
        connection.row_factory = sqlite3.Row
    validated_filter = validate_batch_id(batch_id) if batch_id is not None else None
    conflict_index = _journal_conflict_index(connection)
    sql = "SELECT * FROM quarantine_actions WHERE status = 'quarantined'"
    params: list[Any] = []
    if validated_filter is not None:
        sql += " AND batch_id = ?"
        params.append(validated_filter)
    sql += " ORDER BY action_id"
    rows = connection.execute(sql, params).fetchall()
    items: list[QuarantineItem] = []

    for row in rows:
        action_id = int(row["action_id"])
        size = int(row["size_bytes"] or 0)
        file_id = int(row["file_id"]) if row["file_id"] is not None else None
        raw_source = row["quarantine_path"]
        raw_original = row["original_path"]
        try:
            guardrails.validate_path_form(raw_original, require_absolute=True)
            guardrails.validate_path_form(raw_source, require_absolute=True)
            original_abs = _absolute(raw_original)
            source_abs = _absolute(raw_source)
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
        if _has_journal_conflict(
            conflict_index,
            action_id=action_id,
            file_id=file_id,
            paths=(original_abs, source_abs),
        ):
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original_abs,
                    quarantine_path=source_abs,
                    size_bytes=size,
                    status="blocked",
                    reason=(
                        "unresolved quarantine journal conflict blocks root "
                        "provenance verification for this path"
                    ),
                )
            )
            continue

        root_values = (
            row["drive_root"],
            row["quarantine_root"],
            row["batch_rel_path"],
        )
        root_present = [
            value is not None and str(value).strip() != "" for value in root_values
        ]
        mode = "verify"
        try:
            if all(root_present):
                validated = _validated_action_provenance(connection, row)
            elif any(root_present):
                raise ValueError(
                    "quarantine action has incomplete trusted quarantine root "
                    "provenance; manual review required"
                )
            else:
                mode = "upgrade"
                validated_batch = validate_batch_id(row["batch_id"])
                root = (
                    explicit_root
                    if explicit_root is not None
                    else _volume_root(original_abs)
                )
                if not _is_within(original_abs, root) or guardrails.normalize_path(
                    original_abs
                ) == guardrails.normalize_path(root):
                    raise ValueError(
                        "legacy action original path is outside the trusted "
                        "drive root"
                    )
                relative_source = _relative_to_root(original_abs, str(root))
                if relative_source is None or not relative_source.parts:
                    raise ValueError(
                        "legacy action original path has no safe relative layout"
                    )
                relative = _validate_relative_path(relative_source)
                qroot = root / QUARANTINE_FOLDER_NAME
                expected_quarantine = qroot / validated_batch / relative
                if guardrails.normalize_path(
                    expected_quarantine
                ) != guardrails.normalize_path(source_abs):
                    raise ValueError(
                        "legacy action quarantine_path does not match the trusted "
                        "root layout"
                    )
                raw_serial = row["drive_serial"]
                serial = _normalized_drive_identity(raw_serial)
                effective_serial = (
                    raw_serial.strip()
                    if isinstance(raw_serial, str) and raw_serial.strip()
                    else None
                )
                if file_id is not None:
                    file_row = connection.execute(
                        "SELECT drive_serial FROM files WHERE file_id = ?",
                        (file_id,),
                    ).fetchone()
                    if (
                        file_row is not None
                        and file_row["drive_serial"] is not None
                    ):
                        file_serial_raw = file_row["drive_serial"]
                        file_serial = _normalized_drive_identity(file_serial_raw)
                        if serial is not None and serial != file_serial:
                            raise ValueError(
                                "legacy action stored drive identity does not "
                                "match inventory drive_serial"
                            )
                        if effective_serial is None:
                            effective_serial = str(file_serial_raw).strip()
                validated = {
                    "batch_id": validated_batch,
                    "original": original_abs,
                    "quarantine": source_abs,
                    "drive_root": str(root),
                    "quarantine_root": str(qroot),
                    "batch_rel_path": relative.as_posix(),
                    "drive_serial": effective_serial,
                }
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

        source = validated["quarantine"]
        original = validated["original"]
        source_result = guardrails.check_guarded_path(
            source,
            anchor=validated["drive_root"],
            extra_deny=extra_deny,
            policy=policy,
            allow_missing=False,
        )
        if not source_result.safe:
            if source_result.reason in (
                "path does not exist",
                "anchor path does not exist",
            ):
                if not _drive_available(source):
                    items.append(
                        QuarantineItem(
                            file_id=file_id,
                            original_path=original,
                            quarantine_path=source,
                            size_bytes=size,
                            status="blocked",
                            reason="drive offline or unavailable",
                        )
                    )
                else:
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
                continue
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=f"quarantined path blocked: {source_result.reason}",
                )
            )
            continue
        if source_result.info is None or not stat.S_ISREG(source_result.info.st_mode):
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason="quarantined path is not a regular file",
                )
            )
            continue
        if int(source_result.info.st_size) != size:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=(
                        "quarantined file failed verification: size "
                        f"{int(source_result.info.st_size)} != recorded {size}"
                    ),
                )
            )
            continue
        if row["sha256"] is not None:
            stored_sha, hash_error = _stored_action_hash(row)
            if stored_sha is None:
                items.append(
                    QuarantineItem(
                        file_id=file_id,
                        original_path=original,
                        quarantine_path=source,
                        size_bytes=size,
                        status="blocked",
                        reason=hash_error,
                    )
                )
                continue
            verified, why = _verify_journal_file(
                source,
                source_result.info,
                expected_size=size,
                expected_sha256=stored_sha,
            )
            if not verified:
                items.append(
                    QuarantineItem(
                        file_id=file_id,
                        original_path=original,
                        quarantine_path=source,
                        size_bytes=size,
                        status="blocked",
                        reason=(
                            "quarantined file failed verification: " + why
                        ),
                    )
                )
                continue

        if mode == "verify":
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="verified",
                    reason="trusted quarantine root provenance verified",
                )
            )
            continue
        if dry_run:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="planned",
                    reason="dry run; legacy quarantine root provenance not stored",
                )
            )
            continue
        with schema.durable_write(connection):
            with connection:
                cursor = connection.execute(
                    "UPDATE quarantine_actions SET drive_root = ?, "
                    "drive_serial = ?, quarantine_root = ?, batch_rel_path = ? "
                    "WHERE action_id = ? AND status = 'quarantined' "
                    "AND drive_root IS NULL AND quarantine_root IS NULL "
                    "AND batch_rel_path IS NULL",
                    (
                        validated["drive_root"],
                        validated["drive_serial"],
                        validated["quarantine_root"],
                        validated["batch_rel_path"],
                        action_id,
                    ),
                )
        if cursor.rowcount != 1:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=(
                        "legacy quarantine root provenance update conflicted; "
                        "retry verification"
                    ),
                )
            )
            continue
        items.append(
            QuarantineItem(
                file_id=file_id,
                original_path=original,
                quarantine_path=source,
                size_bytes=size,
                status="verified",
                reason="legacy quarantine root provenance stored and verified",
            )
        )

    return QuarantineResult(
        batch_id=validated_filter, dry_run=dry_run, items=tuple(items)
    )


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
    threshold = guardrails.validate_quarantine_min_confidence(
        min_confidence, label="min_confidence"
    )
    sql = (
        "SELECT d.decision_id, d.file_id, d.group_id, d.decision_source, "
        "       d.target_type, d.category, d.confidence, d.reason, "
        "       f.abs_path, f.size_bytes AS db_size, "
        "       f.mtime_utc, f.full_hash, f.drive_serial, f.status AS file_status "
        "FROM triage_decisions d "
        "JOIN files f ON f.file_id = d.file_id "
        "WHERE d.verdict = 'quarantine' "
        "  AND d.confidence >= ? "
        "  AND d.status = 'pending' "
        "  AND f.status = 'active' "
        "ORDER BY d.confidence DESC, d.decision_id ASC"
    )
    params: list[Any] = [threshold]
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
    ``drive_root`` and must equal ``<drive_root>/_QUARANTINE``.  ``min_confidence``
    cannot be lowered below the immutable 0.90 floor; calls below it raise
    :class:`ValueError` before any lock, database, or filesystem mutation.  Mutating
    calls acquire the database single-writer lock; dry runs stay read-only.
    """

    min_confidence = guardrails.validate_quarantine_min_confidence(
        min_confidence, label="min_confidence"
    )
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
    min_confidence = guardrails.validate_quarantine_min_confidence(
        min_confidence, label="min_confidence"
    )
    if limit is not None and int(limit) < 0:
        raise ValueError("limit must be non-negative")

    explicit_qroot = validate_quarantine_root(drive_root, quarantine_root)
    explicit_root = explicit_qroot.parent if explicit_qroot is not None else None
    current = now or datetime.now(timezone.utc)
    now_iso = schema.to_utc_iso(current.timestamp()) or schema.utc_now_iso()
    if not dry_run:
        _reconcile_quarantine_journal_locked(
            connection,
            now_iso=now_iso,
            extra_deny=extra_deny,
            policy=policy,
        )
    conflict_index = _journal_conflict_index(connection)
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
        approval_reason = guardrails.ai_quarantine_requires_operator_approval(
            decision_source=row["decision_source"],
            target_type=row["target_type"],
            category=row["category"],
            filename=raw_original,
        )
        if approval_reason is not None:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path="",
                    size_bytes=size,
                    status="blocked",
                    reason=approval_reason,
                )
            )
            if not dry_run:
                _block_decision(connection, int(row["decision_id"]), now_iso)
            continue
        if _has_journal_conflict(
            conflict_index,
            decision_id=int(row["decision_id"]),
            file_id=file_id,
            paths=(original,),
        ):
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path="",
                    size_bytes=size,
                    status="blocked",
                    reason=(
                        "unresolved quarantine journal conflict blocks this path; "
                        "operator review required"
                    ),
                )
            )
            continue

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
            expected_sha256 = _sha256(original)
        except (OSError, ValueError):
            _return_decision_to_review(connection, int(row["decision_id"]), now_iso)
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=destination,
                    size_bytes=size,
                    status="blocked",
                    reason="source changed since analysis: full hash unreadable",
                )
            )
            continue

        temp_path = (
            _new_partial_path(destination)
            if not _same_device(original, os.path.dirname(destination))
            else None
        )
        root_text = _absolute(root)
        qroot_text = _absolute(qroot)
        batch_rel_path = relative.as_posix()
        journal_id: int | None = None
        try:
            with schema.durable_write(connection):
                with connection:
                    cursor = connection.execute(
                        "INSERT INTO quarantine_journal ("
                        "batch_id, decision_id, file_id, operation, phase, "
                        "drive_root, drive_serial, quarantine_root, batch_rel_path, "
                        "original_path, quarantine_path, temp_path, size_bytes, "
                        "expected_sha256, created_at, updated_at"
                        ") VALUES (?, ?, ?, 'move', 'prepared', ?, ?, ?, ?, "
                        "?, ?, ?, ?, ?, ?, ?)",
                        (
                            batch,
                            int(row["decision_id"]),
                            file_id,
                            root_text,
                            row["drive_serial"],
                            qroot_text,
                            batch_rel_path,
                            original,
                            destination,
                            temp_path,
                            size,
                            expected_sha256,
                            now_iso,
                            now_iso,
                        ),
                    )
                    if cursor.lastrowid is None:
                        raise sqlite3.IntegrityError(
                            "could not allocate quarantine journal id"
                        )
                    journal_id = int(cursor.lastrowid)
                if temp_path is not None:
                    _atomic_move(original, destination, temp_path=temp_path)
                else:
                    _atomic_move(original, destination)
                _finalize_move_audit(
                    connection,
                    journal_id=journal_id,
                    batch_id=batch,
                    file_id=file_id,
                    decision_id=int(row["decision_id"]),
                    original_path=original,
                    quarantine_path=destination,
                    size_bytes=size,
                    decision_source=str(row["decision_source"]),
                    confidence=float(row["confidence"]),
                    reason=str(row["reason"]),
                    sha256=expected_sha256,
                    drive_root=root_text,
                    drive_serial=row["drive_serial"],
                    quarantine_root=qroot_text,
                    batch_rel_path=batch_rel_path,
                    now_iso=now_iso,
                )
        except (OSError, sqlite3.Error) as error:
            if journal_id is not None:
                try:
                    journal_row = connection.execute(
                        "SELECT * FROM quarantine_journal WHERE journal_id = ?",
                        (journal_id,),
                    ).fetchone()
                    if journal_row is not None:
                        _reconcile_journal_entry(
                            connection,
                            journal_row,
                            now_iso=now_iso,
                            extra_deny=extra_deny,
                            policy=policy,
                        )
                except (OSError, sqlite3.Error, ValueError):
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
    conflict_index = _journal_conflict_index(connection)

    for row in rows:
        action_id = int(row["action_id"])
        file_id = int(row["file_id"]) if row["file_id"] is not None else None
        size = int(row["size_bytes"] or 0)
        raw_source = row["quarantine_path"]
        raw_destination = row["original_path"]
        try:
            validated = _validated_action_provenance(connection, row)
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
        structure_root = validated["drive_root"]
        qroot = validated["quarantine_root"]
        batch_root = validated["batch_root"]
        source = validated["quarantine"]
        destination = validated["original"]
        if _has_journal_conflict(
            conflict_index,
            action_id=action_id,
            file_id=file_id,
            paths=(destination, source),
        ):
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=destination,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=(
                        "unresolved quarantine journal conflict blocks this path; "
                        "operator review required"
                    ),
                )
            )
            continue
        stored_sha, hash_error = _stored_action_hash(row)
        if stored_sha is None:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=destination,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=hash_error,
                )
            )
            continue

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

        verify_state, verify_reason = _verify_stored_quarantine_source(
            source, expected_size=size, stored_sha256=stored_sha
        )
        if verify_state != "ok":
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=destination,
                    quarantine_path=source,
                    size_bytes=size,
                    status=verify_state,
                    reason=verify_reason,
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

        verify_state, verify_reason = _verify_stored_quarantine_source(
            source, expected_size=size, stored_sha256=stored_sha
        )
        if verify_state != "ok":
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=destination,
                    quarantine_path=source,
                    size_bytes=size,
                    status=verify_state,
                    reason=verify_reason,
                )
            )
            continue
        expected_sha256 = stored_sha

        temp_path = (
            _new_partial_path(destination)
            if not _same_device(source, os.path.dirname(destination))
            else None
        )
        batch_rel_path = validated["batch_rel_path"]
        root_text = validated["drive_root"]
        qroot_text = validated["quarantine_root"]
        decision_row = (
            connection.execute(
                "SELECT decision_id FROM triage_decisions WHERE file_id = ? "
                "ORDER BY decision_id DESC LIMIT 1",
                (file_id,),
            ).fetchone()
            if file_id is not None
            else None
        )
        decision_id = (
            int(decision_row["decision_id"]) if decision_row is not None else None
        )
        journal_id: int | None = None
        try:
            with schema.durable_write(connection):
                with connection:
                    cursor = connection.execute(
                        "INSERT INTO quarantine_journal ("
                        "action_id, batch_id, decision_id, file_id, operation, phase, "
                        "drive_root, drive_serial, quarantine_root, batch_rel_path, "
                        "original_path, quarantine_path, temp_path, size_bytes, "
                        "expected_sha256, created_at, updated_at"
                        ") VALUES (?, ?, ?, ?, 'rollback', 'rollback_prepared', "
                        "?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            action_id,
                            str(row["batch_id"]),
                            decision_id,
                            file_id,
                            root_text,
                            validated["drive_serial"],
                            qroot_text,
                            batch_rel_path,
                            destination,
                            source,
                            temp_path,
                            size,
                            expected_sha256,
                            now_iso,
                            now_iso,
                        ),
                    )
                    if cursor.lastrowid is None:
                        raise sqlite3.IntegrityError(
                            "could not allocate quarantine journal id"
                        )
                    journal_id = int(cursor.lastrowid)
                if temp_path is not None:
                    _atomic_move(source, destination, temp_path=temp_path)
                else:
                    _atomic_move(source, destination)
                _finalize_rollback_audit(
                    connection,
                    journal_id=journal_id,
                    action_id=action_id,
                    file_id=file_id,
                    now_iso=now_iso,
                )
                _prune_empty_parents(os.path.dirname(source), str(qroot))
        except (OSError, sqlite3.Error) as error:
            if journal_id is not None:
                try:
                    journal_row = connection.execute(
                        "SELECT * FROM quarantine_journal WHERE journal_id = ?",
                        (journal_id,),
                    ).fetchone()
                    if journal_row is not None:
                        _reconcile_journal_entry(
                            connection,
                            journal_row,
                            now_iso=now_iso,
                            extra_deny=extra_deny,
                            policy=policy,
                        )
                except (OSError, sqlite3.Error, ValueError):
                    pass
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
    if not dry_run:
        _reconcile_quarantine_journal_locked(
            connection,
            now_iso=now_iso,
            extra_deny=extra_deny,
            policy=policy,
        )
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
    if not dry_run:
        _reconcile_quarantine_journal_locked(
            connection,
            now_iso=now_iso,
            extra_deny=extra_deny,
            policy=policy,
        )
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

    if not dry_run:
        _reconcile_quarantine_journal_locked(
            connection,
            now_iso=now_iso,
            extra_deny=extra_deny,
            policy=policy,
        )
    conflict_index = _journal_conflict_index(connection)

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
            validated = _validated_action_provenance(connection, row)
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
        structure_root = validated["drive_root"]
        qroot = validated["quarantine_root"]
        original = validated["original"]
        source = validated["quarantine"]
        if _has_journal_conflict(
            conflict_index,
            action_id=action_id,
            file_id=file_id,
            paths=(original, source),
        ):
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=(
                        "unresolved quarantine journal conflict blocks this path; "
                        "operator review required"
                    ),
                )
            )
            continue
        stored_sha, hash_error = _stored_action_hash(row)
        if stored_sha is None:
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status="blocked",
                    reason=hash_error,
                )
            )
            continue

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

        verify_state, verify_reason = _verify_stored_quarantine_source(
            source, expected_size=size, stored_sha256=stored_sha
        )
        if verify_state != "ok":
            items.append(
                QuarantineItem(
                    file_id=file_id,
                    original_path=original,
                    quarantine_path=source,
                    size_bytes=size,
                    status=verify_state,
                    reason=verify_reason,
                )
            )
            continue
        expected_sha256 = stored_sha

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

        batch_rel_path = validated["batch_rel_path"]
        root_text = validated["drive_root"]
        qroot_text = validated["quarantine_root"]
        decision_row = (
            connection.execute(
                "SELECT decision_id FROM triage_decisions WHERE file_id = ? "
                "ORDER BY decision_id DESC LIMIT 1",
                (file_id,),
            ).fetchone()
            if file_id is not None
            else None
        )
        decision_id = (
            int(decision_row["decision_id"]) if decision_row is not None else None
        )
        journal_id: int | None = None
        try:
            with schema.durable_write(connection):
                with connection:
                    cursor = connection.execute(
                        "INSERT INTO quarantine_journal ("
                        "action_id, batch_id, decision_id, file_id, operation, phase, "
                        "drive_root, drive_serial, quarantine_root, batch_rel_path, "
                        "original_path, quarantine_path, temp_path, size_bytes, "
                        "expected_sha256, created_at, updated_at"
                        ") VALUES (?, ?, ?, ?, 'purge', 'purge_prepared', "
                        "?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?)",
                        (
                            action_id,
                            str(row["batch_id"]),
                            decision_id,
                            file_id,
                            root_text,
                            validated["drive_serial"],
                            qroot_text,
                            batch_rel_path,
                            original,
                            source,
                            size,
                            expected_sha256,
                            now_iso,
                            now_iso,
                        ),
                    )
                    if cursor.lastrowid is None:
                        raise sqlite3.IntegrityError(
                            "could not allocate quarantine journal id"
                        )
                    journal_id = int(cursor.lastrowid)
                _delete_file(source)
                _finalize_purge_audit(
                    connection,
                    journal_id=journal_id,
                    action_id=action_id,
                    file_id=file_id,
                    now_iso=now_iso,
                )
        except (OSError, sqlite3.Error) as error:
            if journal_id is not None:
                try:
                    journal_row = connection.execute(
                        "SELECT * FROM quarantine_journal WHERE journal_id = ?",
                        (journal_id,),
                    ).fetchone()
                    if journal_row is not None:
                        _reconcile_journal_entry(
                            connection,
                            journal_row,
                            now_iso=now_iso,
                            extra_deny=extra_deny,
                            policy=policy,
                        )
                except (OSError, sqlite3.Error, ValueError):
                    pass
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

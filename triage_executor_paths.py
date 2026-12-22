"""Path, containment, batch-id, and provenance validation for quarantine."""

from __future__ import annotations

import os
import re
import sqlite3
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import triage_guardrails as guardrails

from triage_executor_models import executor_facade

QUARANTINE_FOLDER_NAME = "_QUARANTINE"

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
        return os.path.exists(executor_facade()._volume_root(path))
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


def _validate_mounted_volume_identity(
    paths: Iterable[str | os.PathLike[str] | None],
    stored_serial: Any,
    *,
    label: str = "quarantine action",
    resolver: Any = None,
) -> str:
    """Verify the currently mounted serial matches the stored drive identity.

    The resolver is backed by the same OS volume reader used during scanning,
    but is patchable on the executor facade so tests never touch a real volume.
    Missing, invalid, unreadable, or mismatched serials fail closed.
    """

    try:
        stored = _normalized_drive_identity(stored_serial)
    except ValueError:
        return f"{label} stored drive identity is invalid; volume is unverified"
    if stored is None:
        return f"{label} has no stored drive serial; volume is unverified"

    resolve = resolver or executor_facade()._resolve_volume
    checked: set[str] = set()
    for raw_path in paths:
        if raw_path is None:
            continue
        try:
            absolute = _absolute(raw_path)
        except (TypeError, ValueError):
            return f"{label} path cannot be resolved for volume verification"
        key = os.path.normcase(absolute)
        if key in checked:
            continue
        checked.add(key)
        try:
            current = getattr(resolve(absolute), "serial", None)
        except Exception:  # noqa: BLE001 - unreadable volume identity fails closed
            return (
                f"{label} mounted volume serial is unavailable or unknown; "
                "refusing mutation"
            )
        if not isinstance(current, str) or not current.strip():
            return (
                f"{label} mounted volume serial is unavailable or unknown; "
                "refusing mutation"
            )
        if current.strip().casefold() != stored:
            return (
                f"{label} mounted volume serial differs from stored drive "
                "identity; refusing mutation"
            )
    if not checked:
        return f"{label} has no path to verify against the mounted volume serial"
    return ""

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
